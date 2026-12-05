package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type epayWaitOwner struct {
	demoEnvironment
	order, audit object
	command      []string
	scenarios    []object
	eligibleAt   time.Time
	platform     *rsa.PrivateKey
	requestTimes []time.Time
}

func (f *epayWaitOwner) queryRows(_ context.Context, owner, source, query string, args ...any) ([]object, error) {
	if owner != "payment" || !reflect.DeepEqual(args, []any{"order"}) {
		return nil, fmt.Errorf("unexpected owner read %s %v", owner, args)
	}
	switch {
	case source == "EPay order timing":
		return []object{f.order}, nil
	case strings.Contains(query, "order.dev_create_backdated"):
		if f.audit != nil {
			return []object{f.audit}, nil
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected read %s", source)
	}
}

func (f *epayWaitOwner) owner(service, variable string, args ...string) []byte {
	require(service == "payment" && variable == "AIPAY_DATABASE_URL" && len(args) == 6 && f.command == nil, "unexpected owner command")
	f.command = args
	seconds, err := strconv.Atoi(args[5])
	check(err)
	f.audit = normalized(object{"actor_id": "payment/dev", "metadata": object{"seconds": seconds}})
	return nil
}

func (f *epayWaitOwner) doHTTP(_ *http.Client, req *http.Request) (*http.Response, error) {
	f.requestTimes = append(f.requestTimes, time.Now())
	var reply object
	switch {
	case req.Method == "POST" && req.URL.Path == "/api/pay/close":
		reply = object{"code": 0, "msg": "ok"}
		signTestReply(f.platform, reply)
	case req.Method == "GET" && req.URL.Path == "/api/v1/platform/orders/order/forced-close":
		reply = object{"code": 200, "data": object{"order_id": "order", "eligible_at": f.eligibleAt}}
	case req.Method == "PUT" && req.URL.Path == "/__test/scenarios/epay-demo/order":
		b, err := io.ReadAll(req.Body)
		check(err)
		var fields object
		decode(b, &fields)
		f.scenarios = append(f.scenarios, fields)
	default:
		return nil, fmt.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(encoded(reply)))}, nil
}

func TestEPayOrderRealTimeWaits(t *testing.T) {
	for _, tc := range []struct {
		path                            string
		abi                             int
		payBefore, instruction, elapsed time.Duration
	}{
		// The historical channel uses a 65-minute margin. Setup still has the old v3 record.
		{"unpaid", 4, 15 * time.Minute, 0, 82 * time.Minute},
		{"create", 4, 8 * time.Minute, 0, 77 * time.Minute},
		{"create", 4, 18 * time.Minute, 0, 83 * time.Minute},
		{"instruction", 4, 10 * time.Minute, 13 * time.Minute, 14 * time.Minute},
		{"instruction", 4, 14 * time.Minute, 10 * time.Minute, 15 * time.Minute},
		{"unpaid", 3, 0, 0, 0},
		{"create", 3, 0, 0, 0},
		{"instruction", 3, 0, 0, 0},
	} {
		t.Run(fmt.Sprintf("%s/v%d/%s", tc.path, tc.abi, tc.payBefore), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				root := t.TempDir()
				d := newDriver(root, "", a144NotFound)
				check(atomic(filepath.Join(root, "env/payment.env"), nil))
				check(atomic(filepath.Join(root, "inputs/upstream-sim/config.json"), encoded(object{"control_token": "test"})))
				d.put(channelKey(epayChannel, "unpaid-timeout"), "4200")
				d.put("session-until/risk", time.Now().Add(time.Hour))
				d.browser("risk").cookies["__Host-kaivo_platform_session"] = "test"
				start := time.Now()
				f := &epayWaitOwner{demoEnvironment: d.demoEnvironment, eligibleAt: start.Add(tc.instruction),
					order: normalized(object{"abi": tc.abi, "created_at": start, "pay_before": start.Add(tc.payBefore), "unpaid_seconds": 3900})}
				d.demoEnvironment = f
				trade := tradeRun{d: d, channel: epayChannel, order: "order", name: "test"}
				run := func() {
					switch tc.path {
					case "create":
						trade.backdateA144Create()
					case "instruction":
						trade.backdateInstruction()
					case "unpaid":
						trade.readEPayOrderTiming()
						trade.step("unpaid", trade.backdateUnpaid)
					}
				}
				run()
				if got := time.Since(start); got != tc.elapsed {
					t.Fatalf("waited %s, want %s", got, tc.elapsed)
				}
				wantLimit := time.Minute
				if tc.abi == 4 {
					wantLimit = 20 * time.Minute
					evidence := normalized(obj(d.active.Evidence["real_time_wait"]))
					if f.command != nil || !timestamp(evidence, "start").Equal(start) || !timestamp(evidence, "threshold").Equal(start.Add(tc.elapsed)) || !timestamp(evidence, "deadline").Equal(start.Add(tc.elapsed+wantLimit)) {
						t.Fatal(f.command, evidence)
					}
				} else if tc.path != "unpaid" {
					seconds := "4320"
					if tc.path == "instruction" {
						seconds = "660"
					}
					want := []string{"dev", "backdate-create", "--order", "order", "--seconds", seconds}
					if !reflect.DeepEqual(f.command, want) {
						t.Fatalf("owner command %q, want %q", f.command, want)
					}
				}
				if limit := trade.afterWaitLimit(time.Minute); limit != wantLimit {
					t.Fatalf("poll limit %s, want %s", limit, wantLimit)
				}
				wantFirst := time.Minute
				if tc.abi == 4 {
					wantFirst = 40 * time.Minute
				}
				if limit := trade.firstUnpaidLimit(time.Minute); limit != wantFirst {
					t.Fatalf("first unpaid observation limit %s, want %s", limit, wantFirst)
				}
				if tc.path == "unpaid" {
					seconds := 4320
					if tc.abi == 4 {
						seconds = 4620
					}
					if !reflect.DeepEqual(f.scenarios, []object{normalized(object{"query_addtime_backdate_seconds": seconds})}) {
						t.Fatal(f.scenarios)
					}
				}
			})
		})
	}
}

func TestSimulatorBackdateAtMaximumMargin(t *testing.T) {
	const maxSeconds = 30 * 24 * 60 * 60
	if got := unpaidSimulatorFields(maxSeconds + 600)["query_addtime_backdate_seconds"]; got != int64(maxSeconds) {
		t.Fatalf("simulator backdate %v exceeds its 30-day limit", got)
	}
}

func TestEPayWaitResumesAtOwnerDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := t.TempDir()
		start := time.Now()
		resume := func() tradeRun {
			d := newDriver(root, "", a144NotFound)
			d.put(channelKey(epayChannel, "unpaid-timeout"), "4200")
			d.demoEnvironment = &epayWaitOwner{demoEnvironment: d.demoEnvironment, order: normalized(object{"abi": 4, "created_at": start, "pay_before": start.Add(10 * time.Minute), "unpaid_seconds": 3600})}
			return tradeRun{d: d, channel: epayChannel, order: "order", name: "resume"}
		}
		first := resume()
		ctx, cancel := context.WithCancel(first.d.ctx)
		first.d.ctx = ctx
		time.AfterFunc(32*time.Minute, func() {
			var saved report
			decode(file(first.d.reportPath()+".json"), &saved)
			if saved.Steps[0].Status != "running" || saved.Steps[0].Evidence["real_time_wait"] == nil {
				t.Error("wait plan was not reported before sleeping")
			}
			cancel()
		})
		if got := failureText(first.backdateA144Create); got != "demo interrupted" {
			t.Fatal(got)
		}
		second := resume()
		restart := time.Now()
		second.backdateA144Create()
		if time.Since(restart) != 40*time.Minute {
			t.Fatal("restart lost the owner anchor")
		}
		time.Sleep(time.Hour)
		third := resume()
		restart = time.Now()
		third.d.liveStep("past deadline", func() { third.readEPayOrderTiming(); third.backdateCreate(4320, "unused") })
		if time.Now() != restart {
			t.Fatal("slept past an elapsed deadline")
		}
	})
}

func TestMerchantCloseDuringUnpaidSlack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := t.TempDir()
		start := time.Now()
		d := newDriver(root, "", kLedgerCancelEvent)
		d.put(channelKey(epayChannel, "unpaid-timeout"), "4200")
		d.put("pid/v2", "1001")
		check(atomic(filepath.Join(root, "inputs/upstream-sim/config.json"), encoded(object{"control_token": "test"})))
		f := &epayWaitOwner{demoEnvironment: d.demoEnvironment, platform: d.merchantRSA(),
			order: normalized(object{"abi": 4, "created_at": start, "pay_before": start.Add(10 * time.Minute), "unpaid_seconds": 3600})}
		pub, err := x509.MarshalPKIXPublicKey(&f.platform.PublicKey)
		check(err)
		check(atomic(filepath.Join(root, "handoff/platform-public.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})))
		trade := func(d *driver) *tradeRun {
			d.demoEnvironment = f
			return &tradeRun{d: d, channel: epayChannel, order: "order", number: "merchant-order"}
		}
		ctx, cancel := context.WithCancel(d.ctx)
		d.ctx = ctx
		time.AfterFunc(71*time.Minute, cancel)
		if got := failureText(func() { trade(d).merchantClose(false) }); got != "demo interrupted" {
			t.Fatal(got)
		}
		trade(newDriver(root, "", kLedgerCancelEvent)).merchantClose(false)
		normal := normalized(object{"query_addtime_backdate_seconds": 4320})
		held := normalized(object{"query_addtime_backdate_seconds": 4320, "api_fault": "malformed"})
		if !reflect.DeepEqual(f.scenarios, []object{normal, held, held, normal}) {
			t.Fatalf("unexpected simulator writes across restart: %v", f.scenarios)
		}
		// Initial backdate, hold, resumed hold, merchant close, restored queries.
		want := []time.Duration{0, 69 * time.Minute, 71 * time.Minute, 72 * time.Minute, 72 * time.Minute}
		if len(f.requestTimes) != len(want) {
			t.Fatalf("request count %d, want %d", len(f.requestTimes), len(want))
		}
		for i, elapsed := range want {
			if got := f.requestTimes[i].Sub(start); got != elapsed {
				t.Errorf("request %d at %s, want %s", i, got, elapsed)
			}
		}
	})
}

func TestLongWaitForgetsPortalSessions(t *testing.T) {
	d := newDriver(t.TempDir(), "", "setup")
	until := time.Now().Add(time.Hour)
	d.put("session-until/seller", until)
	d.put("session-until/operations", until)
	d.put("user/approver1", "kept")
	d.forgetSessions()
	var v time.Time
	if d.read("session-until/seller", &v) || d.read("session-until/operations", &v) {
		t.Fatal("session deadlines survived a long wait")
	}
	var user string
	if !d.read("user/approver1", &user) || user != "kept" {
		t.Fatal("unrelated private state changed")
	}
}
