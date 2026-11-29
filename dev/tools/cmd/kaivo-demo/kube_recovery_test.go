package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	syncatomic "sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

func recoveryMerchant(t *testing.T) (*driver, *kubeEnvironment) {
	t.Helper()
	d, k := forwardTestDriver(t)
	d.dir, d.data = k.dir, map[string]json.RawMessage{}
	d.pool.api = "orders.example"
	d.put("pid/v1", "1001")
	d.put("pid/v2", "1002")
	check(atomic(filepath.Join(d.dir, "merchant-key.json"), encoded(object{"key": "test-key"})))
	return d, k
}

func TestForwardRecoveryBeforeCreate(t *testing.T) {
	for _, tc := range []struct {
		name           string
		exited         bool
		failedLaunches int
	}{
		{"exited", true, 0}, {"unresponsive", false, 0},
		{"exited with launch failures", true, 3}, {"unresponsive with launch failures", false, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, k := recoveryMerchant(t)
				old := k.forwards["backend"].current
				if tc.exited {
					close(old.done)
				}
				launch := k.launchForward
				var launches, probes, posts int
				k.launchForward = func(ctx context.Context, ns, service string, ports []string) (*forward, error) {
					launches++
					if !old.exited() || service != "backend" {
						t.Fatal("old process survived until launch")
					}
					if launches <= tc.failedLaunches {
						return nil, errors.New("private-sentinel")
					}
					return launch(ctx, ns, service, ports)
				}
				fakeForwardHTTP(t, func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != k.local(0) {
						t.Fatal("unexpected forward address")
					}
					switch req.URL.Path {
					case "/health/live":
						probes++
						if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) != 5*time.Second || req.Method != "GET" {
							t.Fatal("unexpected probe method or deadline")
						}
						if k.forwards["backend"].current == old {
							return nil, errors.New("private-sentinel")
						}
						return forwardResponse(503, ""), nil
					case "/mapi.php":
						posts++
						if k.forwards["backend"].current == old || !old.exited() || req.Method != "POST" {
							t.Fatal("POST did not use the recovered forward")
						}
						return forwardResponse(200, `{"code":1}`), nil
					}
					t.Fatalf("unexpected path %s", req.URL.Path)
					return nil, nil
				})
				d.epay("v1", "/mapi.php", d.createParams("order", "2.00"))
				wantTrace, wantProbes := "Restarted port-forward for backend", 1
				if !tc.exited {
					wantProbes++
					wantTrace = "Replaced unresponsive port-forward for backend"
				}
				if launches != tc.failedLaunches+1 || probes != wantProbes || posts != 1 || !slices.Contains(d.active.Requests, wantTrace) {
					t.Fatalf("launches %d, probes %d, POSTs %d, trace %v", launches, probes, posts, d.active.Requests)
				}
			})
		})
	}
}

func TestForwardRecoveryProbeBudget(t *testing.T) {
	for _, earlier := range []bool{false, true} {
		t.Run(fmt.Sprintf("earlier-drop=%t", earlier), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, k := recoveryMerchant(t)
				old := k.forwards["backend"].current
				if !earlier {
					close(old.done)
				}
				var launches, posts int
				k.launchForward = func(ctx context.Context, _, _ string, _ []string) (*forward, error) {
					launches++
					until, _ := ctx.Deadline()
					if remaining := time.Until(until); remaining <= 0 || remaining > 90*time.Second {
						t.Fatalf("unexpected launch budget %v", remaining)
					}
					return nil, errors.New("private-sentinel")
				}
				fakeForwardHTTP(t, func(req *http.Request) (*http.Response, error) {
					if req.Method == "GET" {
						return forwardResponse(200, ""), nil
					}
					posts++
					close(old.done)
					return nil, fmt.Errorf("private-sentinel: %w", io.EOF)
				})
				start := time.Now()
				msg := failureText(func() { d.epay("v1", "/mapi.php", d.createParams("order", "2.00")) })
				want := "request was not sent"
				wantPosts := 0
				if earlier {
					want = "earlier result unknown for merchant order order; recovery failed"
					wantPosts = 1
				}
				if elapsed := time.Since(start); elapsed != 90*time.Second || launches != 45 || posts != wantPosts ||
					!strings.Contains(msg, want) || !strings.Contains(msg, "backend port-forward gave up after 1m30s (0 probes, 45 restarts); last failure: port-forward launch failed") ||
					strings.Contains(msg+strings.Join(d.active.Requests, " "), "sentinel") {
					t.Fatalf("elapsed %v, launches %d, POSTs %d, error %q, trace %v", elapsed, launches, posts, msg, d.active.Requests)
				}
			})
		})
	}
}

func TestForwardRecoveryProbeCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, k := recoveryMerchant(t)
		ctx, cancel := context.WithCancel(k.ctx)
		defer cancel()
		k.ctx = ctx
		time.AfterFunc(time.Second, cancel)
		fakeForwardHTTP(t, func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
		start := time.Now()
		err := k.confirmBackend(context.Background())
		if !errors.Is(err, context.Canceled) || time.Since(start) != time.Second {
			t.Fatalf("cancellation took %v: %v", time.Since(start), err)
		}
	})
}

func signTestReply(key *rsa.PrivateKey, reply object) {
	fields := url.Values{}
	for k, v := range reply {
		fields.Set(k, fmt.Sprint(v))
	}
	plain, ok := canonical(fields)
	require(ok, "invalid test reply fields")
	h := sha256.Sum256([]byte(plain))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	check(err)
	reply["sign_type"], reply["sign"] = "RSA", base64.StdEncoding.EncodeToString(sig)
}

func TestForwardRecoveryResendsSameOrder(t *testing.T) {
	for _, version := range []string{"v1", "v2"} {
		for _, drop := range []string{"recorded", "never arrived", "short body"} {
			t.Run(version+"/"+drop, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					d, k := recoveryMerchant(t)
					path := "/mapi.php"
					var key *rsa.PrivateKey
					params := d.createParams("order-123", "2.00")
					want := d.createParams("order-123", "2.00")
					want.Set("pid", d.required("pid/"+version))
					want.Set("sign_type", "MD5")
					if version == "v2" {
						path = "/api/pay/create"
						want.Set("sign_type", "RSA")
						key = d.merchantRSA()
						pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
						check(err)
						k.materials["handoff/platform-public.pem"] = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
					}

					orders := map[string]string{}
					var posts, probes int
					var pendingAt time.Time
					fakeForwardHTTP(t, func(req *http.Request) (*http.Response, error) {
						if req.URL.Path == "/health/live" {
							probes++
							time.Sleep(time.Second) // Signing must happen after this probe.
							return forwardResponse(200, ""), nil
						}
						posts++
						if req.Method != "POST" || req.URL.Path != path || req.Host != "orders.example" || posts != probes {
							t.Fatal("lost preflight, method, path or pool host on resend")
						}
						check(req.ParseForm())
						fields := req.PostForm
						if version == "v1" {
							if v1Sign(fields, "test-key") != fields.Get("sign") {
								t.Fatal("invalid MD5 signature")
							}
						} else {
							plain, ok := canonical(fields)
							h := sha256.Sum256([]byte(plain))
							sig, err := base64.StdEncoding.DecodeString(fields.Get("sign"))
							if !ok || err != nil || rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, h[:], sig) != nil ||
								fields.Get("timestamp") != strconv.FormatInt(time.Now().Unix(), 10) {
								t.Fatal("invalid or stale RSA signature")
							}
							fields.Del("timestamp")
						}
						fields.Del("sign")
						if fields.Encode() != want.Encode() {
							t.Fatalf("business parameters changed on attempt %d", posts)
						}
						number := fields.Get("out_trade_no")
						if posts == 1 {
							d.pool.api = "next.example" // This call must keep its original host.
						}
						if posts == 1 && drop == "never arrived" {
							return nil, syscall.ECONNRESET
						}
						if orders[number] == "" {
							orders[number] = fmt.Sprintf("instruction-%d", len(orders)+1)
						}
						if posts == 1 {
							if drop == "short body" {
								res := forwardResponse(200, "")
								res.Body = io.NopCloser(io.MultiReader(strings.NewReader(`{"code":`), iotest.ErrReader(io.ErrUnexpectedEOF)))
								return res, nil
							}
							return nil, io.EOF
						}
						reply := object{"code": 1, "payurl": orders[number]}
						if version == "v2" {
							reply["code"] = 0
						}
						if drop == "recorded" && posts == 2 {
							reply = object{"code": -1, "msg": epayPendingMessage}
							pendingAt = time.Now()
						}
						if version == "v2" {
							signTestReply(key, reply)
						}
						return forwardResponse(200, string(encoded(reply))), nil
					})
					got := d.epay(version, path, params)
					wantPosts := 2
					if drop == "recorded" {
						wantPosts = 3
						if time.Since(pendingAt) != 3*time.Second {
							t.Fatal("pending replay skipped the pause or the probe")
						}
					}
					if len(orders) != 1 || got["payurl"] != "instruction-1" || posts != wantPosts || probes != posts {
						t.Fatalf("orders %d, POSTs %d, probes %d, instruction %v", len(orders), posts, probes, got["payurl"])
					}
				})
			})
		}
	}
}

func TestForwardRecoveryCreateAttemptLimit(t *testing.T) {
	d, _ := recoveryMerchant(t)
	var posts, probes int
	fakeForwardHTTP(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/health/live" {
			probes++
			return forwardResponse(200, ""), nil
		}
		posts++
		check(req.ParseForm())
		if req.PostForm.Get("out_trade_no") != "order-abc" {
			t.Fatal("changed merchant order number")
		}
		return nil, fmt.Errorf("private-sentinel: %w", syscall.ECONNRESET)
	})
	msg := failureText(func() { d.epay("v1", "/api/pay/create", d.createParams("order-abc", "1.00")) })
	trace := "POST /api/pay/create transport failed (connection reset); result unknown, resending merchant order order-abc"
	if posts != 3 || probes != 3 || !slices.Equal(d.active.Requests, []string{trace, trace}) ||
		msg != "POST /api/pay/create transport failed after 3 attempts (connection reset); result unknown, a rerun resends the same merchant order order-abc" {
		t.Fatalf("POSTs %d, probes %d, error %q, trace %v", posts, probes, msg, d.active.Requests)
	}
}

func TestForwardRecoverySingleAttempt(t *testing.T) {
	for _, tc := range []struct {
		name, path, number string
		status             int
		reply, want        string
		probes             int
	}{
		{"native", "/mapi.php", "order", 0, "", "POST /mapi.php transport failed", 0},
		{"unmapped", "/mapi.php", "order", 0, "", "POST /mapi.php transport failed", 0},
		{"other forward", "/mapi.php", "order", 0, "", "POST /mapi.php transport failed", 0},
		{"empty number", "/mapi.php", "", 0, "", "POST /mapi.php transport failed", 0},
		{"close", "/api/pay/close", "order", 0, "", "POST /api/pay/close transport failed", 0},
		{"refund", "/api/pay/refund", "order", 0, "", "POST /api/pay/refund transport failed", 0},
		{"query", "/api/pay/query", "order", 0, "", "POST /api/pay/query transport failed", 0},
		{"http status", "/mapi.php", "order", 500, `{"code":-1}`, "/mapi.php HTTP 500 EPay code -1", 1},
		{"refusal", "/mapi.php", "order", 200, `{"code":-1}`, "/mapi.php HTTP 200 EPay code -1", 1},
		{"pending", "/mapi.php", "order", 200, string(encoded(object{"code": -1, "msg": epayPendingMessage})), "/mapi.php HTTP 200 EPay code -1", 1},
		{"signature", "/api/pay/create", "order", 200, `{"code":0,"sign":"invalid"}`, "invalid V2 response parameters", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, k := recoveryMerchant(t)
			version := "v1"
			switch tc.name {
			case "native":
				d.demoEnvironment = nativeEnvironment{}
			case "unmapped":
				delete(k.serviceByAddress, k.local(0))
			case "other forward":
				k.serviceByAddress[k.local(0)] = "mailpit"
			case "signature":
				version = "v2"
			}
			var probes, posts int
			fakeForwardHTTP(t, func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/health/live" {
					probes++
					return forwardResponse(200, ""), nil
				}
				posts++
				if tc.status == 0 {
					return nil, errors.New("private-sentinel")
				}
				return forwardResponse(tc.status, tc.reply), nil
			})
			msg := failureText(func() { d.epay(version, tc.path, d.createParams(tc.number, "1.00")) })
			if probes != tc.probes || posts != 1 || msg != tc.want {
				t.Fatalf("probes %d, POSTs %d, error %q", probes, posts, msg)
			}
		})
	}
}

func TestForwardRecoveryPendingBudget(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(fmt.Sprintf("direct=%t", direct), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, _ := recoveryMerchant(t)
				start := time.Now()
				var posts int
				fakeForwardHTTP(t, func(req *http.Request) (*http.Response, error) {
					if req.Method == "GET" {
						return forwardResponse(200, ""), nil
					}
					posts++
					if posts == 1 {
						return nil, io.EOF
					}
					return forwardResponse(200, string(encoded(object{"code": -1, "msg": epayPendingMessage}))), nil
				})
				params := d.createParams("order", "2.00")
				if direct {
					status, reply := d.signedEPay("v1", "/mapi.php", params)
					if status != 200 || reply["msg"] != epayPendingMessage || posts != 2 || time.Since(start) != 0 {
						t.Fatal("direct caller lost its pending reply")
					}
				} else {
					msg := failureText(func() { d.epay("v1", "/mapi.php", params) })
					if time.Since(start) != time.Minute || posts != 31 || msg != "/mapi.php HTTP 200 EPay code -1" {
						t.Fatalf("pending for %v, POSTs %d, error %q", time.Since(start), posts, msg)
					}
				}
			})
		})
	}
}

func TestForwardRecoveryPoolHintOnResend(t *testing.T) {
	d, _ := recoveryMerchant(t)
	var posts int
	fakeForwardHTTP(t, func(req *http.Request) (*http.Response, error) {
		if req.Method == "GET" {
			return forwardResponse(200, ""), nil
		}
		posts++
		if posts == 1 {
			return nil, io.EOF
		}
		res := forwardResponse(200, "")
		res.Header = http.Header{}
		res.Header.Set("Kaivo-API-Base", "private-sentinel")
		res.Body = io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))
		return res, nil
	})
	msg := failureText(func() { d.epay("v1", "/mapi.php", d.createParams("order", "2.00")) })
	if posts != 2 || !strings.Contains(msg, "orders.example returned Kaivo-API-Base") || strings.Contains(msg, "sentinel") {
		t.Fatalf("POSTs %d, error %q", posts, msg)
	}
}

func TestForwardRecoveryUnresponsiveProbeBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, _ := recoveryMerchant(t)
		probes := 0
		fakeForwardHTTP(t, func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet {
				t.Fatal("POST dispatched on an unresponsive tunnel")
			}
			probes++
			<-r.Context().Done()
			return nil, fmt.Errorf("private-sentinel: %w", r.Context().Err())
		})
		start := time.Now()
		msg := failureText(func() { d.epay("v1", "/mapi.php", d.createParams("order", "2.00")) })
		if msg != "POST /mapi.php request was not sent: backend port-forward gave up after 1m30s (13 probes, 13 restarts); last failure: timeout" ||
			time.Since(start) != 90*time.Second || probes != 13 {
			t.Fatalf("probes %d, elapsed %v, error %q", probes, time.Since(start), msg)
		}
	})
}

// Closing the probe with unread data would reset its stream just before the
// create, so the create must continue on the connection that the probe proved.
func TestForwardRecoveryCreateReusesProbeConnection(t *testing.T) {
	d, k := recoveryMerchant(t)
	var opened, probes, posts syncatomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health/live" {
			probes.Add(1)
			io.WriteString(w, `{"status":"ok"}`)
			return
		}
		posts.Add(1)
		io.WriteString(w, `{"code":1}`)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	k.base = srv.Listener.Addr().(*net.TCPAddr).Port
	k.serviceByAddress[k.local(0)] = "backend"
	saved := localHTTP
	localHTTP = &http.Client{Timeout: saved.Timeout, CheckRedirect: saved.CheckRedirect, Transport: &http.Transport{Proxy: nil}}
	t.Cleanup(func() { localHTTP.CloseIdleConnections(); localHTTP = saved })
	for n := int32(1); n <= 2; n++ {
		d.epay("v1", "/mapi.php", d.createParams("order", "2.00"))
		// Each confirmation starts on a new connection.
		if opened.Load() != n || probes.Load() != n || posts.Load() != n {
			t.Fatalf("connections %d, probes %d, POSTs %d", opened.Load(), probes.Load(), posts.Load())
		}
	}
}

func TestForwardRecoveryProbeBodyCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, k := recoveryMerchant(t)
		old := k.forwards["backend"].current
		posts := 0
		fakeForwardHTTP(t, func(req *http.Request) (*http.Response, error) {
			if req.Method == "POST" {
				posts++
				return forwardResponse(200, `{"code":1}`), nil
			}
			res := forwardResponse(200, "ok")
			if k.forwards["backend"].current == old {
				res.Body = io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))
			}
			return res, nil
		})
		d.epay("v1", "/mapi.php", d.createParams("order", "2.00"))
		if posts != 1 || !old.exited() || !slices.Contains(d.active.Requests, "Replaced unresponsive port-forward for backend") {
			t.Fatalf("POSTs %d, trace %v", posts, d.active.Requests)
		}
	})
}
