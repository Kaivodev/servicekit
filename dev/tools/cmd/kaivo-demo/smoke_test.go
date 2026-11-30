package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	syncatomic "sync/atomic"
	"testing"
	"time"
)

const (
	smokeTestAPI   = "https://api.example.com"
	smokeTestBuyer = "https://buyer.example.com"
	smokeTestTrade = "20261130120000000000000001"
)

type smokeFixture struct {
	// Any unimplemented environment method (including bot or portal setup) fails the test.
	demoEnvironment
	t                                                 *testing.T
	root, fault                                       string
	local                                             bool
	addr                                              endpoints
	envs                                              map[string]map[string]string
	spki                                              []byte
	client                                            *http.Client
	creates                                           []string
	paid                                              syncatomic.Bool
	settled                                           syncatomic.Int32
	createCount, cashierCount, payCount, controlCount syncatomic.Int32
	refreshes, pauses, fixtureReads                   int
}

func newSmokeFixture(t *testing.T, fault string) (*driver, *smokeFixture) {
	t.Helper()
	d := newDriver(t.TempDir(), "", "smoke")
	f := &smokeFixture{t: t, root: d.root, fault: fault, local: fault == "native", envs: map[string]map[string]string{
		"payment":        {"AIPAY_ENVIRONMENT": "development", "AIPAY_UPSTREAM_GATEWAY_ADDRESS": "trade"},
		"backend":        {"AIPAY_ENVIRONMENT": "development", "AIPAY_CASHIER_ORIGIN": smokeTestBuyer},
		"reconciliation": {"AIPAY_RECONCILIATION_UPSTREAM_GATEWAY_ADDRESS": "verify"},
	}}
	if f.local {
		f.envs["payment"]["AIPAY_PAYMENT_DEV_RATE_FILE"] = "rate.json"
	}
	if fault == "production" {
		f.envs["backend"]["AIPAY_ENVIRONMENT"] = "production"
	}
	check(atomic(filepath.Join(d.root, "env/payment.env"), []byte("AIPAY_ENVIRONMENT=development")))
	for k, v := range map[string]string{"uuid/channel": "md5-id", "merchant-account": "merchant", "seller-account": "seller", "pid/v2": "1002", "app/v2": "app", "channels": md5Channel, "registration-validity": "168h0m0s"} {
		d.put(k, v)
	}
	merchant := d.merchantRSA()
	platform, err := rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	pub, err := x509.MarshalPKIXPublicKey(&platform.PublicKey)
	check(err)
	f.spki = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
	token := b64.EncodeToString(random(32))
	dials := map[string]string{}
	pool := x509.NewCertPool()
	server := func(host string, handler http.HandlerFunc) *httptest.Server {
		s := httptest.NewTLSServer(handler)
		t.Cleanup(s.Close)
		dials[host+":443"] = s.Listener.Addr().String()
		pool.AddCert(s.Certificate())
		return s
	}
	control := server("control.example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/__test/deliveries" || r.Method != "GET" || r.Header.Get("Authorization") != "Bearer simulator-control" {
			t.Error("unexpected simulator control request")
		}
		f.controlCount.Add(1)
		if fault == "ack" {
			fmt.Fprint(w, `[{"account_id":"md5-demo","order_id":"order-id","ack":true,"event_id":"callback"}]`)
		} else {
			fmt.Fprint(w, "[]")
		}
	})
	f.addr = endpoints{public: "unreachable.invalid:80", admin: "portal.invalid", seller: "seller.invalid", gateway: "https://sim.example.com", cashier: "https://sim.example.com", sim: control.URL, notify: "https://notify.example.com"}
	server("sim.example.com", func(w http.ResponseWriter, r *http.Request) {
		f.cashierCount.Add(1)
		if r.Host != "sim.example.com" || r.URL.Path != "/cashier/demo-token" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected simulator cashier request")
		}
		if r.Method == "POST" {
			if f.payCount.Add(1) == 1 && fault == "resume pay" {
				w.WriteHeader(503)
				return
			}
			if !f.paid.Swap(true) {
				f.settled.Add(1)
			}
		} else if r.Method != "GET" {
			t.Error("unexpected simulator cashier method")
		}
	})
	server("buyer.example.com", func(w http.ResponseWriter, r *http.Request) {
		f.cashierCount.Add(1)
		if r.Host != "buyer.example.com" || r.TLS.ServerName != r.Host || r.Method != "GET" || r.URL.Path != cashierPath || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("Kaivo cashier used the wrong origin, token or method")
		}
		link := f.addr.cashier + "/cashier/demo-token"
		if fault == "foreign instruction" {
			link = "https://foreign.example.com/cashier/no"
		}
		w.Write(encoded(object{"code": 200, "data": object{"state": "ready", "instruction": object{"kind": "qrcode", "qrcode": link}}}))
	})
	api := func(w http.ResponseWriter, r *http.Request) {
		if f.local {
			if r.TLS != nil || r.Host != "merchant.aipay.test" {
				t.Error("native listener or Host changed")
			}
		} else if r.TLS == nil || r.TLS.ServerName != "api.example.com" || r.Host != "api.example.com" {
			t.Error("merchant API must use the public HTTPS origin")
		}
		if r.Method != "POST" || r.URL.RawQuery != "" || r.ParseForm() != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected merchant request")
		}
		v := r.PostForm
		plain, ok := canonical(v)
		digest := sha256.Sum256([]byte(plain))
		if !ok || v.Get("pid") != "1002" || v.Get("timestamp") == "" || v.Get("sign_type") != "RSA" || rsa.VerifyPKCS1v15(&merchant.PublicKey, crypto.SHA256, digest[:], standard(v.Get("sign"))) != nil {
			t.Error("invalid signed merchant request")
		}
		reply := object{"code": 0, "timestamp": "1796083200", "msg": "success"}
		switch r.URL.Path {
		case "/api/merchant/info":
			reply["pid"], reply["status"], reply["money"] = 1002, 1, fmt.Sprintf("0.%06d", 20+9*f.settled.Load())
			if fault == "wrong public balance" {
				reply["money"] = "0.000000"
			}
		case "/api/pay/create":
			n := f.createCount.Add(1)
			if v.Get("type") != "alipay" || v.Get("notify_url") != f.addr.notify+"/notify" || v.Get("money") != smokeAmount || !canonicalID(v.Get("out_trade_no")) {
				t.Error("wrong create parameters")
			}
			switch {
			case fault == "ambiguous" && n == 1, fault == "ambiguous limit":
				// Payment received the form, but the client receives only a partial body.
				w.Header().Set("Content-Length", "100")
				fmt.Fprint(w, "{")
				return
			case fault == "ambiguous" && n == 2:
				reply["code"], reply["msg"] = -1, epayPendingMessage
			case fault == "redirect":
				http.Redirect(w, r, "https://foreign.example.com/next", 307)
				return
			case fault == "no quote":
				w.WriteHeader(503)
				return
			case fault == "421":
				w.WriteHeader(421)
				return
			case fault == "base header":
				w.Header().Set("Kaivo-API-Base", "https://foreign.example.com")
			case fault == "oversize":
				fmt.Fprint(w, strings.Repeat(" ", (1<<20)+1))
				return
			default:
				link := f.addr.cashier + "/cashier/demo-token"
				switch fault {
				case "buyer", "foreign instruction", "wrong channel", "wrong amount", "wrong account", "wrong trade":
					link = smokeTestBuyer + "/c#" + token
				case "foreign link":
					link = "https://foreign.example.com/cashier/demo-token"
				}
				reply["trade_no"], reply["out_trade_no"], reply["pay_info"] = smokeTestTrade, v.Get("out_trade_no"), link
			}
		case "/api/pay/query":
			reply["status"], reply["money"], reply["type"] = "1", smokeAmount, "alipay"
			reply["trade_no"], reply["out_trade_no"] = smokeTestTrade, v.Get("out_trade_no")
			if fault == "unpaid query" && f.createCount.Load() == 1 {
				reply["status"] = "0"
			}
		default:
			t.Errorf("bot or portal call to %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		signTestReply(platform, reply)
		if fault == "signature "+r.URL.Path {
			reply["msg"] = "tampered"
		}
		w.Write(encoded(reply))
	}
	if f.local {
		s := httptest.NewServer(http.HandlerFunc(api))
		t.Cleanup(s.Close)
		f.addr.public = s.Listener.Addr().String()
	} else {
		t.Setenv(publicOriginKey, smokeTestAPI)
		server("api.example.com", api)
	}
	f.client = newPublicClient()
	tr := f.client.Transport.(*http.Transport)
	tr.TLSClientConfig.RootCAs = pool
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == control.Listener.Addr().String() {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		dest, ok := dials[addr]
		if !ok {
			return nil, fmt.Errorf("unexpected destination %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, dest)
	}
	t.Cleanup(f.client.CloseIdleConnections)
	f.attach(d)
	return d, f
}

func (f *smokeFixture) attach(d *driver) {
	d.demoEnvironment = f
	d.browsers = nil // Any call to d.browser (including d.login) fails immediately.
	d.ctx = f.t.Context()
}
func (f *smokeFixture) addresses() endpoints { return f.addr }
func (f *smokeFixture) native() bool         { return f.local }
func (f *smokeFixture) env(name string) map[string]string {
	m, ok := f.envs[name]
	if !ok {
		f.t.Fatalf("unexpected service configuration %s", name)
	}
	return m
}
func (f *smokeFixture) input(name string) []byte {
	switch name {
	case "handoff/platform-public.pem":
		return f.spki
	case "inputs/upstream-sim/config.json":
		return []byte(`{"control_token":"simulator-control"}`)
	default:
		f.t.Fatalf("unexpected input %s", name)
		return nil
	}
}
func (f *smokeFixture) cashierClient() (*http.Client, string) { return f.client, "" }
func (f *smokeFixture) refreshMarket()                        { f.refreshes++ }
func (f *smokeFixture) pause(time.Duration) {
	f.pauses++
	if f.fault == "missing receipt" && f.fixtureReads >= 2 {
		stop("test deadline waiting for signed merchant notification")
	}
	if f.pauses > 5 {
		f.t.Fatal("unexpected polling loop")
	}
}
func (f *smokeFixture) fixtureRecord(name string) []byte {
	if name != "notifications.json" {
		f.t.Fatalf("unexpected fixture access %s", name)
	}
	f.fixtureReads++
	r := receipt{smokeTestTrade, f.creates[len(f.creates)-1], "1002", smokeAmount, "TRADE_SUCCESS"}
	if f.fault == "missing receipt" {
		r.Trade = "different-trade"
	}
	return encoded([]receipt{r})
}
func (f *smokeFixture) doHTTP(client *http.Client, req *http.Request) (*http.Response, error) {
	switch {
	case strings.HasPrefix(req.URL.Path, "/api/pay/") || req.URL.Path == "/api/merchant/info":
		if f.local {
			if req.URL.Host != f.addr.public || client != localHTTP {
				f.t.Fatal("wrong native API listener")
			}
		} else if req.URL.Scheme+"://"+req.URL.Host != smokeTestAPI || req.Host != req.URL.Host || client != publicHTTP {
			f.t.Fatal("API request bypassed the configured public origin")
		}
		if req.URL.Path == "/api/pay/create" {
			reader, err := req.GetBody()
			check(err)
			raw, err := io.ReadAll(reader)
			reader.Close()
			check(err)
			v, err := url.ParseQuery(string(raw))
			check(err)
			if !slices.Contains(f.creates, v.Get("out_trade_no")) {
				f.paid.Store(false)
			}
			f.creates = append(f.creates, v.Get("out_trade_no"))
		}
		if f.local {
			return client.Do(req)
		}
	case req.URL.Path == cashierPath:
		if client != publicHTTP || req.Host != req.URL.Host || req.Host != "buyer.example.com" {
			f.t.Fatal("wrong buyer origin")
		}
	case req.URL.Path == "/cashier/demo-token":
		if client != f.client || req.URL.Host != "sim.example.com" {
			f.t.Fatal("wrong simulator cashier client")
		}
	case req.URL.Path == "/__test/deliveries":
		if client != localHTTP || req.URL.String() != f.addr.sim+req.URL.Path {
			f.t.Fatal("simulator control must stay on its forward")
		}
	default:
		f.t.Fatalf("unexpected bot, portal or foreign request: %s", req.URL.Path)
	}
	return f.client.Do(req)
}
func (f *smokeFixture) queryRows(_ context.Context, owner, source, _ string, args ...any) ([]object, error) {
	row := object{}
	switch owner + "/" + source {
	case "payment/smoke eligible channel accounts":
		row = object{"channel_code": md5Channel, "channel_account_id": "md5-id", "seller_account_id": "seller", "gateway": f.addr.gateway}
		if f.fault == "wrong gateway" {
			row["gateway"] = "https://foreign.example.com"
		}
		if f.fault == "overlap" {
			return []object{row, row}, nil
		}
	case "ledger/smoke ledger balances":
		accounts := object{}
		for _, code := range args[2].([]string) {
			accounts[code] = 0
		}
		settled := f.settled.Load()
		s, m := 100-10*settled, 20+9*settled
		accounts[feeAccountCodes[0]] = settled
		if f.fault == "other order" && f.paid.Load() {
			s++
		}
		if f.fault == "busy" && f.pauses == 0 {
			accounts["refund_reserved:USDT:seller"] = 1
		}
		accounts["user_available:USDT:seller"], accounts["user_available:USDT:merchant"] = s, m
		row = object{"accounts": accounts, "open_reservations": 0}
	case "payment/payment_orders":
		if !slices.Contains(f.creates, args[2].(string)) {
			return nil, nil
		}
		row = object{"order_id": "order-id", "trade_no": smokeTestTrade, "amount_minor": 100, "channel_code": md5Channel, "channel_account_id": "md5-id"}
		switch f.fault {
		case "wrong account":
			row["channel_account_id"] = "other"
		case "wrong channel":
			row["channel_code"] = epayChannel
		case "wrong amount":
			row["amount_minor"] = 101
		case "wrong trade":
			row["trade_no"] = "other"
		}
	case "ledger/smoke reservation":
		row = object{"status": "RESERVED", "order_id": "order-id", "seller_account_id": "seller", "account_id": "merchant", "escrow_usdt": 10, "recipient_usdt": 9, "platform_fee_usdt": 1, "reserve_seq": 2}
		if f.paid.Load() && (f.fault != "query lag" || f.pauses >= 2) {
			row["status"], row["paid_verified_at"], row["released_seq"], row["risk_release_at"] = "RELEASED", "2026-01-01T00:00:00Z", 4, "2026-01-01T00:02:00Z"
		}
	case "ledger/ledger_trade_payments":
		row = object{"source_event_id": "paid", "source_sequence": 3, "paid_verified_at": "2026-01-01T00:00:00Z"}
	case "payment/payment_outbox":
		row = object{"event_id": "paid", "sequence": 3}
	case "reconciliation/reconciliation_authorizations/outbox":
		row = object{"authorization_id": "authorization", "issued_at": "2026-01-01T00:02:00Z"}
		if f.fault == "early release" {
			row["issued_at"] = "2026-01-01T00:01:59Z"
		}
	case "reconciliation/reconciliation_verification_evidence":
		row = object{"id": "verified"}
	default:
		f.t.Fatalf("unexpected database evidence %s/%s", owner, source)
	}
	return []object{normalized(row)}, nil
}

func TestSmokeEndToEnd(t *testing.T) {
	for _, mode := range []string{"direct", "buyer", "ack", "ambiguous", "query lag", "busy", "native"} {
		t.Run(mode, func(t *testing.T) {
			d, f := newSmokeFixture(t, mode)
			d.output = filepath.Join(t.TempDir(), "report.json")
			d.smoke(false)
			number := f.creates[0]
			attempts := 1
			if mode == "ambiguous" {
				attempts = 3
			}
			if len(f.creates) != attempts || f.payCount.Load() != 1 || f.controlCount.Load() != 1 {
				t.Fatal("unexpected number of creates, payments or simulator evidence reads")
			}
			for _, sent := range f.creates {
				if sent != number {
					t.Fatal("create allocated a second order")
				}
			}
			if (f.refreshes == 1) != f.local || (f.pauses > 0) != (mode == "ambiguous" || mode == "busy" || mode == "query lag") {
				t.Fatal("unexpected market refresh or wait")
			}
			report := string(file(d.output))
			if len(d.history.Steps) != 10 || strings.Contains(report, "demo-token") || strings.Contains(report, "simulator-control") {
				t.Fatal("incomplete or unsafe report")
			}
			for _, step := range d.history.Steps {
				if step.Status != "ok" {
					t.Fatal("unsuccessful step", step.Name)
				}
			}
			if strings.Contains(report, "not acknowledged, advanced by query") != (mode != "ack") {
				t.Fatal("incorrect callback evidence")
			}
			saved := file(filepath.Join(d.dir, "state.json"))
			if strings.Contains(string(saved), number) || strings.Contains(string(saved), "smoke/") || !strings.Contains(string(saved), "merchant-rsa") {
				t.Fatal("smoke checkpoints survived or setup was lost")
			}
			if mode == "direct" {
				d.smoke(false)
				if f.creates[1] == number {
					t.Fatal("second run reused the first order")
				}
				for _, id := range f.creates {
					if _, err := os.Stat(filepath.Join(d.dir, "reports", "smoke", id+".md")); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func TestSmokeRefuses(t *testing.T) {
	for _, tc := range []struct {
		fault, reason    string
		creates, cashier int
	}{
		{"production", "in development", 0, 0}, {"wrong gateway", "simulator account and gateway", 0, 0}, {"overlap", "exactly one enabled", 0, 0},
		{"wrong channel", "unexpected smoke channel", 1, 0}, {"wrong account", "unexpected smoke channel", 1, 0}, {"wrong amount", "unexpected smoke channel", 1, 0}, {"wrong trade", "platform trade number", 1, 0},
		{"foreign link", "unexpected cashier link", 1, 0}, {"foreign instruction", "point to the simulator", 1, 1},
		{"signature /api/pay/create", "invalid platform signature", 1, 0}, {"signature /api/pay/query", "invalid platform signature", 1, 2}, {"signature /api/merchant/info", "invalid platform signature", 0, 0},
		{"redirect", "HTTP 307", 1, 0}, {"421", "HTTP 421", 1, 0}, {"base header", "Kaivo-API-Base", 1, 0}, {"oversize", "size limit", 1, 0},
		{"no quote", "fresh CNY quote", 1, 0}, {"ambiguous limit", "order outcome may be unknown", 3, 0}, {"wrong public balance", smokeIdle, 0, 0}, {"other order", smokeIdle, 1, 2},
		{"missing receipt", "signed merchant notification", 1, 2}, {"early release", "predates risk deadline", 1, 2}, {"unpaid query", "differs from the paid", 1, 2},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			d, f := newSmokeFixture(t, tc.fault)
			msg := failureText(func() { d.smoke(false) })
			if !strings.Contains(msg, tc.reason) || len(f.creates) != tc.creates || int(f.cashierCount.Load()) != tc.cashier || d.active.Status != "failed" {
				t.Fatalf("error %q, creates %d, cashier requests %d", msg, len(f.creates), f.cashierCount.Load())
			}
			if tc.fault == "redirect" || tc.fault == "421" || tc.fault == "base header" {
				if !strings.Contains(msg, "outcome may be unknown") {
					t.Fatal(msg)
				}
			}
			current := d.required(smokeCurrent)
			for _, sent := range f.creates {
				if sent != current {
					t.Fatal("ambiguous create changed order")
				}
			}
		})
	}
}

func TestSmokeResumeAndAbandon(t *testing.T) {
	d, f := newSmokeFixture(t, "resume pay")
	if msg := failureText(func() { d.smoke(false) }); !strings.Contains(msg, "cashier rejected") {
		t.Fatal(msg)
	}
	number := d.required(smokeCurrent)
	reload := func() *driver {
		d := driverAt(f.root, "", "smoke", d.dir)
		f.attach(d)
		return d
	}
	d = reload()
	if msg := failureText(func() { d.smoke(true) }); !strings.Contains(msg, "cannot abandon a RESERVED") {
		t.Fatal(msg)
	}
	if d.required(smokeCurrent) != number {
		t.Fatal("abandon replaced a reserved order")
	}
	d = reload()
	d.smoke(false)
	if len(d.history.Steps) != 10 {
		t.Fatal("stale failed step in the resumed report")
	}
	for _, s := range d.history.Steps {
		if s.Status != "ok" {
			t.Fatal("resumed report still shows a failure", s.Name)
		}
	}
	if f.payCount.Load() != 2 || len(f.creates) != 1 || f.creates[0] != number || d.data[smokeCurrent] != nil {
		t.Fatal("resume did not finish the original order")
	}
	d, f = newSmokeFixture(t, "unpaid query")
	if msg := failureText(func() { d.smoke(false) }); !strings.Contains(msg, "differs from the paid") {
		t.Fatal(msg)
	}
	number = d.required(smokeCurrent)
	d = reload()
	d.smoke(true)
	if len(f.creates) != 2 || f.creates[0] != number || f.creates[1] == number || f.settled.Load() != 2 {
		t.Fatal("abandon did not finish a new order")
	}
	if d.history.Steps[0].Evidence["abandoned_out_trade_no"] != number || d.data[smokeCurrent] != nil {
		t.Fatal("incorrect report or checkpoints after abandonment")
	}

}

func TestSmokePublicOriginAndCommand(t *testing.T) {
	tr := publicHTTP.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.RootCAs != nil || tr.TLSClientConfig.InsecureSkipVerify || publicHTTP.CheckRedirect(nil, nil) != http.ErrUseLastResponse || publicHTTP.Timeout <= 0 {
		t.Fatal("unsafe public API client")
	}
	t.Setenv("AIPAY_DEMO_TARGET", "native")
	d := newDriver(t.TempDir(), "", "smoke")
	for _, arg := range []string{"phase", "-o"} {
		if err := execute([]string{d.root, ".", "smoke", arg}); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "smoke.md")
	if err := execute([]string{d.root, ".", "smoke", "-o", out}); err == nil || !strings.Contains(err.Error(), "existing setup state") || !strings.Contains(string(file(out)), "Preconditions") {
		t.Fatal("smoke output selection", err)
	}
	if _, err := os.Stat(filepath.Join(d.dir, "state.json")); !os.IsNotExist(err) {
		t.Fatal("smoke created state before setup")
	}
	t.Setenv(publicOriginKey, "https://api.example.com")
	if err := execute([]string{d.root, ".", "smoke"}); err == nil || !strings.Contains(err.Error(), "requires AIPAY_DEMO_TARGET=k8s") {
		t.Fatal(err)
	}
	for _, raw := range []string{"", "http://api.ns.svc.cluster.local", "https://api.example.com/path", "https://127.0.0.1", "https://api.example.com:443"} {
		t.Run(raw, func(t *testing.T) {
			d, _ := newSmokeFixture(t, "direct")
			t.Setenv(publicOriginKey, raw)
			if msg := failureText(func() { d.smoke(false) }); !strings.Contains(msg, publicOriginKey) {
				t.Fatal(msg)
			}
		})
	}
}
