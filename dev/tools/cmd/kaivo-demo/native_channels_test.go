package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestNativeReferencePackageSelection(t *testing.T) {
	root := t.TempDir()
	d := newDriver(root, filepath.Join(root, "servicekit"), "setup")
	files := func(name, data string) { check(atomic(filepath.Join(root, name), []byte(data))) }
	files("env/payment.env", "AIPAY_UPSTREAM_GATEWAY_ADDRESS=127.0.0.1:9107\n")
	files("env/reconciliation.env", "AIPAY_RECONCILIATION_PLUGIN_CHANNELS={}\n")
	legacy := d.selectedChannels()
	if !slices.Equal(legacy, []string{md5Channel, epayChannel}) {
		t.Fatal("unexpected default channels")
	}
	files("wechat-v3.enabled", "")
	files("epay-v2.enabled", "")
	if !slices.Equal(d.selectedChannels(), []string{md5Channel, epayChannel, wechatChannel, epayV2Channel}) {
		t.Fatal("missing native opt-ins")
	}
	for _, role := range []string{"trade", "verification"} {
		files("inputs/upstream-gateway-"+role+"/gateway.toml", testGatewayCaps+`development_hosts=["127.0.0.1:9080"]`)
	}
	newFakePluginctl(t, d)
	prebuilt := filepath.Join(root, "packages")
	t.Setenv("KAIVO_DEMO_PLUGIN_PACKAGES", prebuilt)
	t.Setenv(pluginABIEnv, "3")
	for _, code := range d.selectedChannels() {
		for _, pkg := range []string{code, code + "_verify"} {
			role := "trade"
			if pkg != code {
				role = "verify"
			}
			manifest := builtV4Manifest(strings.ReplaceAll(code, "_", "-") + "-" + role)
			if !referenceChannel(code) {
				manifest["abi_version"] = 3
				if code == epayChannel {
					manifest["version"] = "1.0.0"
					manifest["config"] = object{unpaidTimeoutField: object{"required": true, "type": "string"}}
				}
			}
			writeTestGatewayPackage(prebuilt, pkg, encoded(manifest))
		}
	}
	d.packages()
	for _, code := range d.selectedChannels() {
		for _, pkg := range []string{code, code + "_verify"} {
			if got := d.recordedPluginABI(pkg); (got == 4) != referenceChannel(code) {
				t.Fatalf("unexpected ABI %d for %s", got, pkg)
			}
			if d.upload(pkg)["manifest_json"] == nil {
				t.Fatalf("missing upload for %s", pkg)
			}
		}
	}
}

func TestReferenceConfigurationUsesDeclaredFields(t *testing.T) {
	for _, family := range []string{"wechat-v3", "epay-v2"} {
		trade, verify := builtV4Manifest(family+"-trade"), builtV4Manifest(family+"-verify")
		code := str(trade, "code")
		account := object{"mchid": "1900001003", "appid": "wx1234567890abcdef", "merchant_serial_no": "trade", "query_serial_no": "verify", "pid": json.Number("1002")}
		spec := referenceSpec(code, "http://127.0.0.1:9080", account, trade, verify)
		d := newDriver(t.TempDir(), "", "setup")
		for _, role := range []string{"trade", "query"} {
			d.put(channelKey(code, role+"-ref"), "stored-"+role)
			d.put(channelKey(code, role+"-digest"), b64.EncodeToString(make([]byte, 32)))
		}
		body := object{}
		d.paymentEnable("enable", body, 4, explicitConfiguration(4, 0), code, spec.tradeConfig)
		query := d.queryAccountConfig(code, "account", "verification", "Query", spec.queryConfig)
		for _, tc := range []struct {
			m, config object
			role      string
		}{{trade, obj(body["configuration"]), "trade"}, {verify, query, "query"}} {
			var submitted object
			decode(raw(str(tc.config, "config_json")), &submitted)
			fields := obj(tc.m["config"])
			if len(submitted) != len(fields) || submitted[unpaidTimeoutField] != nil || tc.config["credentials_ref"] != "stored-"+tc.role {
				t.Fatal("incorrect v4 enable configuration", family, tc.role)
			}
			for name := range fields {
				if submitted[name] == nil {
					t.Fatal("missing declared field", family, name)
				}
			}
		}
	}
	manifest := object{"code": wechatChannel, "abi_version": json.Number("4"), "config": object{}}
	if got := referenceConfig(manifest, map[string]string{"gateway": "unused"}); len(got) != 0 {
		t.Fatal("undeclared configuration supplied")
	}
	manifest["config"] = object{"unknown": object{"required": true, "type": "string", "max": json.Number("8")}}
	expectFailure(t, func() { referenceConfig(manifest, nil) })
	expectFailure(t, func() {
		referenceConfig(builtV4Manifest("epay-v2-trade"), map[string]string{"api_method": "invalid", "pid": "1002", "product_name": "Demo", "gateway": "http://127.0.0.1:9080"})
	})
}

func TestReferenceChannelBandsAndRoles(t *testing.T) {
	for _, tc := range []struct{ code, method, min, max string }{
		{wechatChannel, "wxpay", "301", "310"},
		{epayV2Channel, "alipay", "311", "320"},
	} {
		account := object{"mchid": "1900001003", "appid": "wx1234567890abcdef", "merchant_serial_no": "trade", "query_serial_no": "verify", "pid": json.Number("1002")}
		family := strings.ReplaceAll(tc.code, "_", "-")
		spec := referenceSpec(tc.code, "http://127.0.0.1:9080", account, builtV4Manifest(family+"-trade"), builtV4Manifest(family+"-verify"))
		if spec.method != tc.method || spec.priority != 0 || spec.minAmount != tc.min || spec.maxAmount != tc.max ||
			spec.tradeConfig[unpaidTimeoutField] != nil || spec.queryConfig[unpaidTimeoutField] != nil ||
			spec.queryConfig["product_name"] != nil || spec.tradeFile == spec.queryFile {
			t.Fatal("incorrect band or role configuration", tc.code)
		}
		if tc.code == wechatChannel && (spec.tradeConfig["query_serial_no"] != nil || spec.queryConfig["merchant_serial_no"] != nil ||
			spec.tradeConfig["merchant_serial_no"] != "trade" || spec.queryConfig["query_serial_no"] != "verify") {
			t.Fatal("incorrect WeChat signer selection")
		}
		if tc.code == epayV2Channel && (spec.tradeConfig["api_method"] != "jump" || spec.queryConfig["pid"] != "1002" || spec.queryConfig["api_method"] != nil) {
			t.Fatal("incorrect EPay V2 method or PID")
		}
	}
}

// The merchant API exposes a raw QR or URL when the simulator cashier is
// already the destination. Both references accept an empty POST to pay.
func TestNativeReferenceCashier(t *testing.T) {
	for _, tc := range []struct{ family, method, field string }{
		{"wechat-v3", "wxpay", "qrcode"}, {"epay-v2", "alipay", "payurl"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			visits := make(chan string, 2)
			sim := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() != "/cashier/order" || r.ContentLength > 0 || r.Header.Get("Authorization") != "" {
					t.Error("unexpected simulator cashier request")
				}
				visits <- r.Method
			}))
			defer sim.Close()
			d := cashierDriver(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/mapi.php" || r.FormValue("type") != tc.method {
					t.Error("unexpected merchant create")
				}
				w.Write(encoded(object{"code": 1, "trade_no": "demo", tc.field: sim.URL + "/cashier/order"}))
			})
			addr := d.addresses()
			addr.cashier = sim.URL
			d.demoEnvironment = cashierTestEnvironment{d.demoEnvironment, addr}
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sim.Certificate().Raw})
			check(atomic(filepath.Join(d.root, "certs/ca.crt"), ca))
			check(atomic(filepath.Join(d.dir, "merchant-key.json"), encoded(object{"key": "test-signing-key"})))
			d.put("pid/v1", "1001")
			d.history.Scenario = "main-" + tc.family
			amount, _ := scenarioOrder(d.history.Scenario)
			link, _ := d.createEPayLink("v1", d.createParams("merchant-order", amount))
			d.cashier(link, true)
			if len(visits) != 2 || <-visits != "GET" || <-visits != "POST" {
				t.Fatal("cashier did not complete payment")
			}
		})
	}
}

func TestWeChatCallbackTemplate(t *testing.T) {
	const origin = "http://127.0.0.1:8080"
	if !wechatCallbackTemplate(origin + "/callback/c/{callback_key}") {
		t.Fatal("account callback template rejected")
	}
	for _, suffix := range []string{"/callback/{channel_code}", "/callback/c/{callback_key}/", "/callback/c/{callback_key}?x=/callback/c/{callback_key}", "/callback/c/{callback_key}#f"} {
		if wechatCallbackTemplate(origin + suffix) {
			t.Fatal("invalid WeChat template accepted", suffix)
		}
	}
}

func TestReferenceScenarioRoutes(t *testing.T) {
	for _, family := range []string{"wechat-v3", "epay-v2"} {
		for _, name := range []string{"main", "duplicates", "refund-before-release", kQueryTransient, "cancel"} {
			scope := name + "-" + family
			if name == "cancel" && family == "epay-v2" {
				err := execute([]string{t.TempDir(), "", "run", scope})
				if err == nil || !strings.Contains(err.Error(), "pending") {
					t.Fatal("expected EPay V2 cancel refusal")
				}
				continue
			}
			t.Run(scope, func(t *testing.T) {
				root := t.TempDir()
				d := newDriver(root, "", scope)
				amount, code := scenarioOrder(scope)
				base, reference := referenceScenario(scope)
				legacy := newDriver(root, "", base)
				if base != name || reference != code || d.scope == legacy.scope || d.reportPath() == legacy.reportPath() {
					t.Fatal("reference run shares its legacy scope or report")
				}
				tc := struct {
					method, amount string
					minor          int
				}{"wxpay", "3.01", 301}
				if family == "epay-v2" {
					tc.method, tc.amount, tc.minor = "alipay", "3.11", 311
				}
				if code != strings.ReplaceAll(family, "-", "_") || amount != tc.amount || d.createParams("merchant", amount).Get("type") != tc.method {
					t.Fatal("wrong order parameters")
				}
				channelID := d.key(channelKey(code, "channel"))
				row := object{"order_id": "order", "channel_code": code, "channel_account_id": channelID, "amount_minor": json.Number(strconv.Itoa(tc.minor))}
				d.step("route", func() { (tradeRun{d: d}).checkOrderRoute(row) })
				row["channel_account_id"] = "different"
				expectFailure(t, func() { (tradeRun{d: d}).checkOrderRoute(row) })
				// The native controller passes the name straight through to the driver.
				check(atomic(filepath.Join(root, "stack.env"), nil))
				err := execute([]string{root, root, "run", scope})
				if err == nil || !strings.Contains(err.Error(), "native process stack") {
					t.Fatal("reference scenario accepted Compose")
				}
			})
		}
	}
	t.Setenv("AIPAY_DEMO_TARGET", "k8s")
	err := execute([]string{t.TempDir(), "", "run", "main-wechat-v3"})
	if err == nil || !strings.Contains(err.Error(), "native process stack") {
		t.Fatal("reference scenario accepted Kubernetes")
	}
}

func TestReferenceCallbackCopiesAndResume(t *testing.T) {
	const order = "abcd0123-0000-0000-0000-000000000001"
	for _, tc := range []struct {
		code, account, wire string
		status              int
	}{
		{wechatChannel, "wechat-demo", strings.ReplaceAll(order, "-", ""), 204},
		{epayV2Channel, "epay2-demo", order, 200},
	} {
		t.Run(tc.code, func(t *testing.T) {
			var configured bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer local-test-control" {
					t.Error("missing control authorization")
				}
				switch {
				case r.Method == "PUT" && r.URL.Path == "/__test/scenarios/"+tc.account+"/"+tc.wire:
					var fields map[string]int
					if json.NewDecoder(r.Body).Decode(&fields) != nil || len(fields) != 1 || fields["callback_copies"] != 3 {
						t.Error("incorrect duplicate configuration")
					}
					configured = true
					w.Write([]byte("{}"))
				case r.Method == "GET" && r.URL.Path == "/__test/deliveries":
					row := object{"account_id": tc.account, "order_id": tc.wire, "event_id": "event", "ack": true, "status_code": tc.status}
					json.NewEncoder(w).Encode([]object{row, row, row, {"account_id": "other", "order_id": tc.wire, "ack": true}, {"account_id": tc.account, "order_id": "other", "ack": true}})
				default:
					t.Error("unexpected simulator request", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			d := newDriver(t.TempDir(), "", "duplicates-"+strings.ReplaceAll(tc.code, "_", "-"))
			check(atomic(filepath.Join(d.root, "inputs/upstream-sim/config.json"), []byte(`{"control_token":"local-test-control"}`)))
			addr := d.addresses()
			addr.sim = srv.URL
			d.demoEnvironment = cashierTestEnvironment{d.demoEnvironment, addr}
			run := tradeRun{d: d, channel: tc.code, order: order}
			run.setScenario(object{"callback_copies": 3})
			if !configured || len(run.acknowledgedCallbacks()) != 3 {
				t.Fatal("missing same-account wire-order callback copies")
			}
			d.step("recover cashier payment", run.payA145Cashier)
			if d.active.Evidence["existing_cashier_payment"] != "event" {
				t.Fatal("lost acknowledged simulator payment on resume")
			}
		})
	}
}

func TestWeChatRequestsRealClose(t *testing.T) {
	platform, err := rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	called := make(chan struct{}, 1)
	d := cashierDriver(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/pay/close" || r.FormValue("out_trade_no") != "unpaid" || r.FormValue("sign_type") != "RSA" {
			t.Error("unexpected merchant close request")
		}
		called <- struct{}{}
		reply := object{"code": 0, "msg": "success", "timestamp": "1700000000"}
		signTestReply(platform, reply)
		json.NewEncoder(w).Encode(reply)
	})
	spki, err := x509.MarshalPKIXPublicKey(&platform.PublicKey)
	check(err)
	check(atomic(filepath.Join(d.root, "handoff/platform-public.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})))
	d.put("pid/v2", "1001")
	// There is no simulator control token or inferred-close configuration.
	tradeRun{d: d, channel: wechatChannel, number: "unpaid"}.requestMerchantClose(false)
	if len(called) != 1 {
		t.Fatal("missing signed merchant close")
	}
}
