package main

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestGatewayModeFromDeployedSettings(t *testing.T) {
	const payment = "AIPAY_UPSTREAM_GATEWAY_ADDRESS"
	const reconciliation = "AIPAY_RECONCILIATION_UPSTREAM_GATEWAY_ADDRESS"
	for _, native := range []bool{true, false} {
		for _, trade := range []string{"", "trade:9107"} {
			for _, verify := range []string{"", "verification:9108"} {
				t.Run(fmt.Sprintf("native=%t/trade=%t/verify=%t", native, trade != "", verify != ""), func(t *testing.T) {
					root := t.TempDir()
					d := newDriver(root, "", "setup")
					if native {
						check(atomic(filepath.Join(root, "env/payment.env"), []byte(payment+"="+trade)))
						check(atomic(filepath.Join(root, "env/reconciliation.env"), []byte(reconciliation+"="+verify)))
					} else {
						k := fakeKube(t)
						for _, s := range []struct{ ns, service, key, addr string }{
							{"business", "payment", payment, trade}, {"reconciliation", "reconciliation", reconciliation, verify},
						} {
							data := map[string]string{}
							if s.addr != "" {
								data[s.key] = s.addr
							}
							check(atomic(filepath.Join(k.dir, k.namespaces[s.ns]+"_"+s.service+"-config.json"), encoded(object{"data": data})))
						}
						d.demoEnvironment = k
					}
					msg := failureText(d.requireGateways)
					if !native && (trade == "") != (verify == "") {
						if !strings.Contains(msg, payment) || !strings.Contains(msg, reconciliation) {
							t.Fatal("mixed overlay must identify both ConfigMap settings")
						}
					} else if trade == "" {
						want := "deploy the trade and verification gateways"
						if native {
							want = "Prepare a fresh stack"
						}
						if !strings.Contains(msg, want) {
							t.Fatalf("missing gateway diagnostic: %q", msg)
						}
					} else if msg != "" {
						t.Fatal(msg)
					}
				})
			}
		}
	}
}

func TestPartialGatewayOverlayStopsBeforeSetup(t *testing.T) {
	k := fakeKube(t)
	t.Setenv("AIPAY_DEMO_TARGET", "k8s")
	check(atomic(filepath.Join(k.dir, "kaivo-business_payment-config.json"),
		encoded(object{"data": object{"AIPAY_UPSTREAM_GATEWAY_ADDRESS": "trade:9107"}})))
	err := executeContext(t.Context(), []string{t.TempDir(), ".", "setup", "iam"})
	if err == nil || !strings.Contains(err.Error(), "reconciliation-config") {
		t.Fatal("setup must diagnose a partial gateway overlay")
	}
	calls := string(file(filepath.Join(k.dir, "calls")))
	if strings.Count(calls, "\n") != 2 || strings.Count(calls, `"get", "configmap"`) != 2 {
		t.Fatal("setup must check both ConfigMaps before starting forwards or owner commands")
	}
}

func TestKubeGatewayPackages(t *testing.T) {
	t.Setenv("AIPAY_DEMO_NS_SIM", "custom-sim")
	k := fakeKube(t)
	const host = "upstream-sim.custom-sim.svc.cluster.local"
	root := t.TempDir()
	packages := filepath.Join(root, "prebuilt")
	t.Setenv("KAIVO_DEMO_PLUGIN_PACKAGES", packages)
	k.configs["payment"] = map[string]string{"AIPAY_UPSTREAM_GATEWAY_ADDRESS": "trade:9107"}
	k.configs["reconciliation"] = map[string]string{"AIPAY_RECONCILIATION_UPSTREAM_GATEWAY_ADDRESS": "verify:9108"}
	d := newDriver(root, filepath.Join(root, "servicekit"), "setup")
	d.demoEnvironment = k
	codes := []string{md5Channel, md5Channel + "_verify", epayChannel, epayChannel + "_verify"}
	for _, code := range codes {
		version, old := "0.3.1", "0.3.0"
		if code == epayChannel+"_verify" {
			version, old = "0.2.1", "0.2.0"
		}
		m := object{"code": code, "abi_version": 3, "build": object{"source_commit": strings.Repeat("a", 40)}, "type": pluginWorld(code),
			"version": old, "domains": []string{host}, "config": object{"unpaid_timeout_seconds": object{"type": "string", "required": true}}}
		wasm := []byte("test component")
		validate := func() { d.checkGatewayPackage(code, "", encoded(m), wasm, "", 0, nil) }
		if msg := failureText(validate); !strings.Contains(msg, code) || !strings.Contains(msg, version) {
			t.Fatal("old version must identify the plugin and minimum")
		}
		m["version"] = version
		for _, domains := range [][]string{nil, {"127.0.0.1"}, {"*." + host}, {host + ":9080"}, {"upstream-sim.kaivo-sim.svc.cluster.local"}} {
			m["domains"] = domains
			if msg := failureText(validate); !strings.Contains(msg, code) || !strings.Contains(msg, host) {
				t.Fatal("domain mismatch must identify the plugin and configured simulator host")
			}
		}
		m["domains"] = []string{"127.0.0.1", host}
		path := filepath.Join(packages, code)
		check(atomic(filepath.Join(path, "manifest.json"), encoded(m)))
		check(atomic(filepath.Join(path, "plugin.wasm"), wasm))
		check(atomic(filepath.Join(path, "fixtures/query.json"), []byte("{}")))
	}
	d.packages()
	for _, code := range codes {
		if d.required("package/"+code) != filepath.Join(packages, code) || d.upload(code)["manifest_json"] == nil {
			t.Fatal("missing Kubernetes gateway upload")
		}
	}
	t.Setenv("AIPAY_DEMO_NS_SIM", "other-sim")
	d.demoEnvironment = fakeKube(t)
	if msg := failureText(func() { d.upload(epayChannel) }); !strings.Contains(msg, "upstream-sim.other-sim.svc.cluster.local") {
		t.Fatal("upload must recheck the current simulator domain")
	}
}

func TestKubeChannelInputs(t *testing.T) {
	k := fakeKube(t)
	const host = "http://upstream-sim.kaivo-sim.svc.cluster.local:9080"
	sim := encoded(object{"accounts": []object{
		{"id": "md5-demo", "style": "form-md5", "shared_secret": "trade", "query_shared_secret": "query"},
		{"id": "epay-demo", "style": "epay-v1", "pid": 1001, "shared_secret": "merchant"},
	}})
	check(atomic(filepath.Join(k.dir, "kaivo-sim_upstream-sim-private.json"), encoded(object{"data": object{"config.json": base64.StdEncoding.EncodeToString(sim)}})))
	check(atomic(filepath.Join(k.dir, "kaivo-reconciliation_reconciliation-handoff.json"), encoded(object{"data": object{
		"query.json": base64.StdEncoding.EncodeToString(encoded(object{"query_key": "query"})),
		"epay.json":  base64.StdEncoding.EncodeToString(encoded(object{"merchant_key": "merchant"})),
	}})))
	d := newDriver(k.dir, "", "setup")
	d.demoEnvironment = k
	for _, code := range []string{epayChannel, md5Channel} {
		spec := channelSetup(code, k.addresses().gateway, "4200")
		if spec.tradeConfig["gateway"] != host || spec.queryConfig["gateway"] != host {
			t.Fatal("trade and verification require the in-cluster simulator")
		}
		want := "trade"
		if code == epayChannel {
			want = "merchant"
		}
		trade := d.channelCredentials(code, spec.tradeFile, spec.tradeKey)
		verify := d.channelCredentials(code, spec.queryFile, spec.queryKey)
		if len(trade) != 1 || trade[spec.tradeKey] != want || len(verify) != 1 || spec.witnessSource(code, verify, sim) == "" {
			t.Fatal("incorrect Kubernetes channel credential handoff")
		}
	}
}

func TestKubeSimulatorPort(t *testing.T) {
	for _, tc := range []struct{ base, port, want string }{
		{"", "", "9080"}, {"9080", "19080", "19080"}, {"18080", "1", "1"}, {"18080", "65535", "65535"},
		{"18080", "18079", "18079"}, {"18080", "18088", "18088"}, {"18080", "18080", ""}, {"18080", "18087", ""},
		{"9073", "", ""}, {"", "0", ""}, {"", "65536", ""}, {"", "invalid", ""}, {"65529", "9000", ""},
	} {
		t.Run(tc.base+"/"+tc.port, func(t *testing.T) {
			t.Setenv("AIPAY_DEMO_PORT_BASE", tc.base)
			t.Setenv("AIPAY_DEMO_SIM_PORT", tc.port)
			msg := failureText(func() {
				k := newKubeEnvironment(t.Context(), t.TempDir(), func(line string) { t.Log(line) })
				if tc.want != "" && k.addresses().sim != "http://127.0.0.1:"+tc.want {
					t.Fatal("wrong local simulator endpoint")
				}
			})
			if (msg == "") != (tc.want != "") {
				t.Fatal("incorrect port validation")
			}
		})
	}
}

func TestKubeOriginsAndCallbackSources(t *testing.T) {
	k := fakeKube(t)
	e := k.addresses()
	if e.sim != "http://127.0.0.1:9080" || e.gateway != "http://upstream-sim.kaivo-sim.svc.cluster.local:9080" || e.cashier != e.sim ||
		e.notify != "http://demo-fixtures.kaivo-sim.svc.cluster.local:8082" || k.backendApprovers {
		t.Fatal("staging defaults changed")
	}
	if got := strings.Join(k.callbackCIDRs(), ","); got != "10.1.0.1/32,10.1.0.2/32" {
		t.Fatal("default Pod callback addresses", got)
	}
	const public = "https://sim.beta.kaivoo.ai"
	const notify = "https://notify.beta.kaivoo.ai:8443"
	const cidrs = "10.2.0.0/16,fd00::/64"
	t.Setenv(upstreamOriginKey, public)
	t.Run("public upstream with default cashier", func(t *testing.T) {
		k := fakeKube(t)
		k.materials["inputs/upstream-sim/config.json"] = encoded(object{"base_url": k.cashier})
		if msg := failureText(k.checkCashierOrigin); !strings.Contains(msg, cashierOriginKey) {
			t.Fatal("public upstream accepted the loopback cashier")
		}
	})
	t.Setenv(cashierOriginKey, public)
	t.Setenv(notifyOriginKey, notify)
	t.Setenv(callbackCIDRsKey, cidrs)
	t.Setenv(backendApproversKey, "true")
	k = fakeKube(t)
	e = k.addresses()
	if e.gateway != public || e.cashier != public || e.notify != notify || e.sim != "http://127.0.0.1:9080" || strings.Join(k.callbackCIDRs(), ",") != cidrs || !k.backendApprovers {
		t.Fatal("incorrect beta endpoints")
	}
	d := newDriver(t.TempDir(), "", "setup")
	d.demoEnvironment = k
	if msg := failureText(func() { d.pinSettings("setup", "packages") }); !strings.Contains(msg, "AIPAY_DEMO_CHANNELS="+md5Channel) || len(d.data) != 0 {
		t.Fatal("public simulator needs MD5-only state")
	}
	t.Setenv("AIPAY_DEMO_CHANNELS", md5Channel)
	d.pinSettings("setup", "packages")
	client, addr := k.cashierClient()
	tr := client.Transport.(*http.Transport)
	if addr != "" || tr.Proxy != nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs != nil ||
		client.Timeout != localHTTP.Timeout || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("incorrect public cashier transport")
	}
	if d.createParams("one", "1.00").Get("notify_url") != notify+"/notify" {
		t.Fatal("incorrect notification target")
	}
	k.materials["inputs/upstream-sim/config.json"] = []byte(`{"base_url":"https://other.example.com","control_token":"private-sentinel"}`)
	if msg := failureText(d.channels); !strings.Contains(msg, cashierOriginKey) || strings.Contains(msg, "private-sentinel") {
		t.Fatal("expected cashier mismatch before channel login")
	}
	k.materials["inputs/upstream-sim/config.json"] = encoded(object{"base_url": public})
	k.checkCashierOrigin()
}

func TestKubeSettingValidation(t *testing.T) {
	for _, key := range []string{upstreamOriginKey, cashierOriginKey, notifyOriginKey} {
		t.Run(key, func(t *testing.T) {
			for _, raw := range []string{"https://sim.example.com", "https://sim.example.com:8443", "http://service.ns.svc.cluster.local:8080"} {
				t.Setenv(key, raw)
				if kubeOrigin(key, "") != raw {
					t.Fatal("valid origin rejected")
				}
			}
			bad := []string{"", "https://a.b:443", "https://a.b:", "https://a.b:08443", "https://a.b:65536", "https://a.b#", "https://a.b?", "https://a.b/", "https://user:sentinel@a.b", "http://public.example.com", "http://test.ns.svc", "https://a.B", "http://test.ns.svc.cluster.local:80", "https://127.0.0.1"}
			if key != cashierOriginKey {
				bad = append(bad, "http://127.0.0.1:9081")
			} else {
				t.Setenv(key, "http://127.0.0.1:19080")
				kubeOrigin(key, "")
			}
			for _, value := range bad {
				t.Setenv(key, value)
				if msg := failureText(func() { kubeOrigin(key, "") }); !strings.Contains(msg, key) || strings.Contains(msg, "sentinel") {
					t.Fatal("invalid origin accepted or exposed")
				}
			}
		})
	}
	for _, raw := range []string{"", "::/0", "0.0.0.0/0", "10.1.2.3/8", "10.0.0.0/8,10.0.0.0/8", "::1/128,10.0.0.0/8", "fd00:0::/64", "bad"} {
		expectFailure(t, func() { callbackPrefixes(raw) })
	}
	for _, value := range []string{"false", "1", "True", ""} {
		t.Setenv(backendApproversKey, value)
		msg := failureText(func() {
			k := fakeKube(t)
			if k.backendApprovers {
				t.Fatal("enabled backend approvers")
			}
		})
		if (msg == "") != (value == "false") {
			t.Fatal("incorrect backend approver validation")
		}
	}
}

func TestGatewayV4Endpoints(t *testing.T) {
	k := fakeKube(t)
	d := newDriver(k.dir, filepath.Join(k.dir, "servicekit"), "setup")
	d.demoEnvironment = k
	const host = "sim.beta.kaivoo.ai"
	const other = "other.example.test"
	for _, tc := range []struct {
		name, address string
		dev           []string
		rule          string
	}{
		{"HTTPS manifest hostname", "https://" + host + ":8443", nil, ""},
		{"HTTPS unknown hostname", "https://" + other, nil, "domain_forbidden"},
		{"HTTP manifest hostname", "http://" + host + ":9080", nil, "https_required"},
		{"HTTP listed authority", "http://" + other + ":9080", []string{other + ":9080"}, ""},
		{"HTTP different port", "http://" + other + ":9081", []string{other + ":9080"}, "domain_forbidden"},
		{"HTTP hostname only", "http://" + host + ":9080", []string{host}, "https_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k.gateway = tc.address
			msg := failureText(func() {
				d.checkGatewayEndpoints(md5Channel, []inspectedEndpoint{{Name: "api", Config: "gateway", Hosts: []string{host}}}, tc.dev)
			})
			if tc.rule == "" {
				if msg != "" {
					t.Fatal(msg)
				}
				return
			}
			_, authority, _ := strings.Cut(tc.address, "://")
			for _, want := range []string{md5Channel, authority, host, "development_hosts", tc.rule} {
				if !strings.Contains(msg, want) {
					t.Fatalf("missing %q in %q", want, msg)
				}
			}
		})
	}
}

func TestGatewayV4EndpointDeclarations(t *testing.T) {
	root := t.TempDir()
	d := newDriver(root, filepath.Join(root, "servicekit"), "setup")
	fixed := "https://fixed.example"
	gateway := inspectedEndpoint{Name: "primary", Config: "gateway", Hosts: []string{}}
	for _, tc := range []struct {
		name      string
		endpoints []inspectedEndpoint
		want      string
	}{
		{"none", nil, "needs endpoints"},
		{"fixed", []inspectedEndpoint{{Name: "api", Fixed: &fixed}}, "fixed endpoint"},
		{"both forms", []inspectedEndpoint{{Name: "api", Fixed: &fixed, Config: "gateway", Hosts: []string{}}}, "fixed endpoint"},
		{"wrong key", []inspectedEndpoint{{Name: "api", Config: "url", Hosts: []string{}}}, "config key"},
		{"missing hosts", []inspectedEndpoint{{Name: "api", Config: "gateway"}}, "hosts array"},
		{"second endpoint fixed", []inspectedEndpoint{gateway, {Name: "api", Fixed: &fixed}}, "fixed endpoint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := failureText(func() { d.checkGatewayEndpoints(md5Channel, tc.endpoints, []string{"127.0.0.1:9080"}) })
			for _, want := range []string{md5Channel, "127.0.0.1:9080", "hosts", "development_hosts", tc.want} {
				if !strings.Contains(msg, want) {
					t.Fatalf("missing %q in %q", want, msg)
				}
			}
			if tc.name != "none" && !strings.Contains(msg, `"api"`) {
				t.Fatal("missing endpoint name", msg)
			}
		})
	}
}

func TestV4UploadReadsServingGateway(t *testing.T) {
	for _, target := range []string{"native", "kube"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			d := newDriver(root, filepath.Join(root, "servicekit"), "setup")
			newFakePluginctl(t, d)
			prebuilt := filepath.Join(root, "packages")
			writeTestGatewayPackage(prebuilt, md5Channel, encoded(builtV4Manifest("sim-form-md5-trade")))
			writeTestGatewayPackage(prebuilt, md5Channel+"_verify", encoded(builtV4Manifest("sim-form-md5-verify")))
			writeConfig := func(role, toml string) {
				check(atomic(filepath.Join(root, "inputs", "upstream-gateway-"+role, "gateway.toml"), []byte(toml)))
			}
			if target == "kube" {
				t.Setenv("AIPAY_DEMO_NS_SIM", "demo-sim")
				t.Setenv("AIPAY_DEMO_NS_BUSINESS", "demo-business")
				t.Setenv("AIPAY_DEMO_NS_RECONCILIATION", "demo-reconciliation")
				k := fakeKube(t)
				d.demoEnvironment = k
				writeConfig = func(role, toml string) {
					ns := "demo-business"
					if role == "verification" {
						ns = "demo-reconciliation"
					}
					check(atomic(filepath.Join(k.dir, ns+"_upstream-gateway-"+role+"-config.json"), encoded(object{"data": object{"gateway.toml": toml}})))
				}
			}
			authority := strings.TrimPrefix(d.addresses().gateway, "http://")
			valid := testGatewayCaps + fmt.Sprintf("mode = \"development\"\ndevelopment_hosts = [%q]", authority)
			empty := testGatewayCaps + `mode = "development"`
			writeConfig("trade", valid)
			writeConfig("verification", empty)
			t.Setenv(pluginABIEnv, "4")
			build := func() { d.buildGatewayPackages(prebuilt, "", md5Channel, md5Channel+"_verify") }
			if msg := failureText(build); !strings.Contains(msg, md5Channel+"_verify") || !strings.Contains(msg, "domain_forbidden") {
				t.Fatal("wrong verification config", msg)
			}
			writeConfig("verification", valid)
			build()
			writeConfig("trade", empty)
			d.upload(md5Channel + "_verify")
			if msg := failureText(func() { d.upload(md5Channel) }); !strings.Contains(msg, authority) || !strings.Contains(msg, "domain_forbidden") {
				t.Fatal("upload reused old trade config", msg)
			}
			writeConfig("trade", valid)
			hostsOnly := strings.TrimPrefix(valid, testGatewayCaps)
			writeConfig("verification", hostsOnly)
			expectMissing := func(f func()) {
				t.Helper()
				msg := failureText(f)
				for _, want := range []string{"upstream-gateway-verification", "op.query_payment@1", "query.inferred-close@1"} {
					if !strings.Contains(msg, want) {
						t.Fatalf("missing %s in %s", want, msg)
					}
				}
			}
			expectMissing(build)
			d.upload(md5Channel)
			expectMissing(func() { d.upload(md5Channel + "_verify") })
			writeConfig("verification", hostsOnly+"\nenabled_capabilities = [\n]")
			if msg := failureText(func() { d.upload(md5Channel + "_verify") }); !strings.Contains(msg, "enabled_capabilities must be a single top-level") {
				t.Fatal(msg)
			}
			writeConfig("verification", testGatewayCaps+"[tls]\ndevelopment_hosts = []")
			d.upload(md5Channel)
			if msg := failureText(func() { d.upload(md5Channel + "_verify") }); !strings.Contains(msg, "single top-level") {
				t.Fatal("upload reused old verification config", msg)
			}
		})
	}
}
