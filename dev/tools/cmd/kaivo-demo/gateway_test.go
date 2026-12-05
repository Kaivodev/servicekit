package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	pay "github.com/Kaivodev/protobuf/gen/go/aipay/payment/v1"
	rec "github.com/Kaivodev/protobuf/gen/go/aipay/reconciliation/v1"
	pr "google.golang.org/protobuf/reflect/protoreflect"
)

func TestGatewayCredentialDigest(t *testing.T) {
	b := credentialBytes(map[string]string{"b": "line\n", "a": "x<&"})
	digest := sha256.Sum256(b)
	if fmt.Sprintf("%x", digest) != "6d6eca2089f7a889f89ee6845013474b55b8c3977fe608635ac5195b3edcd164" {
		t.Fatal("credential contract vector mismatch")
	}
	response := object{"credentials_sha256": b64.EncodeToString(digest[:])}
	verifiedCredentialDigest(response, b)
	expectFailure(t, func() { verifiedCredentialDigest(response, append(b, '\n')) })
}

func TestGatewayUpload(t *testing.T) {
	root := t.TempDir()
	d := newDriver(root, filepath.Join(root, "servicekit"), "setup")
	check(atomic(filepath.Join(root, "env/payment.env"), []byte("AIPAY_UPSTREAM_GATEWAY_ADDRESS=127.0.0.1:9107\n")))
	code := "sim_form_md5"
	head := strings.Repeat("a", 40)
	manifest := []byte(`{"abi_version":3,"build":{"source_commit":"` + head + `"},"code":"sim_form_md5","note":"<&\u000a` + "\u2028" + `","type":"payment"}`)
	wasm := []byte("test component bytes")
	sum := sha256.Sum256(bytes.Join([][]byte{manifest, wasm}, nil))
	pkg := filepath.Join(root, code)
	check(atomic(filepath.Join(pkg, "manifest.json"), manifest))
	check(atomic(filepath.Join(pkg, "plugin.wasm"), wasm))
	check(atomic(filepath.Join(pkg, "fixtures", "query.json"), []byte("{}")))
	d.put("package/"+code, pkg)
	d.put("hash/"+code, fmt.Sprintf("%x", sum))
	m := d.upload(code)
	if !bytes.Equal(raw(str(m, "manifest_json")), manifest) || !bytes.Equal(raw(str(m, "package_sha256")), sum[:]) {
		t.Fatal("upload must preserve the v3 bytes")
	}
	for _, invalid := range [][]byte{
		bytes.Replace(manifest, []byte(head), []byte("uncommitted"), 1),
		bytes.Replace(manifest, []byte(`"abi_version":3`), []byte(`"abi_version":2`), 1),
		append(bytes.Clone(manifest), '\n'),
	} {
		expectFailure(t, func() { gatewayPackage(code, invalid, wasm, "") })
	}
	gatewayPackage(code, bytes.Replace(manifest, []byte(head), []byte(strings.Repeat("b", 64)), 1), wasm, "")
	expectFailure(t, func() { gatewayPackage(code, manifest, wasm, strings.Repeat("c", 40)) })
	check(atomic(filepath.Join(pkg, "plugin.wasm"), append(wasm, 0)))
	expectFailure(t, func() { d.upload(code) })
}

func TestGatewayApprovalDigestPresence(t *testing.T) {
	for _, desc := range []pr.MessageDescriptor{
		(&pay.ChannelAccountConfiguration{}).ProtoReflect().Descriptor(),
		(&rec.VerificationAccountConfiguration{}).ProtoReflect().Descriptor(),
	} {
		t.Run(string(desc.Name()), func(t *testing.T) {
			m := object{"enabled": false, "priority": 0, "weight": 0, "min_amount_fiat_minor": "1",
				"max_amount_fiat_minor": "2", "daily_limit_fiat_minor": "3", "callback_source_cidrs": []any{"127.0.0.1/32"}}
			legacy := materialBytes(nil, desc, m)
			digest := bytes.Repeat([]byte{42}, 32)
			m["credentials_sha256"] = b64.EncodeToString(digest)
			if desc.Fields().ByName("credentials_sha256") == nil {
				expectFailure(t, func() { materialBytes(nil, desc, m) })
				return
			}
			want := append(legacy, 1, 0, 0, 0, 32)
			withCredentials := append(want, digest...)
			if !bytes.Equal(materialBytes(nil, desc, m), withCredentials) {
				t.Fatal("credentials_sha256 must follow the complete historical encoding")
			}
			if desc.Name() == "ChannelAccountConfiguration" {
				m["payment_instruction_ttl_seconds"] = 300
				if !bytes.Equal(materialBytes(nil, desc, m), append(withCredentials, 1, 0, 0, 1, 44)) {
					t.Fatal("instruction TTL must follow the credential digest as a present uint32")
				}
			}
		})
	}
}

func TestEPayPackages(t *testing.T) {
	const head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, p := range []struct{ code, world, version, older string }{
		{"epay_v1", "payment", "0.3.0", "0.2.99"},
		{"epay_v1_verify", "verification", "0.2.0", "0.1.99"},
	} {
		t.Run(p.code, func(t *testing.T) {
			m := object{"type": p.world, "abi_version": 3, "code": p.code, "build": object{"source_commit": head},
				"config": object{"unpaid_timeout_seconds": object{"required": true, "type": "string"}}}
			validate := func() { gatewayPackage(p.code, encoded(m), []byte{1}, head) }
			for _, version := range []string{p.version, "0.10.0", "1.0.0"} {
				m["version"] = version
				validate()
			}
			for _, version := range []string{p.older, "1.0.0-alpha", p.version + "+build.1", "invalid", "0.4"} {
				m["version"] = version
				expectFailure(t, validate)
			}
			m["version"] = p.version
			m["type"] = "other"
			expectFailure(t, validate)
			m["type"] = p.world
			delete(m, "config")
			expectFailure(t, validate)
		})
	}
	if pluginWorld("another_verify") != "verification" || pluginWorld("verify_payment") != "payment" {
		t.Fatal("world must follow the _verify suffix")
	}
}

func TestVersionAtLeast(t *testing.T) {
	const minimum = "2.10.9"
	for _, v := range []string{minimum, "2.10.10", "2.11.0", "10.0.0", "18446744073709551616.0.0"} {
		if !versionAtLeast(v, minimum) {
			t.Errorf("rejected %q", v)
		}
	}
	for _, v := range []string{"1.99.99", "2.9.99", "2.10.8", "02.11.0", "3.01.0", "3.0.00",
		"", "3.0", "3.0.0.0", "3.0.", "v3.0.0", "+3.0.0", "3.0.0\n", "3.０.0", "3.0.0-rc.1", "3.0.0+build"} {
		if versionAtLeast(v, minimum) {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestGatewayPrebuiltPackages(t *testing.T) {
	root := t.TempDir()
	packages := filepath.Join(root, "packages")
	t.Setenv("KAIVO_DEMO_PLUGIN_PACKAGES", packages)
	check(atomic(filepath.Join(root, "env/payment.env"), []byte("AIPAY_UPSTREAM_GATEWAY_ADDRESS=127.0.0.1:9107\n")))
	codes := []string{"sim_form_md5", "sim_form_md5_verify", "epay_v1", "epay_v1_verify"}
	for _, code := range codes {
		path := filepath.Join(packages, code)
		m := object{"abi_version": 3, "build": object{"source_commit": strings.Repeat("b", 40)}, "code": code,
			"version": "0.3.0", "type": pluginWorld(code), "config": object{"unpaid_timeout_seconds": object{"type": "string", "required": true}}}
		check(atomic(filepath.Join(path, "manifest.json"), encoded(m)))
		check(atomic(filepath.Join(path, "plugin.wasm"), []byte("test component")))
		check(atomic(filepath.Join(path, "fixtures", "query.json"), []byte("{}")))
	}
	d := newDriver(root, filepath.Join(root, "servicekit"), "setup")
	d.packages()
	for _, code := range codes {
		if d.required("package/"+code) != filepath.Join(packages, code) || len(d.required("hash/"+code)) != 64 {
			t.Fatalf("missing package or digest for %s", code)
		}
	}
	check(os.Remove(filepath.Join(packages, "epay_v1_verify", "manifest.json")))
	expectFailure(t, d.packages)
	md5Root := t.TempDir()
	check(atomic(filepath.Join(md5Root, "env/payment.env"), file(filepath.Join(root, "env/payment.env"))))
	md5 := newDriver(md5Root, d.repo, "setup")
	t.Setenv("AIPAY_DEMO_CHANNELS", md5Channel)
	md5.pinSettings("setup", "packages")
	md5.packages()
	for _, code := range codes {
		_, built := md5.data["package/"+code]
		if built != strings.HasPrefix(code, md5Channel) {
			t.Fatal("package selection", code)
		}
	}
}

func TestDemoOrderRouting(t *testing.T) {
	for _, group := range []struct {
		names, amount, channel, sim string
	}{
		{"main duplicates dispute seller-offline bot-notices statement archived-work cancel k-query-transient k-ledger-cancel-event dispute-return dispute-paid-release dispute-paid-race", "2.00", "epay_v1", "epay-demo"},
		{"refund-insufficient refund-before-release refund-after-release dispute-refund-before-release dispute-refund-after-release manual-refund manual-refund-failure late-payment dispute-return-paid dispute-paid-refund", "1.00", "sim_form_md5", "md5-demo"},
	} {
		for _, name := range strings.Fields(group.names) {
			if scenarios[name] == nil {
				t.Fatalf("unregistered scenario %s", name)
			}
			amount, code := scenarioOrder(name)
			if amount != group.amount || code != group.channel || simulatorAccount(code) != group.sim {
				t.Errorf("%s: got %s %s", name, amount, code)
			}
		}
	}
	expectFailure(t, func() { simulatorAccount("unrecognized") })
}

func TestEPayTimeout(t *testing.T) {
	for ttl, want := range map[string]int64{"": 4200, "10m": 4200, "1s": 3601, "1.000001s": 3602, "2h30m": 12600, "24h": 90000} {
		if got := configuredEPayTimeout(instructionTTL(ttl), 3).secondsFromCreation(); got != want {
			t.Errorf("ttl %q: got %d, want %d", ttl, got, want)
		}
	}
	for _, v := range []string{"600", "500ms", "1.0000001s", "24h1s"} {
		expectFailure(t, func() { instructionTTL(v) })
	}
}

func TestChannelSetupAndWitness(t *testing.T) {
	const address = "http://127.0.0.1:9080"
	md5 := channelSetup(md5Channel, address, "")
	epay := channelSetup(epayChannel, address, "4200")
	if md5.minAmount != "1" || md5.maxAmount != "100" || epay.minAmount != "101" || epay.maxAmount != "10000000" {
		t.Fatal("incorrect routing limits")
	}
	if epay.queryConfig["gateway"] != address || epay.queryConfig["pid"] != "1001" || epay.queryConfig["unpaid_timeout_seconds"] != "4200" ||
		len(epay.queryConfig) != 3 || epay.tradeConfig["product_name"] == nil || len(epay.tradeConfig) != 4 ||
		epay.tradeFile != epay.queryFile || md5.tradeFile == md5.queryFile {
		t.Fatal("incorrect EPay or form-md5 configuration")
	}
	if md5.tradeKey != "shared" || md5.queryKey != "query_key" || epay.tradeKey != "merchant_key" || epay.queryKey != "merchant_key" {
		t.Fatal("credential fields must match the four plugin manifests")
	}
	sim := []byte(`{"accounts":[{"id":"md5-demo","shared_secret":"trade","query_shared_secret":"query"},{"id":"epay-demo","shared_secret":"epay"}]}`)
	if epay.witnessSource(epayChannel, map[string]string{"merchant_key": "epay"}, sim) != "upstream-sim/epay-demo/shared_secret" ||
		md5.witnessSource(md5Channel, map[string]string{"query_key": "query"}, sim) != "upstream-sim/md5-demo/query_shared_secret" {
		t.Fatal("incorrect witness source")
	}
	expectFailure(t, func() { epay.witnessSource(epayChannel, map[string]string{"merchant_key": "trade"}, sim) })
	expectFailure(t, func() { epay.witnessSource(epayChannel, map[string]string{"shared": "epay"}, sim) })
	expectFailure(t, func() {
		md5.witnessSource(md5Channel, map[string]string{"query_key": "trade"}, bytes.ReplaceAll(sim, []byte(`"query"`), []byte(`"trade"`)))
	})
}

func TestResumeMD5ChannelSetup(t *testing.T) {
	for _, limit := range []string{"10000000", "100"} {
		t.Run(limit, func(t *testing.T) {
			root := t.TempDir()
			d := newDriver(root, "", "setup")
			reviews := filepath.Join(root, "reviews.json")
			check(atomic(reviews, encoded([]object{{"seller_account_id": "seller", "review_sha256": strings.Repeat("01", 32)}})))
			check(atomic(filepath.Join(root, "env/payment.env"), []byte("AIPAY_UPSTREAM_GATEWAY_ADDRESS=127.0.0.1:9107\nAIPAY_PAYMENT_DEV_SELLER_REVIEWS_FILE="+reviews+"\n")))
			for _, step := range []string{"双批发布 sim_form_md5", "双批发布 sim_form_md5_verify", "交易凭据", "支付方式",
				"卖方通道绑定", "定价 channel", "定价 merchant", "风控", "支付插件绑定", "通道启用", "独立只读凭据见证", "核验账户与启用"} {
				d.put("step/setup/"+step, result{Name: step, Status: "ok"})
			}
			d.put("uuid/channel", "original")
			_, witness := completedChannelWitness(d, md5Channel)
			d.demoEnvironment = ledgerOwnerFixture{d.demoEnvironment, witness.owner}
			d.put("seller-account", "seller")
			d.put("trade-ref", "existing-ref")
			d.put("trade-digest", "existing-digest")
			d.put("user/operations", "operator")
			d.put("session-until/operations", time.Now().Add(time.Hour))
			op := d.browser("operations")
			op.cookies["__Host-kaivo_platform_session"] = "test-session"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + strings.TrimPrefix(r.URL.Path, op.prefix) {
				case "GET /channel-accounts/original":
					fmt.Fprintf(w, `{"code":200,"data":{"configuration":{"channel_code":"sim_form_md5","enabled":true,"max_amount_fiat_minor":%q},"control_version":17}}`, limit)
				case "GET /auth/csrf":
					fmt.Fprint(w, `{"code":200,"data":{"token":"csrf"}}`)
				case "POST /channel-accounts/requests":
					// Stop at the real approval boundary after inspecting the outgoing change.
					var body object
					dec := json.NewDecoder(r.Body)
					dec.UseNumber()
					if err := dec.Decode(&body); err != nil {
						t.Error(err)
						return
					}
					change := obj(body["change"])
					c := obj(change["configuration"])
					if num(change, "expected_control_version") != 17 || c["channel_account_id"] != "original" ||
						c["enabled"] != true || c["max_amount_fiat_minor"] != "100" || c["min_amount_fiat_minor"] != "1" ||
						c["credentials_ref"] != "existing-ref" || c["credentials_sha256"] != "existing-digest" {
						t.Error("unexpected form-md5 limit proposal")
					}
					fmt.Fprint(w, `{"code":409,"msg":"test approval boundary"}`)
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				}
			}))
			defer srv.Close()
			op.addr = strings.TrimPrefix(srv.URL, "http://")
			want := "test approval boundary"
			if limit == "100" {
				// With no EPay package staged, reaching its publication proves md5 was skipped.
				want = "missing setup result package/epay_v1"
			}
			if reason := failureText(d.channels); !strings.Contains(reason, want) {
				t.Errorf("channels stopped at %q, want %q", reason, want)
			}
		})
	}
}

func TestResumeEPayChannelSetup(t *testing.T) {
	credential := credentialBytes(map[string]string{"merchant_key": strings.Repeat("k", 32)})
	sum := sha256.Sum256(credential)
	digest := b64.EncodeToString(sum[:])
	for _, tc := range []struct {
		name, ref, digest string
		version           int64
		enabled, repair   bool
	}{
		{"old binding", "old-ref", "old-digest", 1, false, true},
		{"stale reference", "old-ref", digest, 5, true, true},
		{"stale digest", "new-ref", "old-digest", 3, false, true},
		{"matching credentials", "new-ref", digest, 2, false, false},
		{"matching v4", "new-ref", digest, 2, false, false},
		{"reseal bound v4", "old-ref", digest, 6, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			d := newDriver(root, "", "setup")
			reviews := filepath.Join(root, "reviews.json")
			check(atomic(reviews, encoded([]object{{"seller_account_id": "seller", "review_sha256": strings.Repeat("01", 32)}})))
			check(atomic(filepath.Join(root, "env/payment.env"), []byte("AIPAY_PAYMENT_DEV_SELLER_REVIEWS_FILE="+reviews+"\n")))
			check(atomic(filepath.Join(root, "handoff/epay.json"), credential))
			for _, step := range []string{"双批发布 epay_v1", "双批发布 epay_v1_verify", "交易凭据/epay_v1",
				"卖方通道绑定/epay_v1", "通道定价/epay_v1", "风控/epay_v1"} {
				d.put("step/setup/"+step, result{Name: step, Status: "ok"})
			}
			abi := int64(3)
			if tc.name == "matching v4" || tc.name == "reseal bound v4" {
				abi = 4
			}
			for _, code := range []string{epayChannel, epayChannel + "_verify"} {
				testSetupEPayPackage(d, code, abi)
				d.put("hash/"+code, strings.Repeat("ac", 32))
			}
			d.put("trade-ref/epay_v1", "old-ref")
			d.put("trade-digest/epay_v1", "old-digest")
			d.put("write/setup/seal-trade/epay_v1/result", object{"credentials_ref": "old-ref", "credentials_sha256": "old-digest"})
			d.put("write/setup/enable-plugin/epay_v1/body", object{"expected_control_version": 1})
			d.put("uuid/channel/epay_v1", "original")
			d.put("plugin/epay_v1", "plugin")
			m := file(filepath.Join(d.required("package/epay_v1"), "manifest.json"))
			if tc.name == "reseal bound v4" {
				m = encoded(testEPayManifest(epayChannel, 3))
			}
			d.put("write/setup/epay_v1/result", object{"material": object{"plugin_version": object{"plugin_version_id": "plugin", "manifest_json": b64.EncodeToString(m)}}})
			d.put("seller-account", "seller")
			d.put("user/operations", "operator")
			d.put("session-until/operations", time.Now().Add(time.Hour))
			op := d.browser("operations")
			op.cookies["__Host-kaivo_platform_session"] = "test-session"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body object
				if r.Method == http.MethodPost {
					dec := json.NewDecoder(r.Body)
					dec.UseNumber()
					if err := dec.Decode(&body); err != nil {
						t.Error(err)
						return
					}
				}
				switch r.Method + " " + strings.TrimPrefix(r.URL.Path, op.prefix) {
				case "GET /auth/csrf":
					fmt.Fprint(w, `{"code":200,"data":{"token":"csrf"}}`)
				case "POST /channel-accounts/credentials":
					if body["channel_account_id"] != "original" || body["channel_code"] != epayChannel || body["credentials_json"] != b64.EncodeToString(credential) {
						t.Error("incorrect trade credential seal request")
					}
					fmt.Fprintf(w, `{"code":200,"data":{"credentials_ref":"new-ref","credentials_sha256":%q}}`, digest)
				case "GET /channel-accounts/original":
					var bound string
					if tc.enabled {
						bound = `"plugin_version_id":"server-version",`
					}
					fmt.Fprintf(w, `{"code":200,"data":{%s"configuration":{"channel_code":"epay_v1","enabled":%t,"credentials_ref":%q,"credentials_sha256":%q},"control_version":%d}}`,
						bound, tc.enabled, tc.ref, tc.digest, tc.version)
				case "GET /plugins":
					fmt.Fprintf(w, `{"code":200,"data":{"items":[{"plugin_version_id":"plugin","control_version":1},{"code":"epay_v1","version":"1.0.0","publication_status":"executed","plugin_version_id":"server-version","publication_approval_request_id":"publication","package_sha256":%q}]}}`, digest)
				case "GET /approvals/payment/publication":
					w.Write(encoded(object{"code": 200, "data": testPublication(epayChannel, "server-version", "1.0.0", abi, sum[:])}))
				case "POST /channel-accounts/requests", "POST /plugin-enables/requests":
					repair := strings.HasSuffix(r.URL.Path, "/channel-accounts/requests")
					if repair {
						body = obj(body["change"])
						c := obj(body["configuration"])
						label := fmt.Sprintf("update-merchant-key/%d/epay_v1", tc.version)
						if r.Header.Get("Idempotency-Key") != d.required("uuid/write/setup/"+label) {
							t.Error("changed same-ABI credential repair key")
						}
						if abi == 4 && c["config_json"] != accountConfigJSON(channelSetup(epayChannel, d.addresses().gateway, "3600").tradeConfig) {
							t.Error("wrong same-ABI repair configuration")
						}
						if c["enabled"] != tc.enabled || c["credentials_ref"] != "new-ref" || c["credentials_sha256"] != digest {
							t.Error("incorrect credential repair proposal")
						}
					}
					if !repair {
						if tc.name == "matching v4" {
							want := channelSetup(epayChannel, d.addresses().gateway, "3600").tradeConfig
							c := obj(body["configuration"])
							if len(c) != 3 || c["config_json"] != accountConfigJSON(want) || c["credentials_ref"] != "new-ref" || c["credentials_sha256"] != digest {
								t.Error("wrong fresh v4 payment configuration", c)
							}
						} else if _, sent := body["configuration"]; sent {
							t.Error("v3 enable included configuration")
						}
					}
					if repair != tc.repair || num(body, "expected_control_version") != tc.version {
						t.Error("unexpected approval request or channel version")
					}
					fmt.Fprint(w, `{"code":409,"msg":"test approval boundary"}`)
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				}
			}))
			defer srv.Close()
			op.addr = strings.TrimPrefix(srv.URL, "http://")
			setPublicationReviewer(d, op.addr)
			reason := failureText(func() { d.setupChannel(epayChannel) })
			if !strings.Contains(reason, "test approval boundary") || d.required("trade-ref/epay_v1") != "new-ref" ||
				d.required("trade-digest/epay_v1") != digest {
				t.Fatalf("EPay setup did not resume with the resealed credential: %s", reason)
			}
		})
	}
}

func TestGatewayLayoutSelection(t *testing.T) {
	const code = "epay_v1_verify"
	const v3, v4 = "guest/plugins/epay_v1_verify", "plugins/epay-v1/verify"
	for _, layout := range []struct {
		name string
		dirs []string
		want []string // auto, explicit v3, explicit v4
	}{
		{"neither", nil, []string{"", "", ""}},
		{"v3", []string{v3}, []string{v3, v3, ""}},
		{"v4", []string{v4}, []string{v4, "", v4}},
		{"both", []string{v3, v4}, []string{v3, v3, v4}},
	} {
		t.Run(layout.name, func(t *testing.T) {
			source := t.TempDir()
			for _, dir := range layout.dirs {
				check(atomic(filepath.Join(source, dir, "manifest.json"), []byte("{}")))
			}
			for i, setting := range []string{"", "3", "4", "invalid"} {
				t.Setenv(pluginABIEnv, setting)
				var got pluginLayout
				msg := failureText(func() { got = selectPluginLayout(source, code, requestedPluginABI("")) })
				switch {
				case setting == "invalid":
					if !strings.Contains(msg, pluginABIEnv) {
						t.Fatal("invalid selection", msg)
					}
				case layout.want[i] != "":
					if msg != "" || got.dir != layout.want[i] {
						t.Fatal(setting, got, msg)
					}
				default:
					if setting != "4" && !strings.Contains(msg, v3) || setting != "3" && !strings.Contains(msg, v4) {
						t.Fatal("missing layout diagnostic", setting, msg)
					}
				}
			}
			t.Setenv(pluginABIEnv, "4")
			msg := failureText(func() {
				if got := selectPluginLayout(source, code, requestedPluginABI(oldGatewayTag)); got.dir != v3 {
					t.Fatal("historical ref selected", got)
				}
			})
			if layout.want[1] == "" && !strings.Contains(msg, v3) || layout.want[1] != "" && msg != "" {
				t.Fatal("historical v3 requirement", msg)
			}
		})
	}
	for code, dir := range map[string]string{
		"sim_form_md5": "plugins/sim-form-md5/trade", "sim_form_md5_verify": "plugins/sim-form-md5/verify",
		"epay_v1_verify": v4, "sim_json_rsa": "plugins/sim-json-rsa/trade",
	} {
		if got := v4PluginDir(code); got != dir {
			t.Errorf("%s: got %s, want %s", code, got, dir)
		}
	}
}

const v4TestCommit = "0123456789abcdef0123456789abcdef01234567"

func builtV4Manifest(familyRole string) object {
	var m object
	decode(file(filepath.Join("testdata", "v4", familyRole+".json")), &m)
	m["build"] = object{"source_commit": v4TestCommit}
	return m
}

func TestGatewayV4CanonicalManifests(t *testing.T) {
	for _, family := range []string{"sim-form-md5", "epay-v1", "sim-json-rsa"} {
		for _, role := range []string{"trade", "verify"} {
			t.Run(family+"-"+role, func(t *testing.T) {
				src := file(filepath.Join("testdata", "v4", family+"-"+role+".json"))
				var m object
				decode(src, &m)
				var out bytes.Buffer
				writeGatewayJSON(&out, m)
				if !bytes.Equal(src, out.Bytes()) {
					t.Fatal("writer differs from upstream source bytes")
				}
				// These fixtures use the same string escapes as encoding/json. Its
				// independent key sorting places build among the source fields.
				m["build"] = object{"source_commit": v4TestCommit}
				built := encoded(m)
				wasm := []byte("test component")
				code := strings.ReplaceAll(family, "-", "_")
				if role == "verify" {
					code += "_verify"
				}
				got := gatewayPackage(code, built, wasm, v4TestCommit)
				if got.abi != 4 || got.commit != v4TestCommit || got.digest != nil {
					t.Fatal("built package identity")
				}
				expectFailure(t, func() { gatewayPackage(code, append(bytes.Clone(built), '\n'), wasm, v4TestCommit) })
			})
		}
	}
}

func TestGatewayV4ManifestRequirements(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(object)
	}{
		{"wrong ABI", func(m object) { m["abi_version"] = 2 }},
		{"missing ABI", func(m object) { delete(m, "abi_version") }},
		{"wrong RC", func(m object) { m["abi_rc"] = 2 }},
		{"missing RC", func(m object) { delete(m, "abi_rc") }},
		{"wrong code", func(m object) { m["code"] = "other" }},
		{"wrong world", func(m object) { m["type"] = "payment" }},
		{"missing build", func(m object) { delete(m, "build") }},
		{"missing commit", func(m object) { delete(obj(m["build"]), "source_commit") }},
		{"short commit", func(m object) { obj(m["build"])["source_commit"] = "aa" }},
		{"nonhex commit", func(m object) { obj(m["build"])["source_commit"] = strings.Repeat("z", 40) }},
		{"string timeout", func(m object) { obj(obj(m["config"])["unpaid_timeout_seconds"])["type"] = "string" }},
		{"optional timeout", func(m object) { obj(obj(m["config"])["unpaid_timeout_seconds"])["required"] = false }},
		{"missing timeout", func(m object) { delete(obj(m["config"]), "unpaid_timeout_seconds") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := builtV4Manifest("epay-v1-verify")
			tc.edit(m)
			expectFailure(t, func() { gatewayPackage(epayChannel+"_verify", encoded(m), []byte{1}, "") })
		})
	}
	m := builtV4Manifest("epay-v1-trade")
	obj(m["build"])["source_commit"] = strings.Repeat("a", 64)
	manifest := encoded(m)
	gatewayPackage(epayChannel, manifest, []byte{1}, strings.Repeat("a", 64))
	expectFailure(t, func() { gatewayPackage(epayChannel, manifest, []byte{1}, v4TestCommit) })
	expectFailure(t, func() { gatewayPackage(epayChannel, manifest, nil, "") })
}

func TestDevelopmentHostsParser(t *testing.T) {
	for _, tc := range []struct {
		config string
		hosts  []string
	}{
		{"mode = \"development\"\n[tls]\ncert_file = \"cert\"", nil},
		{"development_hosts = []", nil},
		{"matrix = [\n [1, 2],\n]\ndevelopment_hosts = [\"one\"]", []string{"one"}},
		{`development_hosts = ["one:1"]`, []string{"one:1"}},
		{"\tdevelopment_hosts= [ \"one:1\" , \"two:2\", ] \t\r\n[tls]", []string{"one:1", "two:2"}},
		{`development_hosts = ["one,two","three # four"]`, []string{"one,two", "three # four"}},
		{"note = '''\n[tls]\n'''\ndevelopment_hosts = [\"one\"]", []string{"one"}},
	} {
		for _, key := range []string{"development_hosts", "enabled_capabilities"} {
			config := strings.ReplaceAll(tc.config, "development_hosts", key)
			if got := parseGatewayList([]byte(config), key, nil); !slices.Equal(got, tc.hosts) {
				t.Errorf("%q: got %q, want %q", config, got, tc.hosts)
			}
		}
	}
	for _, config := range []string{
		"nested = {\ndevelopment_hosts = [\"a\"]\n}",
		"development_hosts = [\n\"a\"]", "[tls]\ndevelopment_hosts = []", "development_hosts=[]\ndevelopment_hosts=[]",
		"\u00a0development_hosts=[]", "development_hosts\v=[]", "development_hosts = ['a']", `"development_hosts" = ["a"]`, `development_hosts = ["a\nb"]`,
		`development_hosts = ["a" "b"]`, `development_hosts = [,"a"]`, `development_hosts = ["a",,]`,
		`development_hosts = ["aé"]`, `development_hosts = ["a"] # trailing text`,
		"note = '''\ndevelopment_hosts = [\"a\"]\n'''", "note = \"\"\"\ndevelopment_hosts = [\"a\"]\n\"\"\"",
	} {
		for _, key := range []string{"development_hosts", "enabled_capabilities"} {
			source := strings.ReplaceAll(config, "development_hosts", key)
			if msg := failureText(func() { parseGatewayList([]byte(source), key, nil) }); !strings.Contains(msg, key) {
				t.Errorf("accepted %q", source)
			}
		}
	}
}

func writeTestGatewayPackage(root, code string, manifest []byte) {
	pkg := filepath.Join(root, code)
	check(atomic(filepath.Join(pkg, "manifest.json"), manifest))
	check(atomic(filepath.Join(pkg, "plugin.wasm"), []byte("test component")))
	check(atomic(filepath.Join(pkg, "fixtures", "query.json"), []byte("{}")))
}

func TestGatewayPrebuiltABI(t *testing.T) {
	root := t.TempDir()
	d := newDriver(root, filepath.Join(root, "servicekit"), "setup")
	newFakePluginctl(t, d)
	prebuilt := filepath.Join(root, "prebuilt")
	const trade, verify = md5Channel, md5Channel + "_verify"
	for _, role := range []string{"trade", "verification"} {
		check(atomic(filepath.Join(root, "inputs", "upstream-gateway-"+role, "gateway.toml"), []byte(testGatewayCaps+`development_hosts = ["127.0.0.1:9080"]`)))
	}
	writeTestGatewayPackage(prebuilt, trade, encoded(builtV4Manifest("sim-form-md5-trade")))
	writeTestGatewayPackage(prebuilt, verify, encoded(builtV4Manifest("sim-form-md5-verify")))
	build := func() { d.buildGatewayPackages(prebuilt, "", trade, verify) }
	t.Setenv(pluginABIEnv, "")
	build()
	for _, code := range []string{trade, verify} {
		if d.recordedPluginABI(code) != 4 || d.upload(code)["manifest_json"] == nil {
			t.Fatal("prebuilt v4 classification", code)
		}
	}
	t.Setenv(pluginABIEnv, "4")
	build()
	t.Setenv(pluginABIEnv, "3")
	expectFailure(t, build)
	expectFailure(t, func() { d.upload(trade) })
	t.Setenv(pluginABIEnv, "invalid")
	expectFailure(t, build)
	expectFailure(t, func() { d.upload(trade) })
	t.Setenv(pluginABIEnv, "")
	d.put("abi/"+trade, 3)
	expectFailure(t, func() { d.upload(trade) })
	expectFailure(t, func() { d.upload(verify) })
	d.put("abi/"+trade, 4)
	v3 := func(code string) []byte {
		return encoded(object{"abi_version": 3, "code": code, "type": pluginWorld(code), "build": object{"source_commit": v4TestCommit}})
	}
	// A different family can remain on v3 in the same auto-selected run.
	for _, code := range []string{epayChannel, epayChannel + "_verify"} {
		var m object
		decode(v3(code), &m)
		m["version"] = "0.3.1"
		m["config"] = object{"unpaid_timeout_seconds": object{"type": "string", "required": true}}
		writeTestGatewayPackage(prebuilt, code, encoded(m))
	}
	d.buildGatewayPackages(prebuilt, "", trade, verify, epayChannel, epayChannel+"_verify")
	if d.recordedPluginABI(trade) != 4 || d.recordedPluginABI(epayChannel) != 3 {
		t.Fatal("auto selection must classify each family")
	}
	writeTestGatewayPackage(prebuilt, verify, v3(verify))
	if msg := failureText(build); !strings.Contains(msg, "same ABI") {
		t.Fatal("mixed pair accepted", msg)
	}
	expectFailure(t, func() { d.buildGatewayPackages(prebuilt, "", verify) })
	if d.recordedPluginABI(verify) != 4 {
		t.Fatal("mixed pair changed recorded state")
	}
	writeTestGatewayPackage(prebuilt, trade, v3(trade))
	t.Setenv(pluginABIEnv, "4")
	expectFailure(t, build)
	t.Setenv(pluginABIEnv, "3")
	build()
	if d.recordedPluginABI(trade) != 3 || d.recordedPluginABI(verify) != 3 {
		t.Fatal("pair did not switch together")
	}
}
