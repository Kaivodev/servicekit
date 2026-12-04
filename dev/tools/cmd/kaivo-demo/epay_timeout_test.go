package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testEPayManifest(code string, abi int64) object {
	field := object{"required": true, "type": "string"}
	if abi == 4 {
		field = object{"required": true, "type": "integer", "min": 1, "max": 2592000}
	}
	return normalized(object{"code": code, "abi_version": abi, "config": object{unpaidTimeoutField: field}})
}

func testSetupEPayPackage(d *driver, code string, abi int64) {
	root := filepath.Join(d.root, "packages")
	writeTestGatewayPackage(root, code, encoded(testEPayManifest(code, abi)))
	d.put("package/"+code, filepath.Join(root, code))
	d.put("abi/"+code, abi)
}

func testPublication(code, id, version string, abi int64, digest []byte) object {
	m := testEPayManifest(code, abi)
	m["version"] = version
	pub := object{"plugin_version_id": id, "manifest_json": encoded(m), "package_sha256": digest}
	return object{"canonical_material_json": string(encoded(object{"plugin_version": pub}))}
}

func TestV4EPayChannelTimeout(t *testing.T) {
	for _, tc := range []struct {
		ttl   string
		total int64
	}{{"", 4200}, {"1.000001s", 3602}, {"24h", 90000}} {
		for _, abi := range []int64{3, 4} {
			d := newDriver(t.TempDir(), "", "setup")
			check(atomic(filepath.Join(d.root, "env/payment.env"), []byte("AIPAY_PLUGIN_INSTRUCTION_TTL="+tc.ttl+"\n")))
			for _, code := range []string{epayChannel, epayChannel + "_verify"} {
				testSetupEPayPackage(d, code, abi)
			}
			record := d.prepareEPayTimeout(epayChannel)
			want := fmt.Sprint(tc.total)
			if abi == 4 {
				want = "3600"
			}
			s := channelSetup(epayChannel, d.addresses().gateway, record.Value)
			for _, cfg := range []object{s.tradeConfig, s.queryConfig} {
				var wire map[string]string
				decode(raw(accountConfigJSON(cfg)), &wire)
				if wire[unpaidTimeoutField] != want {
					t.Fatal(abi, tc.ttl, wire)
				}
			}
			trade := tradeRun{d: d, channel: epayChannel}
			if record.ABI != abi || trade.unpaidSecondsFromCreation() != tc.total || d.setupTimeout(epayChannel) != record {
				t.Fatal(record)
			}
		}
	}
	for _, tc := range []struct {
		code, key string
		value     any
	}{
		{epayChannel, "max", 3599}, {epayChannel + "_verify", "min", 3601}, {epayChannel + "_verify", "type", "string"},
	} {
		d := newDriver(t.TempDir(), "", "setup")
		check(atomic(filepath.Join(d.root, "env/payment.env"), nil))
		for _, code := range []string{epayChannel, epayChannel + "_verify"} {
			testSetupEPayPackage(d, code, 4)
		}
		m := testEPayManifest(tc.code, 4)
		obj(obj(m["config"])[unpaidTimeoutField])[tc.key] = tc.value
		check(atomic(filepath.Join(d.required("package/"+tc.code), "manifest.json"), encoded(m)))
		msg := failureText(func() { d.prepareEPayTimeout(epayChannel) })
		if !strings.Contains(msg, tc.code) || !strings.Contains(msg, unpaidTimeoutField) {
			t.Fatal(msg)
		}
	}
	for _, v := range []string{"03600", "+3600", "-1", "3.6e3"} {
		expectFailure(t, func() { epayTimeout{ABI: 4, Value: v}.validate(testEPayManifest(epayChannel, 4)) })
	}
}

func TestUnpaidFromCreationCallSites(t *testing.T) {
	for _, site := range []struct{ file, fn string }{
		{"a144.go", "backdateA144Create"}, {"a145.go", "backdateInstruction"}, {"a145.go", "runA145UnpaidBeforeT"},
		{"a145.go", "runA145LatePayment"}, {"scenarios.go", "backdateUnpaid"},
	} {
		src := string(file(site.file))
		_, body, found := strings.Cut(src, ") "+site.fn+"() {")
		body, _, _ = strings.Cut(body, "\nfunc ")
		if !found || !strings.Contains(body, "t.unpaidSecondsFromCreation()") {
			t.Errorf("%s: %s needs creation-relative timeout", site.file, site.fn)
		}
	}
}

func TestPaymentEnableConfiguration(t *testing.T) {
	d := newDriver(t.TempDir(), "", "setup")
	const ref = "registered/ref"
	sum := sha256.Sum256(credentialBytes(map[string]string{"merchant_key": "test-credential"}))
	d.put(channelKey(epayChannel, "trade-ref"), ref)
	d.put(channelKey(epayChannel, "trade-digest"), b64.EncodeToString(sum[:]))
	for _, label := range []string{"enable-plugin-merchant-key", "epay_v1/hash/enable/2/1"} {
		old, next := object{}, object{}
		cfg := channelSetup(epayChannel, "https://sim.example", "3600").tradeConfig
		if d.paymentEnable(label, old, 3, false, epayChannel, cfg) != label || len(old) != 0 {
			t.Fatal(old)
		}
		if d.paymentEnable(label, next, 4, true, epayChannel, cfg) == label {
			t.Fatal("reused v3 label")
		}
		down := object{}
		if got := d.paymentEnable(label, down, 3, true, epayChannel, cfg); got != label+"/v3" || obj(down["configuration"])["credentials_ref"] != ref {
			t.Fatal("a v4 to v3 switch must carry the v3 configuration under its own label", got, down)
		}
		c := obj(next["configuration"])
		if len(c) != 3 || c["credentials_ref"] != ref || c["credentials_sha256"] != b64.EncodeToString(sum[:]) || c["config_json"] != b64.EncodeToString(encoded(cfg)) {
			t.Fatal(c)
		}
		if !matchesPaymentEnable(object{"configuration_change": object{"previous": object{}, "replacement": c}}, next) {
			t.Fatal("replacement comparison")
		}
		if matchesPaymentEnable(object{"configuration_change": object{"previous": c, "replacement": object{}}}, next) {
			t.Fatal("matched previous config")
		}
	}
}

func TestA144TimeoutAcrossABIs(t *testing.T) {
	d := newDriver(t.TempDir(), "", "setup")
	d.put("unpaid-timeout/epay_v1", "4200")
	p := a144Plugin{owner: "payment", code: epayChannel}
	for _, abi := range []int64{3, 4} {
		m := testEPayManifest(epayChannel, abi)
		want := configuredEPayTimeout(10*time.Minute, abi)
		cfg := channelSetup(epayChannel, d.addresses().gateway, want.Value).tradeConfig
		account := object{"configuration": object{"config_json": accountConfigJSON(cfg), "enabled": true, "channel_code": epayChannel}}
		p.checkAccount(d, account, m)
		cfg[unpaidTimeoutField] = json.Number(want.Value)
		obj(account["configuration"])["config_json"] = accountConfigJSON(cfg)
		expectFailure(t, func() { p.checkAccount(d, account, m) })
	}
}

func TestExplicitConfigurationOnABIChange(t *testing.T) {
	for _, tc := range []struct {
		target, bound int64
		want          bool
	}{{3, 3, false}, {4, 4, true}, {4, 3, true}, {3, 4, true}} {
		if got := explicitConfiguration(tc.target, tc.bound); got != tc.want {
			t.Errorf("explicitConfiguration(%d, %d) = %v", tc.target, tc.bound, got)
		}
	}
}
