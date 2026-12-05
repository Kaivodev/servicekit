package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Start with a completed v3 ceremony, including its immutable publication receipts.
func checkpointV3Channel(d *driver, family string) {
	labels := []string{"卖方通道绑定", "风控", "支付插件绑定", "通道启用", "核验账户与启用"}
	if family == epayChannel {
		labels = append(labels, "商户密钥凭据", "通道定价", "EPay 同钥凭据见证")
		d.put(channelKey(family, "unpaid-timeout"), "4200")
	} else {
		labels = append(labels, "交易凭据", "支付方式", "定价 channel", "定价 merchant", "独立只读凭据见证")
	}
	for _, label := range labels {
		name := channelStepName(family, label)
		d.put("step/setup/"+name, result{Name: name, Status: "ok"})
	}
	for _, code := range []string{family, family + "_verify"} {
		name := "双批发布 " + code
		d.put("step/setup/"+name, result{Name: name, Status: "ok"})
		d.put("plugin/"+code, "original-publication")
		d.put("write/setup/"+code+"/result", object{"material": object{"plugin_version": object{
			"plugin_version_id": "original-publication", "manifest_json": accountConfigJSON(testEPayManifest(code, 3)),
		}}})
	}
}

func TestSetupChannelsSwitchesBoundABI(t *testing.T) {
	for _, tc := range []struct{ family, requestedABI string }{{epayChannel, "4"}, {md5Channel, ""}} {
		t.Run(tc.family, func(t *testing.T) {
			t.Setenv(pluginABIEnv, tc.requestedABI)
			testSetupChannelSwitch(t, tc.family)
		})
	}
}

func testSetupChannelSwitch(t *testing.T, family string) {
	root := t.TempDir()
	repo := filepath.Join(root, "servicekit")
	d := newDriver(root, repo, "setup")
	packageDigest := func(code string) []byte {
		sum := sha256.Sum256([]byte("v4/" + code))
		return sum[:]
	}
	newFakePluginctl(t, d).edit = func(view object) {
		pkg := obj(view["package"])
		pkg["package_sha256"] = hex.EncodeToString(packageDigest(str(pkg, "code")))
	}
	checkpointV3Channel(d, family)
	queryDigest, witness := completedChannelWitness(d, family)
	witness.rows["attestations"][0]["valid_until"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	check(atomic(filepath.Join(root, "env/payment.env"), nil))
	for _, role := range []string{"trade", "verification"} {
		check(atomic(filepath.Join(root, "inputs", "upstream-gateway-"+role, "gateway.toml"), []byte(testGatewayCaps+`development_hosts=["127.0.0.1:9080"]`)))
	}
	d.put("user/operations", "operator")
	records := []object{}
	for _, person := range approvers {
		records = append(records, object{"request_id": "approval", "approver_id": d.key("person/" + person), "assertion": object{"credential_id": b64.EncodeToString(d.credential(person).ID)}})
	}
	addr := d.addresses().gateway
	pTrade := pluginAccount(family, d.key(channelKey(family, "channel")))
	pVerify := pluginAccount(family+"_verify", d.key(channelKey(family, "verify-account")))
	oldDigest := bytes.Repeat([]byte{0x12}, 32)
	accounts := map[string]object{}
	manifests := map[string]object{}
	replacements := map[string]object{}
	published := map[string]bool{}
	for _, p := range []channelPlugin{pTrade, pVerify} {
		role, side := "trade", "trade"
		values := object{"gateway": addr, "account_id": "md5-demo"}
		if family == epayChannel {
			values = object{"gateway": addr, "pid": "1001", unpaidTimeoutField: "3600"}
		}
		if p.owner == "reconciliation" {
			role, side = "verify", "query"
		} else if family == epayChannel {
			values["product_name"] = "Demo payment"
		}
		pkgRoot := filepath.Join(root, "packages")
		m := builtV4Manifest(strings.ReplaceAll(family, "_", "-") + "-" + role)
		manifests[p.code] = m
		writeTestGatewayPackage(pkgRoot, p.code, encoded(m))
		d.put("package/"+p.code, filepath.Join(pkgRoot, p.code))
		d.put("abi/"+p.code, 4)
		d.put("hash/"+p.code, hex.EncodeToString(packageDigest(p.code)))
		ref := side + "-ref"
		digest := b64.EncodeToString(bytes.Repeat([]byte{side[0]}, 32))
		if side == "query" || family == epayChannel {
			digest = queryDigest
		}
		d.put(channelKey(family, side+"-digest"), digest)
		d.put(channelKey(family, side+"-ref"), ref)
		replacements[p.code] = object{"config_json": accountConfigJSON(values), "credentials_ref": ref, "credentials_sha256": digest}
		if family == epayChannel {
			values[unpaidTimeoutField] = "4200"
		}
		cfg := object{p.accountField: p.accountID, "channel_account_id": pTrade.accountID, "name": "Existing account",
			"config_json": accountConfigJSON(values), "credentials_ref": "old", "credentials_sha256": b64.EncodeToString(oldDigest)}
		if role == "trade" {
			cfg["enabled"], cfg["channel_code"], cfg["max_amount_fiat_minor"] = true, family, "100"
		}
		accounts[p.code] = object{"configuration": cfg, "enabled": true, "plugin_version_id": "bound-v3", "control_version": 7}
	}
	// An operator already published this copy. All other publications go through the owner.
	published[pVerify.code] = family == md5Channel
	var writes []string
	var retryKey string
	var proposal object
	var execute func()
	var signatures int
	prefix := d.browser("operations").prefix
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, prefix)
		p := pTrade
		if strings.HasPrefix(path, "/verification/") || strings.HasPrefix(path, "/approvals/reconciliation/") {
			p = pVerify
		}
		targetDigest := packageDigest(p.code)
		account := accounts[p.code]
		cfg := obj(account["configuration"])
		want := replacements[p.code]
		var data, body object
		if r.Method == "POST" {
			dec := json.NewDecoder(r.Body)
			dec.UseNumber()
			check(dec.Decode(&body))
			if strings.HasSuffix(path, "/assertions") {
				assertion := obj(body["assertion"])
				if execute == nil || assertion["credential_id"] != obj(records[signatures]["assertion"])["credential_id"] {
					t.Error("unexpected approver", path)
					w.WriteHeader(400)
					return
				}
				if path == pVerify.enables+"/approvals/approval/assertions" && signatures == 1 {
					if retryKey == "" {
						retryKey = r.Header.Get("Idempotency-Key")
						w.Write(encoded(object{"code": 503, "msg": "interrupted before second verification signature"}))
						return
					}
					if retryKey != r.Header.Get("Idempotency-Key") {
						t.Error("changed assertion key after restart")
					}
				}
				signatures++
				proposal["approvals"] = records[:signatures]
				if signatures == 2 {
					obj(proposal["approval_request"])["status"] = "executed"
					execute()
					execute = nil
				}
				w.Write(encoded(object{"code": 200, "data": proposal}))
				return
			}
			writes = append(writes, path)
		}
		version := str(manifests[p.code], "version")
		row := func(id, v string, digest []byte) object {
			return object{"code": p.code, p.versionField: v, p.statusField: "executed", "plugin_version_id": id,
				"package_sha256": b64.EncodeToString(digest), "emergency_disabled": false, "publication_approval_request_id": id, "control_version": 3}
		}
		switch r.Method + " " + path {
		case "GET /auth/csrf":
			data = object{"token": "csrf"}
		case "GET " + p.accountPath + "/" + p.accountID:
			data = account
		case "GET " + p.plugins:
			rows := []object{row("bound-v3", "0.4.0", oldDigest)}
			if published[p.code] {
				rows = append(rows, row("new-v4", version, targetDigest))
			}
			data = object{"items": rows}
		case "GET /approvals/" + p.owner + "/bound-v3":
			data = testPublication(p.code, "bound-v3", "0.4.0", 3, oldDigest)
		case "GET /approvals/" + p.owner + "/new-v4":
			data = object{"canonical_material_json": string(encoded(object{"plugin_version": object{"plugin_version_id": "new-v4", "package_sha256": targetDigest, "manifest_json": encoded(manifests[p.code])}}))}
		case "POST " + p.plugins:
			if published[p.code] || body["manifest_json"] != accountConfigJSON(manifests[p.code]) || body["package_sha256"] != b64.EncodeToString(targetDigest) {
				t.Error("unexpected publication", p.code)
			}
			data = executedPluginApproval(p.owner, "plugin_version", object{"plugin_version_id": "new-v4", "package_sha256": body["package_sha256"], "manifest_json": body["manifest_json"]}, records)
			execute = func() { published[p.code] = true }
		case "POST /verification/accounts/requests":
			change := obj(body["change"])
			replacement := maps.Clone(want)
			replacement["name"], replacement[p.accountField], replacement["channel_account_id"] = cfg["name"], p.accountID, pTrade.accountID
			if num(change, "expected_control_version") != 7 || !reflect.DeepEqual(change["configuration"], replacement) {
				t.Error("incorrect verification account replacement", body)
			}
			execute = func() {
				account["configuration"], account["control_version"], account["enabled"] = replacement, 8, false
				if family == md5Channel {
					delete(account, "plugin_version_id")
				}
			}
			data = executedPluginApproval(p.owner, "verification_account", change, records)
		case "POST " + p.enables + "/requests":
			if !published[p.code] || body["plugin_version_id"] != "new-v4" || body[p.accountField] != p.accountID || num(body, "expected_plugin_control_version") != 3 {
				t.Error("incorrect plugin binding", body)
			}
			if p.owner == "payment" {
				if num(body, "expected_control_version") != 7 || !reflect.DeepEqual(body["configuration"], want) {
					t.Error("incorrect trade replacement", body)
				}
				body["configuration_change"] = object{"previous": object{"config_json": cfg["config_json"], "credentials_ref": cfg["credentials_ref"], "credentials_sha256": cfg["credentials_sha256"]}, "replacement": body["configuration"]}
				delete(body, "configuration")
			} else if len(body) != 4 || num(body, "expected_control_version") != 8 || !matchesProposal(cfg, want) {
				t.Error("verification enable before approved query configuration", body)
			}
			body["package_sha256"], body["publication_approval_request_id"], body["publication_request_digest"] = b64.EncodeToString(targetDigest), "new-v4", b64.EncodeToString(targetDigest)
			data = executedPluginApproval(p.owner, "plugin_enable", body, records)
			execute = func() {
				if p.owner == "payment" {
					maps.Copy(cfg, want)
				}
				account["plugin_version_id"], account["enabled"], account["control_version"] = "new-v4", true, 9
			}
		default:
			t.Errorf("unexpected %s %s", r.Method, path)
		}
		if r.Method == "POST" {
			signatures = 0
			proposal = data
			data["approvals"] = []object{}
			obj(data["approval_request"])["status"] = "pending"
		}
		w.Write(encoded(object{"code": 200, "data": data}))
	}))
	defer srv.Close()
	run := func() {
		// Start a new driver each time to exercise on-disk checkpoints and reports.
		driver := newDriver(root, repo, "setup")
		driver.demoEnvironment = tlsPluginPortal{ledgerOwnerFixture{driver.demoEnvironment, witness.owner}, srv.Client()}
		addr := strings.TrimPrefix(srv.URL, "https://")
		for _, name := range append([]string{"operations"}, approvers...) {
			b := driver.browser(name)
			b.addr = addr
			b.cookies["__Host-kaivo_platform_session"] = "session"
			driver.put("session-until/"+name, time.Now().Add(time.Hour))
		}
		driver.selection = family
		driver.channels()
	}
	if why := failureText(run); !strings.Contains(why, "interrupted before second verification signature") {
		t.Fatalf("expected interruption after query configuration, got %q", why)
	}
	run()
	n := len(writes)
	run()
	expected := []string{pTrade.plugins, pTrade.enables + "/requests"}
	if family == epayChannel {
		expected = append(expected, pVerify.plugins)
	}
	expected = append(expected, "/verification/accounts/requests", pVerify.enables+"/requests")
	if !slices.Equal(witness.mutations, []string{"attestations/register"}) {
		t.Fatal("expected one renewal across channel setup retries", witness.mutations)
	}
	if !slices.Equal(writes, expected) || len(writes) != n {
		t.Fatalf("writes %v, want %v, including zero on final run", writes, expected)
	}
	d = newDriver(root, repo, "setup")
	for _, p := range []channelPlugin{pTrade, pVerify} {
		name := "Switch " + p.code + " ABI v4"
		i := slices.IndexFunc(d.history.Steps, func(r *result) bool { return r.Name == name })
		if i < 0 {
			t.Fatal("missing setup report step", name)
		}
		evidence := d.history.Steps[i].Evidence
		before, after := obj(evidence["before"]), obj(evidence["after"])
		if before["version"] != "0.4.0" || num(before, "abi") != 3 || before["plugin_version_id"] != "bound-v3" || before["package_sha256"] != hex.EncodeToString(oldDigest) ||
			after["version"] != manifests[p.code]["version"] || num(after, "abi") != 4 || after["plugin_version_id"] != "new-v4" || after["package_sha256"] != hex.EncodeToString(packageDigest(p.code)) {
			t.Fatal("incorrect report", evidence)
		}
	}
}
