package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	pay "github.com/Kaivodev/protobuf/gen/go/aipay/payment/v1"
	rec "github.com/Kaivodev/protobuf/gen/go/aipay/reconciliation/v1"
	"github.com/Kaivodev/servicekit/approval"
)

type tlsPluginPortal struct {
	demoEnvironment
	client *http.Client
}

// The isolated listener terminates TLS where the local gateway normally would.
func (e tlsPluginPortal) doHTTP(_ *http.Client, req *http.Request) (*http.Response, error) {
	req.URL.Scheme = "https"
	return e.client.Do(req)
}

func setPublicationReviewer(d *driver, addr string) {
	name := approvers[0]
	d.put("session-until/"+name, time.Now().Add(time.Hour))
	b := d.browser(name)
	b.cookies["__Host-kaivo_platform_session"] = "reviewer"
	b.addr = addr
}

// Return an already executed two-person approval, as on an idempotent retry.
func executedPluginApproval(owner, kind string, operation object, records []object) object {
	const id = "approval"
	m := normalized(object{"approval_request_id": id, "requested_by": "operator", "kind": kind,
		"requested_at": "2026-12-01T00:00:00Z", "expires_at": "2026-12-02T00:00:00Z", kind: operation})
	desc := (&pay.PaymentApprovalMaterial{}).ProtoReflect().Descriptor()
	if owner == "reconciliation" {
		desc = (&rec.ReconciliationApprovalMaterial{}).ProtoReflect().Descriptor()
	}
	b := materialBytes(appendField(nil, "aipay."+owner+".admin.v1"), desc, m)
	digest := approval.Digest(b)
	return object{"material": m, "approval_request": object{"id": id, "requested_by": "operator", "kind": kind, "required_approvals": 2, "status": "executed", "requested_at": m["requested_at"], "expires_at": m["expires_at"], "request_bytes": b64.EncodeToString(b), "request_digest": b64.EncodeToString(digest[:])}, "approvals": records}
}

func TestA144V4EnableRequests(t *testing.T) {
	for _, tc := range []struct {
		role              string
		alreadyConfigured bool
	}{
		{"payment", false}, {"reconciliation", false}, {"reconciliation", true},
	} {
		t.Run(fmt.Sprint(tc.role, "/", tc.alreadyConfigured), func(t *testing.T) {
			d := newDriver(t.TempDir(), "", a145StaleBinding)
			d.put("uuid/channel/epay_v1", "channel")
			d.put("uuid/verify-account/epay_v1", "verify")
			d.put("unpaid-timeout/epay_v1", "4200")
			d.put("user/operations", "operator")
			d.put("session-until/operations", time.Now().Add(time.Hour))
			op := d.browser("operations")
			op.cookies["__Host-kaivo_platform_session"] = "session"
			var records []object
			for _, person := range approvers {
				records = append(records, object{"request_id": "approval", "approver_id": d.key("person/" + person), "assertion": object{"credential_id": b64.EncodeToString(d.credential(person).ID)}})
			}
			accounts := d.a144PluginAccounts()
			p, side := accounts[0], "trade"
			if tc.role == "reconciliation" {
				p, side = accounts[1], "query"
			}
			sum := sha256.Sum256(credentialBytes(map[string]string{"merchant_key": "registered " + side}))
			d.put(side+"-ref/epay_v1", side+"/ref")
			d.put(side+"-digest/epay_v1", b64.EncodeToString(sum[:]))
			spec := channelSetup(epayChannel, d.addresses().gateway, "3600")
			values := spec.tradeConfig
			if side == "query" {
				values = spec.queryConfig
			}
			wantCfg := object{"config_json": accountConfigJSON(values), "credentials_ref": side + "/ref", "credentials_sha256": b64.EncodeToString(sum[:])}
			targetHash := bytes.Repeat([]byte{0xaf}, 32)
			row := object{"code": p.code, p.versionField: "0.1.0", p.statusField: "executed", "emergency_disabled": false, "plugin_version_id": "new", "package_sha256": b64.EncodeToString(targetHash), "publication_approval_request_id": "published", "control_version": 4}
			before := object{"pid": "1001", "gateway": d.addresses().gateway, unpaidTimeoutField: "4200"}
			c := object{p.accountField: p.accountID, "channel_account_id": "channel", "name": "Existing name", "config_json": accountConfigJSON(before), "credentials_ref": side + "/ref", "credentials_sha256": b64.EncodeToString(sum[:])}
			if side == "trade" {
				c["enabled"] = true
				c["channel_code"] = epayChannel
			}
			if tc.alreadyConfigured {
				c["config_json"] = wantCfg["config_json"]
			}
			account := object{"configuration": c, "control_version": 17, "plugin_version_id": "old", "enabled": true}
			var posts []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := strings.TrimPrefix(r.URL.Path, op.prefix)
				var data, body object
				if r.Method == "POST" {
					posts = append(posts, path)
					dec := json.NewDecoder(r.Body)
					dec.UseNumber()
					check(dec.Decode(&body))
				}
				switch path {
				case p.accountPath + "/" + p.accountID:
					data = account
				case p.plugins:
					data = object{"items": []object{row}}
				case "/approvals/" + p.owner + "/published":
					data = testPublication(p.code, "new", "0.1.0", 4, targetHash)
				case "/auth/csrf":
					data = object{"token": "test"}
				case "/verification/accounts/requests":
					change := obj(body["change"])
					next := obj(change["configuration"])
					if !matchesProposal(next, wantCfg) || next["name"] != "Existing name" || next["verification_account_id"] != "verify" || next["channel_account_id"] != "channel" || num(change, "expected_control_version") != 17 {
						t.Errorf("wrong query account replacement: %v", body)
					}
					account["configuration"], account["control_version"], account["enabled"], account["plugin_version_id"] = next, 18, false, ""
					data = executedPluginApproval(p.owner, "verification_account", change, records)
				case p.enables + "/requests":
					if num(body, "expected_control_version") != int64(account["control_version"].(int)) || body[p.accountField] != p.accountID || body["plugin_version_id"] != "new" || num(body, "expected_plugin_control_version") != 4 {
						t.Error("wrong enable fences", body)
					}
					if side == "trade" {
						if !reflect.DeepEqual(body["configuration"], wantCfg) {
							t.Errorf("incorrect trade config: %v", body)
						}
						body["configuration_change"] = object{"previous": object{"credentials_ref": c["credentials_ref"], "credentials_sha256": c["credentials_sha256"], "config_json": c["config_json"]}, "replacement": body["configuration"]}
						delete(body, "configuration")
						c["config_json"] = wantCfg["config_json"]
					} else if len(body) != 4 || !matchesProposal(obj(account["configuration"]), wantCfg) {
						t.Error("verification enable preceded configuration or used unknown fields", body)
					}
					body["package_sha256"], body["publication_approval_request_id"], body["publication_request_digest"] = row["package_sha256"], "published", row["package_sha256"]
					data = executedPluginApproval(p.owner, "plugin_enable", body, records)
					account["plugin_version_id"], account["enabled"] = "new", true
				default:
					t.Errorf("unexpected %s %s", r.Method, path)
				}
				w.Write(encoded(object{"code": 200, "data": data}))
			}))
			defer srv.Close()
			op.addr = strings.TrimPrefix(srv.URL, "https://")
			setPublicationReviewer(d, op.addr)
			d.demoEnvironment = tlsPluginPortal{d.demoEnvironment, srv.Client()}
			p.enable(d, "new", hex.EncodeToString(targetHash))
			p.enable(d, "new", hex.EncodeToString(targetHash))
			wantPosts := []string{p.enables + "/requests"}
			if side == "query" && !tc.alreadyConfigured {
				wantPosts = append([]string{"/verification/accounts/requests"}, wantPosts...)
			}
			if !reflect.DeepEqual(posts, wantPosts) {
				t.Fatalf("POSTs = %v, want %v", posts, wantPosts)
			}
		})
	}
}

func TestPaymentEnableApprovalBytes(t *testing.T) {
	desc := (&pay.PluginEnableChange{}).ProtoReflect().Descriptor()
	m := normalized(object{"channel_account_id": "account", "expected_control_version": 3, "plugin_version_id": "v4", "expected_plugin_control_version": 1})
	legacy := materialBytes(nil, desc, m)
	old := object{"credentials_ref": "old", "credentials_sha256": "", "config_json": b64.EncodeToString([]byte("{}"))}
	digest := bytes.Repeat([]byte{0xab}, 32)
	config := []byte(`{"unpaid_timeout_seconds":"3600"}`)
	next := object{"credentials_ref": "new", "credentials_sha256": b64.EncodeToString(digest), "config_json": b64.EncodeToString(config)}
	m["configuration_change"] = object{"previous": old, "replacement": next}
	want := append(legacy, 1)
	for _, s := range []string{"old", "", "{}", "new", string(digest), string(config)} {
		want = appendField(want, s)
	}
	if !bytes.Equal(materialBytes(nil, desc, m), want) {
		t.Fatal("configuration change must append previous then replacement to historical bytes")
	}
}
