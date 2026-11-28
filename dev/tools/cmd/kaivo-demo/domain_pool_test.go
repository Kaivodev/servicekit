package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDomainPoolActivation(t *testing.T) {
	d := newDriver(t.TempDir(), "", domainPoolScenario)
	expectFailure(t, func() { d.run(domainPoolScenario) })
	if scenarios[domainPoolScenario] == nil {
		t.Fatal("missing scenario")
	}
	const aid = "019abcde-0000-7000-8000-000000000001"
	const actor = "019abcde-0000-7000-8000-000000000002"
	// Independent network-order vector. An absent channel and an explicit
	// false exclusive flag each have their own presence encoding.
	const canonical = "AAAAGGFpcGF5LmJhY2tlbmQuaW5ncmVzcy52MQAAACQwMTlhYmNkZS0wMDAwLTcwMDAtODAwMC0wMDAwMDAwMDAwMDEAAAAFbG9jYWwAAAAkMDE5YWJjZGUtMDAwMC03MDAwLTgwMDAtMDAwMDAwMDAwMDAyAAAAADuaygAAAE6UzOnKAAAAAA9hcGkyLmFpcGF5LnRlc3QAAAADYXBpAAAAAAAAAAEAAAAAAAAAAAEAAAAGYWN0aXZlAQAAAAAAC2VuYWJsZS1hcGky"
	const digest = "loZFAkTXdryrsTyaFi14hcAh_Z8URlX2_r5e6l_hSWA"
	token := b64.EncodeToString(random(32))
	people := map[string]string{}
	users := map[string]string{}
	creds := map[string]credential{}
	for _, name := range []string{"operations", "approver1", "approver2"} {
		users[name] = id()
		if name == "operations" {
			users[name] = actor
		}
		d.put("user/"+name, users[name])
		d.browser(name).cookies["__Host-kaivo_platform_session"] = name
		d.put("session-until/"+name, time.Now().Add(time.Hour))
		people[name] = d.key("person/" + name)
		creds[name] = d.credential(name)
	}
	d.put("pid/v1", "1001")
	const merchantKey = "fixture-merchant-key"
	check(atomic(filepath.Join(d.dir, "merchant-key.json"), encoded(object{"Key": merchantKey})))
	body := normalized(object{"host": poolAPI2, "kind": "api", "pool_serial": 1, "expected_control_version": 0, "reason": "enable-api2", "new_state": "active", "new_exclusive": false})
	material := normalized(body)
	for k, v := range (object{"approval_request_id": aid, "environment": "local", "requested_by": actor, "requested_at": "1970-01-01T00:00:01Z", "expires_at": "1970-01-02T00:00:01Z"}) {
		material[k] = v
	}
	proposal := object{"approval_request_id": aid, "kind": "ingress_domain", "requested_by": actor, "requested_at": material["requested_at"], "expires_at": material["expires_at"], "material": material, "status": "pending", "request_bytes": canonical, "request_digest": digest}
	events := []string{}
	votes := []object{}
	keys := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := func(data any) { w.Write(encoded(object{"code": 200, "data": data})) }
		if r.URL.Path == "/submit.php" {
			if r.Host != poolAPI2 || r.URL.Query().Get("out_trade_no") != "one-order" || v1Sign(r.URL.Query(), merchantKey) != r.URL.Query().Get("sign") {
				t.Error("incorrect public Host, order or merchant signature")
			}
			events = append(events, "create")
			if len(votes) < 2 {
				w.WriteHeader(421)
			} else {
				http.Redirect(w, r, "https://"+poolPay+"/c#"+token, 303)
			}
			return
		}
		cookie, err := r.Cookie("__Host-kaivo_platform_session")
		if err != nil || r.Host != "admin.aipay.test" {
			t.Error("wrong portal host or missing session")
			w.WriteHeader(400)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/platform")
		if path == "/auth/csrf" {
			ok(object{"token": "csrf"})
			return
		}
		var sent object
		if r.Method == "POST" {
			key := r.Header.Get("Idempotency-Key")
			if key == "" || keys[key] || r.Header.Get("Origin") != d.origins.platform || r.Header.Get("X-CSRF-Token") != "csrf" {
				t.Error("invalid write headers")
			}
			keys[key] = true
			data, err := io.ReadAll(r.Body)
			check(err)
			decode(data, &sent)
		}
		switch path {
		case domainsPath + "/" + poolAPI2:
			events = append(events, "domain")
			ok(object{"kind": "api", "control_version": 0, "pool_serial": 1})
		case domainsPath + "/requests":
			events = append(events, "submit")
			if cookie.Value != "operations" || !reflect.DeepEqual(sent, body) {
				t.Error("submitted command mismatch")
			}
			ok(proposal)
		case backendInbox + "/" + aid:
			events = append(events, "detail")
			ok(object{"owner_service": "backend", "request": object{"id": aid, "status": "pending", "request_digest": digest}, "material": material})
		case backendInbox:
			events = append(events, "inbox")
			if r.URL.Query().Get("kind") != "ingress_domain" {
				t.Error("wrong inbox filter")
			}
			ok(object{"items": []object{proposal}})
		case domainsPath + "/approvals/" + aid + "/assertions":
			person := cookie.Value
			events = append(events, person)
			key := creds[person]
			a := obj(sent["assertion"])
			client := raw(str(a, "client_data_json"))
			var cd object
			decode(client, &cd)
			auth := raw(str(a, "authenticator_data"))
			rp := sha256.Sum256([]byte("admin.aipay.test"))
			hash := sha256.Sum256(client)
			signed := sha256.Sum256(append(slices.Clone(auth), hash[:]...))
			private, err := x509.ParseECPrivateKey(key.Key)
			check(err)
			if cd["challenge"] != digest || cd["origin"] != d.origins.platform || cd["type"] != "webauthn.get" ||
				!bytes.Equal(raw(str(a, "credential_id")), key.ID) || len(auth) != 37 || !bytes.Equal(auth[:32], rp[:]) ||
				auth[32] != 5 || binary.BigEndian.Uint32(auth[33:]) != 1 || !ecdsa.VerifyASN1(&private.PublicKey, signed[:], raw(str(a, "signature"))) {
				t.Error("invalid backend WebAuthn vote")
			}
			votes = append(votes, object{"approver_id": people[person], "iam_user_id": users[person]})
			proposal["approvals"] = votes
			if len(votes) == 2 {
				proposal["status"] = "executed"
				proposal["finished_at"] = time.Now().UTC()
			}
			ok(proposal)
		default:
			t.Error("unexpected path", path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	addr := d.addresses()
	addr.admin = strings.TrimPrefix(srv.URL, "http://")
	addr.public = addr.admin
	d.poolPublicAddr = addr.public
	d.demoEnvironment = cashierTestEnvironment{d.demoEnvironment, addr}
	for _, name := range []string{"operations", "approver1", "approver2"} {
		d.browser(name).addr = addr.admin
	}
	r := d.domainChange("enable-api2", poolAPI2, object{"new_state": "active", "new_exclusive": false}, func() { d.poolOrder(t.Context(), poolAPI2, "v1", "one-order", 421, "") })
	finished, err := time.Parse(time.RFC3339Nano, str(r, "finished_at"))
	check(err)
	link := d.awaitAPI2("one-order", finished)
	if d.cashierPage(link).token != token || !slices.Equal(events, []string{"domain", "submit", "detail", "inbox", "approver1", "create", "approver2", "create"}) {
		t.Fatal("unexpected activation sequence", events)
	}
	expectFailure(t, func() { d.awaitAPI2("one-order", time.Now().Add(-6*time.Second)) })
	for _, field := range []string{"request_bytes", "request_digest", "requested_by"} {
		corrupt := normalized(r)
		corrupt[field] = "broken"
		expectFailure(t, func() { ingressDigest(corrupt, body, actor, "ingress_domain") })
	}
	corrupt := normalized(r)
	obj(corrupt["material"])["new_exclusive"] = true
	expectFailure(t, func() { ingressDigest(corrupt, body, actor, "ingress_domain") })
}

func TestPoolAssignmentCanonical(t *testing.T) {
	cmd := normalized(object{"target_type": "account", "target_id": "acct", "expected_control_version": 2, "api_entries": []object{{"host": "a.example", "pool_serial": 3, "weight": 45}}, "reason": "轮换"})
	const golden = "000000076163636f756e7400000004616363740000000000000002010000000100000009612e6578616d706c6500000000000000030000002d0000000006e8bdaee68da2"
	if hex.EncodeToString(ingressFields(cmd)) != golden {
		t.Fatal("assignment differs from backend golden vector")
	}
	absent := ingressFields(cmd)
	cmd["cashier_entries"] = []any{}
	if bytes.Equal(absent, ingressFields(cmd)) {
		t.Fatal("omitted and empty list must be distinct")
	}
}

func TestPoolCashierAndErrors(t *testing.T) {
	token := b64.EncodeToString(random(32))
	named := lastActive
	d := cashierDriver(t, func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/platform")
		switch path {
		case "/auth/csrf":
			fmt.Fprint(w, `{"code":200,"data":{"token":"csrf"}}`)
		case domainsPath + "/" + poolPay2:
			fmt.Fprint(w, `{"code":200,"data":{"control_version":11}}`)
		case domainsPath + "/" + poolPay2 + "/emergency":
			var body object
			data, _ := io.ReadAll(r.Body)
			decode(data, &body)
			if body["action"] != "disable" || num(body, "expected_control_version") != 11 || r.Header.Get("X-CSRF-Token") != "csrf" {
				t.Error("incorrect emergency command")
			}
			w.WriteHeader(409)
			w.Write(encoded(object{"code": named}))
		case cashierPath + "/go", cashierPath + "/return":
			if !cashierFormMatches(r, token) || r.Header.Get("Origin") != "https://"+r.Host || r.Host != poolPay2 {
				t.Error("action did not follow the issued link")
			}
			http.Redirect(w, r, "/target", 303)
		case cashierPath:
			if r.Host == poolAPI {
				w.WriteHeader(404)
				return
			}
			if r.Host != poolPay || r.Header.Get("Authorization") != "Bearer "+token {
				t.Error("wrong old cashier host")
			}
			fmt.Fprint(w, `{"code":410,"msg":"Gone"}`)
		default:
			t.Error(path)
			http.NotFound(w, r)
		}
	})
	d.poolPublicAddr = d.addresses().public
	d.origins = readPortalOrigins(nil)
	b := d.browser("operations")
	b.addr = d.addresses().public
	b.cookies["__Host-kaivo_platform_session"] = "operations"
	d.put("session-until/operations", time.Now().Add(time.Hour))
	d.emergency("last", poolPay2, "disable", lastActive)
	named = "INGRESS_DOMAIN_VERSION_CONFLICT"
	expectFailure(t, func() { d.emergency("last", poolPay2, "disable", lastActive) })
	page := d.cashierPage("https://" + poolPay2 + "/c#" + token)
	for _, op := range []string{"go", "return"} {
		if d.cashierAction(t.Context(), cashierPath+"/"+op, page, "") != "/target" {
			t.Fatal("missing redirect")
		}
	}
	page = d.cashierPage("https://" + poolPay + "/c#" + token)
	d.cashierGet(t.Context(), cashierPath, page, 410)
	page.origin = "https://" + poolAPI
	res := d.cashierRequest(t.Context(), http.MethodGet, cashierPath, page, "")
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatal("expected wrong-kind HTTP 404")
	}
	expectFailure(t, func() { d.cashierPage("https://unknown.aipay.test/c#" + token) })
}

func TestPoolProbeGateAndEffectiveRouting(t *testing.T) {
	d := newDriver(t.TempDir(), "", domainPoolScenario)
	d.put("merchant-account", "account")
	app := "app-1"
	polls, previews := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "admin.aipay.test" {
			t.Error("admin Host")
		}
		switch strings.TrimPrefix(r.URL.Path, "/api/v1/platform") {
		case domainsPath:
			polls++
			rows := []object{}
			for _, host := range []string{poolAPI, poolAPI2, poolPay, poolPay2} {
				kind := "api"
				names := []string{"dns", "tls", "https"}
				if host == poolPay || host == poolPay2 {
					kind = "cashier"
					names = append(names, "spa")
				}
				probes := []object{}
				for _, name := range names {
					when := time.Now().UTC()
					if polls == 1 && name == "dns" {
						when = when.Add(-11 * time.Minute)
					}
					if polls == 2 && name == "spa" {
						continue
					}
					probes = append(probes, object{"check": name, "checked_at": when, "ok": name != "spa",
						"test_only": name == "tls" || name == "dns" || polls == 3 && name == "https"})
				}
				rows = append(rows, object{"host": host, "kind": kind, "edge": "main", "in_pool": true, "probes": probes})
			}
			w.Write(encoded(object{"code": 200, "data": rows}))
		case "/ingress-effective":
			if r.URL.Query().Get("application_id") != app || r.URL.Query().Get("account_id") != "account" {
				t.Error("wrong effective target")
			}
			previews++
			host, source, layer := poolAPI2, "application", "application"
			if previews >= 3 {
				host, source, layer = poolAPI, "fallback", "default"
			}
			w.Write(encoded(object{"code": 200, "data": object{"application_id": app, "api": object{
				"host": host, "source": source, "layer": layer, "origin": "https://" + host}}}))
		case assignmentsPath:
			cursor := r.URL.Query().Get("cursor")
			var page object
			if cursor == "" {
				page = object{"items": []object{{"target_id": "other"}}, "next_cursor": "1"}
			} else if cursor == "1" {
				page = object{"items": []object{{"target_id": app}}}
			} else {
				t.Error("wrong cursor")
			}
			w.Write(encoded(object{"code": 200, "data": page}))
		case assignmentsPath + "/application/" + app:
			w.Write(encoded(object{"code": 200, "data": object{"control_version": 4}}))
		default:
			t.Error("unexpected path", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	addr := d.addresses()
	addr.admin = strings.TrimPrefix(srv.URL, "http://")
	d.demoEnvironment = cashierTestEnvironment{d.demoEnvironment, addr}
	d.poolProbes()
	d.effective(app, "api", "application", "application", poolAPI2)
	d.effective(app, "api", "fallback", "default", poolAPI)
	if num(d.appAssignment(app), "control_version") != 4 || polls != 4 || previews != 3 {
		t.Fatal("wrong probe, fallback or version handling")
	}
}
