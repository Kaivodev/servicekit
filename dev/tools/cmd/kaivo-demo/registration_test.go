package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Model the owner CLIs' projection, permanent uniqueness and post-commit response.
type registrationFixture struct {
	rows      map[string][]object
	mutations []string
	interrupt string
}

func (f *registrationFixture) owner(service, dbvar string, args ...string) []byte {
	kind, action := service, args[1]
	if service == "reconciliation" {
		kind, action = args[1], args[2]
	}
	rows := f.rows[kind]
	if action == "list" && service != "reconciliation" {
		return encoded(rows)
	}
	var decl object
	decode(file(args[len(args)-1]), &decl)
	if action == "list" {
		for _, row := range rows {
			if row["id"] == decl["id"] {
				return encoded([]object{row})
			}
		}
		return []byte("[]")
	}
	var result object
	if action == "revoke" {
		require(kind == "attestations" && decl["ceremony"] != nil, "unexpected revocation")
		for _, row := range rows {
			if row["id"] == decl["id"] && row["revoked_at"] == nil {
				row["revoked_at"] = time.Now()
				result = row
			}
		}
		require(result != nil, "duplicate revocation")
	} else {
		require(action == "register", "unexpected owner operation")
		result = maps.Clone(decl)
		if service == "payment" || service == "backend" {
			var key map[int]any
			check(cbor.Unmarshal(standard(str(decl, "public_key_cose")), &key))
			public := append([]byte{4}, key[-2].([]byte)...)
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(public, key[-3].([]byte)...))
			check(err)
			result["spki_sha256"] = spkiFingerprint(pub)
			result["key_id"] = id()
		} else if service == "ledger" {
			result["credential_id_sha256"] = fmt.Sprintf("%x", sha256.Sum256(raw(str(decl, "credential_id"))))
			result["public_key_sha256"] = fmt.Sprintf("%x", sha256.Sum256(raw(str(decl, "public_key_cose"))))
		} else if kind != "attestations" {
			result["credential_id_sha256"] = fmt.Sprintf("%x", sha256.Sum256(standard(str(decl, "credential_id"))))
			result["public_key_sha256"] = fmt.Sprintf("%x", sha256.Sum256(standard(str(decl, "public_key"))))
		}
		for _, row := range rows {
			for _, k := range []string{"id", "credential_id", "public_key", "public_key_cose"} {
				require(result[k] == nil || result[k] != row[k], "duplicate "+kind+" "+k)
			}
			if kind == "attestations" && row["credentials_sha256"] == decl["credentials_sha256"] {
				require(row["revoked_at"] != nil || !timestamp(row, "valid_until").After(time.Now()), "digest already active")
			}
		}
		f.rows[kind] = append(rows, result)
	}
	op := kind + "/" + action
	f.mutations = append(f.mutations, op)
	if f.interrupt == op {
		f.interrupt = ""
		stop("lost owner response")
	}
	return encoded([]object{result})
}

func TestNativeApproverRenewal(t *testing.T) {
	root := t.TempDir()
	fixture := &registrationFixture{rows: map[string][]object{}}
	open := func() *driver {
		d := newDriver(root, "", "setup")
		d.demoEnvironment = ledgerOwnerFixture{d.demoEnvironment, fixture.owner}
		d.managedTelegram = true
		return d
	}
	d := open()
	for _, n := range []string{"approver1", "approver2", "approver3"} {
		d.put("user/"+n, id())
	}
	d.registration()
	firstState := file(filepath.Join(d.dir, "state.json"))
	mutations := len(fixture.mutations)
	open().registration()
	if len(fixture.mutations) != mutations || !bytes.Equal(firstState, file(filepath.Join(d.dir, "state.json"))) {
		t.Fatal("unexpired setup changed")
	}

	// Recreate a completed older stack. The first person's registrations are
	// expired, the second person's owner records are still usable.
	expired := time.Now().Add(-2 * d.validity).UTC().Truncate(time.Second)
	d.put("registry-start", expired.Format(time.RFC3339))
	for _, kind := range []string{"payment", "backend", "approvers", "dispute-approvers"} {
		row := fixture.rows[kind][0]
		row["valid_from"], row["valid_until"] = expired.Format(time.RFC3339), expired.Add(d.validity).Format(time.RFC3339)
	}
	for _, kind := range []string{"payment", "approvers", "dispute-approvers", "backend"} {
		fixture.interrupt = kind + "/register"
		if why := failureText(open().registration); why != "lost owner response" {
			t.Fatalf("%s interruption: %q", kind, why)
		}
	}
	d = open()
	d.registration()
	if len(fixture.mutations) != mutations+4 || len(fixture.rows["ledger"]) != 3 || d.required("registry-start") != expired.Format(time.RFC3339) {
		t.Fatal("unexpected registrations or original window changed")
	}
	for _, kind := range []string{"payment", "backend", "approvers", "dispute-approvers"} {
		rows := fixture.rows[kind]
		if len(rows) != 3 {
			t.Fatalf("%s: got %d rows after renewal", kind, len(rows))
		}
		row := rows[2]
		if row["credential_id"] == rows[0]["credential_id"] ||
			timestamp(row, "valid_from").After(time.Now()) || timestamp(row, "valid_until").Sub(timestamp(row, "valid_from")) != defaultValidity || d.approverDue(row) {
			t.Fatal("invalid renewal:", kind)
		}
		owner := kind
		switch kind {
		case "approvers":
			owner = "reconciliation"
		case "dispute-approvers":
			owner = "payment"
		}
		signer := d.approvalSigner(owner, "approver1")
		counter := d.credential(signer).Count
		vote := d.assert(signer, []byte("challenge"))
		if !bytes.Equal(raw(str(vote, "credential_id")), standard(str(row, "credential_id"))) ||
			binary.BigEndian.Uint32(raw(str(vote, "authenticator_data"))[33:]) != counter+1 {
			t.Fatalf("%s signer or counter mismatch", kind)
		}
	}
	if fixture.rows["payment"][2]["key_id"] != fixture.rows["dispute-approvers"][2]["id"] ||
		!bytes.Equal(d.credential("approver1").ID, raw(str(fixture.rows["ledger"][0], "credential_id"))) {
		t.Fatal("payment/dispute pairing or original IAM/ledger credential changed")
	}
	state := file(filepath.Join(d.dir, "state.json"))
	open().registration()
	if len(fixture.mutations) != mutations+4 || !bytes.Equal(state, file(filepath.Join(d.dir, "state.json"))) {
		t.Fatal("completed renewal was not idempotent")
	}

	// A dispute key alone can exhaust its window. Its replacement needs a
	// corresponding payment key ID; the backend and admin keys remain usable.
	fixture.rows["dispute-approvers"][2]["valid_until"] = time.Now().Add(30 * time.Minute).Format(time.RFC3339)
	d.registration()
	if !slices.Equal(fixture.mutations[mutations+4:], []string{"payment/register", "dispute-approvers/register"}) {
		t.Fatal("unexpected near-expiry mutations", fixture.mutations[mutations+4:])
	}
}

// A completed channel has a witnessed handoff, a sealed digest and an owner row.
func completedChannelWitness(d *driver, family string) (string, *registrationFixture) {
	spec := channelSetup(family, d.addresses().gateway, "4200")
	secret := strings.Repeat("k", 32)
	creds := map[string]string{spec.queryKey: secret}
	check(atomic(filepath.Join(d.root, spec.queryFile), credentialBytes(creds)))
	account := object{"id": simulatorAccount(family), "shared_secret": secret}
	if family == md5Channel {
		account["shared_secret"], account["query_shared_secret"] = "trade", secret
	}
	config := encoded(object{"accounts": []object{account}})
	check(atomic(filepath.Join(d.root, "inputs/upstream-sim/config.json"), config))
	digest := sha256.Sum256(credentialBytes(creds))
	row := object{"id": d.key(channelKey(family, "attestation")), "channel_id": d.key(channelKey(family, "channel")),
		"channel_code": family, "credentials_sha256": fmt.Sprintf("%x", digest), "source": spec.witnessSource(family, creds, config),
		"witness": "demo-verification-witness", "valid_until": time.Now().Add(defaultValidity).UTC().Format(time.RFC3339)}
	sum := b64.EncodeToString(digest[:])
	d.put(channelKey(family, "query-digest"), sum)
	return sum, &registrationFixture{rows: map[string][]object{"attestations": {row}}}
}

func TestNativeAttestationRenewal(t *testing.T) {
	for _, remaining := range []time.Duration{-time.Hour, 30 * time.Minute} {
		t.Run(remaining.String(), func(t *testing.T) {
			root := t.TempDir()
			base, channel := id(), id()
			f := &registrationFixture{rows: map[string][]object{}}
			run := func() {
				d := newDriver(root, "", "setup")
				d.demoEnvironment = ledgerOwnerFixture{d.demoEnvironment, f.owner}
				d.liveStep("attestation", func() {
					d.attestCredentials(object{"id": base, "channel_id": channel, "channel_code": md5Channel, "credentials_sha256": strings.Repeat("ab", 32), "source": "demo-source", "witness": "demo-witness", "valid_until": time.Now().Add(defaultValidity).UTC().Format(time.RFC3339)})
				})
			}
			run()
			rows := f.rows["attestations"]
			rows[0]["valid_until"] = time.Now().Add(remaining).UTC().Format(time.RFC3339)
			if remaining > 0 {
				f.interrupt = "attestations/revoke"
				if why := failureText(run); why != "lost owner response" {
					t.Fatal(why)
				}
			}
			f.interrupt = "attestations/register"
			if why := failureText(run); why != "lost owner response" {
				t.Fatal(why)
			}
			run()
			run()
			rows = f.rows["attestations"]
			if len(rows) != 2 || rows[1]["id"] == base || (rows[0]["revoked_at"] != nil) != (remaining > 0) || timestamp(rows[1], "valid_until").Before(time.Now().Add(defaultValidity-time.Minute)) {
				t.Fatal("incorrect replacement attestation")
			}
		})
	}
}

func TestRenewedApprovalResumesSavedAssertion(t *testing.T) {
	for _, owner := range []string{"payment", "backend"} {
		for _, outcome := range []string{"committed", "denied"} {
			t.Run(owner+"/"+outcome, func(t *testing.T) { testSavedAssertion(t, owner, outcome) })
		}
	}
}

func testSavedAssertion(t *testing.T, owner, outcome string) {
	d := newDriver(t.TempDir(), "", "setup")
	b := d.browser("approver1")
	label, path := "publish/approver1", "/plugins/approvals/request/assertions"
	digest := []byte("approval")
	old := d.assert(b.name, digest)
	prefix, keyPrefix := "write/setup/", "write/setup/"
	if owner == "backend" {
		prefix, keyPrefix = "ingress/setup/", "setup/"
	}
	d.put(prefix+label+"/body", object{"assertion": old})
	oldKey := d.key(keyPrefix + label)
	d.renewApprover(owner, b.name)
	signer := d.approvalSigner(owner, b.name)
	wantID := b64.EncodeToString(d.credential(signer).ID)
	var keys []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fmt.Fprint(w, `{"code":200,"data":{"token":"csrf"}}`)
			return
		}
		var body object
		check(json.NewDecoder(r.Body).Decode(&body))
		key := r.Header.Get("Idempotency-Key")
		keys = append(keys, key)
		vote := obj(body["assertion"])
		if key == oldKey {
			if !bytes.Equal(encoded(vote), encoded(old)) {
				t.Error("original assertion changed")
			}
			if outcome == "denied" {
				fmt.Fprint(w, `{"code":403}`)
				return
			}
		} else if vote["credential_id"] != wantID {
			t.Error("unexpected replacement credential")
		}
		fmt.Fprint(w, `{"code":200,"data":{"approvals":[]}}`)
	}))
	defer server.Close()
	b.addr = strings.TrimPrefix(server.URL, "https://")
	d.demoEnvironment = tlsPluginPortal{d.demoEnvironment, server.Client()}
	b.writeApprovalAssertion(owner, label, path, digest)
	b.writeApprovalAssertion(owner, label, path, digest)
	want := []string{oldKey}
	var count uint32
	if outcome == "denied" {
		next := d.required("uuid/" + keyPrefix + label + "/" + owner + "/1")
		if next == oldKey {
			t.Fatal("replacement reused the denied idempotency key")
		}
		want = append(want, next)
		count = 1
	}
	if owner == "backend" {
		// Backend recovers its receipt from the service on each retry.
		want = append(want, want[len(want)-1])
	}
	if !slices.Equal(keys, want) || d.credential(signer).Count != count {
		t.Fatal("incorrect vote replay", keys)
	}
}
