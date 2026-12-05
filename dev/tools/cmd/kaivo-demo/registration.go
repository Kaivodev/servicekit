package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

// Keep the original setup checkpoint. Native reruns inspect the live owner rows.
func (d *driver) registrationStep(name string, run func()) {
	if d.native() && d.data["step/"+d.scope+"/"+name] != nil {
		d.liveStep(name, run)
	} else {
		d.step(name, run)
	}
}

func renewalMargin(validity time.Duration) time.Duration {
	return min(time.Hour, validity/2)
}

func timestamp(row object, field string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, str(row, field))
	check(err)
	return t
}

func (d *driver) expiring(row object) bool {
	margin := time.Duration(0)
	if d.native() {
		margin = renewalMargin(d.validity)
	}
	return !timestamp(row, "valid_until").After(time.Now().Add(margin))
}

func (d *driver) approverDue(row object) bool {
	return timestamp(row, "valid_from").After(time.Now()) || d.expiring(row)
}

func registrationStart() string {
	return time.Now().Add(-time.Minute).UTC().Truncate(time.Second).Format(time.RFC3339)
}

func (d *driver) renewalStarts(owner, person string) []string {
	var starts []string
	d.read("renewals/"+owner+"/"+person, &starts)
	return starts
}

// Each generation has its own software authenticator and monotonic counter.
// Keep earlier generations to identify votes accepted before renewal.
func (d *driver) approvalSigners(owner, person string) []string {
	names := []string{person}
	for i := range d.renewalStarts(owner, person) {
		names = append(names, fmt.Sprintf("%s/%s/%d", person, owner, i+1))
	}
	return names
}

func (d *driver) approvalSigner(owner, person string) string {
	names := d.approvalSigners(owner, person)
	return names[len(names)-1]
}

func (d *driver) approvalCredentialIDs(owner, person string) []string {
	var ids []string
	for _, signer := range d.approvalSigners(owner, person) {
		ids = append(ids, b64.EncodeToString(d.credential(signer).ID))
	}
	return ids
}

func (d *driver) renewApprover(owner, person string) {
	require(d.native(), owner+" approver registration expired")
	starts := d.renewalStarts(owner, person)
	d.put("renewals/"+owner+"/"+person, append(starts, registrationStart()))
}

func spkiFingerprint(k *ecdsa.PublicKey) string {
	b, e := x509.MarshalPKIXPublicKey(k)
	check(e)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func (d *driver) reconciliationKey(n, signer, kid, from, until string) object {
	key := d.credential(signer)
	return object{"id": kid, "person_id": d.key("person/" + n), "iam_user_id": d.required("user/" + n),
		"credential_id": key.ID, "public_key": key.cose(), "rp_id": d.origins.rpID(), "valid_from": from,
		"valid_until": until, "initial_sign_count": key.Count, "ceremony": "demo-" + n}
}

func matchingApprover(out []byte, decl object, fingerprint string) object {
	var rows []object
	decode(out, &rows)
	for _, row := range rows {
		if row["spki_sha256"] == fingerprint {
			require(row["approver_id"] == decl["approver_id"] && row["iam_user_id"] == decl["iam_user_id"] && row["rp_id"] == decl["rp_id"], "approver binding mismatch")
			return row
		}
	}
	return nil
}

func (d *driver) registerApprovalKey(owner, n string) object {
	from := d.value("registry-start", registrationStart)
	starts := d.renewalStarts(owner, n)
	if len(starts) > 0 {
		from = starts[len(starts)-1]
	}
	start, err := time.Parse(time.RFC3339, from)
	check(err)
	until := start.Add(d.validity).Format(time.RFC3339)
	signer := d.approvalSigner(owner, n)
	var row, decl object
	var register func() object
	if owner == "reconciliation" {
		decl = d.reconciliationKey(n, signer, d.key(signer+"/reconciliation"), from, until)
		row = d.registryRow("approvers", decl)
		register = func() object { return d.registryRegister("approvers", decl) }
	} else {
		key := d.credential(signer)
		priv, err := x509.ParseECPrivateKey(key.Key)
		check(err)
		fingerprint := spkiFingerprint(&priv.PublicKey)
		decl = object{"approver_id": d.key("person/" + n), "iam_user_id": d.required("user/" + n), "credential_id": key.ID,
			"rp_id": d.origins.rpID(), "public_key_cose": key.cose(), "valid_from": from, "valid_until": until}
		dbvar := "AIPAY_" + strings.ToUpper(owner) + "_APPROVERS_DATABASE_URL"
		row = matchingApprover(d.owner(owner, dbvar, "approvers", "list"), decl, fingerprint)
		register = func() object {
			p := d.declaration(owner+"-"+n, decl)
			r := matchingApprover(d.owner(owner, dbvar, "approvers", "register", p), decl, fingerprint)
			require(r != nil, owner+" registrar fingerprint mismatch")
			return r
		}
	}

	window := decl
	if row != nil {
		require(row["revoked_at"] == nil, owner+" approver registration revoked")
		window = row
	}
	if owner == "backend" && !d.native() {
		require(sameInstant(window["valid_from"], from) && sameInstant(window["valid_until"], until), "backend registrar declaration mismatch")
	}
	if d.approverDue(window) {
		if owner == "payment" && row != nil {
			old := d.reconciliationKey(n, signer, str(row, "key_id"), str(row, "valid_from"), str(row, "valid_until"))
			dispute := d.registryRow("dispute-approvers", old)
			require(dispute["revoked_at"] == nil, "dispute approver registration revoked")
		}
		d.renewApprover(owner, n)
		return d.registerApprovalKey(owner, n)
	}
	if row == nil {
		row = register()
		require(row["revoked_at"] == nil && sameInstant(row["valid_from"], from) && sameInstant(row["valid_until"], until), owner+" registrar validity mismatch")
	}
	return row
}

func (d *driver) registerDisputeKey(n string, payment object) {
	kid := str(payment, "key_id")
	decl := d.reconciliationKey(n, d.approvalSigner("payment", n), kid, str(payment, "valid_from"), str(payment, "valid_until"))
	row := d.registryRow("dispute-approvers", decl)
	if row == nil {
		row = d.registryRegister("dispute-approvers", decl)
	}
	require(row["revoked_at"] == nil, "dispute approver registration revoked")
	if d.approverDue(row) {
		// Dispute verification uses the payment key ID as its immutable locator.
		d.renewApprover("payment", n)
		d.registerDisputeKey(n, d.registerApprovalKey("payment", n))
		return
	}
	d.evidence("payment_key_id", kid)
}

func (d *driver) registryCommand(kind, action, label string, decl object) []object {
	path := d.declaration(label, decl)
	var rows []object
	decode(d.owner("reconciliation", "AIPAY_RECONCILIATION_REGISTRY_DATABASE_URL", "registry", kind, action, "--file", path), &rows)
	return rows
}

func (d *driver) registryRow(kind string, decl object) object {
	kid := str(decl, "id")
	rows := d.registryCommand(kind, "list", "lookup-"+kid, object{"id": kid})
	if len(rows) == 0 {
		return nil
	}
	return checkRegistryRow(kind, decl, rows)
}

func (d *driver) registryRegister(kind string, decl object) object {
	row := checkRegistryRow(kind, decl, d.registryCommand(kind, "register", kind+"-"+str(decl, "id"), decl))
	require(row["revoked_at"] == nil && sameInstant(row["valid_until"], decl["valid_until"]), "registry validity mismatch")
	if kind != "attestations" {
		require(sameInstant(row["valid_from"], decl["valid_from"]), "registry validity mismatch")
	}
	return row
}

func checkRegistryRow(kind string, decl object, rows []object) object {
	require(len(rows) == 1 && rows[0]["id"] == decl["id"], "registry record ID mismatch")
	row := rows[0]
	if kind == "attestations" {
		for _, k := range []string{"credentials_sha256", "channel_id", "channel_code", "source", "witness"} {
			require(row[k] == decl[k], "credential attestation mismatch")
		}
	} else {
		for _, k := range []string{"person_id", "iam_user_id", "rp_id"} {
			require(row[k] == decl[k], "approver identity mismatch")
		}
		for k, field := range map[string]string{"credential_id": "credential_id_sha256", "public_key": "public_key_sha256"} {
			require(row[field] == fmt.Sprintf("%x", sha256.Sum256(decl[k].([]byte))), "authenticator fingerprint mismatch")
		}
	}
	return row
}

// Pin the successor before revoking an overlapping attestation. A retry can
// distinguish our interrupted ceremony from an independently revoked record.
func (d *driver) attestCredentials(decl object) {
	const kind = "attestations"
	base := str(decl, "id")
	state := "attestation-renewal/" + base
	var plan struct {
		ID, Previous string
		Start        time.Time
	}
	if d.read(state, &plan) {
		decl["id"] = plan.ID
	}
	row := d.registryRow(kind, decl)
	if row != nil {
		require(row["revoked_at"] == nil, "credential attestation revoked")
		if !d.expiring(row) {
			return
		}
		require(d.native(), "registry record expired")
		plan.ID, plan.Previous, plan.Start = id(), str(row, "id"), time.Now().UTC().Truncate(time.Second)
		d.put(state, plan)
	} else if plan.ID != "" {
		// Recover after either the plan or the revocation committed.
		decl["id"] = plan.Previous
		row = d.registryRow(kind, decl)
		require(row != nil, "previous credential attestation missing")
	}
	if plan.ID != "" {
		if row["revoked_at"] == nil && timestamp(row, "valid_until").After(time.Now()) {
			rows := d.registryCommand(kind, "revoke", "revoke-"+plan.Previous, object{"id": plan.Previous, "ceremony": "demo-attestation-renewal"})
			require(checkRegistryRow(kind, decl, rows)["revoked_at"] != nil, "credential attestation revocation failed")
		}
		if !plan.Start.Add(d.validity).After(time.Now().Add(renewalMargin(d.validity))) {
			plan.Start = time.Now().UTC().Truncate(time.Second)
			d.put(state, plan)
		}
		decl["id"], decl["valid_until"] = plan.ID, plan.Start.Add(d.validity).Format(time.RFC3339)
	}
	d.registryRegister(kind, decl)
}
