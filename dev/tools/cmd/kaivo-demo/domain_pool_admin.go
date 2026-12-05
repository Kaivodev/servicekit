package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/Kaivodev/servicekit/approval"
)

const (
	domainsPath     = "/ingress-domains"
	assignmentsPath = "/ingress-assignments"
	backendInbox    = "/approvals/backend"
	lastActive      = "INGRESS_DOMAIN_LAST_ACTIVE"
)

var namedRegistryCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// The local registry returns a bare array for the domain list and a string
// code on HTTP 409. Share the portal browser's CSRF, cookies and transport.
func (b *browser) registryExchange(method, path, key string, body object, command *portalCommand, wantError string) any {
	label := b.portalLabel(path)
	send := func(grant string) (int, object, string) {
		status, out, headers := b.portalExchange(method, path, label, key, body, grant)
		var env object
		require(decodeJSON(out, &env) == nil, "invalid registry API envelope")
		return status, env, headers.Get("X-Command-SHA256")
	}
	status, env, challenge := send("")
	if command != nil && (status == 200 || status == 428) && env["code"] == json.Number("428") {
		require(bytes.Equal(raw(challenge), command.digest[:]), "registry reauthentication command digest mismatch")
		status, env, _ = send(b.grant(*command))
	}
	if wantError != "" {
		require(status == 409 && env["code"] == wantError, "expected HTTP 409 "+wantError)
		b.d.evidence("rejection", wantError)
		return nil
	}
	if status != 200 || env["code"] != json.Number("200") {
		code := "invalid"
		switch value := env["code"].(type) {
		case json.Number:
			if _, err := value.Int64(); err == nil {
				code = value.String()
			}
		case string:
			if namedRegistryCode.MatchString(value) {
				code = value
			}
		}
		if code == "403" {
			panic(failure{reason: fmt.Sprintf("%s returned HTTP %d, code %s", label, status, code), method: method, path: path, httpStatus: status, businessCode: 403})
		}
		stop("%s returned HTTP %d, code %s", label, status, code)
	}
	return env["data"]
}

func ingressList(v any) []any {
	items, ok := v.([]any)
	require(ok, "missing ingress response list")
	return items
}

func (d *driver) ingressGet(path string) any {
	return d.browser("operations").registryExchange("GET", path, "", nil, nil, "")
}

func ingressFlag(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// Encode the two local commands in backend contract order. Assignment lists
// in this fixture are built in hostname order and submitted in that order.
func ingressFields(body object) []byte {
	var b []byte
	if body["host"] != nil {
		b = appendField(b, str(body, "host"))
		b = appendField(b, str(body, "kind"))
		b = binary.BigEndian.AppendUint64(b, uint64(num(body, "pool_serial")))
		b = binary.BigEndian.AppendUint64(b, uint64(num(body, "expected_control_version")))
		state, ok := body["new_state"].(string)
		b = append(b, ingressFlag(ok))
		if ok {
			b = appendField(b, state)
		}
		exclusive, ok := body["new_exclusive"].(bool)
		b = append(b, ingressFlag(ok))
		if ok {
			b = append(b, ingressFlag(exclusive))
		}
		b = append(b, 0) // no blocked_channel on these transitions
	} else {
		b = appendField(b, str(body, "target_type"))
		b = appendField(b, str(body, "target_id"))
		b = binary.BigEndian.AppendUint64(b, uint64(num(body, "expected_control_version")))
		for _, k := range []string{"api_entries", "cashier_entries"} {
			entries, present := body[k].([]any)
			b = append(b, ingressFlag(present))
			if !present {
				continue
			}
			b = binary.BigEndian.AppendUint32(b, uint32(len(entries)))
			for _, value := range entries {
				e := obj(value)
				b = appendField(b, str(e, "host"))
				b = binary.BigEndian.AppendUint64(b, uint64(num(e, "pool_serial")))
				b = binary.BigEndian.AppendUint32(b, uint32(num(e, "weight")))
			}
		}
	}
	return appendField(b, str(body, "reason"))
}

func ingressCommand(method, path, template, permission, key string, body object, fields []byte) portalCommand {
	prefix := appendField(appendField(nil, "aipay.web.command.v1"), "/kaivo.backend.admin.v1."+method)
	return portalCommand{path, template, "backend.ingress_domain." + permission, key, body, sha256.Sum256(append(prefix, fields...))}
}

func ingressDigest(r, body object, actor, kind string) []byte {
	aid := str(r, "approval_request_id")
	require(canonicalID(aid) && r["kind"] == kind && r["requested_by"] == actor, "unexpected ingress request identity")
	material := obj(r["material"])
	expected := normalized(body)
	for k, v := range (object{"approval_request_id": aid, "environment": "local", "requested_by": actor, "requested_at": r["requested_at"], "expires_at": r["expires_at"]}) {
		expected[k] = v
	}
	require(reflect.DeepEqual(material, expected), "ingress material differs from submitted command")
	b := appendField(nil, "aipay.backend.ingress.v1")
	for _, s := range []string{aid, "local", actor} {
		b = appendField(b, s)
	}
	var requested time.Time
	for _, k := range []string{"requested_at", "expires_at"} {
		at, err := time.Parse(time.RFC3339Nano, str(r, k))
		require(err == nil && at.Nanosecond()%1000 == 0, "invalid ingress approval timestamp")
		if k == "requested_at" {
			requested = at
		} else {
			require(at.Sub(requested) == 24*time.Hour, "invalid ingress approval lifetime")
		}
		b = binary.BigEndian.AppendUint64(b, uint64(at.UnixNano()))
	}
	b = append(b, ingressFields(body)...)
	digest := approval.Digest(b)
	require(bytes.Equal(raw(str(r, "request_bytes")), b) && bytes.Equal(raw(str(r, "request_digest")), digest[:]), "ingress approval bytes or digest mismatch")
	return digest[:]
}

// Freeze the CAS version and assertion bytes before the first network write.
// A resumed step can replay the identical command even after the commit.
func (d *driver) ingressBody(label string, build func() object) object {
	key := "ingress/" + d.scope + "/" + label + "/body"
	var body object
	if !d.read(key, &body) {
		body = normalized(build())
		d.put(key, body)
	}
	return body
}

func (d *driver) ingressApproval(label string, build func() object, afterFirst func()) object {
	d.login("operations")
	body := d.ingressBody(label, build)
	kind, path, method := "ingress_domain", domainsPath+"/requests", "IngressDomains/Submit"
	if body["target_type"] != nil {
		kind, path, method = "ingress_assignment", assignmentsPath+"/requests", "IngressAssignments/Submit"
	}
	key := d.key(d.scope + "/" + label)
	cmd := ingressCommand(method, path, path, "submit", key, body, ingressFields(body))
	r := obj(d.browser("operations").registryExchange("POST", path, key, body, &cmd, ""))
	actor := d.required("user/operations")
	digest := ingressDigest(r, body, actor, kind)
	aid := str(r, "approval_request_id")
	// Read live detail. The submit response is the original idempotent replay.
	detail := obj(d.ingressGet(backendInbox + "/" + aid))
	request := obj(detail["request"])
	require(detail["owner_service"] == "backend" && request["id"] == aid && request["request_digest"] == r["request_digest"] && reflect.DeepEqual(detail["material"], r["material"]), "backend approval detail mismatch")
	if request["status"] == "pending" {
		inbox := obj(d.ingressGet(backendInbox + "?kind=" + kind))
		require(slices.ContainsFunc(ingressList(inbox["items"]), func(v any) bool { return obj(v)["approval_request_id"] == aid }), "submitted request missing from backend inbox")
	}
	for i, person := range approvers {
		d.login(person)
		voteLabel := label + "/" + person
		r = d.browser(person).writeApprovalAssertion("backend", voteLabel, domainsPath+"/approvals/"+aid+"/assertions", digest)
		require(r["approval_request_id"] == aid && bytes.Equal(ingressDigest(r, body, actor, kind), digest), "approval request changed between votes")
		votes := approvalRecords(r)
		require(len(votes) == i+1, "incorrect backend vote count")
		for _, voter := range approvers[:i+1] {
			found := false
			for _, v := range votes {
				vote := obj(v)
				if vote["approver_id"] == d.key("person/"+voter) && vote["iam_user_id"] == d.required("user/"+voter) && vote["iam_user_id"] != actor {
					found = true
				}
			}
			require(found, "unexpected backend approver")
		}
		if i == 0 {
			require(r["status"] == "pending", "backend executed on one vote")
			if afterFirst != nil {
				d.value("ingress/"+d.scope+"/"+label+"/first-vote-check", func() string {
					afterFirst()
					return "checked"
				})
			}
		}
	}
	require(r["status"] == "executed", "backend did not execute two votes")
	d.evidence("approval_id", aid)
	d.evidence("request_digest", str(r, "request_digest"))
	return r
}

func (d *driver) domainChange(label, host string, changes object, afterFirst func()) object {
	return d.ingressApproval(label, func() object {
		domain := obj(d.ingressGet(domainsPath + "/" + host))
		cmd := object{"host": host, "kind": domain["kind"], "pool_serial": domain["pool_serial"], "expected_control_version": domain["control_version"], "reason": label}
		for k, v := range changes {
			cmd[k] = v
		}
		return cmd
	}, afterFirst)
}

func (d *driver) emergency(label, host, action, wantError string) {
	d.login("operations")
	body := d.ingressBody(label, func() object {
		domain := obj(d.ingressGet(domainsPath + "/" + host))
		return object{"action": action, "reason": label, "expected_control_version": domain["control_version"]}
	})
	fields := append(appendField(appendField(nil, host), action), 0)
	fields = binary.BigEndian.AppendUint64(fields, uint64(num(body, "expected_control_version")))
	fields = appendField(fields, label)
	path := domainsPath + "/" + host + "/emergency"
	key := d.key(d.scope + "/" + label)
	cmd := ingressCommand("IngressDomains/Emergency", path, domainsPath+"/:host/emergency", "emergency", key, body, fields)
	reply := d.browser("operations").registryExchange("POST", path, key, body, &cmd, wantError)
	if wantError == "" {
		state := map[string]string{"drain": "draining", "disable": "disabled"}[action]
		require(obj(reply)["state"] == state && obj(reply)["host"] == host, "incorrect emergency transition")
	}
}
