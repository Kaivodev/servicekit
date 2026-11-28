package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kaivodev/servicekit/approval"
	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	inboxTestSince = "2026-11-26T00:00:00Z"
	inboxTestAt    = "2026-11-27T00:00:00Z"
	inboxTestEnd   = "2026-11-28T00:00:00Z"
)

type inboxFixture struct {
	demoEnvironment
	ledgerControl
	t                    *testing.T
	mode, reason         string
	currentVersion       int
	snapshotVersion      int
	rowsPending          []object
	detail               object
	writes, signers      []string
	rejectSecondApproval bool
}

func newInboxFixture(t *testing.T) *inboxFixture {
	d := newDriver(t.TempDir(), "", ledgerApprovalsInbox)
	f := &inboxFixture{demoEnvironment: d.demoEnvironment, ledgerControl: d.ledgerControl(), t: t, mode: "normal", snapshotVersion: 3}
	f.rows = f.ledgerRows
	d.demoEnvironment = f
	for _, name := range []string{"risk", "finance", "approver1", "approver2"} {
		d.put("cookies/"+name, object{"__Host-kaivo_platform_session": name})
		d.put("session-until/"+name, time.Now().Add(time.Hour))
		d.put("user/"+name, id())
		d.key("person/" + name)
	}
	d.selectInboxRun()
	return f
}

func (f *inboxFixture) ledgerRows(owner, source, query string, args ...any) []object {
	f.t.Helper()
	if owner != "ledger" {
		f.t.Fatal("unexpected database", owner)
	}
	switch source {
	case "ledger_approval_requests":
		return f.rowsPending
	case "ledger_read_only_exit_requests":
		if !slices.Equal(args, []any{ledgerTestID}) {
			f.t.Fatal("unexpected snapshot ID", args)
		}
		return []object{normalized(object{"read_only_version": f.snapshotVersion, "head_seq": 0, "head_hash": strings.Repeat("00", 32), "last_checkpoint_id": 0})}
	default:
		f.t.Fatal("unexpected evidence query", query)
		return nil
	}
}

func (f *inboxFixture) owner(service, dbvar string, args ...string) []byte {
	f.t.Helper()
	if f.mode != "normal" || service != "ledger" || dbvar != "AIPAY_DATABASE_URL" ||
		!slices.Equal(args, []string{"dev", "enter-read-only", "--reason", "inbox"}) {
		f.t.Fatal("unexpected owner command", args, f.mode)
	}
	f.mode, f.reason = "read_only", inboxEpisodeReason
	return encoded(object{"mode": f.mode, "reason": f.reason, "since": inboxTestSince, "version": 3})
}

// Construct the owner's wire bytes independently. Both portal representations
// and the immutable database digest must agree before the driver may sign.
func (f *inboxFixture) pending(kind, requester, reason string) {
	m := normalized(object{"approval_request_id": ledgerTestID, "requested_by": requester, "requested_at": inboxTestAt, "expires_at": inboxTestEnd})
	wire := appendField(nil, "aipay.ledger."+kind+".v1")
	requestID := uuid.MustParse(ledgerTestID)
	wire = append(wire, requestID[:]...)
	wire = appendField(wire, requester)
	wire = binary.BigEndian.AppendUint64(wire, uint64(ledgerTime(m, "requested_at").UnixNano()))
	wire = binary.BigEndian.AppendUint64(wire, uint64(ledgerTime(m, "expires_at").UnixNano()))
	switch kind {
	case "usd_rate_policy":
		maps.Copy(m, normalized(object{"version": 2, "expected_version": 1, "threshold_ppm": 500, "ceiling_ppm": 1000, "reason": reason}))
		wire = binary.BigEndian.AppendUint64(wire, 2)
		wire = binary.BigEndian.AppendUint64(wire, 1)
		wire = binary.BigEndian.AppendUint32(wire, 500)
		wire = binary.BigEndian.AppendUint32(wire, 1000)
		wire = appendField(wire, reason)
	case "read_only_exit":
		maps.Copy(m, normalized(object{"read_only_reason": inboxEpisodeReason, "read_only_since": inboxTestSince,
			"note": reason, "head_seq": 0, "head_hash": strings.Repeat("00", 32), "last_checkpoint_id": 0}))
		wire = appendField(wire, inboxEpisodeReason)
		wire = binary.BigEndian.AppendUint64(wire, uint64(ledgerTime(m, "read_only_since").UnixNano()))
		wire = appendField(wire, reason)
		wire = binary.BigEndian.AppendUint64(wire, 0)
		wire = appendField(wire, string(make([]byte, 32)))
		wire = binary.BigEndian.AppendUint64(wire, 0)
	default:
		f.t.Fatal("unexpected fixture kind", kind)
	}
	digest := approval.Digest(wire)
	f.rowsPending = []object{normalized(object{"id": ledgerTestID, "requested_by": requester, "kind": kind, "reason": reason,
		"digest": hex.EncodeToString(digest[:]), "episode_version": 3, "expires_at": inboxTestEnd})}
	request := object{"id": ledgerTestID, "requested_by": requester, "kind": kind, "status": "pending", "required_approvals": 2,
		"requested_at": inboxTestAt, "expires_at": inboxTestEnd, "request_bytes": b64.EncodeToString(wire), "request_digest": b64.EncodeToString(digest[:])}
	canonical, err := protojson.Marshal(inboxMaterial(kind, m, nil))
	if err != nil {
		f.t.Fatal(err)
	}
	f.detail = object{"owner_service": "ledger", "request": request, "ledger": object{kind: m},
		"canonical_material_json": string(canonical), "approvals": []any{}}
}

func (f *inboxFixture) doHTTP(_ *http.Client, req *http.Request) (*http.Response, error) {
	f.t.Helper()
	path := strings.TrimPrefix(req.URL.Path, "/api/v1/platform")
	cookie, err := req.Cookie("__Host-kaivo_platform_session")
	if err != nil {
		f.t.Fatal(err)
	}
	actor := cookie.Value
	code, msg := 200, ""
	var data object
	if req.Method == "POST" {
		f.writes = append(f.writes, actor+" "+path)
	}
	switch {
	case req.Method == "GET" && path == exitPath:
		data = object{"mode": f.mode, "read_only_reason": f.reason, "state_version": 3, "mode_since": inboxTestSince, "last_exit_request_id": ledgerTestID}
	case req.Method == "GET" && path == ratePolicyPath:
		data = object{"current": object{"version": f.currentVersion}, "ceiling_ppm": 1000}
	case req.Method == "GET" && path == "/approvals/ledger/"+ledgerTestID:
		data = f.detail
	case req.Method == "GET" && path == "/auth/csrf":
		data = object{"token": "csrf"}
	case req.Method == "POST" && path == "/auth/reauth" && actor == "finance":
		code, msg = 503, "injected scenario failure"
	case req.Method == "POST" && path == "/auth/reauth" && actor == "risk":
		data = object{"challenge_id": "test", "challenge_purpose": "reauthentication"}
	case req.Method == "GET" && path == "/auth/challenges/test":
		options := object{"rpId": f.origins.rpID(), "challenge": b64.EncodeToString([]byte("IAM challenge"))}
		data = object{"options_json": b64.EncodeToString(encoded(options))}
	case req.Method == "POST" && path == "/auth/challenges/test/verify":
		data = object{"state": "authenticated", "session": object{"user_id": f.required("user/risk")}, "reauthentication": object{"reauthentication_id": "bound"}}
	case req.Method == "POST" && path == exitPath+"/requests":
		if f.mode != "read_only" || actor != "risk" || req.Header.Get("X-Reauthentication-ID") != "bound" {
			f.t.Fatal("unexpected recovery submit")
		}
		f.pending("read_only_exit", f.required("user/risk"), inboxExitNote)
		request := maps.Clone(obj(f.detail["request"]))
		request["request_digest"] = f.rowsPending[0]["digest"]
		data = object{"approval_request": request, "material": obj(f.detail["ledger"])["read_only_exit"]}
	case req.Method == "POST" && strings.HasSuffix(path, "/assertions"):
		var body object
		payload, err := io.ReadAll(req.Body)
		if err != nil {
			f.t.Fatal(err)
		}
		decode(payload, &body)
		client := options(str(obj(body["assertion"]), "client_data_json"))
		request := maps.Clone(obj(f.detail["request"]))
		base := ratePolicyPath
		if request["kind"] == "read_only_exit" {
			base = exitPath
		}
		if client["challenge"] != request["request_digest"] || path != base+"/approvals/"+ledgerTestID+"/assertions" ||
			(actor != "approver1" && actor != "approver2") || slices.Contains(f.signers, actor) {
			f.t.Fatal("wrong request, duplicate approver or incorrect signed challenge", actor, path)
		}
		if f.rejectSecondApproval && actor == "approver2" {
			code, msg = 409, "injected cleanup failure"
			break
		}
		f.signers = append(f.signers, actor)
		f.detail["approvals"] = append(ledgerList(f.detail, "approvals"), object{"approver_id": f.required("uuid/person/" + actor)})
		request["request_digest"] = f.rowsPending[0]["digest"]
		if len(f.signers) == 2 {
			request["status"] = "executed"
			f.rowsPending = nil
			if base == exitPath {
				f.mode = "normal"
			} else {
				f.currentVersion++
			}
		}
		data = object{"approval_request": request, "approvals": len(f.signers)}
	default:
		f.t.Fatalf("unexpected portal call %s %s as %s", req.Method, path, actor)
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(encoded(object{"code": code, "data": data, "msg": msg})))}, nil
}

func TestInboxRecoveryAfterFailure(t *testing.T) {
	for _, cleanupFails := range []bool{false, true} {
		name := "submitted_exit"
		if cleanupFails {
			name = "cleanup_failure"
		}
		t.Run(name, func(t *testing.T) {
			f := newInboxFixture(t)
			f.rejectSecondApproval = cleanupFails
			for _, step := range []string{"Read all three approval sources", "Deny the unfiltered approval inbox to finance", "Submit platform adjustment H and record one approval"} {
				f.put("step/"+f.scope+"/"+step, result{Name: step, Status: "ok"})
			}
			f.put(f.scope+"/proposal/H", ledgerProposal{ID: id(), Digest: make([]byte, 32)})
			oldKey := f.key(f.scope + "/E")
			f.put("totp-window/approver1", mfaWindow{Start: time.Now(), Count: 1})
			scenario := scenarios[ledgerApprovalsInbox]
			t.Cleanup(func() { scenarios[ledgerApprovalsInbox] = scenario })
			scenarios[ledgerApprovalsInbox] = func(d *driver) { (ledgerControl{d, f.ledgerRows}).runInbox() }
			msg := failureText(func() { f.run(ledgerApprovalsInbox) })
			if !strings.Contains(msg, "injected scenario failure") {
				t.Fatalf("lost original failure: %s", msg)
			}
			md := string(file(filepath.Join(f.dir, "reports", ledgerApprovalsInbox+".md")))
			for _, want := range []string{"Verify adjustment writes and reads in read-only mode · failed", "injected scenario failure", inboxCleanupStep} {
				if !strings.Contains(md, want) {
					t.Fatalf("missing %q in report", want)
				}
			}
			if cleanupFails {
				if f.mode != "read_only" || !strings.Contains(msg, "injected cleanup failure") || !strings.Contains(md, "two-person exit in the portal") {
					t.Fatal("missing cleanup failure or operator instruction", msg)
				}
			} else if f.mode != "normal" || !slices.Equal(f.signers, []string{"approver1", "approver2"}) ||
				!strings.Contains(md, inboxCleanupStep+" · ok") || !strings.Contains(md, `"mode": "normal"`) {
				t.Fatalf("cleanup left mode %s, signed by %v", f.mode, f.signers)
			}
			if f.data["step/"+f.scope+"/"+inboxCleanupStep] != nil || f.required(inboxOwnedPrefix+ledgerTestID) != hex.EncodeToString(raw(str(obj(f.detail["request"]), "request_digest"))) {
				t.Fatal("unexpected cleanup checkpoint or missing durable exit ID")
			}
			d := newDriver(f.root, "", ledgerApprovalsInbox)
			d.selectInboxRun()
			if d.scope == f.scope || d.key(d.scope+"/E") == oldKey || d.data["totp-window/approver1"] == nil ||
				d.required(inboxOwnedPrefix+ledgerTestID) != f.required(inboxOwnedPrefix+ledgerTestID) || d.data["step/"+d.scope+"/Enter the inbox read-only episode"] != nil {
				t.Fatal("next run reused the failed scope or lost shared state")
			}
		})
	}
}

func TestInboxRecoveryStartup(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		version      int
		restore      bool
	}{
		{"legacy_half_signed", inboxEpisodeReason, 3, true},
		{"crash_before_version_checkpoint", inboxEpisodeReason, 0, true},
		{"other_reason", "self_check_failed", 3, false},
		{"other_version", inboxEpisodeReason, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInboxFixture(t)
			f.mode, f.reason = "read_only", tc.reason
			if tc.version != 0 {
				f.put(ledgerApprovalsInbox+"/episode_version", tc.version)
			}
			f.pending("read_only_exit", f.required("user/risk"), inboxExitNote)
			f.signers = []string{"approver1"}
			f.detail["approvals"] = []any{object{"approver_id": f.required("uuid/person/approver1")}}
			f.put("write/"+f.scope+"/approve/"+ledgerTestID+"/approver2/result", object{"poison": true})
			msg := failureText(f.recoverInterruptedInbox)
			if tc.restore {
				want := []string{"approver2 " + exitPath + "/approvals/" + ledgerTestID + "/assertions"}
				if msg != "" || f.mode != "normal" || !slices.Equal(f.writes, want) {
					t.Fatal("startup did not finish pending E", msg, f.mode, f.writes)
				}
			} else if msg == "" || f.mode != "read_only" || len(f.writes) != 0 {
				t.Fatal("different episode was not protected", msg, f.writes)
			}
		})
	}
}

func TestInboxRecoveryPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, actor, reason           string
		version                       int
		registered, tampered, execute bool
	}{
		{"owned", "risk", inboxPolicyReason, 1, false, false, true},
		{"exact_id", "risk", "Historical policy reason", 1, true, false, true},
		{"stale", "risk", inboxPolicyReason, 2, false, false, false},
		{"foreign_requester", "finance", inboxPolicyReason, 1, false, false, false},
		{"foreign_reason", "risk", "Unrelated operation", 1, false, false, false},
		{"wrong_digest", "risk", inboxPolicyReason, 1, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInboxFixture(t)
			f.pending("usd_rate_policy", f.required("user/"+tc.actor), tc.reason)
			f.currentVersion = tc.version
			if tc.registered {
				f.put(inboxOwnedPrefix+ledgerTestID, f.rowsPending[0]["digest"])
			}
			if tc.tampered {
				obj(f.detail["request"])["request_digest"] = b64.EncodeToString(make([]byte, 32))
			}
			msg := failureText(f.preflightInbox)
			if tc.execute {
				if msg != "" || len(f.rowsPending) != 0 || f.currentVersion != 2 || !slices.Equal(f.signers, []string{"approver1", "approver2"}) {
					t.Fatal("owned policy was not executed", msg, f.writes)
				}
			} else if len(f.writes) != 0 || msg == "" || !tc.tampered && (!strings.Contains(msg, ledgerTestID) || !strings.Contains(msg, inboxTestEnd)) {
				t.Fatalf("expected refusal before any write, got %q and %v", msg, f.writes)
			}
		})
	}
}

func TestInboxRecoveryCarryoverUnits(t *testing.T) {
	d := newInboxFixture(t).driver
	const period = "2026-11"
	rows := func(owner, source, query string, args ...any) []object {
		t.Helper()
		if owner != "ledger" || source != "ledger_period_carryovers" || !slices.Equal(args, []any{period, inboxCarryoverAccount}) ||
			!strings.Contains(query, "c.period_id=$1 AND a.code=$2") || !strings.Contains(query, "c.approval_request_id IS NOT NULL") {
			t.Fatal("query must select approved carryovers for this period and account", query, args)
		}
		return []object{normalized(object{"units": -8}), normalized(object{"units": -10}), normalized(object{"units": -7})}
	}
	if got := (ledgerControl{d, rows}).inboxCarryoverUnits(period); got != -9 {
		t.Fatalf("selected %d, want -9", got)
	}
	resumed := newDriver(d.root, "", ledgerApprovalsInbox)
	resumed.selectInboxRun()
	readAgain := func(string, string, string, ...any) []object { t.Fatal("requeried a checkpointed choice"); return nil }
	if got := (ledgerControl{resumed, readAgain}).inboxCarryoverUnits(period); got != -9 {
		t.Fatalf("resumed with %d, want -9", got)
	}
}

func TestInboxRecoveryEpisodeChangesDuringExitSubmit(t *testing.T) {
	f := newInboxFixture(t)
	f.mode, f.reason = "read_only", inboxEpisodeReason
	f.snapshotVersion = 4
	msg := failureText(f.recoverInterruptedInbox)
	if !strings.Contains(msg, "different episode version") || len(f.signers) != 0 || f.mode != "read_only" {
		t.Fatal("signed an exit for an episode that changed during submission", msg, f.writes)
	}
}

func TestInboxRecoveryLeavesNonblockingRequests(t *testing.T) {
	f := newInboxFixture(t)
	for _, tc := range []struct{ actor, kind, reason string }{
		{"finance", "adjustment", inboxAdjustmentReason},
		{"finance", "carryover", inboxCarryoverReason},
		{"risk", "read_only_exit", inboxExitNote},
		{"approver1", "adjustment", inboxAdjustmentReason},
	} {
		f.rowsPending = append(f.rowsPending, object{"id": id(), "requested_by": f.required("user/" + tc.actor),
			"kind": tc.kind, "reason": tc.reason, "expires_at": inboxTestEnd})
	}
	f.preflightInbox()
	skipped := f.active.Evidence["nonblocking_requests_left_to_expire"].([]object)
	if len(f.writes) != 0 || len(skipped) != 3 {
		t.Fatalf("unexpected nonblocking request evidence %v or writes %v", skipped, f.writes)
	}
	for i, row := range skipped {
		if row["id"] != f.rowsPending[i]["id"] || row["expires_at"] != inboxTestEnd {
			t.Fatal("wrong skipped request", row)
		}
	}
}

func TestInboxRecoveryInterruptedAdjustment(t *testing.T) {
	f := newInboxFixture(t)
	firstKey := f.key(f.scope + "/H")
	d := newDriver(f.root, "", ledgerApprovalsInbox)
	d.selectInboxRun()
	if d.scope == f.scope || d.key(d.scope+"/H") == firstKey {
		t.Fatal("retried an adjustment submission from before the interrupted episode")
	}
}
