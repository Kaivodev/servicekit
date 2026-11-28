package main

import (
	"encoding/hex"
	"strconv"
	"time"
)

const (
	inboxEpisodeReason    = "dev_drill:inbox"
	inboxAdjustmentReason = "Reconcile platform capital"
	inboxRefusalReason    = "Submit during the inbox episode"
	inboxExitNote         = "Verified the journal for the inbox drill"
	inboxCarryoverReason  = "Reviewed unmatched receipts for the inbox drill"
	inboxCarryoverAccount = "unmatched_receipts:USDT:BSC"
	inboxPolicyReason     = "Retain the effective USD threshold"

	inboxEpisodeScope = ledgerApprovalsInbox + "/episode_scope"
	inboxOwnedPrefix  = ledgerApprovalsInbox + "/owned/"
	inboxCleanupStep  = "Restore the inbox read-only episode after failure"
)

type ledgerControl struct {
	*driver
	rows func(owner, source, query string, args ...any) []object
}

func (d *driver) ledgerControl() ledgerControl { return ledgerControl{d, d.rows} }

// Before the first submit, a retry can reuse read checkpoints. Once H may
// exist, leave it to expire on a new run. Replaying its key could return an
// expired adjustment even if the process never reached the owner CLI.
func (d *driver) selectInboxRun() {
	const runKey = ledgerApprovalsInbox + "/run"
	var run, entered string
	var finished bool
	d.read(runKey, &run)
	d.read(inboxEpisodeScope, &entered)
	scope := ledgerApprovalsInbox + "/" + run
	if run == "" || d.data["uuid/"+scope+"/H"] != nil || entered == scope || d.read("finished/"+scope, &finished) && finished {
		run = id()
		d.history.Started = time.Now().UTC().Format(time.RFC3339)
		d.history.Steps = nil
		d.put(runKey, run)
	}
	d.scope = ledgerApprovalsInbox + "/" + run
}

func (d ledgerControl) pendingInboxRequests() []object {
	// Include older exit episodes, which the paginated portal inbox hides.
	return d.rows("ledger", "ledger_approval_requests", `SELECT r.id, r.kind, r.requested_by, r.expires_at,
		encode(r.request_digest,'hex') AS digest, COALESCE(a.reason,c.reason,e.note,g.reason) AS reason,
		e.read_only_version AS episode_version
		FROM ledger_approval_requests r
		LEFT JOIN ledger_adjustments a ON a.request_id=r.id
		LEFT JOIN ledger_carryover_requests c ON c.request_id=r.id
		LEFT JOIN ledger_read_only_exit_requests e ON e.request_id=r.id
		LEFT JOIN ledger_usd_rate_policy_requests g ON g.request_id=r.id
		WHERE r.status='pending' AND r.expires_at>statement_timestamp()
		AND r.kind IN ('adjustment','carryover','read_only_exit','usd_rate_policy')
		ORDER BY r.requested_at,r.id`)
}

// Save the receipt before later snapshot or scenario checks can fail. If the
// process dies before receiving it, the requester and operation text still identify it.
func (b *browser) rememberInboxSubmission(c portalCommand, reply object) {
	r, material := obj(reply["approval_request"]), obj(reply["material"])
	kind := str(r, "kind")
	field := inboxReasonField(kind)
	require(r["requested_by"] == b.d.required("user/"+b.name) && material[field] == str(c.body, field), "inbox submission receipt differs from the command")
	digest := ledgerChallenge(kind, r, material)
	b.d.put(inboxOwnedPrefix+str(r, "id"), hex.EncodeToString(digest))
}

func inboxReasonField(kind string) string {
	if kind == "read_only_exit" {
		return "note"
	}
	return "reason"
}

func (d ledgerControl) ownsInboxRequest(row object) bool {
	kind := str(row, "kind")
	var saved string
	if d.read(inboxOwnedPrefix+str(row, "id"), &saved) && saved == row["digest"] {
		return true
	}
	var actor string
	switch kind {
	case "adjustment":
		if row["reason"] == inboxAdjustmentReason || row["reason"] == inboxRefusalReason {
			actor = "finance"
		}
	case "carryover":
		if row["reason"] == inboxCarryoverReason {
			actor = "finance"
		}
	case "read_only_exit":
		if row["reason"] == inboxExitNote {
			actor = "risk"
		}
	case "usd_rate_policy":
		if row["reason"] == inboxPolicyReason {
			actor = "risk"
		}
	}
	var user string
	return actor != "" && d.read("user/"+actor, &user) && user != "" && row["requested_by"] == user
}

// Verify the immutable database digest against the inbox wire bytes and both
// material views before creating any assertion for a recovered request.
func (d ledgerControl) pendingInboxDetail(row object) (ledgerProposal, object) {
	kind, requestID := str(row, "kind"), str(row, "id")
	d.login("approver1")
	view := d.browser("approver1").api("GET", "/approvals/ledger/"+requestID, "", nil)
	expected := obj(obj(view["ledger"])[kind])
	digest, err := hex.DecodeString(str(row, "digest"))
	check(err)
	p := ledgerProposal{ID: requestID, Digest: digest, Expected: expected}
	checkInboxDetail(view, p, kind, nil)
	require(expected["requested_by"] == row["requested_by"] && expected[inboxReasonField(kind)] == row["reason"] &&
		sameInstant(expected["expires_at"], row["expires_at"]), "inbox detail differs from the pending ledger request")
	require(num(obj(view["request"]), "required_approvals") == 2, "unexpected recovery approval policy")
	d.evidence("request_digest", row["digest"])
	return p, view
}

func (d ledgerControl) finishInboxApproval(p ledgerProposal, view object, base string) {
	count := int64(len(ledgerList(view, "approvals")))
	require(count < 2, "unexpected signature count on pending request")
	label := "inbox-recovery/" + id()
	for _, actor := range []string{"approver1", "approver2"} {
		if signedBy(view, d.required("uuid/person/"+actor)) {
			continue
		}
		// IAM login and command reauthentication share the persisted MFA budget.
		// The assertion sent to ledger is verified by ledger itself.
		d.login(actor)
		count++
		status := "pending"
		if count == 2 {
			status = "executed"
		}
		d.checkLedgerApproval(p, p.approve(d.browser(actor), base, label), count, status)
		d.evidence(actor, status)
		if count == 2 {
			return
		}
	}
	stop("could not complete two independent approvals for %s", p.ID)
}

func (d ledgerControl) restoreInboxEpisode(scope string) bool {
	risk := d.browser("risk")
	d.login("risk")
	status := risk.api("GET", exitPath, "", nil)
	mode := str(status, "mode")
	d.evidence("mode", mode)
	if mode == "normal" {
		return true
	}
	require(mode == "read_only", "unknown ledger mode")
	reason, version := str(status, "read_only_reason"), num(status, "state_version")
	d.evidence("read_only_reason", reason)
	d.evidence("episode_version", version)
	var saved int64
	recorded := d.read(scope+"/episode_version", &saved)
	if reason != inboxEpisodeReason || recorded && saved != version {
		d.evidence("skipped", "The current episode does not match the inbox drill.")
		return false
	}
	if !recorded {
		d.put(scope+"/episode_version", version)
	}
	since := str(status, "mode_since")
	var mainExit ledgerProposal
	d.read(scope+"/proposal/E", &mainExit)
	var candidate object
	for _, row := range d.pendingInboxRequests() {
		if row["kind"] != "read_only_exit" || num(row, "episode_version") != version {
			continue
		}
		if row["id"] == mainExit.ID {
			candidate = row
			break
		}
		if d.ownsInboxRequest(row) {
			candidate = row
		}
	}
	var p ledgerProposal
	var detail object
	if candidate == nil {
		d.put(scope+"/since", since)
		p = d.submitLedgerExit(risk, "recovery-exit", scope, reason, exitCommand(id(), inboxExitNote))
		detail = object{"approvals": []any{}}
	} else {
		p, detail = d.pendingInboxDetail(candidate)
		require(p.Expected["read_only_reason"] == reason && sameInstant(p.Expected["read_only_since"], since), "pending exit snapshot differs from the current episode")
	}
	d.evidence("exit_request", p.ID)
	d.evidence("reused_pending_exit", candidate != nil)
	d.finishInboxApproval(p, detail, exitPath)
	d.login("risk")
	status = risk.api("GET", exitPath, "", nil)
	require(status["mode"] == "normal" && status["last_exit_request_id"] == p.ID, "could not confirm normal ledger mode after recovery")
	d.evidence("mode", "normal")
	return true
}

func (d ledgerControl) restoreInboxStep(name string, run func()) {
	d.liveStep(name, func() {
		defer func() {
			if v := recover(); v != nil {
				if f, ok := v.(failure); ok {
					f.reason += ". Check ledger mode and episode version. If the inbox drill is still active, retry this scenario or complete its two-person exit in the portal."
					panic(f)
				}
				panic(v)
			}
		}()
		run()
	})
}

func (d ledgerControl) cleanupInboxOnFailure() {
	v := recover()
	if v == nil {
		return
	}
	f, ok := v.(failure)
	if !ok {
		panic(v)
	}
	originalStep := d.active
	defer func() {
		d.active = originalStep
		if cleanup := recover(); cleanup != nil {
			if c, ok := cleanup.(failure); ok {
				f.reason += "\nInbox cleanup failed: " + c.reason
			} else {
				panic(cleanup)
			}
		}
		panic(f)
	}()
	d.restoreInboxStep(inboxCleanupStep, func() { d.restoreInboxEpisode(d.scope) })
}

func currentPolicyVersion(view object) uint64 {
	if view["current"] == nil {
		return 0
	}
	return ledgerUint(obj(view["current"]), "version")
}

func (d ledgerControl) recoverInterruptedInbox() {
	// Old, unscoped runs may still have an episode version and a pending E.
	previous := ledgerApprovalsInbox
	d.read(inboxEpisodeScope, &previous)
	d.restoreInboxStep("Check for an interrupted inbox read-only episode", func() {
		require(d.restoreInboxEpisode(previous), "ledger is read-only in a different episode; consult its owner before running the inbox drill")
	})
}

func (d ledgerControl) preflightInbox() {
	d.liveStep("Check leftover ledger approval requests", func() {
		var policy object
		skipped := []object{}
		for _, row := range d.pendingInboxRequests() {
			if row["kind"] == "usd_rate_policy" {
				policy = row
			} else if d.ownsInboxRequest(row) {
				skipped = append(skipped, object{"id": row["id"], "kind": row["kind"], "expires_at": row["expires_at"]})
			}
		}
		d.evidence("nonblocking_requests_left_to_expire", skipped)
		if policy == nil {
			return
		}
		if !d.ownsInboxRequest(policy) {
			stop("foreign pending USD rate policy %s expires at %s", policy["id"], policy["expires_at"])
		}
		d.evidence("pending_policy", object{"id": policy["id"], "expires_at": policy["expires_at"]})
		p, view := d.pendingInboxDetail(policy)
		current := d.browser("risk").api("GET", ratePolicyPath, "", nil)
		if ledgerUint(p.Expected, "expected_version") != currentPolicyVersion(current) ||
			ledgerUint32(p.Expected, "threshold_ppm") > ledgerUint32(current, "ceiling_ppm") {
			stop("pending USD rate policy %s cannot execute against the current version or ceiling and expires at %s", p.ID, policy["expires_at"])
		}
		d.finishInboxApproval(p, view, ratePolicyPath)
	})
}

func (d ledgerControl) inboxCarryoverUnits(period string) int64 {
	chosen := d.value(d.scope+"/carryover_units", func() string {
		rows := d.rows("ledger", "ledger_period_carryovers", `SELECT c.units FROM ledger_period_carryovers c
			JOIN ledger_accounts a ON a.id=c.account_id WHERE c.period_id=$1 AND a.code=$2
			AND c.approval_request_id IS NOT NULL AND c.units<=-7`, period, inboxCarryoverAccount)
		used := map[int64]bool{}
		for _, row := range rows {
			used[num(row, "units")] = true
		}
		for amount := int64(-7); ; amount-- {
			if !used[amount] {
				return strconv.FormatInt(amount, 10)
			}
		}
	})
	amount, err := strconv.ParseInt(chosen, 10, 64)
	check(err)
	return amount
}
