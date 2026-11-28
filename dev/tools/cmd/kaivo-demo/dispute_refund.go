package main

import (
	"encoding/base64"
	"fmt"
	"time"
)

func disputeRefundPlan(after bool) ([]string, []string) {
	barrier := "Register the dispute immediately after payment. Check that ledger_trade_reservations shows DISPUTED, the dispute ID and the original escrow sequence, confirming that Q is still in escrow."
	balances := "Check that the seller's available balance in the portal recovers by Q and that the merchant's available balance in the bot and all three fee balances match the balance baseline from before the order."
	notes := []string{"payment/internal/channeladmin/disputes_postgres.go records the approved ruling, the ledger handoff receipt and the seller's pending task. Register a pre-release dispute during the risk hold."}
	if after {
		barrier = "Register the dispute after release. Use the dispute ID to verify that the original account has N reserved in user_risk_held."
		balances = "Compare balances with their values just after release. The merchant's available balance should fall by N, total fees should fall by F and the seller should recover Q. Check the settlement sequences for the dispute hold and refund reservation."
	}
	return []string{
		"Pay through checkout and confirm the OrderPaid event. " + barrier,
		"Have the merchant and seller submit evidence, the risk team submit a refund ruling and two approvers sign it.",
		"Compare the reservation ID, branch, amount, sequence and ruling digest in payment and ledger. PRE_RELEASE uses the original escrow amount Q.",
		"Have the seller submit proof of the refund. After two reviewers approve it, wait for the objection period to end. Use reconciliation_manual_refund_resolutions to verify the refund success event, approval and independent refund authorization.",
		"Verify the REFUNDED status and a single authorized posting. " + balances,
	}, notes
}

// Record only selected owner facts, including unexpected rows on a failed assertion.
func (d *driver) facts(owner, source, query string, args ...any) []object {
	rows := d.rows(owner, source, query, args...)
	d.evidence(source, rows)
	return rows
}

func oneFact(rows []object, what string) object {
	require(len(rows) == 1, fmt.Sprintf("%s: expected one row, got %d", what, len(rows)))
	return rows[0]
}

func (d *driver) disputeRefund(after, refuseReturn bool) {
	t := d.refundTrade("争议退款", "v1")
	t.paid(1)
	var beforeRefund object
	if after {
		beforeRefund = t.release()
	}
	// Preserve the original refusal and any available cross-service evidence,
	// even if the second assertion committed before its HTTP response failed.
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(failure); ok {
				t.refundFailureEvidence()
			}
			panic(v)
		}
	}()
	t.registerDispute(after)
	dispute := d.required("dispute/" + t.order)
	held := t.checkRefundBarrier(after, dispute)
	if !after {
		beforeRefund = held
	}
	if refuseReturn {
		t.refuseDisputeRuling(dispute, returnToSeller)
	}
	ruling := t.approveRefundRuling(dispute)
	refund := t.checkRefundHandoff(after, dispute, ruling)
	t.manualRefund(refund)
	t.step("独立授权、唯一分录与余额", func() {
		t.terminal("REFUNDED")
		t.proveRefundExecution(after, dispute, ruling, refund)
		final := t.finish(false)
		h := d.ledgerTrade(t.order)
		merchant, fees := int64(0), int64(0)
		if after {
			merchant, fees = -num(h, "recipient_usdt"), -num(h, "platform_fee_usdt")
		}
		d.evidence("退款前可用及费用余额", object{"seller": beforeRefund["seller"], "merchant": beforeRefund["merchant"], "ledger_fee_accounts": beforeRefund["ledger_fee_accounts"]})
		checkBalanceDelta(beforeRefund, final, num(h, "escrow_usdt"), merchant, fees)
	})
}

func (t tradeRun) checkRefundBarrier(after bool, dispute string) object {
	d := t.d
	step := t.step("核对裁决前资金占用", func() {
		h := d.ledgerTrade(t.order)
		barrier := oneFact(d.facts("ledger", "ledger_trade_reservations 屏障",
			"SELECT status,dispute_id,control_version,released_seq FROM ledger_trade_reservations WHERE order_id=$1", t.order), "original order escrow reservation")
		require(barrier["dispute_id"] == dispute && barrier["control_version"] == h["control_version"], "dispute ID or control version mismatch")
		if after {
			require(barrier["status"] == "RELEASED", "unexpected escrow state after registering a post-release dispute")
			hold := t.releasedHold(dispute)
			checkRiskHold(hold, h, dispute)
			require(hold["status"] == "HELD" && hold["fund_status"] == "reserved" && hold["final_seq"] == nil, "risk hold is not in effect before the ruling")
		} else {
			require(barrier["status"] == "DISPUTED" && barrier["released_seq"] == nil, "pre-release dispute did not hold the original escrow")
		}
		held := normalized(d.balanceSnapshot(t.order + "/held/" + id()))
		d.evidence("裁决前余额", held)
		var base object
		require(d.read("balances/"+d.scope+"/"+t.name, &base), "missing balance baseline from before the order")
		feeDelta := int64(0)
		if after {
			feeDelta = num(h, "platform_fee_usdt")
		}
		checkBalanceDelta(base, held, -num(h, "escrow_usdt"), 0, feeDelta)
	})
	return obj(step.Evidence["裁决前余额"])
}

func (t tradeRun) approveRefundRuling(dispute string) string {
	d := t.d
	step := t.step("风控提交退款裁决并双签", func() {
		m := d.browser("risk").approve("ruling", "payment", "/disputes/"+dispute+"/rulings", "/dispute-rulings",
			object{"outcome": "refund", "expected_control_version": num(d.ledgerTrade(t.order), "control_version"), "reason": "双方原单证据核对后全额原路退款"})
		op := obj(m["dispute_ruling"])
		require(op["dispute_id"] == dispute && obj(op["trade"])["order_id"] == t.order, "approval material refers to a different dispute or order")
		e := oneFact(d.facts("payment", "payment_evidence_versions 双方举证", `SELECT version,encode(digest,'base64') AS digest,
			length(evidence->>'recipient_evidence')>0 AS recipient_present,length(evidence->>'seller_evidence')>0 AS seller_present
			FROM payment_evidence_versions WHERE dispute_id=$1 ORDER BY version DESC LIMIT 1`, dispute), "evidence from both parties for the ruling")
		require(e["recipient_present"] == true && e["seller_present"] == true && num(e, "version") > 1 &&
			str(e, "digest") == base64.StdEncoding.EncodeToString(raw(str(op, "evidence_sha256"))), "the material signed for the ruling does not match both parties' evidence")
		d.evidence("裁决双签", object{"outcome": op["outcome"], "dispute_id": dispute, "approver_ids": []string{d.key("person/" + approvers[0]), d.key("person/" + approvers[1])}})
	})
	return str(step.Evidence, "approval_id")
}

func (t tradeRun) checkRefundHandoff(after bool, dispute, ruling string) string {
	d := t.d
	step := t.step("核对裁决与人工退款预留", func() {
		r := oneFact(t.reservations(), "ledger_trade_refunds")
		p := oneFact(d.facts("payment", "payment_refunds 与已批准裁决", `SELECT f.id AS refund_id, dr.id AS ruling_id, dr.dispute_id,
			f.data#>>'{reservation,refund_reservation_id}' AS refund_reservation_id,
			(f.data#>>'{reservation,reserve_seq}')::bigint AS reserve_seq,
			f.expected_version,encode(a.request_digest,'hex') AS digest,a.approved_at
			FROM payment_refunds f LEFT JOIN payment_dispute_rulings dr ON dr.refund_id=f.id
			LEFT JOIN payment_admin_requests a ON a.id=dr.id WHERE f.order_id=$1`, t.order), "refund receipt from payment")
		h := d.ledgerTrade(t.order)
		checkRefundReservation(after, r, p, h, dispute, ruling)
		refund := str(r, "refund_id")
		d.evidence("refund_id", refund)
		action, target := "ledger.reserve_refund", t.order
		if after {
			action, target = "ledger.resolve_released_trade_dispute", dispute
		}
		oneFact(d.facts("ledger", "ledger_audit_logs 交接成功", `SELECT id,action,target_id,occurred_at FROM ledger_audit_logs
			WHERE actor_id='payment' AND result='succeeded' AND action=$1 AND target_id=$2`, action, target), "ledger handoff audit record")
	})
	return str(step.Evidence, "refund_id")
}

func (t tradeRun) reservations() []object {
	return t.d.facts("ledger", "ledger_trade_refunds 与争议交接", `SELECT f.refund_id,f.refund_reservation_id,f.branch,f.account_id,f.reserved_usdt,f.control_version,f.reserve_seq,
		f.dispute_ruling->>'dispute_id' AS dispute_id,f.dispute_ruling->>'ruling_id' AS ruling_id,
		encode(decode(f.dispute_ruling->>'ruling_sha256','base64'),'hex') AS digest,f.dispute_ruling->>'approved_at' AS approved_at,
		h.dispute_id AS prior_dispute_id,h.expected_version FROM ledger_trade_refunds f
		LEFT JOIN ledger_trade_refund_handoffs h USING(order_id,refund_id) WHERE f.order_id=$1`, t.order)
}

func checkRefundReservation(after bool, r, p, h object, dispute, ruling string) {
	require(r["dispute_id"] == dispute && r["prior_dispute_id"] == dispute && p["dispute_id"] == dispute &&
		r["ruling_id"] == ruling && p["ruling_id"] == ruling && r["account_id"] == str(h, "account_id"), "reservation does not match the dispute, ruling or original recipient account")
	require(str(r, "digest") == str(p, "digest") && sameInstant(r["approved_at"], p["approved_at"]) &&
		num(r, "expected_version") == num(p, "expected_version") && num(r, "control_version") == num(p, "expected_version")+1, "handoff digest, time or version differs from the approval material")
	seq := num(r, "reserve_seq")
	require(str(r, "refund_id") == str(p, "refund_id") && str(r, "refund_reservation_id") == str(p, "refund_reservation_id") && seq > 0 && seq == num(p, "reserve_seq"), "payment refund does not reference the same ledger reservation")
	if after {
		require(r["branch"] == "POST_RELEASE" && num(r, "reserved_usdt") == num(h, "recipient_usdt") && seq > num(h, "released_seq"), "post-release refund must reserve the merchant's original proceeds N")
	} else {
		require(r["branch"] == "PRE_RELEASE" && num(r, "reserved_usdt") == num(h, "escrow_usdt") && seq == num(h, "reserve_seq") && h["released_seq"] == nil, "pre-release refund must retain the original escrow Q")
	}
}

func (t tradeRun) releasedHold(dispute string) object {
	return oneFact(t.d.facts("ledger", "ledger_trade_released_disputes 与原账户风控预留", `SELECT h.dispute_id,h.account_id,h.held_usdt,h.shortfall_usdt,h.reserve_seq,h.status,h.refund_id,h.close_seq,
		g.reservation_key,g.owner_account_id,g.amount_units,g.status AS fund_status,g.final_seq,a.code AS hold_account,
		(SELECT sum(l.units)::bigint FROM ledger_lines l JOIN ledger_accounts src ON src.id=l.account_id
		 WHERE l.seq=h.reserve_seq AND l.direction='D' AND src.code='user_available:USDT:'||h.account_id::text) AS available_debit,
		(SELECT sum(l.units)::bigint FROM ledger_lines l WHERE l.seq=h.reserve_seq AND l.direction='C' AND l.account_id=g.hold_account_id) AS held_credit,
		f.reserve_seq AS refund_seq,rg.status AS refund_status,rg.final_seq AS refund_final_seq
		FROM ledger_trade_released_disputes h LEFT JOIN ledger_reservations g ON g.id=h.generic_reservation_id
		LEFT JOIN ledger_accounts a ON a.id=g.hold_account_id LEFT JOIN ledger_trade_refunds f ON f.refund_id=h.refund_id
		LEFT JOIN ledger_reservations rg ON rg.id=f.generic_reservation_id WHERE h.order_id=$1 AND h.dispute_id=$2`, t.order, dispute), "risk hold for this dispute")
}
func checkRiskHold(hold, h object, dispute string) {
	account, n := str(h, "account_id"), num(h, "recipient_usdt")
	require(hold["dispute_id"] == dispute && hold["reservation_key"] == "trade_released_dispute:"+dispute && hold["account_id"] == account &&
		hold["owner_account_id"] == account && hold["hold_account"] == "user_risk_held:USDT:"+account && num(hold, "reserve_seq") > num(h, "released_seq") &&
		num(hold, "held_usdt") == n && num(hold, "amount_units") == n && num(hold, "shortfall_usdt") == 0 &&
		num(hold, "available_debit") == n && num(hold, "held_credit") == n, "A119 did not place the full amount N on hold in the original recipient account for this dispute ID")
}

func (t tradeRun) rulingTriggers(grace time.Duration) []object {
	d := t.d
	events := d.facts("payment", "payment_outbox 两类触发", `SELECT event_id,event_type,sequence,approval_request_id,refund_id
		FROM payment_outbox WHERE order_id=$1 AND event_type IN ('DisputeRulingApproved','RefundSucceeded','RefundFailed') ORDER BY sequence`, t.order)
	for _, e := range events {
		if e["event_type"] == "DisputeRulingApproved" {
			until := time.Now().Add(grace)
			for {
				rows := d.facts("reconciliation", "裁决触发处理 "+str(e, "event_id"), `SELECT i.event_id,i.status AS inbox_status,r.object_id AS dispute_id,r.ruling_id,
				r.disposition,r.reason,r.next_attempt_at FROM reconciliation_inbox i LEFT JOIN reconciliation_verification_requests r USING(event_id)
				WHERE i.event_id=$1`, str(e, "event_id"))
				if len(rows) > 0 && rows[0]["disposition"] != nil {
					break
				}
				if !time.Now().Before(until) {
					d.evidence("裁决触发观察", "截至本次读取尚无终态处置")
					break
				}
				d.pause(400 * time.Millisecond)
			}
		}
	}
	return events
}

func (t tradeRun) refundFailureEvidence() {
	// Diagnostic reads can fail independently (e.g. the owner is down).
	// Keep the failing step and its original error in either case.
	defer func() {
		if v := recover(); v != nil {
			if f, ok := v.(failure); ok {
				t.d.evidence("补充取证错误", f.reason)
			} else {
				panic(v)
			}
		}
		t.d.report()
	}()
	d := t.d
	d.facts("payment", "payment_disputes 与裁决进度", `SELECT d.id AS dispute_id,d.state,d.released,r.id AS ruling_id,r.stage,r.refund_id,f.stage AS refund_stage
		FROM payment_disputes d LEFT JOIN payment_dispute_rulings r ON r.dispute_id=d.id LEFT JOIN payment_refunds f ON f.id=r.refund_id
		WHERE d.order_id=$1`, t.order)
	d.facts("ledger", "ledger_trade_reservations 失败时状态", "SELECT status,control_version,latest_seq,dispute_id,refund_id FROM ledger_trade_reservations WHERE order_id=$1", t.order)
	d.facts("ledger", "ledger_trade_released_disputes 失败时冻结", `SELECT dispute_id,account_id,status,held_usdt,shortfall_usdt,reserve_seq,close_seq,refund_id
		FROM ledger_trade_released_disputes WHERE order_id=$1`, t.order)
	t.reservations()

	t.rulingTriggers(0)
	d.facts("reconciliation", "人工退款复核进度", `SELECT m.event_id,m.refund_id,s.outcome,s.invalid_reason,s.approval_request_id,s.authorization_id
		FROM reconciliation_manual_refund_reviews m LEFT JOIN reconciliation_manual_refund_resolutions s USING(event_id) WHERE m.order_id=$1`, t.order)
	issued := d.facts("reconciliation", "退款授权进度", `SELECT a.authorization_id,a.issued_at,o.sequence FROM reconciliation_authorizations a
		JOIN reconciliation_outbox o ON o.event_id=a.authorization_id WHERE a.order_id=$1 AND a.event_type='TradeRefundAuthorized'`, t.order)
	for _, a := range issued {
		id := str(a, "authorization_id")
		d.facts("ledger", "ledger_inbox 退款授权 "+id, `SELECT event_id,sequence,status,quarantine_reason FROM ledger_inbox WHERE event_id=$1`, id)
	}
}

func (t tradeRun) proveRefundExecution(after bool, dispute, ruling, refund string) {
	d := t.d
	t.noUpstreamRefund()
	events := t.rulingTriggers(8 * time.Second)
	var trigger, succeeded string
	for _, e := range events {
		switch {
		case e["event_type"] == "DisputeRulingApproved" && e["approval_request_id"] == ruling:
			trigger = str(e, "event_id")
		case e["event_type"] == "RefundSucceeded" && e["refund_id"] == refund:
			succeeded = str(e, "event_id")
		}
	}
	require(len(events) == 2 && trigger != "" && succeeded != "", "missing the approval event for this ruling or the success event for this refund")
	auth := oneFact(d.facts("reconciliation", "reconciliation_authorizations 与签名 outbox", `SELECT a.authorization_id,a.control_version,a.issued_at,o.sequence
		FROM reconciliation_manual_refund_reviews m JOIN reconciliation_manual_refund_resolutions s USING(event_id)
		JOIN reconciliation_authorizations a ON a.authorization_id=s.authorization_id AND a.order_id=m.order_id
		JOIN reconciliation_outbox o ON o.event_id=a.authorization_id
		WHERE m.order_id=$1 AND m.refund_id=$2 AND m.event_id=$3 AND s.outcome='authorized' AND a.event_type='TradeRefundAuthorized'
		AND o.stream='reconciliation.matches' AND o.signature IS NOT NULL`, t.order, refund, succeeded), "signed manual refund authorization")
	require(num(auth, "sequence") > 0, "missing signed authorization sequence")

	signed := str(auth, "authorization_id")
	exec := oneFact(d.facts("ledger", "ledger_trade_authorizations 退款核销", `SELECT authorization_id,source_event_id,source_sequence,expected_version,
		refund_id,refund_reservation_id,result_status,posting_seq FROM ledger_trade_authorizations
		WHERE order_id=$1 AND event_type='TradeRefundAuthorized'`, t.order), "executed refund authorization")
	reservation := oneFact(t.reservations(), "ledger_trade_refunds")
	h := d.ledgerTrade(t.order)
	require(exec["authorization_id"] == signed && exec["source_event_id"] == signed && exec["source_sequence"] == auth["sequence"] &&
		exec["expected_version"] == auth["control_version"] && exec["refund_id"] == refund && exec["refund_reservation_id"] == reservation["refund_reservation_id"] &&
		exec["result_status"] == "REFUNDED" && exec["posting_seq"] == h["latest_seq"], "refund authorization, reservation and final posting do not match")

	// Wait for both payment envelopes to reach ledger before counting their
	// effects. A separate stream may already have delivered the authorization.
	d.waitFor("ledger to receive the ruling and refund events", time.Minute, func() bool {
		rows := d.facts("ledger", "ledger_inbox 两类触发", `SELECT event_id,event_type,status FROM ledger_inbox
			WHERE stream='payment.orders' AND event_id IN ($1,$2) ORDER BY sequence`, trigger, succeeded)
		return len(rows) == 2 && rows[0]["status"] != "pending" && rows[1]["status"] != "pending"
	})
	postings := d.facts("ledger", "ledger_transactions 三个来源的实际分录", `SELECT seq,kind,source_event_id,source_stream FROM ledger_transactions
		WHERE source_event_id IN ($1,$2,$3) ORDER BY seq`, trigger, succeeded, signed)
	post := uniqueRefundPosting(postings, signed, num(exec, "posting_seq"), num(reservation, "reserve_seq"))
	if after {
		hold := t.releasedHold(dispute)
		checkRiskHold(hold, h, dispute)
		checkClosedRiskHold(hold, reservation, post)
	} else {
		escrow := oneFact(d.facts("ledger", "ledger_reservations 原卖方担保", `SELECT owner_account_id,amount_units,reserve_seq,status,final_seq
			FROM ledger_reservations WHERE id=$1 AND reservation_key=$2`, str(h, "escrow_reservation_id"), "trade:"+t.order), "original seller escrow")
		require(escrow["owner_account_id"] == h["seller_account_id"] && num(escrow, "amount_units") == num(h, "escrow_usdt") &&
			escrow["reserve_seq"] == reservation["reserve_seq"] && escrow["status"] == "released" && escrow["final_seq"] == post["seq"], "the original escrow Q was not held until the single refund posting")
	}
}

func uniqueRefundPosting(rows []object, signed string, postingSeq, reserveSeq int64) object {
	post := oneFact(rows, "postings for the ruling, refund event and authorization")
	require(post["source_event_id"] == signed && post["source_stream"] == "reconciliation.matches" && post["kind"] == "trade_refunded" &&
		num(post, "seq") == postingSeq && postingSeq > reserveSeq, "the settlement posting has the wrong source or sequence")
	return post
}

func checkClosedRiskHold(hold, reservation, post object) {
	require(hold["status"] == "REFUND_PENDING" && hold["fund_status"] == "released" && hold["refund_id"] == str(reservation, "refund_id") &&
		num(hold, "final_seq") == num(hold, "close_seq") && num(hold, "close_seq") > num(hold, "reserve_seq") &&
		num(hold, "refund_seq") == num(reservation, "reserve_seq") && num(hold, "refund_seq") > num(hold, "close_seq") &&
		hold["refund_status"] == "settled" && num(hold, "refund_final_seq") == num(post, "seq"), "the dispute hold was not fully transferred to the refund reservation and settled")
}
