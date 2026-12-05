package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (d *driver) epay(version, path string, v url.Values) object {
	code, r := d.exchangeEPay(version, path, v, true)
	if version == "v1" {
		require(code == 200 && num(r, "code") == 1, fmt.Sprintf("%s HTTP %d EPay code %v", path, code, r["code"]))
	} else {
		pending := path == "/api/pay/close" && num(r, "code") == -1 && r["msg"] == epayPendingMessage
		if pending {
			d.trace("EPay signed pending result; await owner evidence")
		}
		require(num(r, "code") == 0 || pending, fmt.Sprintf("%s EPay code %v", path, r["code"]))
	}
	return r
}

func (d *driver) merchantV1Key() string {
	var keys struct{ Key string }
	decode(file(filepath.Join(d.dir, "merchant-key.json")), &keys)
	return keys.Key
}

func (d *driver) signEPay(version string, v url.Values) {
	v.Set("pid", d.required("pid/"+version))
	if version == "v1" {
		v.Set("sign_type", "MD5")
		v.Set("sign", v1Sign(v, d.merchantV1Key()))
	} else {
		v.Set("timestamp", strconv.FormatInt(time.Now().Unix(), 10))
		v.Set("sign_type", "RSA")
		plain, ok := canonical(v)
		require(ok, "invalid V2 parameters")
		h := sha256.Sum256([]byte(plain))
		sig, e := rsa.SignPKCS1v15(rand.Reader, d.merchantRSA(), crypto.SHA256, h[:])
		check(e)
		v.Set("sign", base64.StdEncoding.EncodeToString(sig))
	}
}

const epayPendingMessage = "结果待确认"

func (d *driver) signedEPay(version, path string, v url.Values) (int, object) {
	return d.exchangeEPay(version, path, v, false)
}

func (d *driver) exchangeEPay(version, path string, v url.Values, awaitPending bool) (int, object) {
	if k, ok := d.demoEnvironment.(*kubeEnvironment); ok && (path == "/api/pay/create" || path == "/mapi.php") && v.Get("out_trade_no") != "" {
		if b := d.browser("merchant"); k.serviceByAddress[b.addr] == "backend" {
			return k.createEPay(b, version, path, v, awaitPending)
		}
	}
	d.signEPay(version, v)
	b := d.browser("merchant")
	req := b.request("POST", path, "application/x-www-form-urlencoded", form(v), nil)
	code, body, _ := b.sendEPay(req, path, "")
	return code, d.epayReply(version, path, code, body)
}

func (d *driver) epayReply(version, path string, code int, body []byte) object {
	var r object
	decode(body, &r)
	if version == "v2" {
		if code != 200 || r["sign"] == nil {
			stop("%s HTTP %d EPay code %v", path, code, r["code"])
		}
		f := url.Values{}
		for k, v := range r {
			f.Set(k, fmt.Sprint(v))
		}
		d.verifyPlatformSignature(f)
	}
	return r
}

func (d *driver) verifyPlatformSignature(f url.Values) {
	plain, ok := canonical(f)
	require(ok && f.Get("sign_type") == "RSA", "invalid V2 response parameters")
	h := sha256.Sum256([]byte(plain))
	block, _ := pem.Decode(d.input("handoff/platform-public.pem"))
	require(block != nil, "missing platform SPKI")
	key, e := x509.ParsePKIXPublicKey(block.Bytes)
	check(e)
	pk, ok := key.(*rsa.PublicKey)
	require(ok && rsa.VerifyPKCS1v15(pk, crypto.SHA256, h[:], standard(f.Get("sign"))) == nil, "invalid platform signature")
}

func (d *driver) sim(method, path string, data object) []byte {
	var cfg object
	decode(d.input("inputs/upstream-sim/config.json"), &cfg)
	var body []byte
	if data != nil {
		body = encoded(data)
	}
	req, e := http.NewRequestWithContext(d.ctx, method, d.addresses().sim+path, bytes.NewReader(body))
	check(e)
	req.Header.Set("Authorization", "Bearer "+str(cfg, "control_token"))
	req.Header.Set("Content-Type", "application/json")
	res, e := d.doHTTP(localHTTP, req)
	require(e == nil, "sim transport failed")
	defer res.Body.Close()
	d.trace(fmt.Sprintf("%s %s → HTTP %d", method, path, res.StatusCode))
	require(res.StatusCode >= 200 && res.StatusCode < 300, "sim rejected request")
	b, e := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	check(e)
	return b
}
func (d *driver) cashier(link string, pay bool) string {
	link = d.resolveCashier(link)
	c, forwardAddress := d.cashierClient()
	if c != localHTTP {
		defer c.CloseIdleConnections()
	}
	methods := []string{"GET"}
	if pay {
		methods = append(methods, "POST")
	}
	for _, method := range methods {
		req, e := http.NewRequestWithContext(d.ctx, method, link, nil)
		check(e)
		if forwardAddress != "" {
			// Preserve the validated cashier Host while dialing the simulator forward.
			req.URL.Host = forwardAddress
		}
		res, e := d.doHTTP(c, req)
		require(e == nil, "cashier request failed")
		res.Body.Close()
		d.trace(fmt.Sprintf("%s /cashier/{token} → HTTP %d", method, res.StatusCode))
		require(res.StatusCode == 200, "cashier rejected request")
	}
	return link
}

type tradeRun struct {
	d                                *driver
	name, proto, number, order, link string
	channel, amount                  string
	timing                           epayOrderTiming
}

func scenarioOrder(scenario string) (amount, channel string) {
	switch scenario {
	case livePhase:
		return "1.11", epayChannel
	case domainPoolScenario, cashierSubmit, "main", "duplicates", "dispute", "seller-offline", "bot-notices", "statement", "archived-work", "cancel", a144NotSent, a144NotFound,
		a145NeverSent, a145StaleBinding, a145UnpaidBeforeT, a145LatePayment, a145Refusals, kQueryTransient, kLedgerCancelEvent, disputeReturn, disputePaidRelease, disputePaidRace:
		return "2.00", epayChannel
	default:
		return "1.00", md5Channel
	}
}

func (t tradeRun) setScenario(fields object) {
	t.d.sim("PUT", "/__test/scenarios/"+simulatorAccount(t.channel)+"/"+t.order, fields)
}

func (t tradeRun) step(label string, f func()) *result {
	t.d.step(t.name+" "+label, f)
	return t.d.active
}

const merchantReturnURL = "https://merchant.aipay.test/return"

func (d *driver) createParams(number, amount string) url.Values {
	return url.Values{"out_trade_no": {number}, "type": {"alipay"}, "name": {"阶段二担保"}, "money": {amount}, "notify_url": {d.addresses().notify + "/notify"}, "return_url": {merchantReturnURL}, "clientip": {"127.0.0.1"}, "method": {"web"}}
}

// Resolve the immutable binding on the created order before using any upstream
// endpoint.
func (t tradeRun) readOrderRoute() (order, code, money, tradeNo string) {
	d := t.d
	rows := d.orderRouteRows(t.proto, t.number)
	require(len(rows) == 1, "order for merchant number not found")
	order, code, money = t.checkOrderRoute(rows[0])
	return order, code, money, str(rows[0], "trade_no")
}

func (d *driver) orderRouteRows(proto, number string) []object {
	return d.rows("payment", "payment_orders", `SELECT id::text AS order_id,trade_no,channel_code,channel_account_id,
		(data#>>'{snapshot,trade,quote,fiat_amount}')::bigint AS amount_minor FROM payment_orders
		WHERE account_id=$1 AND application_id=$2 AND out_trade_no=$3`, d.required("merchant-account"), d.required("app/"+proto), number)
}

func (t tradeRun) checkOrderRoute(row object) (order, code, money string) {
	d := t.d
	order, code = str(row, "order_id"), str(row, "channel_code")
	cents := num(row, "amount_minor")
	money = fmt.Sprintf("%d.%02d", cents/100, cents%100)
	d.evidence("订单 ID", order)
	d.evidence("订单通道", code)
	d.evidence("订单金额（元）", money)
	if d.scope == livePhase {
		account := str(row, "channel_account_id")
		d.evidence("channel_account_id", account)
		require(account == d.required("uuid/"+channelKey(liveVariant, "channel")),
			fmt.Sprintf("order routed to %s channel account %s instead of the EPay test upstream", code, account))
	}
	amount, expected := scenarioOrder(d.history.Scenario)
	require(code == expected, fmt.Sprintf("order %s routed to %s, expected %s", order, code, expected))
	require(money == amount, "gateway order amount differs from scenario")
	return order, code, money
}

func (t tradeRun) baseline() {
	d := t.d
	k := d.scope + "/" + t.name
	t.step("余额基线", func() {
		snap := d.balanceSnapshotFrom(k+"/before", d.waitForIdleBalances())
		d.put("balances/"+k, snap)
		d.evidence("before", snap)
		if !d.native() && units(obj(snap["seller_portal"]), "available_usdt_micro") == 0 {
			stop("缺样本：the seller has no available USDT. Check the standard deposit step in setup seller")
		}
	})
}

func (d *driver) createEPayLink(proto string, params url.Values) (link, tradeNo string) {
	if proto == "v2" {
		reply := d.epay(proto, "/api/pay/create", params)
		return str(reply, "pay_info"), str(reply, "trade_no")
	}
	reply := d.epay(proto, "/mapi.php", params)
	field := "payurl"
	if reply[field] == nil || reply[field] == "" {
		field = "qrcode"
	}
	return str(reply, field), str(reply, "trade_no")
}

func (d *driver) trade(name, proto string) tradeRun {
	amount, _ := scenarioOrder(d.history.Scenario)
	t := tradeRun{d: d, name: name, proto: proto, number: d.key(d.scope + "/" + name)}
	k := d.scope + "/" + name
	t.baseline()
	t.step("下单与冻结", func() {
		d.refreshStaleMarket()
		v := d.createParams(t.number, amount)
		var link, replyTradeNo string
		if d.history.Scenario == cashierSubmit || d.history.Scenario == domainPoolScenario {
			link = d.submitEPay(proto, v)
			d.put("submit-link/"+k, link)
		} else {
			link, replyTradeNo = d.createEPayLink(proto, v)
		}
		order, code, money, tradeNo := t.readOrderRoute()
		require(replyTradeNo == "" || replyTradeNo == tradeNo, "merchant create returned a different platform trade number")
		d.put("channel/"+k, code)
		d.put("amount/"+k, money)
		d.put("trade-no/"+k, tradeNo)
		d.evidence("trade_no", tradeNo)
		// Keep the simulator instruction usable after an order leaves the ready state.
		d.put("cashier/"+k, d.cashier(link, false))
		// /orders pages oldest first, so a long-lived demo merchant cannot find a
		// new order there. Resolve the ID by merchant number, then check the bot view.
		app := d.required("app/" + proto)
		view := d.bot(k+"/order", "/order "+app+" "+order)
		require(regexp.MustCompile("^"+regexp.QuoteMeta(order)+" · 应用 "+regexp.QuoteMeta(app)+" · 业务 "+regexp.QuoteMeta(d.required("business"))+" · 商户单号 "+regexp.QuoteMeta(t.number)+" · 平台单号 "+regexp.QuoteMeta(tradeNo)+" · ").MatchString(view), "bot order view differs from the created order")
		d.put("order/"+k, order)
		hold := d.ledgerTrade(order)
		require(hold != nil && str(hold, "status") == "RESERVED" && str(hold, "seller_account_id") == d.required("seller-account") && str(hold, "account_id") == d.required("merchant-account"), "not the expected frozen order")
		var base object
		d.read("balances/"+k, &base)
		require(units(d.sellerBalance(), "available_usdt_micro") == num(base, "seller")-num(hold, "escrow_usdt"), "seller Q was not reserved")
		d.evidence("seller_hold_platform_quote_and_ledger_posting", hold)
	})
	t.link = d.required("cashier/" + k)
	t.order = d.required("order/" + k)
	if !d.read("channel/"+k, &t.channel) || !d.read("amount/"+k, &t.amount) {
		t.step("订单通道", func() {
			order, code, money, _ := t.readOrderRoute()
			require(order == t.order, "saved order differs from payment order")
			d.put("channel/"+k, code)
			d.put("amount/"+k, money)
		})
		t.channel, t.amount = d.required("channel/"+k), d.required("amount/"+k)
	}
	return t
}
func (t tradeRun) paid(copies int) {
	d := t.d
	t.step("收银与主动查单", func() {
		if copies > 1 {
			t.setScenario(object{"callback_copies": copies})
		}
		d.cashier(t.link, true)
		t.observePaid(copies)
	})
}

func (t tradeRun) observePaid(copies int) {
	d := t.d
	d.waitFor("acknowledged callback copies and ledger OrderPaid", 60*time.Second, func() bool {
		matches := t.acknowledgedCallbacks()
		if len(matches) > 0 {
			event := str(matches[0], "event_id")
			for _, r := range matches[1:] {
				require(str(r, "event_id") == event, "callback copy event ID mismatch")
			}
		}
		v := d.ledgerTrade(t.order)
		if len(matches) >= copies && v["paid_verified_at"] != nil {
			require(t.recordPaidEvidence(), "OrderPaid evidence mismatch")
			d.evidence("upstream_callbacks", matches)
			d.chainEvidence(t.order)
			return true
		}
		return false
	})
}
func (t tradeRun) acknowledgedCallbacks() []object {
	d := t.d
	var rows []object
	decode(d.sim("GET", "/__test/deliveries", nil), &rows)
	matches := []object{}
	for _, r := range rows {
		if r["account_id"] == simulatorAccount(t.channel) && r["order_id"] == t.order && r["ack"] == true {
			matches = append(matches, r)
		}
	}
	return matches
}
func (t tradeRun) recordPaidEvidence() bool {
	d := t.d
	paid := d.rows("ledger", "ledger_trade_payments", "SELECT source_event_id,source_sequence,expected_version,paid_verified_at,encode(query_evidence_sha256,'hex') AS query_evidence_sha256 FROM ledger_trade_payments WHERE order_id=$1", t.order)
	events := d.rows("payment", "payment_outbox", "SELECT event_id,sequence FROM payment_outbox WHERE event_type='OrderPaid' AND order_id=$1", t.order)
	if len(paid) == 0 || len(events) == 0 {
		return false
	}
	require(len(paid) == 1 && len(events) == 1 && paid[0]["source_event_id"] == events[0]["event_id"] && paid[0]["source_sequence"] == events[0]["sequence"], "OrderPaid evidence mismatch")
	d.evidence("active_query_and_OrderPaid", paid)
	return true
}
func (t tradeRun) terminal(status string) object {
	return t.terminalWithin(status, t.afterWaitLimit(2*time.Minute))
}
func (t tradeRun) terminalWithin(status string, limit time.Duration) object {
	d := t.d
	if status == "RELEASED" {
		limit = d.releaseWaitLimit(d.ledgerTrade(t.order), time.Now(), limit)
	}
	d.waitFor(status, limit, func() bool { return d.ledgerTrade(t.order)["status"] == status })
	return d.chainEvidence(t.order)
}

func riskReleaseAt(trade object) time.Time {
	at, err := time.Parse(time.RFC3339Nano, str(trade, "risk_release_at"))
	check(err)
	return at
}

func (d *driver) releaseWaitLimit(trade object, now time.Time, minimum time.Duration) time.Duration {
	remaining := d.riskHold()
	if trade["risk_release_at"] != nil {
		remaining = riskReleaseAt(trade).Sub(now)
	}
	return max(minimum, remaining+time.Minute)
}

// A real unpaid wait can outlive both sessions used to read balances.
func (t tradeRun) closingBalance(label string) object {
	if t.timing.abi == 4 {
		t.d.login("seller")
		if time.Since(t.d.merchantLoginAt) >= 30*time.Minute {
			t.d.loginMerchantBot(t.d.scope)
		}
	}
	return t.d.balanceSnapshot(label)
}

func (t tradeRun) finish(released bool) object {
	d := t.d
	k := d.scope + "/" + t.name
	var before object
	require(d.read("balances/"+k, &before), "missing baseline")
	after := normalized(t.closingBalance(k + "/after/" + id()))
	h := d.ledgerTrade(t.order)
	q, n, f := num(h, "escrow_usdt"), num(h, "recipient_usdt"), num(h, "platform_fee_usdt")
	require(q == n+f, "Q differs from N+F")
	if !released {
		q, n, f = 0, 0, 0
	}
	d.evidence("after", after)
	if d.liveEPay {
		delta := object{}
		for _, balance := range []string{"seller", "merchant", "ledger_fee_accounts"} {
			delta[balance] = num(after, balance) - num(before, balance)
		}
		d.evidence("balance_delta_usdt_micro", delta)
	}
	checkBalanceDelta(before, after, -q, n, f)
	return after
}

func checkBalanceDelta(before, after object, seller, merchant, fees int64, detail ...string) {
	msg := "unexpected change in the seller's available balance, the merchant's available balance or the total balance of the three fee accounts"
	if len(detail) > 0 {
		msg += ". " + detail[0]
	}
	require(num(after, "seller")-num(before, "seller") == seller && num(after, "merchant")-num(before, "merchant") == merchant &&
		num(after, "ledger_fee_accounts")-num(before, "ledger_fee_accounts") == fees, msg)
}
func (t tradeRun) release() object { return t.releaseStep(true) }

// Without balances the step checks the journal, the authorization and the
// independent observation only; another scenario measures the deltas.
func (t tradeRun) releaseStep(balances bool) object {
	step := t.step("风控到期与独立放币", func() {
		h := t.terminal("RELEASED")
		t.checkRelease(h, t.d.liveEPay)
		if balances {
			t.finish(true)
		}
	})
	if !balances {
		return nil
	}
	return obj(step.Evidence["after"])
}
func (t tradeRun) checkRelease(h object, recordObservations bool) {
	require(h["risk_release_at"] != nil && num(h, "released_seq") > num(h, "reserve_seq"), "missing release journal")
	auth := t.d.rows("reconciliation", "reconciliation_authorizations/outbox", "SELECT a.authorization_id,a.control_version,a.issued_at,o.sequence FROM reconciliation_authorizations a JOIN reconciliation_outbox o ON o.event_id=a.authorization_id WHERE a.order_id=$1 AND a.event_type='TradeReleaseAuthorized'", t.order)
	require(len(auth) == 1, "expected one independent release authorization")
	issued, e := time.Parse(time.RFC3339Nano, str(auth[0], "issued_at"))
	check(e)
	require(!issued.Before(riskReleaseAt(h)), "release authorization predates risk deadline")
	calls := t.d.rows("reconciliation", "reconciliation_verification_evidence", "SELECT id,verified_at FROM reconciliation_verification_evidence WHERE order_id=$1 AND eligible AND operation='query_payment' AND convert_from(record_json,'UTF8')::jsonb->>'Outcome'='paid'", t.order)
	require(len(calls) > 0, "missing independent paid verification")
	t.d.evidence("reconciliation_release", auth)
	if recordObservations {
		t.d.evidence("independent_paid_observations", calls)
	}
}
func (t tradeRun) notify() {
	t.step("商户验签回执", func() {
		t.awaitNotification(t.d.required("trade-no/" + t.d.scope + "/" + t.name))
	})
}

func (t tradeRun) awaitNotification(tradeNo string) {
	t.d.waitFor("signed merchant notification", 90*time.Second, func() bool {
		var rs []receipt
		decode(t.d.fixtureRecord("notifications.json"), &rs)
		for _, r := range rs {
			if r.MerchantOrder == t.number && r.Trade == tradeNo && r.Money == t.amount && r.PID == t.d.required("pid/"+t.proto) {
				t.d.evidence("merchant_receipt", r)
				return true
			}
		}
		return false
	})
}

// The simulator accepts at most 30 days of addtime backdating. At the real
// v4 deadline the order already satisfies the upstream age check.
func unpaidSimulatorFields(secondsFromCreation int64) object {
	return object{"query_addtime_backdate_seconds": min(secondsFromCreation+120, 30*24*60*60)}
}

func (t *tradeRun) backdateUnpaid() {
	t.readEPayOrderTiming()
	seconds := t.unpaidSecondsFromCreation()
	fields := unpaidSimulatorFields(seconds)
	merchantRace := t.timing.abi == 4 && (t.d.history.Scenario == "cancel" || t.d.history.Scenario == kLedgerCancelEvent)
	// On resume within the hold, never briefly re-enable normal queries.
	holdAt := t.timing.unpaidAt().Add(-time.Minute)
	if !merchantRace || time.Now().Before(holdAt) {
		t.setScenario(fields)
	}
	t.d.evidence("未付超时（秒）", seconds)
	t.d.evidence("模拟器场景", fields)
	if t.timing.abi != 4 {
		return
	}
	threshold := t.timing.unpaidAt().Add(2 * time.Minute)
	if !merchantRace {
		t.waitUntil(threshold)
		return
	}
	// Payment polls at the unpaid threshold. Both observations could finish
	// during the 120s slack, before the merchant close or the late cashier.
	t.d.evidence("simulator_query_hold", object{"from": holdAt, "api_fault": "malformed", "until": "merchant close"})
	t.reportWait(threshold)
	t.d.sleepUntil(holdAt)
	t.setScenario(object{"query_addtime_backdate_seconds": fields["query_addtime_backdate_seconds"], "api_fault": "malformed"})
	t.d.sleepUntil(threshold)
}

const cancellationObservations = `SELECT id,verified_at,convert_from(record_json,'UTF8')::jsonb->>'Outcome' AS outcome,
	convert_from(record_json,'UTF8')::jsonb->>'Kind' AS kind,
	to_jsonb(e)->>'late_payment_window_seconds' AS late_payment_window_seconds
	FROM reconciliation_verification_evidence AS e
	WHERE order_id=$1 AND eligible AND operation='query_payment'`

func (t tradeRun) observations() []object {
	return t.d.rows("reconciliation", "reconciliation_verification_evidence", cancellationObservations+" ORDER BY verified_at,id", t.order)
}

func (t tradeRun) awaitFirstUnpaid(configured string, limit time.Duration) (latePaymentTiming, []object) {
	d := t.d
	var rows []object
	var first object
	d.waitFor("first independent closed/unpaid", t.firstUnpaidLimit(limit), func() bool {
		rows = t.observations()
		for _, r := range rows {
			if r["outcome"] == "closed_unpaid" {
				first = r
				return true
			}
		}
		return false
	})
	timing := unpaidObservationTiming(first, configured)
	d.evidence("first_observation", rows)
	d.evidence("late_payment_window", object{"window": timing.window.String(), "source": timing.source,
		"margin": timing.margin.String(), "deadline": timing.deadline})
	return timing, rows
}

func unpaidObservationTiming(first object, configured string) latePaymentTiming {
	observed, err := time.Parse(time.RFC3339Nano, str(first, "verified_at"))
	check(err)
	timing, err := lateWindowTiming(observed, first["late_payment_window_seconds"], configured)
	check(err)
	return timing
}

func (t tradeRun) awaitUnpaidCancellation(configured string) (object, time.Duration) {
	timing, _ := t.awaitFirstUnpaid(configured, 2*time.Minute)
	return t.terminalWithin("CANCELLED", t.afterWaitLimit(max(2*time.Minute, timing.observationTimeout()))), timing.window
}

// Payment may start the release review first, so either kind of paid evidence counts.
func paidAfterFirst(rows []object) bool {
	unpaid := false
	for _, r := range rows {
		switch r["outcome"] {
		case "closed_unpaid":
			require(!unpaid, "second unpaid observation already occurred")
			unpaid = true
		case "paid":
			if unpaid {
				return true
			}
		}
	}
	return false
}

func checkUnpaidSeparation(rows []object, window time.Duration) {
	var first, last time.Time
	count := 0
	for _, r := range rows {
		if r["outcome"] == "closed_unpaid" {
			v, err := time.Parse(time.RFC3339Nano, str(r, "verified_at"))
			check(err)
			if count == 0 {
				first = v
			}
			count++
			last = v
		}
	}
	require(count >= 2 && last.Sub(first) >= window, "missing two separated closed/unpaid observations")
}

func (t tradeRun) inferredCloseEvidence() {
	d := t.d
	audits := d.facts("payment", "关单审计", `SELECT id,action,occurred_at FROM payment_audit_logs
		WHERE target_id=$1 AND action='order.close_skipped_unsupported'`, t.order)
	require(len(audits) > 0, "missing unsupported close audit")
	queries := d.facts("payment", "超时推定关单的查单记录", `SELECT exchange_id,upstream_code,occurred_at FROM payment_gateway_executions
		WHERE order_id=$1 AND operation='query_payment' AND category='succeeded' AND upstream_code='timeout_inferred_close' ORDER BY occurred_at`, t.order)
	require(len(queries) > 0, "missing timeout-inferred query completion")
	events := d.facts("payment", "取消核验请求", `SELECT event_id,sequence FROM payment_outbox
		WHERE order_id=$1 AND event_type='OrderCancellationVerificationRequested'`, t.order)
	require(len(events) > 0, "missing cancellation verification request")
}

func (t *tradeRun) merchantClose(late bool) {
	d := t.d
	t.readEPayOrderTiming()
	if t.timing.abi == 4 {
		// Older checkpoints can already contain the merchant close.
		t.step("Wait for the unpaid simulator order", t.backdateUnpaid)
	}
	t.step("关单", func() {
		if t.timing.abi != 4 {
			t.backdateUnpaid()
		}
		if late {
			d.rows("reconciliation", "database forward warm-up", "SELECT 1 AS ok")
		}
		d.epay("v2", "/api/pay/close", url.Values{"out_trade_no": {t.number}})
	})
	if t.timing.abi == 4 {
		t.step("Restore simulator queries after the merchant close", func() {
			t.setScenario(unpaidSimulatorFields(t.unpaidSecondsFromCreation()))
		})
	}
}

func (d *driver) cancel(late bool) {
	name := "未付"
	if late {
		name = "迟付"
	}
	t := d.trade(name, "v2")
	configured := d.env("reconciliation")[lateWindowEnv]
	t.merchantClose(late)
	if !late {
		if d.scope == kLedgerCancelEvent {
			t.archiveCancellationWork(true)
		}
		t.step("二次未付核验并归还", func() {
			_, window := t.awaitUnpaidCancellation(configured)
			if d.scope == kLedgerCancelEvent {
				t.checkCancellationProjection()
			}
			rows := t.observations()
			// Keep the existing one-second tolerance for the merchant close scenario.
			checkUnpaidSeparation(rows, window-time.Second)
			d.evidence("independent_observations", rows)
			t.inferredCloseEvidence()
			t.finish(false)
		})
		return
	}
	t.step("两次观察之间迟付", func() {
		timing, rows := t.awaitFirstUnpaid(configured, time.Minute)
		if !paidAfterFirst(rows) {
			check(timing.checkDeadline(time.Now()))
			d.cashier(t.link, true)
			limit := d.releaseWaitLimit(d.ledgerTrade(t.order), time.Now(), timing.observationTimeout())
			d.waitFor("independent paid observation after late payment", t.afterWaitLimit(limit), func() bool {
				rows = t.observations()
				return paidAfterFirst(rows)
			})
		}
		d.evidence("independent_observations", rows)
		d.chainEvidence(t.order)
		t.inferredCloseEvidence()
		require(d.ledgerTrade(t.order)["status"] != "CANCELLED" && len(d.rows("ledger", "ledger_trade_authorizations", "SELECT source_event_id FROM ledger_trade_authorizations WHERE order_id=$1 AND event_type='TradeCancellationAuthorized'", t.order)) == 0, "late payment released escrow as unpaid")
		d.evidence("after", t.closingBalance(d.scope+"/late"))
	})
	t.release()
	t.step("无取消授权", func() {
		auth := d.facts("reconciliation", "取消授权", `SELECT authorization_id FROM reconciliation_authorizations
			WHERE order_id=$1 AND event_type='TradeCancellationAuthorized'`, t.order)
		require(len(auth) == 0, "cancellation authorization issued for late payment")
	})
}
func (d *driver) refund(after bool) {
	t := d.refundTrade("退款", "v2")
	t.paid(1)
	branch := "PRE_RELEASE"
	if after {
		t.release()
		branch = "POST_RELEASE"
	}
	// Check the intended branch before the command. A lost response can be
	// replayed even after payment has already reserved this refund.
	t.step("核对退款前担保", func() {
		h := d.ledgerTrade(t.order)
		require(after && h["status"] == "RELEASED" || !after && h["status"] == "RESERVED" && h["released_seq"] == nil, "wrong trade state before merchant refund")
	})
	step := t.step("商户申请人工退款", func() {
		_, reply := d.signedEPay("v2", "/api/pay/refund", t.refundParams())
		require(num(reply, "code") == -1 && reply["msg"] == "退款已受理，等待处理" && reply["out_refund_no"] == t.number, "missing signed manual refund acceptance")
		d.evidence("refund_id", str(reply, "refund_no"))
	})
	refund := str(step.Evidence, "refund_id")
	post := t.manualRefund(refund)
	t.step("核对退款分支与余额", func() {
		require(post["branch"] == branch, "wrong refund reservation branch")
		t.noUpstreamRefund()
		t.finish(false)
	})
	t.step("商户查询退款终态", func() {
		reply := d.epay("v2", "/api/pay/refundquery", url.Values{"out_refund_no": {t.number}})
		require(reply["refund_no"] == refund && reply["out_refund_no"] == t.number && reply["money"] == t.amount, "signed refund query differs from settled refund")
	})
}
func (t tradeRun) refundParams() url.Values {
	return url.Values{"out_trade_no": {t.number}, "out_refund_no": {t.number}, "money": {t.amount}}
}

func (t tradeRun) registerDispute(after bool) {
	d := t.d
	t.step("登记争议与双方举证", func() {
		r := d.browser("operations").write("dispute", "/disputes", func() object {
			h := d.ledgerTrade(t.order)
			d.evidence("登记前的订单担保", h)
			if after {
				require(h["status"] == "RELEASED" && num(h, "released_seq") > 0, "a post-release dispute requires an order whose escrow has already been released")
			} else {
				require(h["released_seq"] == nil, "dispute needs original escrow")
			}
			recipient := d.bot("recipient-order", "/order "+d.required("app/"+t.proto)+" "+t.order)
			return object{"order_id": t.order, "escrow_reservation_id": str(h, "escrow_reservation_id"), "expected_control_version": num(h, "control_version"), "reason": "核对本单收款状态", "evidence": object{"recipient_evidence": b64.EncodeToString([]byte(recipient)), "investigation": "商户本人订单查询记录"}}
		})
		di := str(r, "dispute_id")
		d.put("dispute/"+t.order, di)
		d.evidence("dispute_id", di)
		b := d.browser("seller")
		p := "/accounts/" + d.required("seller-account")
		record := b.api("GET", p+"/orders/"+t.order, "", nil)
		path := p + "/disputes/" + di
		v := b.api("GET", path, "", nil)
		b.write("seller-evidence", path+"/evidence", func() object {
			return object{"expected_evidence_version": num(v, "evidence_version"), "evidence": b64.EncodeToString(encoded(record))}
		})
	})
}
func (d *driver) dispute() {
	t := d.trade("争议", "v1")
	t.paid(1)
	t.registerDispute(false)
	t.step("裁决双批与复核", func() {
		p := "/disputes/" + d.required("dispute/"+t.order)
		d.browser("risk").approve("ruling", "payment", p+"/rulings", "/dispute-rulings", object{"expected_control_version": num(d.ledgerTrade(t.order), "control_version"), "outcome": "release_to_original_recipient", "reason": "双方真实订单记录一致"})
		t.terminal("RELEASED")
		t.finish(true)
	})
}

var scenarios = map[string]func(*driver){
	approvalVisibility:          (*driver).checkChannelApproval,
	channelConfigKeys:           (*driver).checkChannelApproval,
	gatewayExecutions:           (*driver).gatewayExecutionCounts,
	riskExtensionPlatform:       recoveryScenario((*driver).runRiskExtensionPlatform),
	riskExtensionSellerRejected: recoveryScenario((*driver).runRiskExtensionSellerRejected),
	riskExtensionSuperseded:     recoveryScenario((*driver).runRiskExtensionSuperseded),
	mismatchReverify:            recoveryScenario((*driver).runMismatchReverify),
	mismatchRefund:              recoveryScenario((*driver).runMismatchRefund),
	mismatchRefundFailed:        recoveryScenario((*driver).runMismatchRefundFailed),

	ledgerAdjustment:     (*driver).runLedgerAdjustment,
	ledgerApprovalsInbox: (*driver).runLedgerApprovalsInbox,
	ledgerReadOnlyExit:   (*driver).runLedgerReadOnlyExit,
	ledgerCarryover:      (*driver).runLedgerCarryover,
	kQueryTransient:      (*driver).runKQueryTransient,
	kLedgerCancelEvent:   func(d *driver) { d.cancel(false) },
	disputePaidRelease:   (*driver).runDisputePaidRelease,
	disputePaidRefund:    (*driver).runDisputePaidRefund,
	disputePaidRace:      (*driver).runDisputePaidRace,
	disputeReturn:        (*driver).runDisputeReturn,
	disputeReturnPaid:    func(d *driver) { d.disputeRefund(false, true) },

	a145NeverSent:     (*driver).runA145NeverSent,
	a145StaleBinding:  (*driver).runA145StaleBinding,
	a145UnpaidBeforeT: (*driver).runA145UnpaidBeforeT,
	a145LatePayment:   (*driver).runA145LatePayment,
	a145Refusals:      (*driver).runA145Refusals,
	a144NotSent:       (*driver).runA144NotSent,
	a144NotFound:      (*driver).runA144NotFound,
	livePhase:         (*driver).runLiveEPay,
	cashierSubmit:     (*driver).runCashierSubmit,
	"coverage":        (*driver).coverage,
	"seller-offline":  (*driver).sellerOffline,
	"bot-notices":     (*driver).botNotices,
	"statement":       (*driver).statement,
	"archived-work":   (*driver).archivedWork,
	"main":            func(d *driver) { d.releasedTrade(1) },
	"duplicates": func(d *driver) {
		d.releasedTrade(3)
		d.duplicateEnvelope()
		d.staleAuthorization()
	},
	"cancel":                        func(d *driver) { d.cancel(false); d.cancel(true) },
	"refund-insufficient":           (*driver).insufficient,
	"manual-refund":                 (*driver).platformRefundSuccess,
	"manual-refund-failure":         (*driver).platformRefundFailure,
	"late-payment":                  (*driver).latePayment,
	"settle-refunds":                (*driver).settleRefunds,
	"refund-before-release":         func(d *driver) { d.refund(false) },
	"refund-after-release":          func(d *driver) { d.refund(true) },
	"dispute":                       (*driver).dispute,
	"dispute-refund-before-release": func(d *driver) { d.disputeRefund(false, false) },
	"dispute-refund-after-release":  func(d *driver) { d.disputeRefund(true, false) },
}

func (d *driver) releasedTrade(copies int) {
	t := d.trade("担保", "v1")
	t.paid(copies)
	t.notify()
	t.release()
}

func (d *driver) run(s string) {
	var complete bool
	if s == ledgerApprovalsInbox {
		d.selectInboxRun()
		// An unrelated staff login failure must not strand a crashed drill.
		d.ledgerControl().recoverInterruptedInbox()
	}
	if s == domainPoolScenario {
		require(d.poolPublicAddr != "", "domain-pool requires native prepare or demo-config --domain-pool")
	}
	if s == domainPoolScenario || isMultiBot(s) {
		// Keep the same private write checkpoints until restoration succeeds.
		run := d.value(s+"/run", id)
		if d.read("finished/"+s+"/"+run, &complete) && complete {
			run = id()
			d.history.Started = time.Now().UTC().Format(time.RFC3339)
			d.history.Steps = nil
			d.put(s+"/run", run)
		}
		d.scope = s + "/" + run
	}
	if s == "settle-refunds" {
		scenarios[s](d)
		return
	}
	if d.read("finished/"+d.scope, &complete) && complete {
		if s == livePhase {
			d.disableLiveEPay()
		}
		return
	}

	switch s {
	case approvalVisibility, channelConfigKeys, gatewayExecutions:
		scenarios[s](d)
		d.put("finished/"+d.scope, true)
		return
	}
	if !isMultiBot(s) && !isLedgerScenario(s) {
		d.selectRoleBots()
	}
	if isLedgerScenario(s) {
		d.liveStep("Ledger staff sessions", func() {
			staff := []string{"finance", "approver1", "approver3"}
			switch s {
			case ledgerAdjustment:
				staff = []string{"finance", "approver1", "approver2", "approver3", "seller"}
			case ledgerApprovalsInbox:
				staff = []string{"finance", "risk", "approver1", "approver2"}
			case ledgerReadOnlyExit:
				staff = []string{"risk", "approver1", "approver2", "approver3"}
			}
			for _, n := range staff {
				d.login(n)
			}
		})
	} else if upstreamScenarios[s] == nil && !isMultiBot(s) {
		d.orderSessions(s)
	}
	scenarios[s](d)
	d.put("finished/"+d.scope, true)
}

func (d *driver) orderSessions(s string) {
	d.liveStep("场景会话与行情", func() {
		d.required("seller-account")
		d.required("merchant-account")
		d.login("seller")
		d.login("operations")
		d.loginMerchantBot(s)
		d.refreshMarket()
	})
}

func (d *driver) loginMerchantBot(s string) {
	// IAM ends an idle Telegram session after 30 minutes. A merchant logs in
	// again with /start, which is idempotent for an existing registration.
	reply := d.bot(fmt.Sprintf("session/%s/%d", s, time.Now().UnixNano()), "/start")
	if !strings.Contains(reply, "注册或登录已完成") {
		// IAM counts every /start for this user (setup and earlier scenarios
		// included), so the driver's local estimate can be short. Retry once
		// after a full registration window.
		_, window := startPolicy(d.env("iam"))
		d.trace(fmt.Sprintf("merchant /start was rejected, waiting one full registration window (%s) before retrying once", window+startMargin))
		d.sleep(window + startMargin)
		reply = d.bot(fmt.Sprintf("session/%s/%d", s, time.Now().UnixNano()), "/start")
	}
	require(strings.Contains(reply, "注册或登录已完成"), "merchant Telegram login refused")
	d.merchantLoginAt = time.Now()
}

// This branch can resume after an independently authorized spend of the recipient funds.
func (d *driver) insufficient() {
	t := d.refundTrade("余额不足样本", "v2")
	t.paid(1)
	t.release()
	t.step("可用不足时不先退法币", func() {
		balance := d.bot("insufficient/balance/"+id(), "/balance")
		available := micro(capture(`(?m)^可用 ([0-9]+\.[0-9]{6})$`, balance))
		hold := d.ledgerTrade(t.order)
		n := num(hold, "recipient_usdt")
		d.evidence("required_N", n)
		d.evidence("merchant_available", available)
		require(str(hold, "status") == "RELEASED", "negative sample must still be released")
		if available >= n {
			stop("缺样本：escrow for this order has been released. Resume the negative scenario after the merchant independently spends enough to bring the available balance below N")
		}
		_, reply := d.signedEPay("v2", "/api/pay/refund", t.refundParams())
		require(num(reply, "code") == -1, "expected negative EPay refund receipt")
		switch reply["msg"] {
		case "当前状态不允许此操作":
			// Payment maps a definitive ledger refusal to FailedPrecondition.
		case "退款已受理，等待处理":
			require(reply["out_refund_no"] == t.number, "wrong reserving refund receipt")
			d.evidence("accepted_refund_id", str(reply, "refund_no"))
		default:
			stop("unexpected EPay refund refusal")
		}
		d.evidence("epay_reply", reply["msg"])
		var refused object
		d.waitFor("definitive refund reserve refusal", time.Minute, func() bool {
			rows := d.rows("payment", "rejected refund reservation", `SELECT f.id,f.status,f.stage,a.action,
				f.data ? 'reservation' AS reserved,f.data ? 'upstream_refund_id' AS sent
				FROM payment_refunds f JOIN payment_audit_logs a ON a.target_type='refund' AND a.target_id=f.id::text
				WHERE f.order_id=$1 AND f.out_refund_no=$2 AND f.mode='manual' AND a.action='refund.reserve_rejected_FailedPrecondition' AND a.result='failed'`, t.order, t.number)
			if len(rows) == 0 {
				return false
			}
			refused = oneFact(rows, "refused refund")
			d.evidence("refused_reservation", refused)
			return true
		})
		require(refused["stage"] == "stopped" && num(refused, "status") == 1 && refused["reserved"] == false && refused["sent"] == false, "refund advanced past failed reservation")
		if reply["refund_no"] != nil {
			require(reply["refund_no"] == refused["id"], "refusal is for a different refund")
		}
		require(len(t.reservations()) == 0, "unexpected debit reservation")
		require(len(d.facts("payment", "卖方退款凭证", "SELECT id FROM payment_seller_refund_evidence WHERE refund_id=$1", str(refused, "id"))) == 0, "seller evidence exists for a refused reservation")
		t.noUpstreamRefund()
		end := d.chainEvidence(t.order)
		require(end["status"] == "RELEASED" && end["latest_seq"] == hold["latest_seq"], "reservation refusal changed the trade")
	})
}
