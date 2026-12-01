package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	smokeCurrent = "smoke/current"
	smokeAmount  = "1.00"
	smokeIdle    = "smoke requires an otherwise idle demo merchant and seller"
)

// The run ID is also the merchant order number. It is durable before any send.
func (d *driver) smoke(fresh bool) {
	// An empty state still needs setup to pin its channel selection. Do not
	// turn it into a legacy two-channel state by allocating an order number.
	if len(d.data) == 0 {
		d.liveStep("Preconditions", func() { stop("smoke requires an existing setup state") })
	}

	k, _ := d.demoEnvironment.(*kubeEnvironment)
	startForwards := func() {
		if k != nil && len(k.forwards) == 0 {
			k.startServiceForwards(smokeForwards)
		}
	}
	number := d.selectSmokeRun(fresh, startForwards)
	t := tradeRun{d: d, proto: "v2", number: number, amount: smokeAmount, channel: md5Channel}
	d.liveStep("Preconditions", func() {
		d.evidence("out_trade_no", number)
		var abandoned string
		if d.read(d.scope+"/abandoned", &abandoned) {
			d.evidence("abandoned_out_trade_no", abandoned)
		}
		d.prepareSmoke(k, startForwards)
	})
	d.step("Baseline", func() {
		before := d.smokeBaseline()
		d.checkPublicBalance(before)
		d.evidence("balances_usdt_micro", before)
	})
	before := obj(d.active.Evidence["balances_usdt_micro"])
	d.step("Create", func() {
		d.refreshStaleMarket()
		params := d.createParams(number, smokeAmount)
		params.Set("name", "Demo smoke payment")
		reply := d.smokeEPay("/api/pay/create", params)
		require(reply["out_trade_no"] == number, "create returned a different merchant order number")
		d.evidence("trade_no", str(reply, "trade_no"))
		d.put(d.scope+"/instruction", str(reply, "pay_info"))
	})
	tradeNo := str(d.active.Evidence, "trade_no")
	d.step("Route", func() {
		row := oneFact(d.orderRouteRows("v2", number), "smoke payment route")
		d.evidence("payment_order", row)
		require(row["trade_no"] == tradeNo, "platform trade number differs from payment order")
		require(row["channel_code"] == md5Channel && row["channel_account_id"] == d.required("uuid/channel") && num(row, "amount_minor") == 100, "unexpected smoke channel, channel account or amount")
		d.put(d.scope+"/cashier", d.resolveCashier(d.required(d.scope+"/instruction")))
	})
	t.order = str(obj(d.active.Evidence["payment_order"]), "order_id")
	d.step("Reserve", func() {
		h := d.smokeReservation(t.order)
		require(h["status"] == "RESERVED" && h["seller_account_id"] == d.required("seller-account") && h["account_id"] == d.required("merchant-account"), "missing RESERVED posting for the expected seller and merchant")
		require(num(h, "escrow_usdt") == num(h, "recipient_usdt")+num(h, "platform_fee_usdt"), "Q differs from N+F")
		d.evidence("reservation", h)
	})
	hold := obj(d.active.Evidence["reservation"])
	d.step("Pay", func() {
		link := d.required(d.scope + "/cashier")
		require(d.simulatorLink(link), "saved cashier must point to the configured simulator")
		if d.data[d.scope+"/paid-cashier"] == nil {
			d.cashier(link, true)
			// The simulator treats a repeated POST after a lost response as already paid.
			d.put(d.scope+"/paid-cashier", true)
		}
		// Without a callback, payment schedules its next unpaid-order query up to
		// ten minutes out. Allow another two minutes for publication and ledger verification.
		deadline := time.Now().Add(12 * time.Minute)
		for d.smokeReservation(t.order)["paid_verified_at"] == nil || !t.recordPaidEvidence() {
			require(time.Now().Before(deadline), "timed out waiting for payment query and ledger verification")
			d.pause(5 * time.Second)
		}
		if matches := t.acknowledgedCallbacks(); len(matches) > 0 {
			d.evidence("upstream_callbacks", matches)
		} else {
			d.evidence("upstream_callbacks", "not acknowledged, advanced by query")
		}
	})
	d.step("Release", func() {
		h := d.smokeReservation(t.order)
		limit := d.releaseWaitLimit(h, time.Now(), 2*time.Minute)
		d.waitFor("RELEASED", limit, func() bool {
			h = d.smokeReservation(t.order)
			return h["status"] == "RELEASED"
		})
		d.evidence("reservation", h)
		t.checkRelease(h, true)
	})
	d.step("Balances", func() {
		after := d.smokeBalances()
		d.evidence("balances_usdt_micro", after)
		d.checkPublicBalance(after)
		require(num(after, "open_reservations") == 0 && num(after, "held") == 0, smokeIdle)
		checkBalanceDelta(before, after, -num(hold, "escrow_usdt"), num(hold, "recipient_usdt"), num(hold, "platform_fee_usdt"), smokeIdle)
	})
	d.step("Notification", func() { t.awaitNotification(tradeNo) })
	d.step("Public query", func() {
		reply := d.smokeEPay("/api/pay/query", url.Values{"out_trade_no": {number}})
		require(fmt.Sprint(reply["status"]) == "1" && reply["money"] == smokeAmount && reply["type"] == "alipay" && reply["trade_no"] == tradeNo && reply["out_trade_no"] == number, "public query differs from the paid smoke order")
		d.evidence("verified_query", object{"status": reply["status"], "money": smokeAmount, "trade_no": tradeNo, "out_trade_no": number, "type": "alipay"})
	})
	d.clearSmokeRun(number)
	delete(d.data, smokeCurrent)
	d.save()
}

func (d *driver) selectSmokeRun(fresh bool, startForwards func()) string {
	var previous string
	d.read(smokeCurrent, &previous)
	require(previous == "" || canonicalID(previous), "invalid saved smoke run ID")
	number := previous
	if fresh && previous != "" {
		d.setSmokeReport(previous)
		d.liveStep("Preconditions", func() {
			d.evidence("out_trade_no", previous)
			// A create can have reached payment even when its reply was lost.
			if d.data["step/"+d.scope+"/Baseline"] != nil {
				startForwards()
				rows := d.orderRouteRows("v2", previous)
				var route result
				if d.read("step/"+d.scope+"/Route", &route) {
					require(len(rows) == 1 && rows[0]["order_id"] == obj(route.Evidence["payment_order"])["order_id"], "saved smoke order differs from payment evidence")
				}
				if len(rows) > 0 {
					order := str(oneFact(rows, "saved smoke order"), "order_id")
					require(d.smokeReservation(order)["status"] != "RESERVED", "cannot abandon a RESERVED smoke order")
				}
			}
			d.evidence("abandoned_out_trade_no", previous)
		})
		d.clearSmokeRun(previous)
		number = ""
	}
	if number == "" {
		number = id()
		if previous != "" {
			d.data["smoke/"+number+"/abandoned"] = encoded(previous)
		}
		d.put(smokeCurrent, number)
	}
	d.setSmokeReport(number)
	return number
}

func (d *driver) prepareSmoke(k *kubeEnvironment, startForwards func()) {
	for _, key := range []string{"app/v2", "pid/v2", "merchant-rsa", "merchant-account", "seller-account", "uuid/channel"} {
		d.required(key)
	}
	d.merchantRSA()
	d.pinSettings("smoke", "")
	if !d.native() {
		d.publicOrigin = kubeOrigin(publicOriginKey, "")
		require(strings.HasPrefix(d.publicOrigin, "https://"), publicOriginKey+" must be a canonical HTTPS origin for Kubernetes smoke")
		d.evidence("public_origin", d.publicOrigin)
	}
	var backend map[string]string
	if k != nil {
		// Only the public origins and environment mode are needed from backend.
		backend = k.data(k.namespaces["business"], "configmap", "backend-config")
		k.checkCashierOrigin()
	} else {
		backend = d.env("backend")
	}
	payment := d.env("payment")
	require(backend["AIPAY_ENVIRONMENT"] == "development" && payment["AIPAY_ENVIRONMENT"] == "development", "smoke requires backend and payment in development")
	d.requireGateways()
	if d.native() {
		require(d.env("reconciliation")["AIPAY_RECONCILIATION_UPSTREAM_GATEWAY_ADDRESS"] != "", "smoke requires the verification gateway")
	}
	d.configureOrigins(backend, k)
	startForwards()
	if k != nil {
		k.installSmokeKeys(backend)
	}
	d.checkSmokeChannel()
	if payment["AIPAY_PAYMENT_DEV_RATE_FILE"] != "" {
		d.refreshMarket()
	} else {
		d.trace("Using the existing market feed. Create requires a fresh quote.")
	}
}

func (d *driver) setSmokeReport(number string) {
	d.scope = "smoke/" + number
	d.history = report{Scenario: d.scope, Started: time.Now().UTC().Format(time.RFC3339), Logs: d.history.Logs}
	d.loadReport()
}

func (d *driver) clearSmokeRun(number string) {
	prefix := "smoke/" + number + "/"
	for key := range d.data {
		if strings.HasPrefix(key, prefix) || strings.HasPrefix(key, "step/"+prefix) {
			delete(d.data, key)
		}
	}
}

func (d *driver) checkPublicBalance(snapshot object) {
	reply := d.smokeEPay("/api/merchant/info", url.Values{})
	require(fmt.Sprint(reply["pid"]) == d.required("pid/v2") && fmt.Sprint(reply["status"]) == "1", "unexpected public merchant identity or status")
	money := str(reply, "money")
	d.evidence("public_merchant_available_usdt", money)
	require(micro(money) == num(snapshot, "merchant"), "public merchant balance differs from ledger; "+smokeIdle)
}

func (d *driver) smokeEPay(path string, params url.Values) object {
	create := path == "/api/pay/create"
	deadline := time.Now().Add(createPendingBudget)
	for attempt := 1; ; attempt++ {
		if create {
			d.checkSmokeChannel()
		}
		d.signEPay("v2", params)
		code, body, err := d.smokePost(path, params)
		if err != nil {
			require(create, "public EPay transport failed on "+path)
			if attempt == createTransportAttempts || d.ctx.Err() != nil {
				stop("create transport failed; order outcome may be unknown. Resume merchant order %s", params.Get("out_trade_no"))
			}
			d.trace("Create transport failed; resending the same merchant order number")
			continue
		}
		if create && code != http.StatusOK {
			stop("create returned HTTP %d. Check the fresh CNY quote, payment configuration and saved order outcome", code)
		}
		reply := d.epayReply("v2", path, code, body)
		if num(reply, "code") == 0 {
			return reply
		}
		require(create, path+" rejected the signed request")
		require(num(reply, "code") == -1 && reply["msg"] == epayPendingMessage, "create rejected the order. Check the fresh CNY quote and payment configuration")
		require(attempt < createTransportAttempts && time.Now().Before(deadline), "create is still pending. Resume the same merchant order")
		// Spread the remaining sends across the pending window, keeping the final
		// attempt available for an order that takes a full minute to become ready.
		d.pause(time.Until(deadline) / time.Duration(createTransportAttempts-attempt))
	}
}

func (d *driver) smokePost(path string, params url.Values) (int, []byte, error) {
	base, client := d.publicOrigin, publicHTTP
	if d.native() {
		base, client = "http://"+d.addresses().public, localHTTP
	}
	req, err := http.NewRequestWithContext(d.ctx, http.MethodPost, base+path, strings.NewReader(params.Encode()))
	check(err)
	if d.native() {
		req.Host = d.pool.api
		if req.Host == "" {
			req.Host = strings.TrimPrefix(d.origins.merchant, "https://")
		}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := d.doHTTP(client, req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	d.trace(fmt.Sprintf("POST %s → HTTP %d", path, res.StatusCode))
	problem := epayPoolProblem(req.Host, res.StatusCode, res.Header)
	if problem == "" && res.Header.Values("Kaivo-API-Base") != nil {
		problem = "EPay returned Kaivo-API-Base"
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		problem = fmt.Sprintf("EPay returned HTTP %d redirect", res.StatusCode)
	}
	if problem != "" {
		stop("%s. The order outcome may be unknown after the send", problem)
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	require(len(body) <= limit, "EPay response exceeds the size limit")
	return res.StatusCode, body, err
}
