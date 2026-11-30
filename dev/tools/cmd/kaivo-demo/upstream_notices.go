package main

import (
	"fmt"
	"strings"
	"time"

	pay "github.com/Kaivodev/protobuf/gen/go/aipay/payment/v1"
	"google.golang.org/protobuf/proto"
)

// The backend delivery table has no Telegram message ID. Correlate the event
// with its owner fact and its order-specific text, then compare destinations.
func (d *driver) routedNotice(event object, bot, prefix string, after int64) bool {
	if event == nil || event["sequence"] == nil {
		return false
	}
	rows := d.deliveries(event)
	private, group := merchantUser, demoGroup
	if bot == upstreamBot {
		private, group = sellerUser, sellerGroup
	}
	chats := map[int64]string{}
	for _, row := range rows {
		chat := num(row, "chat_id")
		require(row["bot"] == bot && (chat == private || chat == group) && chats[chat] == "", "unexpected account notice delivery destination")
		if row["status"] == "pending" {
			return false
		}
		require(row["status"] == "sent" && num(row, "attempts") > 0, "account notice delivery did not succeed")
		chats[chat] = bot
		if id, ok := row["sender"].(string); ok {
			chats[chat] = botName(id)
		}
	}
	if chats[private] == "" || bot == merchantBot && chats[demoGroup] == "" {
		return false
	}
	ids := map[int64]int64{}
	for _, m := range d.messages() {
		if m.ID <= after || !strings.HasPrefix(m.Text, prefix) {
			continue
		}
		require(botName(m.Bot) == chats[m.Chat] && ids[m.Chat] == 0 && !m.Deleted && m.Document == nil, "wrong bot, chat or duplicate recorded notice")
		ids[m.Chat] = m.ID
	}
	if len(ids) != len(chats) {
		return false
	}
	d.evidence(str(event, "event_id"), object{"deliveries": rows, "message_ids": ids, "text_prefix": prefix})
	return true
}

func (t tradeRun) orderNotice(kind, bot, prefix string, disputeKind int) {
	d := t.d
	d.waitFor(kind+" delivery", time.Minute, func() bool {
		query := "SELECT event_id,event_type,sequence FROM payment_outbox WHERE stream='payment.account_notices' AND event_type=$1 AND order_id=$2"
		args := []any{kind, t.order}
		if disputeKind != 0 {
			query = "SELECT event_id,event_type,sequence FROM payment_outbox WHERE stream='payment.account_notices' AND event_type=$1 AND notice_dispute_id=$2 AND notice_kind=$3"
			args = []any{kind, d.required("dispute/" + t.order), disputeKind}
		}
		rows := d.rows("payment", kind, query, args...)
		if len(rows) == 0 {
			return false
		}
		return d.routedNotice(oneFact(rows, kind), bot, prefix, 0)
	})
}

func (t tradeRun) checkRefundNoticeRouting(refund, ruling string) {
	d := t.d
	trade := d.required("trade-no/" + d.scope + "/" + t.name)
	d.waitFor("seller and merchant refund notices", time.Minute, func() bool {
		notices := t.refundNotices(refund, "dispute:"+ruling)
		require(len(notices["merchant_failed"]) == 0, "successful dispute refund emitted a failure notice")
		for _, want := range []struct{ kind, bot, prefix string }{
			{"seller_pending", upstreamBot, "退款待处理：订单 " + trade + "，金额 "},
			{"merchant_created", merchantBot, "订单 " + t.number + " 已由平台发起退款，金额 "},
			{"merchant_confirming", merchantBot, "订单 " + t.number + " 的退款已由卖方完成并通过平台复核。"},
			{"merchant_succeeded", merchantBot, "订单 " + t.number + " 的退款已完成。"},
		} {
			events := notices[want.kind]
			if len(events) == 0 || !d.routedNotice(oneFact(events, want.kind), want.bot, want.prefix, 0) {
				return false
			}
		}
		return true
	})
}

func (d *driver) upstreamNotices() {
	env := d.env("payment")
	require(env["AIPAY_PAYMENT_SELLER_NOTICES_ENABLED"] == "true", "upstream-notices requires AIPAY_PAYMENT_SELLER_NOTICES_ENABLED=true in payment")
	require(env["AIPAY_PAYMENT_REFUND_NOTICES_ENABLED"] == "true", "upstream-notices requires AIPAY_PAYMENT_REFUND_NOTICES_ENABLED=true in payment")
	d.orderSessions(d.scope)
	d.setupUpstreamBinding()
	d.ensureGroup()
	d.step("Inventory shortfall and cooldown", d.inventoryMisses)
	d.refreshMarket()
	t := d.refundTrade("Seller notice order", "v2")
	t.paid(1)
	t.registerDispute(false)
	trade := d.required("trade-no/" + d.scope + "/" + t.name)
	t.step("Assigned order, payment and opened dispute notices", func() {
		t.orderNotice("SellerOrderAssigned", upstreamBot, "新订单 "+trade+"，金额 ", 0)
		t.orderNotice("MerchantPaymentReceived", merchantBot, "已收款\n平台单号 "+trade+"\n商户单号 "+t.number+"\n", 0)
		t.orderNotice("SellerDisputeNotice", upstreamBot, "订单 "+trade+" 进入争议，请在上游门户查看并补充证据。", 1)
	})
	dispute := d.required("dispute/" + t.order)
	t.checkRefundBarrier(false, dispute)
	ruling := t.approveRefundRuling(dispute)
	refund := t.checkRefundHandoff(false, dispute, ruling)
	t.manualRefund(refund)
	t.step("Resolved dispute and refund notices", func() {
		t.orderNotice("SellerDisputeNotice", upstreamBot, "订单 "+trade+" 的争议已结案，结果为退款。", 2)
		t.checkRefundNoticeRouting(refund, ruling)
		t.finish(false)
	})
}

func (d *driver) inventoryMisses() {
	account := d.required("seller-account")
	channel := d.required("uuid/" + channelKey(epayChannel, "channel"))
	state := func() []object {
		return d.rows("payment", "inventory cooldown", `SELECT last_noticed_at,last_available_usdt,last_required_usdt
		FROM payment_seller_inventory_notices WHERE seller_account_id=$1`, account)
	}
	interval := time.Hour
	if raw := d.env("payment")["AIPAY_PAYMENT_SELLER_LOW_INVENTORY_NOTICE_INTERVAL"]; raw != "" {
		var err error
		interval, err = time.ParseDuration(raw)
		check(err)
	}
	previous := state()
	if len(previous) > 0 {
		at, err := time.Parse(time.RFC3339Nano, str(previous[0], "last_noticed_at"))
		check(err)
		if wait := time.Until(at.Add(interval + time.Second)); wait > 0 {
			d.sleep(wait)
		}
	}
	d.refreshMarket()
	d.login("seller")
	available := units(d.sellerBalance(), "available_usdt_micro")
	// At the refreshed demo rate (7.2 CNY/USDT) with zero channel markup,
	// 100,000 CNY needs over 12,500 USDT before fees. Only EPay spans this amount.
	rows := d.facts("payment", "inventory probe channels", `WITH active AS (
		SELECT DISTINCT ON(scope) data FROM payment_configuration_versions v
		WHERE kind='channel' AND effective_at<=now() AND (approval_request_id IS NULL OR EXISTS
		(SELECT FROM payment_admin_requests r WHERE r.id=v.approval_request_id AND r.status=5))
		ORDER BY scope,control_version DESC)
		SELECT data->>'channel_account_id' AS channel,data->>'seller_account_id' AS seller FROM active
		WHERE (data->>'enabled')::boolean AND 10000000 BETWEEN (data->>'min_amount_fiat')::bigint AND (data->>'max_amount_fiat')::bigint`)
	require(len(rows) == 1 && rows[0]["channel"] == channel && rows[0]["seller"] == account, "expected only the demo EPay channel in the shortfall amount band")
	pricing := oneFact(d.rows("payment", "EPay channel pricing", `SELECT coalesce((data->>'markup_ppm')::bigint,0) AS markup FROM payment_configuration_versions
		WHERE scope=$1 AND effective_at<=now() AND (approval_request_id IS NULL OR EXISTS
		(SELECT FROM payment_admin_requests r WHERE r.id=approval_request_id AND r.status=5)) ORDER BY control_version DESC LIMIT 1`, "pricing/channel/"+channel), "EPay channel pricing")
	require(num(pricing, "markup") == 0 && available < 12500*1000000 && d.onlineFact(channel)["seller_online"] == true, "demo EPay inventory must be below the probe quote on an online zero-markup channel")
	miss := func() {
		number := id()
		status, r := d.signedEPay("v2", "/api/pay/create", d.createParams(number, "100000.00"))
		require(status == 200 && num(r, "code") == -1 && r["msg"] == "支付通道不可用", "expected signed no-channel rejection")
		require(len(d.rows("payment", "missed order", "SELECT id FROM payment_orders WHERE application_id=$1 AND out_trade_no=$2", d.required("app/v2"), number)) == 0, "inventory probe created an order")
		d.evidence("rejected "+number, r["msg"])
	}
	after := int64(len(d.messages()))
	miss()
	fact := oneFact(state(), "seller inventory cooldown")
	require(num(fact, "last_available_usdt") == available && num(fact, "last_required_usdt") > available, "payment did not record the expected inventory shortfall")
	at := str(fact, "last_noticed_at")
	stamp, err := time.Parse(time.RFC3339Nano, at)
	check(err)
	require(len(previous) == 0 || previous[0]["last_noticed_at"] != at, "first miss did not advance the seller cooldown")
	d.evidence("cooldown_after_first_miss", fact)
	// Low inventory has no order ID. Its cooldown and outbox entry share the
	// exact occurrence timestamp of the first rejected route selection.
	required := num(fact, "last_required_usdt")
	event := func() object {
		rows := d.rows("payment", "SellerInventoryLow", `SELECT event_id,event_type,sequence,encode(payload,'base64') AS notice FROM payment_outbox
			WHERE stream='payment.account_notices' AND event_type='SellerInventoryLow' AND occurred_at >= $1::text::timestamptz`, at)
		var match object
		for _, row := range rows {
			var notice pay.SellerInventoryLow
			check(proto.Unmarshal(standard(str(row, "notice")), &notice))
			if notice.SellerAccountId != account {
				continue
			}
			require(match == nil && notice.ChannelAccountId == channel && notice.AvailableUsdt == available &&
				notice.RequiredUsdt == required && notice.OccurredAt.IsValid() && notice.OccurredAt.AsTime().Equal(stamp),
				"unexpected or duplicate inventory event for the demo seller")
			match = row
		}
		return match
	}
	prefix := fmt.Sprintf("通道 %s 因可用 USDT 不足错过一笔订单：可用 %d.%06d USDT，需要 %d.%06d USDT。请在上游门户预存。", channel, available/1000000, available%1000000, required/1000000, required%1000000)
	d.waitFor("low inventory delivery", time.Minute, func() bool { return d.routedNotice(event(), upstreamBot, prefix, after) })
	miss()
	require(time.Since(stamp) < interval, "second miss fell outside the cooldown")
	end := oneFact(state(), "seller inventory cooldown")
	require(string(encoded(fact)) == string(encoded(end)) && d.routedNotice(event(), upstreamBot, prefix, after), "second miss emitted another notice")
	d.evidence("cooldown_after_second_miss", end)
}
