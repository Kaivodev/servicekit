package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// The order number can be either the platform trade number or a merchant's
// order number. Match the notice wording as well as the heading.
var orderNoticeText = regexp.MustCompile(`^订单 .+( 进入争议，请在上游门户查看并补充证据。| 的争议已结案，结果为| 的退款已| 的退款未能完成，| 已由平台发起退款，|：买家付款金额与订单不符，| 的风控期已延长，| 的风控延长申请未获批准，| 的风控延长申请已过期，| 的 USDT 预计到账时间调整为 )`)

func accountNoticeText(s string) bool {
	switch {
	case strings.HasPrefix(s, "订单 "):
		return orderNoticeText.MatchString(s)
	case strings.HasPrefix(s, "通道 "):
		return strings.Contains(s, " 因可用 USDT 不足错过一笔订单：可用 ")
	case strings.HasPrefix(s, "新订单 "):
		return strings.Contains(s, "。放币只认平台向上游查单的结果，无需在这里确认收款。")
	case strings.HasPrefix(s, "收款方式 "):
		return strings.Contains(s, " 审核结果：")
	default:
		return strings.HasPrefix(s, "已收款\n") || strings.HasPrefix(s, "资金已可用\n") ||
			strings.HasPrefix(s, "退款待处理：订单 ") || strings.HasPrefix(s, "退款已超期：订单 ") ||
			strings.HasPrefix(s, "退款已完成：订单 ") || strings.HasPrefix(s, "风控延长申请已提交：订单 ")
	}
}

func (d *driver) ensureGroup() {
	d.liveStep("核对本人群绑定", func() {
		bindings := func() []object {
			pin := ""
			args := []any{d.required("merchant-account"), merchantUser, demoGroup}
			if bot, managed := d.roleBots[merchantBot]; managed {
				pin = " AND bot_key=(SELECT bot_key FROM iam_telegram_bots WHERE bot_id=$4 AND bot_namespace='merchant')"
				args = append(args, bot.number())
			}
			return d.rows("iam", "iam_group_bindings", `SELECT account_id,telegram_user_id,group_chat_id FROM iam_group_bindings
            WHERE account_id=$1 AND telegram_user_id=$2 AND group_chat_id=$3 AND bot_namespace='merchant' AND invalidated_at IS NULL`+pin, args...)
		}
		rows := bindings()
		if len(rows) == 0 {
			challenge := d.telegram("bind-group/"+id(), demoGroup, func() string { return "/bind_group" })
			require(challenge.Chat == merchantUser, "group confirmation was not private")
			token := capture(`^请在本人私聊确认群绑定：\n/confirm_group (\S+)$`, challenge.Text)
			require(d.bot("confirm-group/"+id(), "/confirm_group "+token) == "群绑定已完成", "group binding was not confirmed")
			rows = bindings()
		}
		d.evidence("binding", oneFact(rows, "IAM group binding"))
	})
}

func noticeCopies(senders map[int64]string, messages []message, heading, trade, number, expected string) map[int64]int64 {
	copies := map[int64]int64{}
	for _, m := range messages {
		if !strings.HasPrefix(m.Text, heading+"\n") || !(strings.Contains(m.Text, trade) || strings.Contains(m.Text, number)) {
			continue
		}
		sender := senders[m.Chat]
		if sender == "" {
			sender = merchantBot
		}
		require(botName(m.Bot) == sender && (m.Chat == merchantUser || m.Chat == demoGroup), "merchant notice sent by unexpected bot or to unexpected chat")
		require(m.Text == expected && !m.Deleted && m.Document == nil, "notice differs from original order")
		require(copies[m.Chat] == 0, "duplicate account notice for this order and chat")
		copies[m.Chat] = m.ID
	}
	return copies
}

func (d *driver) deliveries(event object) []object {
	return d.rows("backend", "telegram_notice_deliveries", `SELECT d.bot,to_jsonb(d)->>'via_bot_id' AS sender,d.event_id,i.sequence,i.event_type,d.chat_id,d.status,d.attempts FROM telegram_notice_deliveries d
        JOIN telegram_notice_inbox i USING(event_id) WHERE i.stream='payment.account_notices' AND i.event_id=$1 AND i.sequence=$2
        AND i.event_type=$3 AND i.status='applied' ORDER BY chat_id`, str(event, "event_id"), num(event, "sequence"), str(event, "event_type"))
}

func sentToBoth(rows []object) bool {
	seen := map[int64]bool{}
	for _, r := range rows {
		chat := num(r, "chat_id")
		require((chat == demoGroup || chat == merchantUser) && !seen[chat], "unexpected or duplicate delivery destination")
		seen[chat] = true
		if r["status"] == "pending" {
			return false
		}
		require(r["status"] == "sent" && num(r, "attempts") > 0, "notice delivery ended without sending")
	}
	return len(seen) == 2
}

func (t tradeRun) notice(kind, heading, expected string) {
	d := t.d
	trade := d.required("trade-no/" + d.scope + "/" + t.name)
	d.waitFor(heading+" to be delivered once in the private chat and once in the group", time.Minute, func() bool {
		events := d.facts("payment", kind+"_outbox", `SELECT event_id,sequence,event_type FROM payment_outbox
            WHERE stream='payment.account_notices' AND order_id=$1 AND event_type=$2`, t.order, kind)
		if len(events) == 0 {
			return false
		}
		event := oneFact(events, kind)
		if event["sequence"] == nil {
			return false
		} // inserted, awaiting the payment sequencer
		rows := d.deliveries(event)
		d.evidence(kind+"_deliveries", rows)
		if !sentToBoth(rows) {
			return false
		}
		senders := map[int64]string{}
		for _, r := range rows {
			require(r["bot"] == merchantBot, "incorrect delivery role")
			if id, ok := r["sender"].(string); ok {
				senders[num(r, "chat_id")] = botName(id)
			}
		}
		copies := noticeCopies(senders, d.messages(), heading, trade, t.number, expected)
		d.evidence(kind+"_message_ids", copies)
		if len(copies) != 2 {
			return false
		}
		d.evidence(kind+"_text", expected)
		return true
	})
}

func (d *driver) botNotices() {
	d.ensureGroup()
	t := d.trade("通知", "v2")
	t.paid(1)
	trade := d.required("trade-no/" + d.scope + "/" + t.name)
	paid := fmt.Sprintf("已收款\n平台单号 %s\n商户单号 %s\n金额 %s CNY", trade, t.number, t.amount)
	t.step("已收款双投递", func() { t.notice("MerchantPaymentReceived", "已收款", paid) })
	t.release()
	t.step("资金已可用双投递", func() {
		n := num(d.ledgerTrade(t.order), "recipient_usdt")
		available := fmt.Sprintf("资金已可用\n平台单号 %s\n商户所得 %d.%06d USDT", trade, n/1_000_000, n%1_000_000)
		t.notice("MerchantFundsAvailable", "资金已可用", available)
		// Re-count the first event after release to catch later duplicates too.
		t.notice("MerchantPaymentReceived", "已收款", paid)
	})
	d.step("开通时的审核通知", func() {
		d.waitFor("delivery records for the activation review notification", time.Minute, func() bool {
			events := d.facts("payment", "review_events", `SELECT o.event_id,o.sequence,o.event_type FROM payment_outbox o JOIN payment_access_changes a ON a.audit_id=o.review_audit_id
                WHERE o.stream='payment.account_notices' AND o.event_type='PaymentAccessReviewed' AND a.access_id=$1 ORDER BY o.sequence`, d.required("access"))
			for _, event := range events {
				if event["sequence"] == nil {
					return false
				}
				rows := d.deliveries(event)
				d.evidence("deliveries_"+str(event, "event_id"), rows)
				if len(rows) == 0 {
					return false
				}
				private := false
				for _, row := range rows {
					if row["status"] == "pending" {
						return false
					}
					require(row["status"] == "sent", "review notice did not reach its recipient")
					private = private || num(row, "chat_id") == merchantUser
				}
				require(private, "review delivery missing merchant private chat")
			}
			return true
		})
	})
}
