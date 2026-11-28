//go:build integration

package main

import (
	"path/filepath"
	"strings"
	"testing"

	pay "github.com/Kaivodev/protobuf/gen/go/aipay/payment/v1"
	"google.golang.org/protobuf/proto"
)

func TestDisputeRefundNoticeRouting(t *testing.T) {
	root := t.TempDir()
	db := demoTestDatabase(t, root, "payment", "backend")
	ctx := t.Context()
	_, err := db.Exec(ctx, `CREATE TABLE payment_outbox(event_id text, event_type text, stream text, refund_notice_order_id text,
		payload bytea, sequence bigint GENERATED ALWAYS AS IDENTITY, sequenced_at timestamptz DEFAULT now());
		CREATE TABLE telegram_notice_inbox(event_id text, event_type text, stream text, sequence bigint, status text);
		CREATE TABLE telegram_notice_deliveries(event_id text, bot text, chat_id bigint, status text, attempts int)`)
	check(err)
	d := newDriver(root, "", "upstream-notices")
	trade := tradeRun{d: d, name: "sample", order: "order", number: "M1"}
	d.put("trade-no/"+d.scope+"/"+trade.name, "T1")
	d.put("seller-account", "seller")
	d.put("merchant-account", "merchant")
	var messages []message
	record := func(payload proto.Message, refundOrder, bot, text string, chats ...int64) {
		t.Helper()
		wire, err := proto.Marshal(payload)
		check(err)
		event := id()
		_, err = db.Exec(ctx, `INSERT INTO payment_outbox(event_id,event_type,stream,refund_notice_order_id,payload)
			VALUES($1,$2,'payment.account_notices',NULLIF($3,''),$4)`, event, string(payload.ProtoReflect().Descriptor().Name()), refundOrder, wire)
		check(err)
		_, err = db.Exec(ctx, `INSERT INTO telegram_notice_inbox SELECT event_id,event_type,stream,sequence,'applied' FROM payment_outbox WHERE event_id=$1`, event)
		check(err)
		for _, chat := range chats {
			_, err = db.Exec(ctx, `INSERT INTO telegram_notice_deliveries VALUES($1,$2,$3,'sent',1)`, event, bot, chat)
			check(err)
			messages = append(messages, message{ID: int64(len(messages) + 1), Bot: bot, Chat: chat, Text: text})
		}
	}
	pending := &pay.SellerRefundNotice{OrderId: trade.order, SellerAccountId: "seller", Subject: &pay.SellerRefundSubject{
		Subject: &pay.SellerRefundSubject_RefundId{RefundId: "refund"}}, Kind: pay.SellerRefundNoticeKind_SELLER_REFUND_NOTICE_KIND_PENDING}
	record(pending, trade.order, upstreamBot, "退款待处理：订单 T1，金额 1.00 CNY。", sellerUser, sellerGroup)
	record(&pay.SellerRiskExtensionNotice{OrderId: trade.order}, "", upstreamBot, "风控延长申请已提交：订单 T1，等待平台审批。", sellerUser)
	record(&pay.MerchantRiskExtensionNotice{OrderId: trade.order}, "", merchantBot, "订单 M1 的 USDT 预计到账时间调整为 12:00。", merchantUser, demoGroup)
	merchant := &pay.MerchantRefundNotice{OrderId: trade.order, OutTradeNo: trade.number, AccountId: "merchant", OutRefundNo: "dispute:ruling"}
	for _, stage := range []struct {
		kind pay.MerchantRefundNoticeKind
		text string
	}{
		{pay.MerchantRefundNoticeKind_MERCHANT_REFUND_NOTICE_KIND_CREATED, "订单 M1 已由平台发起退款，金额 1.00 CNY，正在等待卖方处理。"},
		{pay.MerchantRefundNoticeKind_MERCHANT_REFUND_NOTICE_KIND_CONFIRMING, "订单 M1 的退款已由卖方完成并通过平台复核。"},
		{pay.MerchantRefundNoticeKind_MERCHANT_REFUND_NOTICE_KIND_SUCCEEDED, "订单 M1 的退款已完成。"},
	} {
		merchant.Kind = stage.kind
		record(merchant, trade.order, merchantBot, stage.text, merchantUser, demoGroup)
	}
	merchant.Kind = pay.MerchantRefundNoticeKind_MERCHANT_REFUND_NOTICE_KIND_FAILED
	merchant.OutRefundNo = "platform:other"
	record(merchant, trade.order, merchantBot, "订单 M1 的退款未能完成，订单已恢复原状。", merchantUser, demoGroup)
	check(atomic(filepath.Join(d.dir, "messages.json"), encoded(messages)))
	verify := func() { trade.checkRefundNoticeRouting("refund", "ruling") }
	if reason := failureText(verify); reason != "" {
		t.Fatalf("refund routing failed: %s", reason)
	}
	if trade.platformRefundNotices("other")["merchant_failed"] == nil {
		t.Fatal("missing notice for the separate platform refund")
	}

	// A duplicate outbox event must fail even before the extra copy reaches Telegram.
	record(pending, trade.order, upstreamBot, "")
	if reason := failureText(verify); !strings.Contains(reason, "seller_pending") {
		t.Fatalf("expected a duplicate seller_pending refusal, got %q", reason)
	}
}
