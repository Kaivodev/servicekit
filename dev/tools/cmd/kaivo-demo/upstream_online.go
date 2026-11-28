package main

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (d *driver) onlineFact(channel string) object {
	return oneFact(d.rows("payment", "payment_channel_intents", "SELECT channel_account_id,seller_online,seller_online_version FROM payment_channel_intents WHERE channel_account_id=$1", channel), "channel online state")
}

func (d *driver) channelAudit(channel, reason string) []object {
	return d.rows("payment", "payment_audit_logs", `SELECT id,actor_id,target_id,occurred_at,changes#>>'{metadata,source}' AS source
		FROM payment_audit_logs WHERE actor_id=$1 AND target_id=$2 AND action='payment.admin.SetSellerChannelOnline'
		AND result='accepted' AND changes#>>'{metadata,reason}'=$3`, d.required("seller-owner"), channel, reason)
}

func channelReply(text, channel string, online bool, version int64) bool {
	flag := "否"
	if online {
		flag = "是"
	}
	return strings.HasPrefix(text, channel+" · ") && strings.HasSuffix(text, fmt.Sprintf(" · 平台启用 是 · 卖方在线 %s · 上下线版本 %d", flag, version))
}

// A lost response may follow a committed channel mutation. Inspect the original
// version and the unique audit reason before spending another seller TOTP step.
func (d *driver) reconcileChannelDelivery(t delivery) (message, bool) {
	fields := strings.Fields(t.Command)
	require(len(fields) == 5 && (fields[0] == "/online" || fields[0] == "/offline"), "unexpected pending upstream TOTP command")
	version, err := strconv.ParseInt(fields[2], 10, 64)
	check(err)
	channel, online := fields[1], fields[0] == "/online"
	rows := d.channelAudit(channel, fields[4])
	fact := d.onlineFact(channel)
	if len(rows) == 0 {
		require(num(fact, "seller_online_version") == version && fact["seller_online"] == !online, "pending channel command conflicts with current state")
		return message{}, false
	}
	require(len(rows) == 1 && rows[0]["source"] == "upstream_bot" && fact["seller_online"] == online && num(fact, "seller_online_version") == version+1, "pending channel command conflicts with its audit")
	m := d.probeBot(upstreamBot, sellerUser, sellerUser, func() string { return "/channel " + channel })
	require(channelReply(m.Text, channel, online, version+1), "channel query differs from committed command")
	return m, true
}

func (d *driver) upstreamBotOnline() {
	d.setupUpstreamBinding()
	d.startUpstreamSession()
	channel := d.required("uuid/channel")
	d.step("Read channel list and version", func() {
		fact := d.onlineFact(channel)
		version := num(fact, "seller_online_version")
		require(fact["seller_online"] == true, "demo channel must start online")
		detail := d.sellerCommand(sellerUser, "/channel "+channel)
		list := d.sellerCommand(sellerUser, "/channels")
		require(channelReply(detail, channel, true, version) && strings.Contains("\n"+list+"\n", "\n"+detail+"\n"), "channel list or detail differs from payment")
		d.put("upstream/initial-version", version)
		d.evidence("channel", fact)
	})
	var version int64
	require(d.read("upstream/initial-version", &version), "missing initial channel version")
	change := func(command string, ver int64, online bool) {
		label := strings.TrimPrefix(command, "/")
		reason := d.key(d.scope + "/" + label)
		m := d.deliverBot(upstreamBot, label, sellerUser, sellerUser, func() string {
			return fmt.Sprintf("%s %s %d %s %s", command, channel, ver, d.freshTOTP("seller"), reason)
		})
		require(channelReply(m.Text, channel, online, ver+1), "unexpected channel change reply")
		fact, audits := d.onlineFact(channel), d.channelAudit(channel, reason)
		require(fact["seller_online"] == online && num(fact, "seller_online_version") == ver+1 && len(audits) == 1 && audits[0]["source"] == "upstream_bot", "channel change or bot audit missing")
		d.evidence("channel", fact)
		d.evidence("payment_audit", audits)
	}
	d.step("Take the seller channel offline", func() { change("/offline", version, false) })
	d.step("Reject a stale online version", func() {
		reply := d.probeBot(upstreamBot, sellerUser, sellerUser, func() string { return fmt.Sprintf("/online %s %d %s", channel, version, d.freshTOTP("seller")) })
		fact := d.onlineFact(channel)
		require(reply.Text == botDenied && fact["seller_online"] == false && num(fact, "seller_online_version") == version+1, "stale version changed the channel")
		d.evidence("channel", fact)
	})
	d.step("Bring the seller channel online", func() { change("/online", version+1, true) })
	d.step("Reject an incorrect TOTP", func() {
		reply := d.probeBot(upstreamBot, sellerUser, sellerUser, func() string {
			now := d.chargeMFA("seller", nil)
			// Exclude every code in IAM's skew window, including a clock rollover.
			possible := map[string]bool{}
			for offset := -2; offset <= 2; offset++ {
				possible[totp(d.required("totp/seller"), now.Add(time.Duration(offset)*30*time.Second))] = true
			}
			for i := 0; ; i++ {
				wrong := fmt.Sprintf("%06d", i)
				if !possible[wrong] {
					return fmt.Sprintf("/offline %s %d %s", channel, version+2, wrong)
				}
			}
		})
		fact := d.onlineFact(channel)
		require(reply.Text == botDenied && fact["seller_online"] == true && num(fact, "seller_online_version") == version+2, "incorrect TOTP changed the channel")
		d.evidence("channel", fact)
	})
	d.step("Payment confirmation needs an upstream query", func() {
		orders := func() []object {
			return d.rows("payment", "seller order revisions", "SELECT id,revision,status FROM payment_orders WHERE seller_account_id=$1 ORDER BY id", d.required("seller-account"))
		}
		before := orders()
		for _, command := range []string{"已收款", "/paid"} {
			require(d.sellerCommand(sellerUser, command) == "放币只认平台向上游查单的结果，无需也无法在 bot 里确认收款。", "missing payment evidence guidance")
		}
		require(string(encoded(before)) == string(encoded(orders())), "seller orders changed during confirmation probes")
		d.evidence("unchanged_order_count", len(before))
		d.evidence("order_revisions_sha256", fmt.Sprintf("%x", sha256.Sum256(encoded(before))))
	})
}
