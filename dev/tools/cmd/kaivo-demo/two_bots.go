package main

import (
	"strings"
	"time"
)

var upstreamScenarios = map[string]func(*driver){
	"two-bots":            (*driver).twoBots,
	"upstream-bot-bind":   (*driver).upstreamBotBind,
	"upstream-bot-online": (*driver).upstreamBotOnline,
	"upstream-notices":    (*driver).upstreamNotices,
}

func init() {
	for name, run := range upstreamScenarios {
		scenarios[name] = func(d *driver) {
			d.requireUpstream()
			run(d)
			d.liveStep("Final demo seller state", func() {
				require(d.sellerBound(), "demo seller must finish bound to the upstream bot")
				fact := d.onlineFact(d.required("uuid/channel"))
				require(fact["seller_online"] == true, "demo channel must finish online")
				d.evidence("channel", fact)
			})
		}
	}
}

const upstreamHelpHeading = "上游 bot 命令\n"

func (d *driver) twoBots() {
	env := d.env("backend")
	fallback := func() map[string]string { return env }
	merchant := d.botWebhookTarget(d.roleBotName(merchantBot), fallback)
	upstream := d.botWebhookTarget(d.roleBotName(upstreamBot), fallback)
	d.step("Bot credentials and update isolation", func() {
		if d.native() {
			d.clearWebhookFault(d.roleBotName(upstreamBot))
		}
		d.setupUpstreamBinding()
		// A pre-bound installation may predate the driver's proof of issuance.
		var username string
		if !d.read("upstream/binding-username", &username) || username != d.roleBot(upstreamBot).username {
			d.unbindSellerPortal()
			d.bindSeller(false)
		}
		require(d.required("upstream/binding-username") == d.roleBot(upstreamBot).username, "binding code names the wrong bot")
		d.evidence("binding_code_bot_username", d.roleBot(upstreamBot).username)
		command := func() string { return "/demo_unknown" }
		m := d.newBotDelivery(merchantBot, sellerUser, sellerUser, command)
		u := d.newBotDelivery(upstreamBot, sellerUser, sellerUser, command)
		m.ID = max(m.ID, u.ID)
		u.ID, u.Date = m.ID, m.Date
		d.put(botCounter(m.Bot), m.ID)
		d.put(botCounter(u.Bot), u.ID)
		require(d.sendDeliveryUpdate(webhookTarget{merchant.route, merchant.host, upstream.secret}, m, nil) == 401, "merchant webhook accepted upstream secret")
		require(d.sendDeliveryUpdate(webhookTarget{upstream.route, upstream.host, merchant.secret}, u, nil) == 401, "upstream webhook accepted merchant secret")
		d.postTelegram(env, m, nil)
		d.postTelegram(env, u, nil)
		mr, ur := d.deliveryReplies(m), d.deliveryReplies(u)
		require(len(mr) == 1 && mr[0].Text == "尚未开放" && len(ur) == 1 && strings.HasPrefix(ur[0].Text, upstreamHelpHeading), "same update did not produce each bot's reply")
		d.evidence("shared_update_id", m.ID)
		d.evidence("reply_message_ids", object{merchantBot: mr[0].ID, upstreamBot: ur[0].ID})
	})
	d.step("Command isolation", func() {
		m := d.probeBot(merchantBot, sellerUser, sellerUser, func() string { return "/channels" })
		require(m.Text == "尚未开放", "merchant bot ran /channels")
		require(strings.HasPrefix(d.sellerCommand(sellerUser, "/business_create"), upstreamHelpHeading), "upstream bot ran /business_create")
	})
	d.step("Independent webhook monitors", func() {
		if !d.native() {
			d.evidence("skipped", "Webhook fault injection requires the native fixture directory.")
			return
		}
		d.setWebhookFault(d.roleBotName(upstreamBot), webhookFault{DropChatMember: true})
		defer d.clearWebhookFault(d.roleBotName(upstreamBot))
		probe := func(want int) {
			d.waitFor("upstream webhook monitor", 30*time.Second, func() bool {
				t := d.newBotDelivery(upstreamBot, sellerUser, sellerUser, func() string { return "/help" })
				code := d.sendDeliveryUpdate(upstream, t, nil)
				if code == 200 && want == 200 {
					replies := d.deliveryReplies(t)
					return len(replies) == 1 && strings.HasPrefix(replies[0].Text, upstreamHelpHeading)
				}
				require(code == 200 || code == 503, "unexpected webhook monitor response")
				return code == want
			})
		}
		probe(503)
		require(d.probeBot(merchantBot, merchantUser, merchantUser, func() string { return "/demo_unknown" }).Text == "\u5c1a\u672a\u5f00\u653e", "merchant bot paused with upstream bot")
		d.clearWebhookFault(d.roleBotName(upstreamBot))
		probe(200)
		d.evidence("upstream_http_status", []int{503, 200})
	})
}

func (d *driver) upstreamBotBind() {
	d.step("Redeem a portal code only in the upstream bot", func() {
		d.unbindSellerPortal()
		code := d.bindSeller(true)
		require(d.sellerCommand(sellerUser, "/bind "+code) == botDenied, "upstream bot accepted a redeemed code")
		owner := d.required("seller-owner")
		global := d.facts("iam", "global_link", "SELECT user_id,account_id FROM iam_telegram_bindings WHERE telegram_user_id=$1", sellerUser)
		require(len(global) == 1 && global[0]["user_id"] == owner && global[0]["account_id"] == d.required("seller-account"), "expected one global link")
		rows := d.facts("iam", "bot_bindings", "SELECT user_id,bot_namespace FROM iam_telegram_bot_bindings WHERE telegram_user_id=$1 ORDER BY bot_namespace", sellerUser)
		require(len(rows) == 2 && rows[0]["bot_namespace"] == merchantBot && rows[1]["bot_namespace"] == upstreamBot && rows[0]["user_id"] == owner && rows[1]["user_id"] == owner, "both bot bindings must share the original user")
	})
	d.step("Portal unbind and rebind", func() {
		d.unbindSellerPortal()
		require(d.sellerCommand(sellerUser, "/start") == "请先在上游门户生成绑定码，然后发送 /bind <绑定码>" && d.sellerCommand(sellerUser, "/channels") == botDenied, "unbound seller could use the bot")
		d.bindSeller(false)
	})
	d.step("Private bot unbind and rebind", func() {
		if d.sellerBound() {
			d.startUpstreamSession()
			require(strings.HasPrefix(d.sellerCommand(sellerUser, "/unbind"), "\u5df2\u89e3\u7ed1"), "private unbind failed")
		}
		require(!d.sellerBound(), "private unbind left a portal binding")
		d.bindSeller(false)
	})
	d.step("Seller group binding and command scope", func() {
		d.startUpstreamSession()
		reply := d.sellerCommand(sellerGroup, "/bind_group")
		token := capture(`^请在本人私聊确认群绑定：\n/confirm_group (\S+)$`, reply)
		require(d.sellerCommand(sellerUser, "/confirm_group "+token) == "群绑定已完成", "seller group confirmation failed")
		require(strings.HasPrefix(d.sellerCommand(sellerGroup, "/balance"), "卖方余额（USDT）\n"), "group seller balance unavailable")
		require(d.sellerCommand(sellerGroup, "/channels") == "请在本人私聊中操作", "private command was accepted in group")
	})
}

func (d *driver) startUpstreamSession() {
	require(strings.HasPrefix(d.sellerCommand(sellerUser, "/start"), "已登录上游 bot。"+upstreamHelpHeading), "seller upstream session unavailable")
}
