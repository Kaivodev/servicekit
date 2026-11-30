package main

import (
	"strconv"
	"strings"
	"time"
)

const bindingPath = "/telegram/binding"
const botDenied = "请求无法处理"

func upstreamEnabled(env map[string]string) bool {
	raw := env["AIPAY_TELEGRAM_UPSTREAM_ENABLED"]
	if raw == "" {
		return false
	}
	enabled, err := strconv.ParseBool(raw)
	require(err == nil, "AIPAY_TELEGRAM_UPSTREAM_ENABLED must be a boolean")
	return enabled
}
func deliveryPrefix(bot string) string {
	if botName(bot) == merchantBot {
		return "telegram"
	}
	return "telegram-" + bot
}
func webhookSettings(env map[string]string, bot string) (string, string) {
	prefix, route := "AIPAY_TELEGRAM_", "/telegram/webhook"
	if bot == upstreamBot {
		prefix, route = "AIPAY_TELEGRAM_UPSTREAM_", upstreamPath
	}
	if configured := env[prefix+"WEBHOOK_PATH"]; configured != "" {
		route = configured
	}
	return route, env[prefix+"WEBHOOK_SECRET"]
}

// Read fresh replies for probes, including commands expected to be refused.
// Only the command name and public message ID belong in the report.
func (d *driver) probeBot(bot string, user, chat int64, command func() string) message {
	t := d.newBotDelivery(bot, user, chat, command)
	d.postTelegram(d.env("backend"), t, nil)
	replies := d.deliveryReplies(t)
	require(len(replies) == 1 && !replies[0].Deleted, "expected one fresh bot reply")
	d.evidence(bot+" "+strings.Fields(t.Command)[0]+" reply", object{"bot": replies[0].Bot, "chat_id": replies[0].Chat, "message_id": replies[0].ID})
	return replies[0]
}
func (d *driver) sellerCommand(chat int64, cmd string) string {
	return d.probeBot(upstreamBot, sellerUser, chat, func() string { return cmd }).Text
}
func (d *driver) sellerBound() bool {
	d.login("seller")
	r := d.browser("seller").api("GET", bindingPath, "", nil)
	bound, ok := r["bound"].(bool)
	require(ok, "seller portal omitted the binding state")
	d.evidence("portal_binding", r)
	return bound
}
func (d *driver) bindingCode() string {
	// IAM requires a portal login less than five minutes old. Reserve two
	// attempts so a window wait cannot age that login before code issuance.
	var window mfaWindow
	if d.read("totp-window/seller", &window) && window.Count >= totpBudget-1 {
		if wait := time.Until(window.Start.Add(totpWindow)); wait > 0 {
			d.sleep(wait)
		}
	}
	delete(d.data, "session-until/seller")
	d.login("seller")
	r := d.browser("seller").api("POST", bindingPath+"-code", id(), object{"totp_code": d.freshTOTP("seller")})
	code := str(r, "binding_code")
	username := d.roleBot(upstreamBot).username
	require(str(r, "bot_username") == username && str(r, "deep_link") == "https://t.me/"+username+"?start="+code, "unexpected upstream binding link")
	d.put("upstream/binding-username", username)
	d.evidence("binding_code_bot_username", username)
	return code
}
func (d *driver) bindSeller(checkMerchant bool) string {
	code := d.bindingCode()
	if checkMerchant {
		reply := d.probeBot(merchantBot, sellerUser, sellerUser, func() string { return "/bind " + code })
		require(reply.Text == "\u8bf7\u5c06\u7ed1\u5b9a\u7801\u53d1\u9001\u5230\u4e0a\u6e38 bot @"+d.roleBot(upstreamBot).username+"\u3002" && !d.sellerBound(), "merchant bot accepted or misdirected an upstream binding code")
	}
	require(strings.HasPrefix(d.sellerCommand(sellerUser, "/start "+code), "\u7ed1\u5b9a\u5df2\u5b8c\u6210") && d.sellerBound(), "seller upstream binding failed")
	return code
}
func (d *driver) setupUpstreamBinding() {
	if !d.hasUpstreamBot() {
		d.evidence("skipped", "The upstream bot is disabled.")
		return
	}
	if !d.sellerBound() {
		d.bindSeller(false)
	}
}
func (d *driver) unbindSellerPortal() {
	if d.sellerBound() {
		r := d.browser("seller").api("DELETE", bindingPath, id(), object{"totp_code": d.freshTOTP("seller")})
		d.evidence("unbound_at", str(r, "unbound_at"))
	}
	require(!d.sellerBound(), "seller portal still shows a binding")
}

func (d *driver) requireUpstream() {
	require(d.hasUpstreamBot(), "enable AIPAY_TELEGRAM_UPSTREAM_ENABLED for this scenario")
}

// Read the Secret reference selected by the backend Deployment. Staging
// installations can mount the mock credentials under different Secret keys.
func (k *kubeEnvironment) upstreamWebhookSecret(ns string) string {
	const selector = `{range .spec.template.spec.containers[?(@.name=="backend")].env[?(@.name=="AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_SECRET")]}{.valueFrom.secretKeyRef.name}{" "}{.valueFrom.secretKeyRef.key}{end}`
	ref := strings.Fields(string(k.kubectl(nil, ns, "get", "deployment", "backend", "-o", "jsonpath="+selector)))
	require(len(ref) == 2, "backend Deployment must reference an upstream webhook Secret")
	return string(k.field(ns, "secret", ref[0], ref[1]))
}

// Select the same healthy default (or oldest active fallback) as backend.
// Env-only deployments have no registry rows. Physical bot IDs in saved
// deliveries keep their original destination across a subsequent role change.
func (d *driver) selectRoleBots() {
	if !d.managedTelegram {
		return
	}
	d.roleBots = make(map[string]demoBot)
	for _, role := range []string{merchantBot, upstreamBot} {
		var selected object
		var oldest time.Time
		rows := d.botList(role)
		if len(rows) == 0 {
			continue
		}
		d.roleBots[role] = demoBot{role: role}
		for _, v := range rows {
			r := obj(v)
			if r["health"] != "healthy" || r["state"] != "active" {
				continue
			}

			if r["is_default"] == true {
				selected = r
				break
			}
			// List order is bot ID. Match the manager's active-since ordering
			// even when a bot has rotated a secret or has been re-enabled.
			detail := obj(d.botGet("/" + str(r, "bot_id")))
			var since time.Time
			for _, v := range ingressList(detail["history"]) {
				version := obj(v)
				if version["state"] != "active" {
					break
				}
				at, err := time.Parse(time.RFC3339Nano, str(version, "changed_at"))
				check(err)
				since = at
			}
			if selected == nil || since.Before(oldest) {
				selected, oldest = r, since
			}
		}
		if selected != nil {
			d.roleBots[role] = demoBot{str(selected, "bot_id"), role, str(selected, "username")}
		}
	}
}

func (d *driver) roleBot(role string) demoBot {
	if b, ok := d.roleBots[role]; ok {
		return b
	}
	if role == upstreamBot {
		return bootstrapUpstream
	}
	return bootstrapMerchant
}
func (d *driver) roleBotName(name string) string {
	if name == "" || name == merchantBot || name == upstreamBot {
		b := d.roleBot(botName(name))
		require(b.id != "", "no healthy managed "+b.role+" bot")
		return botName(b.id)
	}
	return botName(name)
}
func (d *driver) hasUpstreamBot() bool {
	if bot, managed := d.roleBots[upstreamBot]; managed {
		return bot.id != ""
	}
	return upstreamEnabled(d.env("backend"))
}
func (d *driver) upstreamDelivery(name string) bool {
	bot, ok := d.roleBots[upstreamBot]
	return name == upstreamBot || ok && bot.id != "" && name == bot.id
}
