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
	require(str(r, "bot_username") == upstreamUsername && str(r, "deep_link") == "https://t.me/"+upstreamUsername+"?start="+code, "unexpected upstream binding link")
	d.put("upstream/binding-username", upstreamUsername)
	d.evidence("binding_code_bot_username", upstreamUsername)
	return code
}
func (d *driver) bindSeller(checkMerchant bool) string {
	code := d.bindingCode()
	if checkMerchant {
		reply := d.probeBot(merchantBot, sellerUser, sellerUser, func() string { return "/bind " + code })
		require(reply.Text == "请将绑定码发送到上游 bot @"+upstreamUsername+"。" && !d.sellerBound(), "merchant bot accepted or misdirected an upstream binding code")
	}
	require(d.sellerCommand(sellerUser, "/start "+code) == "绑定已完成" && d.sellerBound(), "seller upstream binding failed")
	return code
}
func (d *driver) setupUpstreamBinding() {
	if !upstreamEnabled(d.env("backend")) {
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
	require(upstreamEnabled(d.env("backend")), "enable AIPAY_TELEGRAM_UPSTREAM_ENABLED for this scenario")
}

// Read the Secret reference selected by the backend Deployment. Staging
// installations can mount the mock credentials under different Secret keys.
func (k *kubeEnvironment) upstreamWebhookSecret(ns string) string {
	const selector = `{range .spec.template.spec.containers[?(@.name=="backend")].env[?(@.name=="AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_SECRET")]}{.valueFrom.secretKeyRef.name}{" "}{.valueFrom.secretKeyRef.key}{end}`
	ref := strings.Fields(string(k.kubectl(nil, ns, "get", "deployment", "backend", "-o", "jsonpath="+selector)))
	require(len(ref) == 2, "backend Deployment must reference an upstream webhook Secret")
	return string(k.field(ns, "secret", ref[0], ref[1]))
}
