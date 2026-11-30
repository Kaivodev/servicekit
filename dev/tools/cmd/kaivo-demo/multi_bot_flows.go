package main

import (
	"regexp"
	"strings"
	"time"
)

// Use a disposable Telegram user so role-wide unbinding leaves the demo
// merchant's group, business credentials and notification preferences intact.
func (d *driver) multiBotSession(bot demoBot) {
	user := bot.number() + 1
	name := "merchant-" + bot.id
	d.step("Use the same merchant session on both bots", func() {
		d.botProbe(bootstrapMerchant, user, user, "/start")
		a := d.botProbe(bootstrapMerchant, user, user, "/balance")
		b := d.botProbe(bot, user, user, "/balance")
		require(a.Text == b.Text, "merchant account changed when switching bots")
		account := capture("^\\S+ ("+uuidPattern+")", a.Text)
		d.put(d.scope+"/account", account)
	})
	d.step("Enroll the test merchant authenticator", func() {
		// If confirmation committed before the checkpoint, IAM is authoritative.
		if d.data["totp/"+name] != nil {
			rows := d.rows("iam", "merchant TOTP enrollment", `SELECT 1 FROM iam_totp_keys t JOIN iam_telegram_bindings b USING(user_id) WHERE b.telegram_user_id=$1 AND t.activated_at IS NOT NULL AND t.revoked_at IS NULL`, user)
			if len(rows) == 1 {
				return
			}
		}
		link := d.botProbe(bootstrapMerchant, user, user, "/totp").Text
		d.enrollBotTOTP(name, link)
	})
	d.step("Reject a consumed TOTP on the other bot", func() {
		// Reserve both attempts before getting the code so the replay occurs
		// inside the same IAM validity window, even on a resumed scenario.
		var window mfaWindow
		if d.read("totp-window/"+name, &window) && window.Count >= totpBudget-1 {
			if wait := time.Until(window.Start.Add(totpWindow)); wait > 0 {
				d.sleep(wait)
			}
		}
		account := d.required(d.scope + "/account")
		code := d.freshTOTP(name)
		prefix := "/business_create " + account + " "
		a := d.botProbe(bootstrapMerchant, user, user, prefix+"Demo-"+id()+" "+code)
		require(regexp.MustCompile("^"+uuidPattern).MatchString(a.Text), "first TOTP command failed")
		d.chargeMFA(name, nil)
		b := d.botProbe(bot, user, user, prefix+"Replay-"+id()+" "+code)
		require(b.Text == botDenied, "other bot accepted a consumed TOTP")
	})
	d.step("Unbind the user across the merchant role", func() {
		d.botProbe(bot, user, user, "/unbind")
		for _, target := range []demoBot{bootstrapMerchant, bot} {
			require(d.botProbe(target, user, user, "/balance").Text == botDenied, "role-wide unbind left a usable merchant session")
		}
	})
}

func (d *driver) bindManagedGroup(bot demoBot) {
	reply := d.botProbe(bot, merchantUser, demoGroup, "/bind_group")
	require(reply.Chat == merchantUser, "group challenge was not private")
	token := capture(`/confirm_group (\S+)$`, reply.Text)
	m := d.botProbe(bot, merchantUser, merchantUser, "/confirm_group "+token)
	require(!botRefused(m.Text), "group confirmation failed")
}

func (d *driver) assertPinnedGroup(bot, other demoBot) {
	for _, sample := range []struct {
		target demoBot
		suffix string
		expect bool
	}{
		{bot, bot.username, true}, {other, other.username, false}, {bot, other.username, false},
	} {
		t := d.newBotDelivery(botName(sample.target.id), merchantUser, demoGroup, func() string { return "/balance@" + sample.suffix })
		d.postTelegram(d.env("backend"), t, nil)
		replies := d.deliveryReplies(t)
		if sample.expect {
			require(len(replies) == 1 && strings.Contains(replies[0].Text, d.required("merchant-account")), "pinned bot did not deliver the group balance")
		} else {
			require(len(replies) == 0, "unaddressed or unpinned bot replied to the group")
		}
	}
}

func (d *driver) multiBotGroup(bot demoBot) {
	d.step("Pin the group and address the merchant bot by username", func() {
		d.botProbe(bootstrapMerchant, merchantUser, merchantUser, "/start")
		d.bindManagedGroup(bootstrapMerchant)
		d.assertPinnedGroup(bootstrapMerchant, bot)
	})
	d.step("Rebind the group to the second bot", func() {
		d.bindManagedGroup(bot)
		d.assertPinnedGroup(bot, bootstrapMerchant)
	})
	d.step("Ignore departure reported by the other bot", func() {
		t := d.newBotDelivery(merchantBot, merchantUser, demoGroup, func() string { return "/balance" })
		u := t.update()
		msg := obj(u["message"])
		delete(msg, "text")
		msg["left_chat_member"] = object{"id": merchantUser, "is_bot": false, "first_name": "Demo"}
		require(d.postBotUpdate(merchantBotID, t.ID, u) == 200, "departure delivery failed")
		d.assertPinnedGroup(bot, bootstrapMerchant)
	})
	d.step("Restore the original group bot", func() {
		d.bindManagedGroup(bootstrapMerchant)
		d.assertPinnedGroup(bootstrapMerchant, bot)
		// Retirement requires the scheduled private challenge deletion to finish.
		d.waitFor("private group challenge deletion", 6*time.Minute, func() bool {
			for _, m := range d.messages() {
				if m.Bot == bot.id && !m.Deleted && strings.Contains(m.Text, "/confirm_group ") {
					return false
				}
			}
			return true
		})
	})
}

// Correlate the private notification to the payment event and the fixture
// receipt. An ambiguous send may leave a message even after a client timeout.
func (t tradeRun) privateNotice() object {
	d := t.d
	events := d.rows("payment", "payment notice event", `SELECT event_id FROM payment_outbox WHERE stream='payment.account_notices' AND event_type='MerchantPaymentReceived' AND order_id=$1`, t.order)
	if len(events) == 0 {
		return nil
	}
	event := oneFact(events, "payment notice")
	rows := d.rows("backend", "private Telegram delivery", `SELECT event_id,via_bot_id::text AS sender,status,attempts,uncertain_since,lease_id FROM telegram_notice_deliveries WHERE event_id=$1 AND bot='merchant' AND chat_id=$2`, event["event_id"], merchantUser)
	if len(rows) == 0 {
		return nil
	}
	return oneFact(rows, "private notice delivery")
}

func (t tradeRun) receiptCounts() map[string]int {
	counts := map[string]int{}
	for _, m := range t.d.messages() {
		if m.Chat == merchantUser && strings.Contains(m.Text, t.number) && strings.HasPrefix(m.Text, "\u5df2\u6536\u6b3e\n") {
			counts[botName(m.Bot)]++
		}
	}
	return counts
}

func (d *driver) multiBotNotices(bot demoBot) {
	d.step("Reach the merchant on both bots", func() {
		d.orderSessions(d.scope)
		require(!botRefused(d.botProbe(bot, merchantUser, merchantUser, "/start").Text), "backup merchant registration failed")
	})
	for _, sample := range []struct {
		name  string
		fault webhookFault
	}{
		{"403", webhookFault{BlockedChats: []int64{merchantUser}}}, {"401", webhookFault{RejectSendToken: true}},
		{"429", webhookFault{RateLimited: true, RetryAfter: 120}}, {"timeout", webhookFault{Timeout: true}},
	} {
		// Creating the order reads its details on the original bot. Use the
		// new bot last before payment so IAM returns it as first candidate.
		tradeName := "Notice " + sample.name
		if _, armed := d.data["step/"+d.scope+"/"+tradeName+" Arm send fault"]; !armed {
			d.orderSessions(d.scope + "/" + sample.name)
		}
		d.login("seller")
		t := d.trade(tradeName, "v2")
		t.step("Arm send fault", func() {
			// Payment cannot start until this checkpoint commits. A crashed
			// attempt may already have armed the fixture but not saved the step.
			d.clearWebhookFault(bot.id)
			d.waitBotHealthy(bot)
			d.botProbe(bot, merchantUser, merchantUser, "/balance")
			d.setWebhookFault(bot.id, sample.fault)
		})
		t.paid(1)
		if sample.name == "timeout" {
			t.step("Keep uncertain sends on the original bot", func() {
				d.waitFor("retry on same bot after a timeout", 90*time.Second, func() bool {
					r := t.privateNotice()
					if r == nil {
						return false
					}
					require(r["sender"] == nil || r["sender"] == bot.id, "timeout immediately switched bots")
					counts := t.receiptCounts()
					require(counts[merchantBot] == 0, "timeout immediately delivered via backup")
					if r["status"] == "pending" && r["uncertain_since"] != nil && num(r, "attempts") >= 2 && counts[bot.id] >= 2 {
						d.evidence("uncertain_delivery", r)
						return true
					}
					return false
				})
			})
			t.step("Disable the bot with a pending notice", func() {
				d.botEmergency("Disable uncertain sender", "disable", bot, "")
				d.waitBotDeleted(bot)
			})
		}
		t.step("Verify fallback delivery", func() {
			d.waitFor("confirmed delivery by the backup", 2*time.Minute, func() bool {
				r := t.privateNotice()
				if r == nil || r["status"] == "pending" {
					return false
				}
				require(r["status"] == "sent" && r["sender"] == bootstrapMerchant.id && num(r, "attempts") >= 2, "notice did not switch after "+sample.name)
				counts := t.receiptCounts()
				require(counts[merchantBot] == 1, "incorrect delivered notice count")
				if sample.name != "timeout" {
					require(len(counts) == 1, "definitive failure duplicated a notice")
				}
				d.evidence("delivered_notice", r)
				d.evidence("receipt_counts", counts)
				return true
			})
			d.clearWebhookFault(bot.id)
			if sample.name != "timeout" {
				d.waitBotHealthy(bot)
			}
		})
		t.release()
	}
}
