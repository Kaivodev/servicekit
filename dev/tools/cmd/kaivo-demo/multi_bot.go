package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const importBots = "multi-bot-import"

var multiBotScenarios = map[string]func(*driver, demoBot){
	"multi-bot-add":       (*driver).multiBotAdd,
	"multi-bot-isolation": (*driver).multiBotIsolation,
	"multi-bot-session":   (*driver).multiBotSession,
	"multi-bot-notices":   (*driver).multiBotNotices,
	"multi-bot-group":     (*driver).multiBotGroup,
	"multi-bot-disable":   (*driver).multiBotDisable,
	"multi-bot-rotate":    (*driver).multiBotRotate,
}

func isMultiBot(name string) bool { return name == importBots || multiBotScenarios[name] != nil }

func init() {
	scenarios[importBots] = func(d *driver) { d.requireMockBotStack(); d.multiBotImport() }
	for name, run := range multiBotScenarios {
		scenarios[name] = func(d *driver) {
			d.requireMockBotStack()
			var imported bool
			require(d.read("multi-bot/imported", &imported) && imported, "run multi-bot-import first")
			if name == "multi-bot-disable" {
				d.lastBotDrillRole()
			}
			bot := d.newScenarioBot()
			run(d, bot)
			d.cleanupScenarioBot(bot)
		}
	}
}

func (d *driver) requireMockBotStack() {
	require(d.native(), "managed bot scenarios require the native development stack")
	env := d.env("backend")
	require(env["AIPAY_ENVIRONMENT"] == "development" && (env["AIPAY_TELEGRAM_MANAGED"] == "true" || d.history.Scenario == importBots && d.data[d.scope+"/manual-restart"] != nil) &&
		env["AIPAY_TELEGRAM_API_BASE_URL"] == "http://127.0.0.1:9081", "managed bot scenarios require the native development stack and local mock Bot API")
	_, err := os.Stat(filepath.Join(d.root, "stack.env"))
	require(os.IsNotExist(err), "managed bot scenarios require the native process controller")
}

func (d *driver) newScenarioBot() demoBot {
	key := d.value(d.scope+"/bot-id", func() string {
		existing := ingressList(d.botGet(""))
		taken := map[string]bool{}
		live := 0
		for _, v := range existing {
			row := obj(v)
			taken[str(row, "bot_id")] = true
			if row["role"] == merchantBot && row["state"] != "retired" {
				live++
			}
		}
		require(live < 10, "merchant role already has ten live bots")
		registered := d.registeredBots()
		for {
			// Both ranges fit an exact JSON integer. Bootstrap IDs are reserved.
			candidate := strconv.FormatUint((binary.BigEndian.Uint64(random(8))>>22)+(1<<42), 10)
			if !taken[candidate] && registered[candidate].ID == 0 {
				return candidate
			}
		}
	})
	bot := demoBot{key, merchantBot, "demo_" + key + "_bot"}
	d.step("Approve and register the additional merchant bot", func() {
		b := d.registeredBots()[key]
		if b.ID == 0 {
			d.addBot(bot.number(), bot.username, "Demo Merchant")
			b = d.registeredBots()[key]
		}
		require(b.ID == bot.number() && b.Username == bot.username, "fixture identity conflict")
		d.protectedBotToken = b.Token
		pidFile := filepath.Join(d.root, "run", "backend.pid")
		pid, err := os.ReadFile(pidFile)
		if !os.IsNotExist(err) {
			check(err)
			require(len(bytes.TrimSpace(pid)) > 0, "missing backend PID")
		}
		aid := d.botChange("Add merchant bot", "add", bot, b.Token, "")
		d.put(d.scope+"/add-approval", aid)
		d.waitBotHealthy(bot)
		d.checkWebhook(bot, true)
		if len(pid) > 0 {
			require(bytes.Equal(pid, file(pidFile)), "backend restarted during bot addition")
			d.evidence("backend_pid", strings.TrimSpace(string(pid)))
		}
		d.evidence("bot_id", bot.id)
	})
	if b, ok := d.registeredBots()[key]; ok {
		d.protectedBotToken = b.Token
	}
	return bot
}

func (d *driver) checkWebhook(bot demoBot, drop bool) {
	hook, err := readBotWebhook(d.dir, botName(bot.id))
	check(err)
	require(strings.HasPrefix(hook.URL, "https://merchant.aipay.test/telegram/hook/") && hook.Secret != "" && hook.DropPending == drop, "incorrect managed webhook registration")
	updates := slices.Clone(hook.AllowedUpdates)
	slices.Sort(updates)
	require(slices.Equal(updates, []string{"callback_query", "chat_member", "message"}), "incorrect registered update types")
}

func (d *driver) waitBotDeleted(bot demoBot) {
	d.waitFor("webhook deletion for "+bot.id, 2*time.Minute, func() bool {
		r := d.botDetail(bot)
		return r["state"] == "disabled" && num(r, "deleted_generation") == num(r, "webhook_generation")
	})
	hook, err := readBotWebhook(d.dir, botName(bot.id))
	check(err)
	require(hook.URL == "" && hook.DropPending, "disabled bot retained its webhook or backlog")
}

func (d *driver) cleanupScenarioBot(bot demoBot) {
	d.step("Disable and retire the scenario bot", func() {
		d.clearWebhookFault(bot.id)
		if r := d.botDetail(bot); r["state"] != "retired" {
			if r["state"] == "active" {
				d.botEmergency("Clean up merchant bot", "disable", bot, "")
			}
			d.waitBotDeleted(bot)
			d.botEmergency("Retire merchant bot", "retire", bot, "")
		}
		require(d.botDetail(bot)["state"] == "retired", "scenario bot did not retire")
	})
	d.step("Remove the retired fixture", func() {
		if b, ok := d.registeredBots()[bot.id]; ok {
			if d.history.Scenario == "multi-bot-add" {
				d.scanBotEvidence(b.Token)
			}
			d.removeBot(bot.number())
		}
	})
}

func (d *driver) target(bot demoBot) webhookTarget {
	return d.botWebhookTarget(botName(bot.id), func() map[string]string { return d.env("backend") })
}

func (d *driver) botProbe(bot demoBot, user, chat int64, cmd string) message {
	return d.probeBot(botName(bot.id), user, chat, func() string { return cmd })
}

func (d *driver) multiBotImport() {
	for _, bot := range []demoBot{bootstrapMerchant, bootstrapUpstream} {
		d.step("Import the "+bot.role+" env bot", func() {
			rows := d.botList(bot.role)
			var existing bool
			for _, v := range rows {
				if obj(v)["bot_id"] == bot.id {
					existing = true
				}
			}
			if !existing {
				require(len(rows) == 0, "first managed bot must be the imported env bot")
				prefix := "AIPAY_TELEGRAM_"
				if bot.role == upstreamBot {
					prefix += "UPSTREAM_"
				}
				token := d.fixtureToken(d.env("backend")[prefix+"BOT_TOKEN_FILE"])
				require(tokenID(token) == bot.number(), "env fixture ID mismatch")
				d.protectedBotToken = token
				d.botChange("Import "+bot.role, "import_env", bot, token, "")
			}
			row := oneFact(d.rows("backend", "first role registration", `SELECT b.bot_id::text AS id,r.material->>'action' AS action FROM telegram_bots b JOIN backend_admin_requests r ON r.id=b.approval_request_id WHERE b.role=$1 ORDER BY b.created_at,b.bot_id LIMIT 1`, bot.role), "first managed bot")
			require(row["id"] == bot.id && row["action"] == "import_env", "role was not bootstrapped by importing its env bot")
			d.waitBotHealthy(bot)
			if !existing {
				d.checkWebhook(bot, false)
			}
		})
	}
	manual := d.scope + "/manual-restart"
	d.step("Restart with managed mode off and verify both roles close", func() {
		// An interrupted manual check stays manual, even if a controller
		// subsequently appears. Only control a supervisor in this stack root.
		if d.data[manual] != nil || !d.ownsBackendSupervisor() {
			if d.data[manual] == nil {
				d.put(manual, "off")
				stop("restart this backend with AIPAY_TELEGRAM_MANAGED=false, then rerun multi-bot-import")
			}
		} else {
			defer d.stack("restart-backend")
			d.stack("restart-backend", "--managed-off")
		}
		for _, bot := range []demoBot{bootstrapMerchant, bootstrapUpstream} {
			d.checkLegacyClosed(bot)
			update := d.newBotDelivery(botName(bot.id), merchantUser, merchantUser, func() string { return "/help" })
			require(d.sendDeliveryUpdate(d.target(bot), update, nil) == 404, "managed webhook still active; restart with managed mode off and rerun multi-bot-import")
		}
	})
	d.step("Verify imported routes after backend restart", func() {
		var phase string
		if d.read(manual, &phase) && phase == "off" {
			d.put(manual, "on")
			stop("restart this backend with AIPAY_TELEGRAM_MANAGED=true, then rerun multi-bot-import")
		}
		for _, bot := range []demoBot{bootstrapMerchant, bootstrapUpstream} {
			d.waitBotHealthy(bot)
			d.checkLegacyClosed(bot)
			d.botProbe(bot, merchantUser, merchantUser, "/help")
		}
	})
	d.put("multi-bot/imported", true)
}

func (d *driver) ownsBackendSupervisor() bool {
	root, err := os.Stat(d.root)
	check(err)
	owned, err := os.Stat(filepath.Join(d.repo, "..", ".local", "dev", "native"))
	if os.IsNotExist(err) {
		return false
	}
	check(err)
	if !os.SameFile(root, owned) {
		return false
	}
	socket, err := os.Stat(filepath.Join(d.root, "run", "backend.sock"))
	if os.IsNotExist(err) {
		return false
	}
	check(err)
	return socket.Mode()&os.ModeSocket != 0
}

func (d *driver) checkLegacyClosed(bot demoBot) {
	route, secret := webhookSettings(d.env("backend"), bot.role)
	t := d.newBotDelivery(bot.role, merchantUser, merchantUser, func() string { return "/help" })
	require(d.postWebhook(route, secret, t, nil) == 404, "legacy env route reopened after import")
}

// Scan regular files without following links. Retain an overlap so a token
// spanning two chunks cannot escape detection in a large service log.
func containsBotToken(r io.Reader, token string) bool {
	require(token != "", "missing leak-check token")
	needle := []byte(token)
	buf := make([]byte, 64*1024+len(needle))
	tail := 0
	for {
		n, err := r.Read(buf[tail:])
		window := buf[:tail+n]
		if bytes.Contains(window, needle) {
			return true
		}
		if err == io.EOF {
			return false
		}
		check(err)
		tail = min(len(needle)-1, len(window))
		copy(buf, window[len(window)-tail:])
	}
}

func (d *driver) scanBotEvidence(token string) {
	paths := []string{d.dir, filepath.Join(d.root, "logs")}
	if d.output != "" {
		paths = append(paths, d.output)
	}
	var scanned int
	for _, root := range paths {
		check(filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if path == filepath.Join(d.dir, botRegistryFile) || !entry.Type().IsRegular() {
				return nil
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			require(!containsBotToken(f, token), "submitted bot token found in stack or scenario evidence")
			scanned++
			return nil
		}))
	}
	d.evidence("files_checked", scanned)
}

func (d *driver) multiBotAdd(bot demoBot) {
	d.step("Check live replies, impact, audit and token confidentiality", func() {
		d.botProbe(bot, merchantUser, merchantUser, "/help")
		impact := obj(d.botGet("/" + bot.id + "/impact"))
		for _, field := range []string{"users", "exclusive_users", "groups", "pending_notices"} {
			require(num(impact, field) >= 0, "invalid bot impact")
		}
		aid := d.required(d.scope + "/add-approval")
		token := d.registeredBots()[bot.id].Token
		// Send only a pattern built from the public ID and a SHA-256 digest.
		// No query parameter, database log or evidence result contains the token.
		digest := sha256.Sum256([]byte(token))
		pattern := fmt.Sprintf("%s:[A-Za-z0-9_-]{%d}", bot.id, len(token)-len(bot.id)-1)
		for _, source := range []struct {
			table, field, where string
			arg                 any
		}{
			{"backend_admin_requests", "encode(r.request_bytes,'escape')", "r.id=$1", aid},
			{"backend_admin_commands", "''", "r.response::text LIKE '%' || $1::text || '%'", aid},
			{"backend_admin_approvals", "''", "r.request_id=$1", aid},
			{"audit_operation_logs", "''", "r.target_id=$1", aid},
			{"telegram_bot_secrets", "encode(r.sealed,'escape')", "r.bot_id=$1", bot.number()},
			{"telegram_bot_versions", "''", "r.bot_id=$1", bot.number()},
		} {
			query := "SELECT count(*) FILTER (WHERE " + source.where + ") AS related, count(*) FILTER (WHERE EXISTS (" +
				"SELECT FROM regexp_matches(concat_ws(' ',to_jsonb(r)::text," + source.field + "), $2, 'g') AS m(hit) " +
				"WHERE sha256(convert_to(hit[1],'UTF8'))=$3)) AS leaks FROM " + source.table + " r"
			row := oneFact(d.rows("backend", source.table, query, source.arg, pattern, digest[:]), "bot evidence scan")
			require(num(row, "related") > 0, "missing "+source.table+" evidence")
			require(num(row, "leaks") == 0, "submitted bot token found in "+source.table)
			d.evidence(source.table+" related rows", num(row, "related"))
		}
		d.report()
		d.scanBotEvidence(token)
	})
}

func (d *driver) multiBotIsolation(bot demoBot) {
	d.step("Replay the same update independently on two merchant bots", func() {
		a := d.newBotDelivery(merchantBot, merchantUser, merchantUser, func() string { return "/help" })
		b := d.newBotDelivery(bot.id, merchantUser, merchantUser, func() string { return "/help" })
		a.ID = max(a.ID, b.ID)
		b.ID = a.ID
		b.Date = a.Date
		left, right := d.target(bootstrapMerchant), d.target(bot)
		require(left.route != right.route && left.secret != right.secret, "merchant webhook credentials overlap")
		for _, tc := range []struct {
			t      delivery
			target webhookTarget
			wrong  string
		}{{a, left, right.secret}, {b, right, left.secret}} {
			crossed := tc.target
			crossed.secret = tc.wrong
			require(d.sendDeliveryUpdate(crossed, tc.t, nil) == 401, "crossed merchant secret accepted")
			d.put(botCounter(tc.t.Bot), a.ID)
			for range 2 {
				require(d.sendDeliveryUpdate(tc.target, tc.t, nil) == 200, "merchant webhook refused update")
			}
			require(len(d.deliveryReplies(tc.t)) == 1, "expected exactly one reply per bot")
		}
		d.evidence("shared_update_id", a.ID)
	})
	d.step("Reject reuse of a merchant identity for the upstream role", func() {
		other := bot
		other.role = upstreamBot
		d.botChange("Reject cross-role registration", "add", other, d.registeredBots()[bot.id].Token, "TELEGRAM_BOT_ROLE_MISMATCH")
	})
}

func (d *driver) lastBotDrillRole() string {
	// Select a role where the imported bot really is last. Never probe a
	// negative emergency command against a role with unrelated active bots.
	return d.value(d.scope+"/last-role", func() string {
		for _, bot := range []demoBot{bootstrapMerchant, bootstrapUpstream} {
			active := ingressList(d.botGet("?role=" + bot.role + "&state=active"))
			if len(active) == 1 && obj(active[0])["bot_id"] == bot.id {
				return bot.role
			}
		}
		stop("last-bot drill requires a role whose only active bot is its imported bot")
		return ""
	})
}

func (d *driver) multiBotDisable(bot demoBot) {
	d.step("Disable one bot and drop pending commands", func() {
		route := d.value(d.scope+"/backlog-route", func() string { return d.target(bot).route })
		// Even a request with a bad secret yields 401 on a live registered route.
		target := webhookTarget{route: route, host: "merchant.aipay.test"}
		d.botEmergency("Disable additional merchant", "disable", bot, "")
		d.waitBotDeleted(bot)
		t := d.newBotDelivery(bot.id, merchantUser, merchantUser, func() string { return "/help" })
		require(d.sendDeliveryUpdate(target, t, nil) == 404 && len(d.deliveryReplies(t)) == 0, "disabled bot executed a command")
		d.queueDisabledUpdate(bot.id, t.update())
	})
	lastRole := d.lastBotDrillRole()
	last := bootstrapMerchant
	if lastRole == upstreamBot {
		last = bootstrapUpstream
	}
	d.step("Refuse single-operator disable of the last bot", func() {
		active := ingressList(d.botGet("?role=" + last.role + "&state=active"))
		require(len(active) == 1 && obj(active[0])["bot_id"] == last.id, "last-bot drill membership changed")
		d.botEmergency("Reject single last disable", "disable", last, "TELEGRAM_BOT_LAST_ACTIVE")
	})
	d.step("Disable the last bot with two approvals", func() {
		d.botChange("Disable last bot", "disable_last", last, "", "")
		d.waitBotDeleted(last)
	})
	d.step("Restore the imported bot", func() {
		d.botChange("Restore imported bot", "enable", last, "", "")
		d.waitBotHealthy(last)
		d.checkWebhook(last, true)
	})
	d.step("Re-enable without executing the backlog", func() {
		before := int64(len(d.messages()))
		d.botChange("Re-enable merchant bot", "enable", bot, "", "")
		d.waitBotHealthy(bot)
		d.checkWebhook(bot, true)
		hook, err := readBotWebhook(d.dir, bot.id)
		check(err)
		require(len(hook.Pending) == 0, "re-enabled bot retained a pending fixture update")
		for _, m := range d.messages() {
			require(m.ID <= before || m.Bot != bot.id, "queued command executed after enable")
		}
		d.botProbe(bot, merchantUser, merchantUser, "/help")
	})
}

func (d *driver) multiBotRotate(bot demoBot) {
	d.step("Rotate token and verify previous ciphertext erasure", func() {
		current := d.registeredBots()[bot.id].Token
		old := d.value(d.scope+"/old-token-digest", func() string { return tokenFingerprint(current) })
		if tokenFingerprint(current) == old {
			current = d.rotateBotToken(bot.number())
		}
		d.protectedBotToken = current
		aid := d.botChange("Rotate merchant token", "rotate_token", bot, current, "")
		d.waitBotHealthy(bot)
		r := oneFact(d.rows("backend", "token erasure", `SELECT count(*) FILTER(WHERE encode(digest,'hex')=$2 AND sealed IS NULL AND erased_at IS NOT NULL) AS erased,count(*) FILTER(WHERE id=$3 AND sealed IS NOT NULL) AS current FROM telegram_bot_secrets WHERE bot_id=$1 AND kind='token'`, bot.number(), old, aid), "token versions")
		require(num(r, "erased") == 1 && num(r, "current") == 1, "old token ciphertext survived rotation")
	})
	d.step("Deliver through both secrets during rotation", func() {
		// A retry starts a new measured overlap using the currently registered secret.
		d.waitBotHealthy(bot)
		old := d.target(bot)
		d.botEmergency("Rotate webhook secret "+id(), "rotate_webhook_secret", bot, "")
		d.waitBotHealthy(bot)
		current := d.target(bot)
		require(old.route == current.route && old.secret != current.secret, "webhook secret did not rotate in place")
		d.checkWebhook(bot, false)
		for _, target := range []webhookTarget{old, current} {
			t := d.newBotDelivery(bot.id, merchantUser, merchantUser, func() string { return "/help" })
			require(d.sendDeliveryUpdate(target, t, nil) == 200 && len(d.deliveryReplies(t)) == 1, "update lost during webhook secret overlap")
		}
	})
	d.step("Pause on URL mismatch without replacing the registration", func() {
		before := len(d.webhookCalls())
		lock, err := lockBotState(d.dir)
		check(err)
		var target webhookTarget
		func() {
			defer lock.Close()
			hook, err := readBotWebhook(d.dir, bot.id)
			check(err)
			// Persist the altered address, as a competing setWebhook would.
			const suffix = "/unexpected"
			target = d.target(bot)
			target.route = strings.TrimSuffix(target.route, suffix)
			hook.URL = strings.TrimSuffix(hook.URL, suffix) + suffix
			check(atomic(webhookFile(d.dir, bot.id), encoded(hook)))
		}()
		d.waitFor("webhook mismatch", time.Minute, func() bool { return d.botDetail(bot)["health"] == "webhook_mismatch" })
		t := d.newBotDelivery(bot.id, merchantUser, merchantUser, func() string { return "/help" })
		require(d.sendDeliveryUpdate(target, t, nil) == 503, "mismatched webhook accepted an update")
		for _, call := range d.webhookCalls()[before:] {
			require(call.Bot != bot.id, "bot automatically overwrote a mismatched webhook")
		}
	})
	d.step("Restore the approved webhook by operator registration", func() {
		d.botEmergency("Register corrected webhook", "register_webhook", bot, "")
		d.waitBotHealthy(bot)
		require(!strings.HasSuffix(d.target(bot).route, "/unexpected"), "operator registration did not restore the approved webhook")
	})
}
