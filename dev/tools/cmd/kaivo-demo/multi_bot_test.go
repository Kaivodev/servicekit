package main

import (
	"bytes"
	"encoding/hex"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kaivodev/servicekit/approval"
)

func TestTelegramOwnerCeremony(t *testing.T) {
	status := map[string]legacyRole{}
	ids := map[string]int64{merchantBot: merchantBotID, upstreamBot: upstreamBotID}
	for role := range ids {
		status[role] = legacyRole{Role: role, Resolution: "unresolved", Rows: map[string]int64{"updates": 0}}
	}
	var calls []string
	owner := func(service, db string, args ...string) []byte {
		if service != "iam" || db != "AIPAY_IAM_TELEGRAM_BOTS_DATABASE_URL" || args[0] != "telegram-bots" {
			t.Fatal("incorrect owner connection or command")
		}
		if slices.Equal(args, []string{"telegram-bots", "status"}) {
			return encoded([]legacyRole{status[merchantBot], status[upstreamBot]})
		}
		role := args[3]
		n := ids[role]
		if !slices.Equal(args, []string{"telegram-bots", "adopt", "--role", role, "--bot-id", strconv.FormatInt(n, 10)}) {
			t.Fatal("incorrect adoption arguments")
		}
		r := status[role]
		r.Adopted = n
		r.Resolution = "adopted"
		status[role] = r
		calls = append(calls, role)
		return encoded([]legacyRole{r})
	}
	adoptLegacyBots(owner)
	if len(calls) != 0 {
		t.Fatal("empty stack adopted a bot")
	}
	mock, real := int64(1795860032523), int64(731200045)
	for role := range ids {
		status[role].Rows["updates"] = 1
	}
	for _, low := range []*int64{nil, &real} {
		r := status[merchantBot]
		r.MinOrder = low
		status[merchantBot] = r
		if reason := failureText(func() { adoptLegacyBots(owner) }); !strings.Contains(reason, "not only from the mock bot") || len(calls) != 0 {
			t.Fatal("adopted history of another bot", reason)
		}
	}
	for role := range ids {
		r := status[role]
		r.MinOrder = &mock
		status[role] = r
	}
	adoptLegacyBots(owner)
	adoptLegacyBots(owner)
	if !slices.Equal(calls, []string{merchantBot, upstreamBot}) {
		t.Fatal("adoption changed across replays")
	}
	r := status[upstreamBot]
	r.Adopted++
	status[upstreamBot] = r
	if reason := failureText(func() { adoptLegacyBots(owner) }); !strings.Contains(reason, "conflicting legacy resolution") {
		t.Fatal("conflicting adoption accepted")
	}
}

func TestMultiBotRunSelection(t *testing.T) {
	for _, name := range []string{importBots, "multi-bot-add", "multi-bot-isolation", "multi-bot-session", "multi-bot-group", "multi-bot-notices", "multi-bot-disable", "multi-bot-rotate"} {
		t.Run(name, func(t *testing.T) {
			if !isMultiBot(name) || scenarios[name] == nil {
				t.Fatal("missing scenario")
			}
			d := newDriver(t.TempDir(), "", name)
			saved := scenarios[name]
			t.Cleanup(func() { scenarios[name] = saved })
			scenarios[name] = func(d *driver) { d.step("created", func() {}); stop("interrupted") }
			if why := failureText(func() { d.run(name) }); why != "interrupted" {
				t.Fatalf("unexpected failure %s", why)
			}
			scope := d.scope
			d = newDriver(d.root, "", name)
			scenarios[name] = func(d *driver) { d.step("created", func() { t.Fatal("lost checkpoint") }) }
			d.run(name)
			if d.scope != scope {
				t.Fatal("interrupted run changed identity")
			}
			d = newDriver(d.root, "", name)
			scenarios[name] = func(d *driver) {}
			d.run(name)
			if scope == d.scope {
				t.Fatal("completed run reused identity")
			}
		})
	}
	d := newDriver(t.TempDir(), "", "multi-bot-add")
	check(atomic(filepath.Join(d.root, "env/backend.env"), []byte("AIPAY_ENVIRONMENT=development\nAIPAY_TELEGRAM_MANAGED=true\nAIPAY_TELEGRAM_API_BASE_URL=http://127.0.0.1:9081\n")))
	if why := failureText(func() { d.run("multi-bot-add") }); why != "run multi-bot-import first" {
		t.Fatal("missing import prerequisite")
	}
}

func TestMultiBotPrivateEvidence(t *testing.T) {
	d := newDriver(t.TempDir(), "", "multi-bot-add")
	token := d.addBot(25001, "demo_bot", "Demo")
	log := filepath.Join(d.root, "logs/backend/test.log")
	check(atomic(log, []byte("safe log")))
	d.output = filepath.Join(d.root, "custom-report.md")
	check(atomic(d.output, []byte("safe report")))
	d.scanBotEvidence(token)
	for _, p := range []string{log, filepath.Join(d.dir, "state.json"), filepath.Join(d.dir, "reports", "demo.json"), d.output} {
		check(atomic(p, append(bytes.Repeat([]byte{'x'}, 64*1024+len(token)-5), []byte(token)...)))
		why := failureText(func() { d.scanBotEvidence(token) })
		if why == "" || strings.Contains(why, token) {
			t.Fatal("missing or unsafe leak diagnostic")
		}
		check(atomic(p, []byte("clean")))
	}
	d.protectedBotToken = token
	res := &http.Response{Header: http.Header{"X-Request-Id": []string{token}}, Body: io.NopCloser(strings.NewReader("{}"))}
	if why := failureText(func() {
		_, _ = d.browser("operations").readResponse(httptest.NewRequest("GET", "/", nil), "list bots", res)
	}); why == "" || strings.Contains(why, token) {
		t.Fatal("unsafe HTTP leak handling")
	}
}

func TestManagedBacklog(t *testing.T) {
	a := newBotAPITest(t)
	token := a.addBot(25100, "queued_bot", "Queued")
	a.call(t, token, "deleteWebhook", object{"drop_pending_updates": true}, 200)
	a.queueDisabledUpdate("25100", object{"update_id": 41})
	for _, drop := range []bool{false, true} {
		a.call(t, token, "setWebhook", object{"url": "https://merchant.aipay.test/telegram/hook/demo", "drop_pending_updates": drop}, 200)
		info := obj(a.call(t, token, "getWebhookInfo", object{}, 200)["result"])
		if (num(info, "pending_update_count") == 0) != drop {
			t.Fatal("incorrect pending update disposition")
		}
	}
	a.setWebhookFault("25100", webhookFault{RejectSendToken: true})
	a.call(t, token, "getMe", object{}, 200)
	a.call(t, token, "sendMessage", object{"chat_id": 1, "text": "notice"}, 401)
	if len(a.messages()) != 0 {
		t.Fatal("rejected send was delivered")
	}
}

func TestManagedBotApprovalReplay(t *testing.T) {
	d := newDriver(t.TempDir(), "", "multi-bot-add")
	check(atomic(filepath.Join(d.root, "env/backend.env"), []byte("AIPAY_TELEGRAM_APPROVAL_ENVIRONMENT=local\n")))
	bot := demoBot{"25200", merchantBot, "sample_bot"}
	token := d.addBot(bot.number(), bot.username, "Sample")
	d.protectedBotToken = token
	const reason = "Add sample"
	aid, actor := id(), id()
	users := map[string]string{"operations": actor, "approver1": id(), "approver2": id()}
	people := map[string]string{}
	for name, user := range users {
		d.put("user/"+name, user)
		people[name] = d.key("person/" + name)
		d.browser(name).cookies["__Host-kaivo_platform_session"] = name
		d.put("session-until/"+name, time.Now().Add(time.Hour))
	}
	material := object{"approval_request_id": aid, "requested_by": actor, "environment": "local", "requested_at": "1970-01-01T00:00:01Z", "expires_at": "1970-01-02T00:00:01Z", "action": "add", "role": merchantBot, "bot_id": bot.id, "username": bot.username, "token_sha256": tokenFingerprint(token), "set_default": false, "expected_control_version": 0, "reason": reason}
	header := appendField(appendField(appendField(appendField(nil, "aipay.backend.telegram.v1"), aid), "local"), actor)
	times, _ := hex.DecodeString("000000003b9aca0000004e94cce9ca00")
	canonical := append(append(header, times...), botFields("add", merchantBot, bot.id, bot.username, tokenFingerprint(token), false, 0, reason)...)
	digest := approval.Digest(canonical)
	proposal := object{"kind": "telegram_bot", "approval_request_id": aid, "requested_by": actor, "requested_at": material["requested_at"], "expires_at": material["expires_at"], "material": material, "status": "pending", "request_bytes": b64.EncodeToString(canonical), "request_digest": b64.EncodeToString(digest[:])}
	votes := []object{}
	type receipt struct {
		body  []byte
		reply object
	}
	replay := map[string]receipt{}
	failSecond := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := func(data any) { w.Write(encoded(object{"code": 200, "data": data})) }
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/platform")
		if path == botsPath {
			reply([]object{})
			return
		}
		if path == "/auth/csrf" {
			reply(object{"token": "fixture-csrf"})
			return
		}
		if r.Method != "POST" || r.Header.Get("X-CSRF-Token") != "fixture-csrf" {
			t.Error("invalid portal write")
			w.WriteHeader(400)
			return
		}
		body, _ := io.ReadAll(r.Body)
		key := r.Header.Get("Idempotency-Key")
		if saved, ok := replay[key]; ok {
			if !bytes.Equal(saved.body, body) {
				t.Error("replayed bot command changed")
			}
			reply(saved.reply)
			return
		}
		var in object
		decode(body, &in)
		result := maps.Clone(proposal)
		who, _ := r.Cookie("__Host-kaivo_platform_session")
		switch path {
		case botsPath + "/requests":
			if who.Value != "operations" || in["token"] != token || in["action"] != "add" || in["bot_id"] != bot.id {
				t.Error("incorrect submission")
			}
		case botsPath + "/approvals/" + aid + "/assertions":
			if failSecond && len(votes) == 1 {
				failSecond = false
				w.WriteHeader(503)
				w.Write([]byte(`{"code":503}`))
				return
			}
			if len(votes) >= 2 || who.Value != approvers[len(votes)] {
				t.Error("unexpected voter")
				return
			}
			assertion := obj(in["assertion"])
			var client object
			decode(raw(str(assertion, "client_data_json")), &client)
			if client["challenge"] != proposal["request_digest"] || client["origin"] != d.origins.platform {
				t.Error("incorrect signed approval")
			}
			votes = append(votes, object{"approver_id": people[who.Value], "iam_user_id": users[who.Value]})
			result["approvals"] = slices.Clone(votes)
			if len(votes) == 2 {
				result["status"] = "executed"
			}
		default:
			t.Errorf("unexpected portal path %s", path)
			return
		}
		replay[key] = receipt{body, result}
		reply(result)
	}))
	defer srv.Close()
	run := func() {
		for name := range users {
			d.browser(name).addr = strings.TrimPrefix(srv.URL, "http://")
		}
		d.step("Approve", func() { d.botChange(reason, "add", bot, token, "") })
	}
	if why := failureText(run); !strings.Contains(why, "503") {
		t.Fatal("first attempt did not reach the interrupted second vote:", why)
	}
	// The browser session cookie normally arrives on login.
	for name := range users {
		d.put("cookies/"+name, d.browser(name).cookies)
	}
	d = newDriver(d.root, "", "multi-bot-add")
	d.protectedBotToken = token
	run()
	if len(votes) != 2 || len(replay) != 3 {
		t.Fatal("replayed approvals executed more than once")
	}
	check(os.MkdirAll(filepath.Join(d.root, "logs"), 0700))
	d.scanBotEvidence(token)
}

func TestBotSubmissionDigest(t *testing.T) {
	const token = "25200:OBVIOUSLY_FAKE_FIXTURE_TOKEN_NEVER_USE"
	fingerprint := tokenFingerprint(token)
	if fingerprint != "19a082d02af279ead09ce7538475aad733a9c458945c45f3b41bc7e054d0811f" {
		t.Fatal("incorrect token domain")
	}
	fields := botFields("add", merchantBot, "25200", "", fingerprint, false, 0, "Add sample")
	cmd := botCommand("Submit", botsPath+"/requests", botsPath+"/requests", "submit", "key", nil, fields)
	if hex.EncodeToString(cmd.digest[:]) != "14bdf1e972fee3b598d904f8bcb422a8b28f577fce20c601d5dbc28ab0c8b419" {
		t.Fatal("incorrect backend reauthentication digest")
	}
}

func TestManagedRoleRoutingAndOldDelivery(t *testing.T) {
	a := newBotAPITest(t)
	a.roleBots = map[string]demoBot{merchantBot: {"25300", merchantBot, "alternate_bot"}, upstreamBot: {"25400", upstreamBot, "alternate_upstream_bot"}}
	current := a.newBotDelivery(merchantBot, 1, 1, func() string { return "/balance" })
	old := a.newPhysicalDelivery(merchantBot, 1, 1, func() string { return "/balance" })
	up := a.newBotDelivery(upstreamBot, 1, 1, func() string { return "/balance" })
	if current.Bot != "25300" || old.Bot != merchantBot || up.Bot != "25400" || up.Role != upstreamBot || current.ID == 0 || !a.hasUpstreamBot() {
		t.Fatal("incorrect physical bot or role")
	}
}

func TestImportManualRestartCheckpoints(t *testing.T) {
	root := t.TempDir()
	d := newDriver(root, root, importBots)
	check(atomic(filepath.Join(root, "env/backend.env"), []byte("AIPAY_TELEGRAM_MANAGED=true\nAIPAY_TELEGRAM_WEBHOOK_SECRET=merchant-test\nAIPAY_TELEGRAM_UPSTREAM_WEBHOOK_SECRET=upstream-test\n")))
	for _, bot := range []demoBot{bootstrapMerchant, bootstrapUpstream} {
		check(atomic(webhookFile(d.dir, bot.role), encoded(botWebhook{URL: "https://merchant.aipay.test/telegram/hook/" + bot.id, Secret: "test-" + bot.role})))
		d.step("Import the "+bot.role+" env bot", func() {})
	}
	managed := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, bot := range []demoBot{bootstrapMerchant, bootstrapUpstream} {
			if managed && r.URL.Path == "/api/v1/platform"+botsPath+"/"+bot.id {
				w.Write(encoded(object{"code": 200, "data": object{"bot_id": bot.id, "role": bot.role, "username": bot.username, "state": "active", "health": "healthy", "registered_generation": 1, "webhook_generation": 1}}))
				return
			}
			if managed && r.URL.Path == "/telegram/hook/"+bot.id && r.Header.Get("X-Telegram-Bot-Api-Secret-Token") == "test-"+bot.role {
				var update object
				body, err := io.ReadAll(r.Body)
				check(err)
				decode(body, &update)
				msg := obj(update["message"])
				ms := d.messages()
				ms = append(ms, message{ID: int64(len(ms) + 1), Bot: bot.role, Chat: num(obj(msg["chat"]), "id"), Text: "help"})
				check(atomic(filepath.Join(d.dir, "messages.json"), encoded(ms)))
				w.WriteHeader(200)
				return
			}
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	resume := func() string {
		d = newDriver(root, root, importBots)
		addr := strings.TrimPrefix(srv.URL, "http://")
		d.browser("merchant").addr = addr
		d.browser("operations").addr = addr
		d.browser("operations").cookies["__Host-kaivo_platform_session"] = "fixture"
		d.put("session-until/operations", time.Now().Add(time.Hour))
		return failureText(d.multiBotImport)
	}
	if why := resume(); !strings.Contains(why, "MANAGED=false") {
		t.Fatal("missing manual restart checkpoint", why)
	}
	if why := resume(); !strings.Contains(why, "still active") {
		t.Fatal("resume accepted an unchanged backend", why)
	}
	managed = false
	if why := resume(); !strings.Contains(why, "MANAGED=true") {
		t.Fatal("managed-off verification failed", why)
	}
	managed = true
	if why := resume(); why != "" {
		t.Fatal(why)
	}
	var complete bool
	if !d.read("multi-bot/imported", &complete) || !complete {
		t.Fatal("import did not complete")
	}
}

func TestNativeTelegramMigrationOwnerConnection(t *testing.T) {
	root := t.TempDir()
	check(atomic(filepath.Join(root, "env/backend.env"), []byte("AIPAY_ENVIRONMENT=development\nAIPAY_TELEGRAM_API_BASE_URL=http://127.0.0.1:9081\n")))
	check(atomic(filepath.Join(root, "env/iam-migrate.env"), []byte("AIPAY_DATABASE_URL=fixture-owner\n")))
	check(atomic(filepath.Join(root, "env/iam.env"), []byte("AIPAY_DATABASE_URL=fixture-runtime\n")))
	bin := filepath.Join(root, "bin/iam")
	check(atomic(bin, []byte(`#!/bin/sh
set -eu
test "$AIPAY_IAM_TELEGRAM_BOTS_DATABASE_URL" = fixture-owner
test -z "${AIPAY_DATABASE_URL:-}"
case "$*" in
  'telegram-bots status')
    echo '[{"role":"merchant","resolution":"unresolved","key_zero_rows":{"heads":1},"min_order":1795860032523},{"role":"upstream","resolution":"unresolved","key_zero_rows":{"heads":0}}]' ;;
  'telegram-bots adopt --role merchant --bot-id 10001')
    echo adopted > ceremony
    echo '[{"role":"merchant","resolution":"adopted","adopted_bot_id":10001}]' ;;
  *) exit 1 ;;
esac
`)))
	check(os.Chmod(bin, 0700))
	t.Setenv("AIPAY_DATABASE_URL", "ambient")
	if err := execute([]string{root, root, "adopt-telegram-bots"}); err != nil {
		t.Fatal(err)
	}
	if string(file(filepath.Join(root, "ceremony"))) != "adopted\n" {
		t.Fatal("native adoption did not run")
	}
}
