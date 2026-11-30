package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type botAPITest struct {
	*driver
	*httptest.Server
}

func newBotAPITest(t *testing.T) botAPITest {
	t.Helper()
	d := newDriver(t.TempDir(), "", "setup")
	f := &fixtures{dir: d.dir, token: "10001:test", upstreamToken: "10002:test", webhook: "https://merchant.example.test/legacy", upstreamWebhook: upstreamURL}
	s := httptest.NewTLSServer(http.HandlerFunc(f.bot))
	t.Cleanup(s.Close)
	return botAPITest{d, s}
}

func (a botAPITest) call(t *testing.T, token, method string, in object, status int) object {
	t.Helper()
	resp, err := a.Client().Post(a.URL+"/bot"+token+"/"+method, "application/json", bytes.NewReader(encoded(in)))
	if err != nil {
		t.Fatalf("%s transport failed", method)
	}
	defer resp.Body.Close()
	var out object
	dec := json.NewDecoder(resp.Body)
	dec.UseNumber()
	if resp.StatusCode != status || dec.Decode(&out) != nil || out["ok"] != (status == 200) {
		t.Fatalf("%s returned HTTP %d or an invalid envelope, expected HTTP %d", method, resp.StatusCode, status)
	}
	if status != 200 && num(out, "error_code") != int64(status) {
		t.Fatal("incorrect Bot API error code")
	}
	return out
}

func TestManagedBotRegistry(t *testing.T) {
	a := newBotAPITest(t)
	b := a.addBot(21001, "buyer_bot", "Buyer")
	c := a.addBot(21002, "seller_bot", "Seller")
	if tokenID(b) != 21001 || tokenID(c) != 21002 || len(raw(strings.Split(b, ":")[1])) != 32 {
		t.Fatal("invalid generated token")
	}
	info, err := os.Stat(filepath.Join(a.dir, botRegistryFile))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("registry permissions")
	}
	for _, id := range []int64{0, merchantBotID, upstreamBotID, 21001} {
		expectFailure(t, func() { a.addBot(id, "duplicate_bot", "Duplicate") })
	}
	old := b
	b = a.rotateBotToken(21001)
	if b == old || tokenID(b) != 21001 {
		t.Fatal("rotation did not replace the token for this ID")
	}
	for _, token := range []string{old, "21001:wrong", "21003:unknown", "10001:wrong"} {
		a.call(t, token, "getMe", object{}, 401)
	}
	me := obj(a.call(t, b, "getMe", object{}, 200)["result"])
	if num(me, "id") != 21001 || me["username"] != "buyer_bot" || me["first_name"] != "Buyer" || me["is_bot"] != true {
		t.Fatal("changed identity after rotation")
	}
	for group, user := range map[int64]int64{demoGroup: merchantUser, sellerGroup: sellerUser} {
		for actor, want := range map[int64]string{user: "member", user + 5: "left"} {
			member := obj(a.call(t, b, "getChatMember", object{"chat_id": group, "user_id": actor}, 200)["result"])
			if member["status"] != want {
				t.Fatal("incorrect membership for additional bot")
			}
		}
	}
	for _, token := range []string{b, c, "10001:test", "10002:test"} {
		a.call(t, token, "sendMessage", object{"chat_id": 7, "text": "sent"}, 200)
	}
	msgs := a.messages()
	if len(msgs) != 4 {
		t.Fatal("missing messages")
	}
	for i, want := range []string{"21001", "21002", merchantBot, upstreamBot} {
		if msgs[i].Bot != want || msgs[i].BotID != []int64{21001, 21002, 10001, 10002}[i] || msgs[i].ID != int64(i+1) {
			t.Fatal("incorrect message identity")
		}
	}
	expectFailure(t, func() { a.rotateBotToken(23000) })
	a.removeBot(21001)
	a.call(t, b, "getMe", object{}, 401)
	a.call(t, c, "getMe", object{}, 200)
	other := newBotAPITest(t)
	if other.addBot(21002, "seller_bot", "Seller") == c {
		t.Fatal("separate runs reused a token")
	}
}

func TestManagedWebhookLifecycle(t *testing.T) {
	a := newBotAPITest(t)
	const key = "22001"
	token := a.addBot(22001, "third_bot", "Third")
	secret := b64.EncodeToString(random(32))
	const route = "https://hooks.example.test/telegram/third"
	info := func(token string) object {
		t.Helper()
		r := obj(a.call(t, token, "getWebhookInfo", object{}, 200)["result"])
		if _, ok := r["secret_token"]; ok || bytes.Contains(encoded(r), []byte(secret)) {
			t.Fatal("getWebhookInfo returned a secret")
		}
		return r
	}
	if info(token)["url"] != "" {
		t.Fatal("new bot already has a webhook")
	}
	payload := object{"url": route, "secret_token": secret, "allowed_updates": []string{"chat_member", "message", "callback_query"}, "drop_pending_updates": true}
	if a.call(t, token, "setWebhook", payload, 200)["result"] != true {
		t.Fatal("registration was not acknowledged")
	}
	calls := a.webhookCalls()
	wantCall := webhookCall{key, 22001, "setWebhook", route, true, true}
	if len(calls) != 1 || calls[0] != wantCall {
		t.Fatal("missing webhook call metadata")
	}
	hook, err := readBotWebhook(a.dir, key)
	mode, statErr := os.Stat(webhookFile(a.dir, key))
	if err != nil || statErr != nil || mode.Mode().Perm() != 0600 || hook.URL != route || hook.Secret != secret || !hook.DropPending {
		t.Fatal("incorrect private webhook state")
	}
	token = a.rotateBotToken(22001)
	got := info(token)
	if got["url"] != route || num(got, "pending_update_count") != 0 || !reflect.DeepEqual(got["allowed_updates"], []any{"chat_member", "message", "callback_query"}) {
		t.Fatal("webhook changed after rotation")
	}
	a.setWebhookFault(key, webhookFault{DropChatMember: true, WrongURL: true, SetWebhookFails: true})
	got = info(token)
	if got["url"] != route+"/wrong" || !reflect.DeepEqual(got["allowed_updates"], []any{"message", "callback_query"}) {
		t.Fatal("fault did not filter the registered settings")
	}
	a.call(t, token, "setWebhook", object{"url": route + "/replacement"}, 500)
	a.clearWebhookFault(key)
	if info(token)["url"] != route {
		t.Fatal("failed registration replaced a working webhook")
	}
	for _, builtin := range []string{"10001:test", "10002:test"} {
		if info(builtin)["url"] == "" {
			t.Fatal("missing configured fallback")
		}
		a.call(t, builtin, "setWebhook", object{"url": route + "/other"}, 200)
		if info(builtin)["url"] != route+"/other" {
			t.Fatal("configured bot ignored registration")
		}
		a.call(t, builtin, "deleteWebhook", object{}, 200)
		if info(builtin)["url"] != "" || info(token)["url"] != route {
			t.Fatal("delete resurrected a configured fallback or changed another bot")
		}
	}
	a.call(t, token, "setWebhook", object{"url": route + "/next"}, 200)
	got = info(token)
	if got["url"] != route+"/next" || !reflect.DeepEqual(got["allowed_updates"], []any{"chat_member", "message", "callback_query"}) {
		t.Fatal("omitting allowed_updates lost the previous selection")
	}
	a.call(t, token, "deleteWebhook", object{"drop_pending_updates": true}, 200)
	calls = a.webhookCalls()
	if calls[len(calls)-1] != (webhookCall{key, 22001, "deleteWebhook", "", true, false}) || !slices.Contains(calls, webhookCall{key, 22001, "setWebhook", route + "/replacement", false, false}) {
		t.Fatal("missing deletion or failed registration attempt")
	}
	if info(token)["url"] != "" {
		t.Fatal("webhook still active")
	}
	hook, err = readBotWebhook(a.dir, key)
	if err != nil || hook.Secret != "" || !hook.DropPending {
		t.Fatal("deleted webhook retained its secret or lost the drop flag")
	}
	for _, sensitiveURL := range []string{route + "/" + secret, route + "?bot=" + url.QueryEscape(token)} {
		a.call(t, token, "setWebhook", object{"url": sensitiveURL, "secret_token": secret}, 200)
		calls = a.webhookCalls()
		if calls[len(calls)-1].URL != "[redacted]" {
			t.Fatal("credential-bearing URL in call evidence")
		}
		private, err := readBotWebhook(a.dir, key)
		if err != nil || private.URL != sensitiveURL {
			t.Fatal("redaction changed the private delivery URL")
		}
	}
	history := file(filepath.Join(a.dir, webhookCallFile))
	if bytes.Contains(history, []byte(secret)) || bytes.Contains(history, []byte(token)) {
		t.Fatal("credentials in webhook call history")
	}
}

func TestRemovedBotCannotFinishWebhookRegistration(t *testing.T) {
	a := newBotAPITest(t)
	token := a.addBot(22101, "old_bot", "Old")
	f := fixtures{dir: a.dir}
	body, writer := io.Pipe()
	defer body.Close()
	defer writer.Close()
	req := httptest.NewRequest("POST", "/bot"+token+"/setWebhook", body)
	done := make(chan int, 1)
	go func() {
		res := httptest.NewRecorder()
		f.bot(res, req)
		done <- res.Code
	}()
	// Once the handler reads the opening brace, the old token has authenticated.
	if _, err := io.WriteString(writer, "{"); err != nil {
		t.Fatal(err)
	}
	a.removeBot(22101)
	fresh := a.addBot(22101, "new_bot", "New")
	a.call(t, fresh, "setWebhook", object{"url": "https://hooks.example.test/new"}, 200)
	if _, err := io.WriteString(writer, `"url":"https://hooks.example.test/old"}`); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if <-done != 401 || obj(a.call(t, fresh, "getWebhookInfo", object{}, 200)["result"])["url"] != "https://hooks.example.test/new" {
		t.Fatal("in-flight request overwrote a new registration")
	}
}

func TestManagedBotSendFaults(t *testing.T) {
	a := newBotAPITest(t)
	token := a.addBot(23001, "managed_bot", "Managed")
	send := func(tok string, chat int64, status int) object {
		t.Helper()
		return a.call(t, tok, "sendMessage", object{"chat_id": chat, "text": "sent"}, status)
	}
	a.setWebhookFault("23001", webhookFault{Banned: true})
	for _, method := range []string{"getMe", "getWebhookInfo", "setWebhook", "deleteWebhook", "getChatMember", "sendMessage", "sendDocument", "deleteMessage"} {
		a.call(t, token, method, object{}, 401)
	}
	if len(a.webhookCalls()) != 2 {
		t.Fatal("missing attempted webhook calls while banned")
	}
	a.setWebhookFault("23001", webhookFault{BlockedChats: []int64{1, -2}, UnknownChats: []int64{3}, Username: "changed_bot"})
	me := obj(a.call(t, token, "getMe", object{}, 200)["result"])
	if me["username"] != "changed_bot" || num(me, "id") != 23001 {
		t.Fatal("username override changed identity")
	}
	var upload bytes.Buffer
	form := multipart.NewWriter(&upload)
	check(form.WriteField("chat_id", "-2"))
	part, err := form.CreateFormFile("document", "fixture.txt")
	check(err)
	_, err = io.WriteString(part, "fixture content")
	check(err)
	check(form.Close())
	res, err := a.Client().Post(a.URL+"/bot"+token+"/sendDocument", form.FormDataContentType(), &upload)
	if err != nil {
		t.Fatal("document transport failed")
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("blocked chat accepted a document")
	}
	send(token, -2, 403)
	send(token, 3, 400)
	send(token, 4, 200)
	send("10001:test", -2, 200)
	a.setWebhookFault("23001", webhookFault{RateLimited: true, RetryAfter: 7})
	if num(obj(send(token, 4, 429)["parameters"]), "retry_after") != 7 {
		t.Fatal("missing retry interval")
	}
	a.setWebhookFault("23001", webhookFault{ServerError: true})
	send(token, 4, 500)
	a.clearWebhookFault("23001")
	send(token, 4, 200)
	if len(a.messages()) != 3 || obj(a.call(t, token, "getMe", object{}, 200)["result"])["username"] != "managed_bot" {
		t.Fatal("failed sends were recorded or fault persisted after clearing")
	}
}

func TestManagedBotTimeout(t *testing.T) {
	a := newBotAPITest(t)
	token := a.addBot(24001, "slow_bot", "Slow")
	a.setWebhookFault("24001", webhookFault{Timeout: true})
	client := *a.Client()
	client.Timeout = 2 * time.Second
	done := make(chan error, 1)
	go func() {
		res, err := client.Post(a.URL+"/bot"+token+"/sendMessage", "application/json", strings.NewReader(`{"chat_id":1,"text":"accepted"}`))
		if res != nil {
			res.Body.Close()
		}
		done <- err
	}()
	if !pollUntil(time.Sleep, time.Second, func() bool { return len(a.messages()) == 1 }) {
		t.Fatal("timed send was not committed before the deadline")
	}
	a.call(t, "10002:test", "sendMessage", object{"chat_id": 1, "text": "other bot"}, 200)
	select {
	case <-done:
		t.Fatal("timed send blocked another bot or returned early")
	default:
	}
	if !errors.Is(<-done, context.DeadlineExceeded) {
		t.Fatal("sender did not time out")
	}
	msgs := a.messages()
	if len(msgs) != 2 || msgs[0].BotID != 24001 || msgs[0].Text != "accepted" {
		t.Fatal("unknown outcome did not leave exactly one accepted message")
	}
}

func TestExplicitManagedUpdateDelivery(t *testing.T) {
	a := newBotAPITest(t)
	sink := make(chan []byte, 3)
	secret := b64.EncodeToString(random(32))
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "hooks.example.test" || r.URL.RequestURI() != "/registered/bot%2Fone?q=yes" || r.Header.Get("X-Telegram-Bot-Api-Secret-Token") != secret {
			t.Error("delivery lost registered host, route or secret")
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		sink <- b
	}))
	t.Cleanup(backend.Close)
	a.browser("merchant").addr = strings.TrimPrefix(backend.URL, "http://")
	token := a.addBot(25001, "first_bot", "First")
	a.addBot(25002, "second_bot", "Second")
	a.call(t, token, "setWebhook", object{"url": "https://hooks.example.test/registered/bot%2Fone?q=yes", "secret_token": secret}, 200)
	command := func() string { return "/help" }
	before := time.Now().UnixMilli()
	d1 := a.newBotDelivery("25001", 1, 1, command)
	d2 := a.newBotDelivery("25002", 1, 1, command)
	if d1.ID <= before || d2.ID <= before || deliveryPrefix("25001") == deliveryPrefix("25002") {
		t.Fatal("incorrect initial counters or shared checkpoints")
	}
	a.postTelegram(nil, d1, nil)
	high := d1.ID + 100
	input := object{"chat_member": object{"date": 1}}
	a.liveStep("Replay an explicit update", func() {
		for range 2 {
			if a.postBotUpdate(25001, high, input) != 200 {
				t.Fatal("delivery failed")
			}
		}
		a.evidence("webhook_calls", a.webhookCalls())
	})
	<-sink
	first, second := <-sink, <-sink
	var update object
	decode(first, &update)
	if !bytes.Equal(first, second) || num(update, "update_id") != high || update["chat_member"] == nil || input["update_id"] != nil {
		t.Fatal("explicit replay changed the payload")
	}
	expectFailure(t, func() { a.postBotUpdate(25002, 1, input) })
	resumed := newDriver(a.root, "", "setup")
	if resumed.newBotDelivery("25001", 1, 1, command).ID != high+1 || resumed.newBotDelivery("25002", 1, 1, command).ID != d2.ID+1 {
		t.Fatal("resumed managed counters crossed bots")
	}
	for _, name := range []string{"reports/setup.json", "reports/setup.md", "state.json"} {
		b := file(filepath.Join(a.dir, name))
		if bytes.Contains(b, []byte(secret)) || bytes.Contains(b, []byte(token)) {
			t.Fatal("credentials in report or checkpoint")
		}
	}
	a.removeBot(25001)
	expectFailure(t, func() { a.postBotUpdate(25001, 1, input) })
}
