package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestTwoBotAPIsOnOneListener(t *testing.T) {
	f := fixtures{dir: t.TempDir(), token: "10001:test", webhook: "https://merchant.aipay.test/telegram/webhook", upstreamToken: "10002:test", upstreamWebhook: upstreamURL}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.bot))
	defer srv.Close()
	call := func(token, method, contentType string, body io.Reader, status int) any {
		t.Helper()
		resp, err := srv.Client().Post(srv.URL+"/bot"+token+"/"+method, contentType, body)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("%s: HTTP %d, want %d", method, resp.StatusCode, status)
		}
		if status != 200 {
			return nil
		}
		var envelope struct {
			OK     bool
			Result any
		}
		dec := json.NewDecoder(resp.Body)
		dec.UseNumber()
		if err = dec.Decode(&envelope); err != nil || !envelope.OK {
			t.Fatalf("%s: invalid mock response", method)
		}
		return envelope.Result
	}
	api := func(token, method string, body object, status int) any {
		t.Helper()
		return call(token, method, "application/json", bytes.NewReader(encoded(body)), status)
	}
	webhook := func(token, url string, updates ...string) {
		t.Helper()
		info := obj(api(token, "getWebhookInfo", object{}, 200))
		if info["url"] != url || num(info, "pending_update_count") != 0 || string(encoded(info["allowed_updates"])) != string(encoded(updates)) {
			t.Fatalf("unexpected webhook info: %v", info)
		}
	}
	all := []string{"message", "callback_query", "chat_member"}
	for _, tc := range []struct {
		token, username, url string
		id, member, group    int64
	}{
		{f.token, merchantUsername, f.webhook, 10001, merchantUser, demoGroup},
		{f.upstreamToken, upstreamUsername, upstreamURL, 10002, sellerUser, sellerGroup},
	} {
		me := obj(api(tc.token, "getMe", object{}, 200))
		if num(me, "id") != tc.id || me["is_bot"] != true || str(me, "first_name") == "" || me["username"] != tc.username {
			t.Fatal("wrong bot identity")
		}
		webhook(tc.token, tc.url, all...)
		for user, status := range map[int64]string{tc.member: "member", tc.member + 2: "left"} {
			if obj(api(tc.token, "getChatMember", object{"chat_id": tc.group, "user_id": user}, 200))["status"] != status {
				t.Fatal("incorrect group membership")
			}
		}
	}
	api("unknown", "getMe", object{}, 401)
	api("", "getWebhookInfo", object{}, 404)
	d := driver{dir: f.dir}
	d.setWebhookFault(merchantBot, webhookFault{WrongURL: true})
	d.setWebhookFault(upstreamBot, webhookFault{DropChatMember: true})
	webhook(f.token, f.webhook+"/wrong", all...)
	webhook(f.upstreamToken, upstreamURL, all[:2]...)
	d.setWebhookFault(merchantBot, webhookFault{})
	webhook(f.token, f.webhook, all...)
	webhook(f.upstreamToken, upstreamURL, all[:2]...)
	d.setWebhookFault(upstreamBot, webhookFault{})
	webhook(f.upstreamToken, upstreamURL, all...)

	check(atomic(filepath.Join(f.dir, "messages.json"), []byte(`[{"ID":1,"Chat":42,"Text":"old"}]`)))
	for _, token := range []string{f.token, f.upstreamToken} {
		api(token, "sendMessage", object{"chat_id": 42, "text": "reply"}, 200)
		var body bytes.Buffer
		w := multipart.NewWriter(&body)
		check(w.WriteField("chat_id", "42"))
		part, err := w.CreateFormFile("document", "receipt.txt")
		check(err)
		_, err = io.WriteString(part, "mock document")
		check(err)
		check(w.Close())
		call(token, "sendDocument", w.FormDataContentType(), &body, 200)
	}
	remove := func(token string, chat, id int64, status int) {
		api(token, "deleteMessage", object{"chat_id": chat, "message_id": id}, status)
	}
	remove(f.upstreamToken, 42, 1, 400)
	remove(f.token, 42, 5, 400)
	remove(f.upstreamToken, 41, 5, 400)
	remove(f.token, 42, 1, 200)
	remove(f.upstreamToken, 42, 4, 200)
	raw := file(filepath.Join(f.dir, "messages.json"))
	var records []message
	decode(raw, &records)
	if len(records) != 5 || !records[0].Deleted || !records[3].Deleted || records[4].Deleted {
		t.Fatal("unexpected deletion state")
	}
	for i, want := range []string{merchantBot, merchantBot, merchantBot, upstreamBot, upstreamBot} {
		if records[i].ID != int64(i+1) || records[i].Bot != want {
			t.Fatal("message namespace or global position changed")
		}
	}
	if records[2].Document == nil || records[4].Document == nil {
		t.Fatal("missing recorded documents")
	}
}

func TestBotDeliveryStateAndNoticeFiltering(t *testing.T) {
	root := t.TempDir()
	d := newDriver(root, "", "setup")
	d.put("update_id", int64(41))
	d.put("upstream/update_id", int64(80))
	command := func() string { return "/balance" }
	m := d.newDelivery(sellerUser, sellerUser, command)
	u := d.newBotDelivery(upstreamBot, sellerUser, sellerUser, command)
	if m.ID != 42 || u.ID != 81 || deliveryPrefix(merchantBot) != "telegram" || deliveryPrefix(upstreamBot) == deliveryPrefix(merchantBot) {
		t.Fatal("mixed delivery state")
	}
	msgs := []message{
		{ID: 1, Bot: merchantBot, Chat: sellerUser, Text: "订单 M1 的 USDT 预计到账时间调整为 2026-11-28 12:00。"},
		{ID: 2, Bot: upstreamBot, Chat: sellerUser, Text: "风控延长申请已提交：订单 T1，等待平台审批。"},
		{ID: 3, Bot: upstreamBot, Chat: sellerUser, Text: "订单 T1 的风控期已延长，预计 2026-11-28 12:00 后放币。"},
		{ID: 4, Bot: upstreamBot, Chat: sellerUser, Text: "订单 T1 的风控延长申请未获批准，按原时间放币。"},
		{ID: 5, Bot: upstreamBot, Chat: sellerUser, Text: "订单 T1 的风控延长申请已过期，按原时间放币。"},
		{ID: 6, Bot: upstreamBot, Chat: sellerUser, Text: "退款待处理：订单 T1，金额 1.00 CNY。"},
		{ID: 7, Bot: upstreamBot, Chat: merchantUser, Text: "another chat"},
		{ID: 8, Chat: sellerUser, Text: "merchant reply"},
		{ID: 9, Bot: upstreamBot, Chat: sellerUser, Text: "卖方余额（USDT）"},
	}
	check(atomic(filepath.Join(d.dir, "messages.json"), encoded(msgs)))
	resumed := newDriver(root, "", "setup")
	msgs[7].Bot = merchantBot // Legacy wire record was written without a namespace.
	if !reflect.DeepEqual(resumed.deliveryReplies(m), []message{msgs[7]}) || !reflect.DeepEqual(resumed.deliveryReplies(u), []message{msgs[8]}) {
		t.Fatal("reply matched another bot, chat or notice")
	}
	if resumed.newBotDelivery(upstreamBot, sellerUser, sellerUser, command).ID != 82 || resumed.newDelivery(sellerUser, sellerUser, command).ID != 43 {
		t.Fatal("resumed counters crossed bots")
	}
	for _, notice := range []string{
		"新订单 1，金额 1.00 CNY，冻结 0.100000 USDT。放币只认平台向上游查单的结果，无需在这里确认收款。",
		"通道 1 因可用 USDT 不足错过一笔订单：可用 0.000000 USDT，需要 1.000000 USDT。请在上游门户预存。",
		"订单 1 进入争议，请在上游门户查看并补充证据。", "订单 1 的争议已结案，结果为退款。",
		"退款已超期：订单 1。逾期未处理会暂停你的通道接单。", "订单 1 的风控期已延长，预计 12:00 后放币。",
	} {
		if !accountNoticeText(notice) {
			t.Error("notice treated as a command reply")
		}
	}
}

func TestUpstreamWebhookSettings(t *testing.T) {
	env := map[string]string{"AIPAY_TELEGRAM_WEBHOOK_SECRET": "first", "AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_SECRET": "second"}
	m, ms := webhookSettings(env, "")
	u, us := webhookSettings(env, upstreamBot)
	if m != "/telegram/webhook" || ms != "first" || u != upstreamPath || us != "second" {
		t.Fatal("default webhook routing")
	}
	env["AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_PATH"] = "/telegram/seller"
	u, _ = webhookSettings(env, upstreamBot)
	if u != "/telegram/seller" {
		t.Fatal("custom upstream webhook")
	}
}

func TestKubeBotControlUsesMountedTokens(t *testing.T) {
	for _, up := range []bool{false, true} {
		t.Run(strconv.FormatBool(up), func(t *testing.T) {
			f := fixtures{dir: t.TempDir(), host: "fixture", token: "10001:test"}
			if up {
				f.upstreamToken = "10002:test"
				f.upstreamWebhook = upstreamURL
			}
			config := func(cfg fixtureConfig, status int) {
				body := encoded(cfg)
				req := httptest.NewRequest("POST", "/config", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+f.token)
				res := httptest.NewRecorder()
				f.control(res, req)
				if res.Code != status {
					t.Fatalf("control returned %d, want %d", res.Code, status)
				}
			}
			config(fixtureConfig{Webhook: "merchant"}, 204)
			cfg := f.config.Load()
			if cfg.Token != f.token || cfg.UpstreamToken != f.upstreamToken || cfg.UpstreamWebhook != f.upstreamWebhook {
				t.Fatal("old-style handoff changed mounted identities")
			}
			for _, key := range []string{"merchant", "upstream"} {
				c := fixtureConfig{Webhook: "merchant"}
				if key == "merchant" {
					c.Token = "injected"
				} else {
					c.UpstreamToken = "injected"
				}
				config(c, 400)
			}
			c := fixtureConfig{Webhook: "merchant", UpstreamWebhook: upstreamURL + "/custom"}
			if up {
				config(c, 204)
				if f.config.Load().UpstreamWebhook != c.UpstreamWebhook {
					t.Fatal("upstream webhook handoff ignored")
				}
			} else {
				config(c, 400)
				res := httptest.NewRecorder()
				f.bot(res, httptest.NewRequest("POST", "/bot10002:test/getMe", strings.NewReader("{}")))
				if res.Code != 401 {
					t.Fatal("absent upstream token must be unauthorized")
				}
			}
		})
	}
}

func TestDeliverSameLabelToBothBotsAndResume(t *testing.T) {
	root := t.TempDir()
	d := newDriver(root, "", "setup")
	check(atomic(filepath.Join(root, "env/backend.env"), []byte("AIPAY_TELEGRAM_WEBHOOK_SECRET=first\nAIPAY_TELEGRAM_UPSTREAM_WEBHOOK_SECRET=second\nAIPAY_TELEGRAM_UPSTREAM_WEBHOOK_PATH=/telegram/seller\n")))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bot, secret := merchantBot, "first"
		switch r.URL.Path {
		case "/telegram/seller":
			bot, secret = upstreamBot, "second"
		case "/telegram/webhook":
		default:
			t.Error("unexpected webhook path")
		}
		if r.Header.Get("X-Telegram-Bot-Api-Secret-Token") != secret {
			t.Error("wrong webhook secret")
		}
		var update webhookUpdate
		if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
			t.Error(err)
			return
		}
		msgs := d.messages()
		msgs = append(msgs, message{ID: int64(len(msgs) + 1), Chat: update.Message.Chat.ID, Bot: bot, Text: "reply " + bot})
		check(atomic(filepath.Join(d.dir, "messages.json"), encoded(msgs)))
	}))
	defer s.Close()
	d.browser("merchant").addr = strings.TrimPrefix(s.URL, "http://")
	for _, bot := range []string{merchantBot, upstreamBot} {
		got := d.deliverBot(bot, "same label", sellerUser, sellerUser, func() string { return "/balance" })
		if got.Text != "reply "+bot {
			t.Fatal("delivery reused the other bot's checkpoint")
		}
	}
	d = newDriver(root, "", "setup")
	for _, bot := range []string{upstreamBot, merchantBot} {
		got := d.deliverBot(bot, "same label", sellerUser, sellerUser, func() string { t.Fatal("resumed delivery was repeated"); return "" })
		if got.Bot != bot {
			t.Fatal("resumed wrong reply")
		}
	}
}

func TestSellerSetupBindsOnceAcrossResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := t.TempDir()
		envFile := filepath.Join(root, "env/backend.env")
		check(atomic(envFile, []byte("AIPAY_TELEGRAM_UPSTREAM_ENABLED=true\nAIPAY_TELEGRAM_UPSTREAM_WEBHOOK_SECRET=upstream-test\n")))
		d := newDriver(root, "", "setup")
		d.put("seller-account", testAccount)
		d.put("cookies/seller", map[string]string{"__Host-kaivo_seller_session": "fixture-session"})
		d.put("session-until/seller", time.Now().Add(time.Minute))
		d.put("totp/seller", testTOTPSecret)

		var bound bool
		var issued, redeemed, verified int
		var loginStep int64
		const bindingCode = "mock-binding-code"
		original := localHTTP
		defer func() { localHTTP = original }()
		localHTTP = &http.Client{Transport: startWebhook(func(req *http.Request) (*http.Response, error) {
			payload := object{}
			if req.Body != nil && req.ContentLength > 0 {
				body, err := io.ReadAll(req.Body)
				check(err)
				req.Body.Close()
				decode(body, &payload)
			}
			response := object{}
			switch req.Method + " " + req.URL.Path {
			case "GET /api/v1/seller/auth/csrf":
				response["token"] = "fixture-csrf"
			case "POST /api/v1/seller/auth/login":
				response = object{"state": "mfa_required", "challenge_id": "fixture-challenge"}
			case "GET /api/v1/seller/auth/challenges/fixture-challenge":
			case "POST /api/v1/seller/auth/challenges/fixture-challenge/verify":
				verified++
				loginStep = totpStep(time.Now())
				if payload["code"] != totp(testTOTPSecret, time.Now()) {
					t.Error("wrong seller login TOTP")
				}
				response = object{"state": "authenticated", "session": object{"user_id": "seller", "seller_account_id": testAccount, "restricted": false,
					"auth_time": time.Now(), "idle_expires_at": time.Now().Add(time.Hour), "absolute_expires_at": time.Now().Add(time.Hour)}}
			case "POST /api/v1/seller/telegram/binding-code":
				issued++
				if bound || totpStep(time.Now()) <= loginStep || payload["totp_code"] != totp(testTOTPSecret, time.Now()) ||
					req.Header.Get("X-CSRF-Token") == "" || req.Header.Get("Idempotency-Key") == "" {
					t.Error("binding code request reused a step or omitted portal authentication")
				}
				response = object{"binding_code": bindingCode, "bot_username": upstreamUsername, "deep_link": "https://t.me/" + upstreamUsername + "?start=" + bindingCode}
			case "GET /api/v1/seller/telegram/binding":
				response["bound"] = bound
			case "POST " + upstreamPath:
				redeemed++
				m := obj(payload["message"])
				if req.Header.Get("X-Telegram-Bot-Api-Secret-Token") != "upstream-test" || num(obj(m["chat"]), "id") != sellerUser || m["text"] != "/start "+bindingCode {
					t.Error("misdirected binding code")
				}
				bound = true
				check(atomic(filepath.Join(d.dir, "messages.json"), encoded([]message{{Bot: upstreamBot, ID: 1, Chat: sellerUser, Text: "绑定已完成"}})))
			default:
				t.Fatalf("unexpected setup request %s %s", req.Method, req.URL.Path)
			}
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(encoded(object{"code": 200, "data": response})))}, nil
		})}
		d.liveStep("Seller upstream bot binding", d.setupUpstreamBinding)
		d = newDriver(root, "", "setup")
		d.liveStep("Seller upstream bot binding", d.setupUpstreamBinding)
		if !bound || issued != 1 || verified != 1 || redeemed != 1 || d.required("upstream/binding-username") != upstreamUsername {
			t.Fatal("seller setup repeated the binding ceremony")
		}
		check(atomic(envFile, nil))
		d.liveStep("Seller upstream bot binding", d.setupUpstreamBinding)
		if d.active.Evidence["skipped"] == nil {
			t.Fatal("missing disabled upstream evidence")
		}
	})
}
