package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type botWebhook struct {
	URL            string   `json:"url"`
	Secret         string   `json:"secret_token,omitempty"`
	AllowedUpdates []string `json:"allowed_updates"`
	DropPending    bool     `json:"drop_pending_updates"`
}

// This history contains request metadata only. A change appends one record
// without rewriting the history or the private configuration.
type webhookCall struct {
	Bot         string `json:"bot"`
	BotID       int64  `json:"bot_id"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	DropPending bool   `json:"drop_pending_updates"`
	HasSecret   bool   `json:"has_secret"`
}

// A webhook URL may itself contain a credential. Keep the exact URL in
// private delivery state and withhold it from scenario evidence in that case.
func webhookEvidenceURL(raw, token, secret string) string {
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "[redacted]"
	}
	for _, credential := range []string{token, secret} {
		if credential != "" && (strings.Contains(raw, credential) || strings.Contains(decoded, credential)) {
			return "[redacted]"
		}
	}
	return raw
}

const webhookCallFile = "bot-webhook-calls.jsonl"

func (f *fixtures) recordWebhookCall(call webhookCall) error {
	if err := os.MkdirAll(f.dir, 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(f.dir, webhookCallFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(file).Encode(call)
	return errors.Join(err, file.Close())
}

func (d *driver) webhookCalls() []webhookCall {
	b, err := os.Open(filepath.Join(d.dir, webhookCallFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	check(err)
	defer b.Close()
	dec := json.NewDecoder(b)
	var calls []webhookCall
	for {
		var call webhookCall
		err := dec.Decode(&call)
		if err == io.EOF {
			return calls
		}
		check(err)
		calls = append(calls, call)
	}
}

func webhookFile(dir, bot string) string {
	return filepath.Join(dir, "bot-webhooks", bot+".json")
}

// Keep the backlog with the registered webhook so a drop and a change of
// address become visible together, including after a fixture restart.
type storedWebhook struct {
	botWebhook
	Pending []json.RawMessage `json:"pending,omitempty"`
}

func readBotWebhook(dir, bot string) (storedWebhook, error) {
	var hook storedWebhook
	b, err := os.ReadFile(webhookFile(dir, bot))
	if err == nil && json.Unmarshal(b, &hook) != nil {
		err = errors.New("invalid bot webhook state")
	}
	return hook, err
}

func (d *driver) queueDisabledUpdate(bot string, update object) {
	lock, err := lockBotState(d.dir)
	check(err)
	defer lock.Close()
	hook, err := readBotWebhook(d.dir, bot)
	check(err)
	require(hook.URL == "", "fixture bot must be disabled to queue a command")
	hook.Pending = []json.RawMessage{encoded(update)}
	check(atomic(webhookFile(d.dir, bot), encoded(hook)))
}

// The fixture mutex serializes webhook changes and call history across requests.
func (f *fixtures) webhookRequest(w http.ResponseWriter, bot mockBot, token, method string, in botWebhook, fault webhookFault) any {
	f.mu.Lock()
	defer f.mu.Unlock()
	if method != "getWebhookInfo" && bot.name != merchantBot && bot.name != upstreamBot {
		lock, err := lockBotState(f.dir)
		if err != nil {
			w.WriteHeader(500)
			return nil
		}
		defer lock.Close()
		bots, err := readBotMap[registeredBot](f.dir, botRegistryFile)
		if err != nil {
			w.WriteHeader(500)
			return nil
		}
		if bots[bot.name].Token != token {
			botError(w, 401, "Unauthorized", 0)
			return nil
		}
	}
	// Monitors poll getWebhookInfo every few seconds; keep only changes.
	if method != "getWebhookInfo" {
		call := webhookCall{Bot: bot.name, BotID: bot.id, Method: method, URL: webhookEvidenceURL(in.URL, token, in.Secret),
			DropPending: in.DropPending, HasSecret: in.Secret != ""}
		if f.recordWebhookCall(call) != nil {
			w.WriteHeader(500)
			return nil
		}
	}
	if fault.Banned {
		botError(w, 401, "Unauthorized", 0)
		return nil
	}
	if method == "setWebhook" && fault.SetWebhookFails {
		botError(w, 500, "Internal Server Error", 0)
		return nil
	}
	hook, err := readBotWebhook(f.dir, bot.name)
	if errors.Is(err, os.ErrNotExist) {
		hook.botWebhook = botWebhook{URL: bot.webhook, AllowedUpdates: []string{}}
		if bot.name == merchantBot || bot.name == upstreamBot {
			hook.AllowedUpdates = []string{"message", "callback_query", "chat_member"}
		}
	} else if err != nil {
		w.WriteHeader(500)
		return nil
	}
	if method == "getWebhookInfo" {
		if fault.WrongURL {
			hook.URL += "/wrong"
		}
		if fault.DropChatMember {
			hook.AllowedUpdates = slices.DeleteFunc(hook.AllowedUpdates, func(s string) bool { return s == "chat_member" })
		}
		return object{"url": hook.URL, "allowed_updates": hook.AllowedUpdates, "pending_update_count": len(hook.Pending)}
	}
	if method == "deleteWebhook" || in.URL == "" {
		in = botWebhook{AllowedUpdates: []string{}, DropPending: in.DropPending}
	} else if in.AllowedUpdates == nil {
		in.AllowedUpdates = hook.AllowedUpdates
	}
	hook.botWebhook = in
	if in.DropPending {
		hook.Pending = nil
	}
	if atomic(webhookFile(f.dir, bot.name), encoded(hook)) != nil {
		w.WriteHeader(500)
		return nil
	}
	return true
}
