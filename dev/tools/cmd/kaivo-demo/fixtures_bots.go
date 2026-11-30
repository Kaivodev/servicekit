package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
)

const (
	merchantBotID    = 10001
	upstreamBotID    = 10002
	merchantBot      = "merchant"
	upstreamBot      = "upstream"
	merchantUsername = "kaivo_demo_bot"
	upstreamUsername = "kaivo_demo_upstream_bot"
	upstreamPath     = "/telegram/upstream/webhook"
	upstreamURL      = "https://merchant.aipay.test" + upstreamPath
	sellerUser       = merchantUser + 1
	sellerGroup      = demoGroup - 1
)

// Empty namespaces in older message and delivery records identify the merchant bot.
func botName(name string) string {
	switch name {
	case "", "10001":
		return merchantBot
	case "10002":
		return upstreamBot
	default:
		return name
	}
}

func (m *message) UnmarshalJSON(data []byte) error {
	type wireMessage message
	var wire wireMessage
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*m = message(wire)
	m.Bot = botName(m.Bot)
	return nil
}

const botRegistryFile = "bot-registry.json"

type registeredBot struct {
	ID        int64  `json:"id"`
	Token     string `json:"token"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
}

type mockBot struct {
	id                                 int64
	name, webhook, username, firstName string
}

func tokenID(token string) int64 {
	prefix, suffix, ok := strings.Cut(token, ":")
	id, err := strconv.ParseInt(prefix, 10, 64)
	if !ok || suffix == "" || err != nil || id <= 0 || strconv.FormatInt(id, 10) != prefix {
		return 0
	}
	return id
}

// Each map has one writer (the locked driver) and is replaced atomically.
func readBotMap[T any](dir, name string) (map[string]T, error) {
	entries := map[string]T{}
	b, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return entries, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(b, &entries) != nil || entries == nil {
		return nil, errors.New("invalid bot fixture state")
	}
	return entries, nil
}

func (cfg fixtureConfig) selectBot(dir, token string) (mockBot, bool, error) {
	id := tokenID(token)
	switch token {
	case cfg.Token:
		return mockBot{id, merchantBot, cfg.Webhook, merchantUsername, "Demo Merchant"}, true, nil
	case cfg.UpstreamToken:
		return mockBot{id, upstreamBot, cfg.UpstreamWebhook, upstreamUsername, "Demo Upstream"}, true, nil
	}
	if id == 0 || id == merchantBotID || id == upstreamBotID || id == tokenID(cfg.Token) || id == tokenID(cfg.UpstreamToken) {
		return mockBot{}, false, nil
	}
	bots, err := readBotMap[registeredBot](dir, botRegistryFile)
	key := strconv.FormatInt(id, 10)
	b := bots[key]
	return mockBot{id, key, "", b.Username, b.FirstName}, b.ID == id && b.Token == token, err
}

func (d *driver) registeredBots() map[string]registeredBot {
	bots, err := readBotMap[registeredBot](d.dir, botRegistryFile)
	check(err)
	return bots
}

func (d *driver) addBot(id int64, username, firstName string) string {
	require(id > 0 && id != merchantBotID && id != upstreamBotID && username != "" && firstName != "", "invalid additional bot identity")
	key := strconv.FormatInt(id, 10)
	bots := d.registeredBots()
	_, exists := bots[key]
	require(!exists, "bot already registered")
	token := key + ":" + b64.EncodeToString(random(32))
	bots[key] = registeredBot{id, token, username, firstName}
	check(atomic(filepath.Join(d.dir, botRegistryFile), encoded(bots)))
	return token
}

func (d *driver) rotateBotToken(id int64) string {
	key := strconv.FormatInt(id, 10)
	bots := d.registeredBots()
	b, ok := bots[key]
	require(ok, "bot is not registered")
	b.Token = key + ":" + b64.EncodeToString(random(32))
	bots[key] = b
	check(atomic(filepath.Join(d.dir, botRegistryFile), encoded(bots)))
	return b.Token
}

// The driver and fixture run in separate processes. Removal and webhook
// mutations must agree on whether this registration is still current.
func lockBotState(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (d *driver) removeBot(id int64) {
	lock, err := lockBotState(d.dir)
	check(err)
	defer lock.Close()
	key := strconv.FormatInt(id, 10)
	bots := d.registeredBots()
	_, ok := bots[key]
	require(ok, "bot is not registered")
	d.clearWebhookFault(key)
	err = os.Remove(webhookFile(d.dir, key))
	if !errors.Is(err, os.ErrNotExist) {
		check(err)
	}
	delete(bots, key)
	check(atomic(filepath.Join(d.dir, botRegistryFile), encoded(bots)))
}

type webhookFault struct {
	WrongURL        bool    `json:"wrong_url,omitempty"`
	DropChatMember  bool    `json:"drop_chat_member,omitempty"`
	RejectSendToken bool    `json:"reject_send_token,omitempty"`
	Banned          bool    `json:"banned,omitempty"`
	BlockedChats    []int64 `json:"blocked_chats,omitempty"`
	UnknownChats    []int64 `json:"unknown_chats,omitempty"`
	RateLimited     bool    `json:"rate_limited,omitempty"`
	RetryAfter      int     `json:"retry_after,omitempty"`
	Timeout         bool    `json:"timeout,omitempty"`
	ServerError     bool    `json:"server_error,omitempty"`
	Username        string  `json:"username,omitempty"`
	SetWebhookFails bool    `json:"setwebhook_fails,omitempty"`
}

func (d *driver) setWebhookFault(bot string, fault webhookFault) {
	bot = botName(bot)
	faults, err := readBotMap[webhookFault](d.dir, "bot-faults.json")
	check(err)
	if reflect.DeepEqual(fault, webhookFault{}) {
		delete(faults, bot)
	} else {
		faults[bot] = fault
	}
	check(atomic(filepath.Join(d.dir, "bot-faults.json"), encoded(faults)))
}

func (d *driver) clearWebhookFault(bot string) {
	d.setWebhookFault(bot, webhookFault{})
}

func (d *driver) fixtureToken(path string) string {
	// The Compose backend mounts its input directory at this container path.
	if name, ok := strings.CutPrefix(path, "/run/kaivo/inputs/"); ok {
		path = filepath.Join(d.root, "inputs/backend", name)
	}
	return strings.TrimSpace(string(file(path)))
}
