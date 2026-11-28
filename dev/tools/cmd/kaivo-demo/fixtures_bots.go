package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const (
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
	if name == "" {
		return merchantBot
	}
	return name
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

type mockBot struct {
	name, token, webhook, username, firstName string
}

func (cfg fixtureConfig) selectBot(path string) (mockBot, string, bool) {
	path, ok := strings.CutPrefix(path, "/bot")
	token, method, slash := strings.Cut(path, "/")
	if !ok || !slash || token == "" {
		return mockBot{}, "", false
	}
	switch token {
	case cfg.Token:
		return mockBot{merchantBot, token, cfg.Webhook, merchantUsername, "Demo Merchant"}, method, true
	case cfg.UpstreamToken:
		return mockBot{upstreamBot, token, cfg.UpstreamWebhook, upstreamUsername, "Demo Upstream"}, method, true
	}
	return mockBot{}, "", false
}

type webhookFault struct {
	WrongURL       bool `json:"wrong_url,omitempty"`
	DropChatMember bool `json:"drop_chat_member,omitempty"`
}

func webhookFaults(dir string) (map[string]webhookFault, error) {
	faults := map[string]webhookFault{}
	b, err := os.ReadFile(filepath.Join(dir, "bot-faults.json"))
	if errors.Is(err, os.ErrNotExist) {
		return faults, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &faults)
		if err == nil && faults == nil {
			return nil, errors.New("invalid webhook fault state")
		}
	}
	return faults, err
}

// The driver lock serializes writers. The fixture sees a complete file on every read.
func (d *driver) setWebhookFault(bot string, fault webhookFault) {
	faults, err := webhookFaults(d.dir)
	check(err)
	if fault == (webhookFault{}) {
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
