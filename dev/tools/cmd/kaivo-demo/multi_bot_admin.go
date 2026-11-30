package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"reflect"
	"strconv"
	"time"

	"github.com/Kaivodev/servicekit/approval"
)

const botsPath = "/telegram-bots"

type demoBot struct{ id, role, username string }

var bootstrapMerchant = demoBot{"10001", merchantBot, merchantUsername}
var bootstrapUpstream = demoBot{"10002", upstreamBot, upstreamUsername}

func (bot demoBot) number() int64 {
	n, err := strconv.ParseInt(bot.id, 10, 64)
	check(err)
	return n
}

func (d *driver) botGet(path string) any {
	d.login("operations")
	return d.ingressGet(botsPath + path)
}

func (d *driver) botDetail(bot demoBot) object {
	r := obj(d.botGet("/" + bot.id))
	require(r["bot_id"] == bot.id && r["role"] == bot.role && r["username"] == bot.username, "unexpected managed bot identity")
	return r
}

func (d *driver) waitBotHealthy(bot demoBot) {
	d.waitFor("healthy bot "+bot.id, 2*time.Minute, func() bool {
		r := d.botDetail(bot)
		return r["state"] == "active" && r["health"] == "healthy" && num(r, "registered_generation") == num(r, "webhook_generation")
	})
}

func (d *driver) botList(role string) []any { return ingressList(d.botGet("?role=" + role)) }

func (d *driver) expectedBotVersion(label string, bot demoBot) int64 {
	version := d.value("bot/version/"+d.scope+"/"+label, func() string {
		for _, item := range d.botList(bot.role) {
			if row := obj(item); row["bot_id"] == bot.id {
				return strconv.FormatInt(num(row, "control_version"), 10)
			}
		}
		return "0"
	})
	n, err := strconv.ParseInt(version, 10, 64)
	check(err)
	return n
}

func tokenFingerprint(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("KAIVO-TELEGRAM-TOKEN-V1\x00" + token))
	return hex.EncodeToString(sum[:])
}

// The backend signs different bytes for submission (before getMe) and voting
// (with the verified username). The emergency command leaves the role empty.
func botFields(action, role, botID, username, fingerprint string, makeDefault bool, version int64, reason string) []byte {
	b := appendField(appendField(nil, action), role)
	id, err := strconv.ParseUint(botID, 10, 64)
	check(err)
	b = binary.BigEndian.AppendUint64(b, id)
	b = appendField(b, username)
	b = append(b, ingressFlag(fingerprint != ""))
	if fingerprint != "" {
		digest, err := hex.DecodeString(fingerprint)
		check(err)
		b = appendField(b, string(digest))
	}
	b = append(b, 0, ingressFlag(makeDefault))
	return appendField(binary.BigEndian.AppendUint64(b, uint64(version)), reason)
}

func botCommand(method, path, template, permission, key string, body object, fields []byte) portalCommand {
	prefix := appendField(appendField(nil, "aipay.web.command.v1"), "/kaivo.backend.admin.v1.TelegramBots/"+method)
	return portalCommand{path, template, "backend.telegram_bot." + permission, key, body, sha256.Sum256(append(prefix, fields...))}
}

func (d *driver) approvalEnvironment() string {
	env := d.env("backend")
	if p := env["AIPAY_INGRESS_DOMAIN_POOL_FILE"]; p != "" {
		if !filepath.IsAbs(p) {
			p = filepath.Join(d.root, p)
		}
		var pool struct{ Environment string }
		decode(file(p), &pool)
		return pool.Environment
	}
	return env["AIPAY_TELEGRAM_APPROVAL_ENVIRONMENT"]
}

func (d *driver) botChange(label, action string, bot demoBot, token, wantError string) string {
	if token != "" {
		previous := d.protectedBotToken
		d.protectedBotToken = token
		defer func() { d.protectedBotToken = previous }()
	}
	version := d.expectedBotVersion(label, bot)
	body := object{"action": action, "role": bot.role, "bot_id": bot.id, "expected_control_version": version, "reason": label}
	makeDefault := action == "import_env"
	if makeDefault {
		body["set_default"] = true
	}
	if action == "add" || action == "rotate_token" {
		require(tokenID(token) == bot.number(), "invalid fixture token identity")
		body["token"] = token
	}
	fingerprint := tokenFingerprint(token)
	key := d.key(d.scope + "/" + label)
	path := botsPath + "/requests"
	cmd := botCommand("Submit", path, path, "submit", key, body, botFields(action, bot.role, bot.id, "", fingerprint, makeDefault, version, label))
	d.login("operations")
	r := d.browser("operations").registryExchange("POST", path, key, body, &cmd, wantError)
	if wantError != "" {
		return ""
	}
	request := obj(r)
	aid := str(request, "approval_request_id")
	require(canonicalID(aid) && request["kind"] == "telegram_bot" && request["status"] == "pending", "unexpected bot approval request")
	actor := d.required("user/operations")
	environment := d.approvalEnvironment()
	material := object{"approval_request_id": aid, "environment": environment, "requested_by": actor, "action": action, "role": bot.role, "bot_id": bot.id, "username": bot.username, "set_default": makeDefault, "expected_control_version": version, "reason": label}
	if fingerprint != "" {
		material["token_sha256"] = fingerprint
	}
	header := appendField(nil, "aipay.backend.telegram.v1")
	for _, s := range []string{aid, environment, actor} {
		header = appendField(header, s)
	}
	var requested time.Time
	for _, field := range []string{"requested_at", "expires_at"} {
		material[field] = str(request, field)
		at, err := time.Parse(time.RFC3339Nano, str(request, field))
		require(err == nil && at.Nanosecond()%1000 == 0, "invalid bot approval timestamp")
		if field == "requested_at" {
			requested = at
		} else {
			require(at.Sub(requested) == 24*time.Hour, "unexpected bot approval lifetime")
		}
		header = binary.BigEndian.AppendUint64(header, uint64(at.UnixNano()))
	}
	canonical := append(header, botFields(action, bot.role, bot.id, bot.username, fingerprint, makeDefault, version, label)...)
	digest := approval.Digest(canonical)
	require(request["requested_by"] == actor && reflect.DeepEqual(normalized(material), obj(request["material"])) && bytes.Equal(raw(str(request, "request_bytes")), canonical) && bytes.Equal(raw(str(request, "request_digest")), digest[:]), "unexpected bot approval material")
	for i, person := range approvers {
		d.login(person)
		vote := label + "/" + person
		// Only the signed assertion is checkpointed. Replay it verbatim on resume.
		assertion := d.ingressBody(vote, func() object { return object{"assertion": d.assert(person, digest[:])} })
		path := botsPath + "/approvals/" + aid + "/assertions"
		result := obj(d.browser(person).registryExchange("POST", path, d.key(d.scope+"/"+vote), assertion, nil, ""))
		require(result["approval_request_id"] == aid && result["request_digest"] == request["request_digest"] && len(approvalRecords(result)) == i+1, "bot approval vote mismatch")
		seen := map[string]bool{}
		for _, v := range approvalRecords(result) {
			row := obj(v)
			seen[str(row, "approver_id")+"/"+str(row, "iam_user_id")] = true
		}
		for _, who := range approvers[:i+1] {
			require(seen[d.key("person/"+who)+"/"+d.required("user/"+who)] && d.required("user/"+who) != actor, "unexpected bot approver")
		}
		if i == 0 {
			require(result["status"] == "pending", "backend executed on a single bot approval")
			if action == "add" {
				d.value(d.scope+"/"+label+"/first-vote", func() string {
					for _, v := range d.botList(bot.role) {
						require(obj(v)["bot_id"] != bot.id, "bot published before the second vote")
					}
					return "checked"
				})
			}
		} else {
			require(result["status"] == "executed", "two bot approvals did not execute")
		}
	}
	d.evidence(label+" approval", aid)
	return aid
}

func (d *driver) botEmergency(label, action string, bot demoBot, wantError string) {
	version := d.expectedBotVersion(label, bot)
	suffix := action
	switch action {
	case "register_webhook":
		suffix = "webhook/register"
	case "rotate_webhook_secret":
		suffix = "webhook/rotate-secret"
	}
	path := botsPath + "/" + bot.id + "/" + suffix
	key := d.key(d.scope + "/" + label)
	body := object{"expected_control_version": version, "reason": label}
	cmd := botCommand("Emergency", path, botsPath+"/:bot_id/"+suffix, "emergency", key, body, botFields(action, "", bot.id, "", "", false, version, label))
	d.login("operations")
	r := d.browser("operations").registryExchange("POST", path, key, body, &cmd, wantError)
	if wantError == "" {
		state := map[string]string{"disable": "disabled", "retire": "retired", "register_webhook": "active", "rotate_webhook_secret": "active"}[action]
		require(obj(r)["state"] == state && obj(r)["bot_id"] == bot.id && num(obj(r), "control_version") == version+1, "incorrect emergency bot transition")
	}
}
