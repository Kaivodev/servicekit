package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const unpaidTimeoutField = "unpaid_timeout_seconds"

type epayTimeout struct {
	ABI        int64  `json:"abi"`
	Value      string `json:"value"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

func ceilSeconds(ttl time.Duration) int64 {
	return int64((ttl + time.Second - 1) / time.Second)
}

func configuredEPayTimeout(ttl time.Duration, abi int64) epayTimeout {
	ttlSeconds := ceilSeconds(ttl)
	seconds := ceilSeconds(ttl + time.Hour)
	require(abi == 3 || abi == 4, "unsupported EPay timeout ABI")
	if abi == 4 {
		seconds = max(3600, seconds-ttlSeconds)
	}
	return epayTimeout{ABI: abi, Value: strconv.FormatInt(seconds, 10), TTLSeconds: ttlSeconds}
}

func (t epayTimeout) forABI(abi int64) epayTimeout {
	if t.ABI == abi {
		return t
	}
	return configuredEPayTimeout(time.Duration(t.TTLSeconds)*time.Second, abi)
}

func (t epayTimeout) secondsFromCreation() int64 {
	n, err := strconv.ParseInt(t.Value, 10, 64)
	check(err)
	if t.ABI == 4 {
		return n + t.TTLSeconds
	}
	return n
}

func (t epayTimeout) validate(manifest object) {
	code := str(manifest, "code")
	require(num(manifest, "abi_version") == t.ABI, code+" timeout ABI mismatch")
	field := timeoutDeclaration(manifest, t.ABI)
	if t.ABI == 4 {
		bound := func(name string) int64 {
			number, _ := field[name].(json.Number)
			n, err := number.Int64()
			require(err == nil, fmt.Sprintf("%s manifest %s requires an integer %s", code, unpaidTimeoutField, name))
			return n
		}
		lo, hi := bound("min"), bound("max")
		n, err := strconv.ParseInt(t.Value, 10, 64)
		require(err == nil && strconv.FormatInt(n, 10) == t.Value && n >= lo && n <= hi,
			fmt.Sprintf("%s ABI v4 %s must be a canonical decimal string in %d..%d (got %q)", code, unpaidTimeoutField, lo, hi, t.Value))
	}
}

func timeoutDeclaration(m object, abi int64) object {
	config, _ := m["config"].(object)
	field, _ := config[unpaidTimeoutField].(object)
	kind := "string"
	if abi == 4 {
		kind = "integer"
	}
	require(field["type"] == kind && field["required"] == true, str(m, "code")+" manifest must declare required "+kind+" "+unpaidTimeoutField)
	return field
}

func (d *driver) setupTimeout(variant string) epayTimeout {
	key := channelKey(variant, "unpaid-timeout")
	stored := d.data[key]
	require(len(stored) > 0, "missing setup result "+key)
	var t epayTimeout
	if stored[0] == '"' {
		// Previous drivers always recorded the creation-relative TTL + 1h.
		var value string
		decode(stored, &value)
		n, err := strconv.ParseInt(value, 10, 64)
		check(err)
		t = epayTimeout{ABI: 3, Value: value, TTLSeconds: n - 3600}
	} else {
		decode(stored, &t)
	}
	require(t.TTLSeconds >= 1 && t.TTLSeconds <= int64(24*time.Hour/time.Second) &&
		t == configuredEPayTimeout(time.Duration(t.TTLSeconds)*time.Second, t.ABI), "invalid EPay setup timeout")
	return t
}

func (d *driver) setupManifest(code string) object {
	// A staged package may have been replaced since publication, particularly
	// for epay-live, which reuses the already approved simulator packages.
	var approved object
	var b []byte
	if d.data["plugin/"+code] != nil {
		// A completed publication may already have both signatures when the
		// initial POST is replayed, so the last signer checkpoint is optional.
		key := "write/setup/" + code + "/"
		require(d.read(key+approvers[len(approvers)-1]+"/result", &approved) || d.read(key+"result", &approved), "missing published "+code+" approval")
		if nested, ok := approved["approval"].(object); ok {
			approved = nested
		}
		p := obj(obj(approved["material"])["plugin_version"])
		require(str(p, "plugin_version_id") == d.required("plugin/"+code), "published plugin version mismatch")
		b = raw(str(p, "manifest_json"))
	} else {
		return d.stagedManifest(code)
	}
	var m object
	decode(b, &m)
	require(str(m, "code") == code, "setup plugin manifest code mismatch")
	return m
}

func (d *driver) prepareEPayTimeout(variant string) epayTimeout {
	ttl := instructionTTL(d.env("payment")["AIPAY_PLUGIN_INSTRUCTION_TTL"])
	manifest := func(code string) object {
		m := d.setupManifest(code)
		if variant == epayChannel && d.native() && num(m, "abi_version") != d.recordedPluginABI(code) {
			m = d.stagedManifest(code)
			require(num(m, "abi_version") == d.recordedPluginABI(code), "staged EPay manifest changed since setup packages")
		}
		return m
	}
	trade := manifest(epayChannel)
	t := configuredEPayTimeout(ttl, num(trade, "abi_version"))
	t.validate(trade)
	t.validate(manifest(epayChannel + "_verify"))
	key := channelKey(variant, "unpaid-timeout")
	if d.data[key] != nil {
		require(d.setupTimeout(variant).TTLSeconds == t.TTLSeconds, "payment instruction TTL changed since EPay channel setup")
	}
	d.put(key, t)
	return t
}

func (t tradeRun) unpaidSecondsFromCreation() int64 {
	setup := t.d.setupTimeout(t.channel)
	if t.timing.abi == 4 {
		return t.timing.unpaidSeconds + setup.TTLSeconds
	}
	return setup.secondsFromCreation()
}

// Use the same historical channel revision and published manifest as payment's
// dispatch. The account may have switched ABI since this order was created.
type epayOrderTiming struct {
	abi                int64
	created, payBefore time.Time
	unpaidSeconds      int64
}

func (t *tradeRun) readEPayOrderTiming() {
	if t.timing.abi != 0 {
		return
	}
	row := oneFact(t.d.rows("payment", "EPay order timing", `SELECT
		(convert_from(decode(p.data->>'manifest_json','base64'),'UTF8')::jsonb->>'abi_version')::int AS abi,
		(convert_from(decode(c.data->>'config_json','base64'),'UTF8')::jsonb->>'unpaid_timeout_seconds')::bigint AS unpaid_seconds,
		to_jsonb(o)->>'upstream_created_at' AS created_at, to_jsonb(o)->>'upstream_pay_before' AS pay_before
		FROM payment_orders o
		JOIN payment_configuration_versions c ON c.scope='channel/' || o.channel_account_id::text AND c.control_version=o.routing_control_version
		JOIN payment_configuration_versions p ON p.kind='plugin' AND p.version_id=c.plugin_version_id AND p.version_id::text=o.data#>>'{snapshot,plugin_version}'
		WHERE o.id=$1`, t.order), "order's EPay binding")
	abi := num(row, "abi")
	require(abi == 3 || abi == 4, "unsupported order plugin ABI")
	if abi == 3 {
		t.timing.abi = abi
		return
	}
	created, before := timestamp(row, "created_at"), timestamp(row, "pay_before")
	seconds := num(row, "unpaid_seconds")
	require(before.After(created) && seconds >= 3600 && seconds <= 2592000, "invalid ABI v4 unpaid order timing")
	t.timing = epayOrderTiming{abi: abi, created: created, payBefore: before, unpaidSeconds: seconds}
}

func (o epayOrderTiming) unpaidAt() time.Time {
	return o.payBefore.Add(time.Duration(o.unpaidSeconds) * time.Second)
}

const epayPollAllowance = 20 * time.Minute

func (t tradeRun) waitLabel(original, real string) string {
	if t.timing.abi == 4 {
		return real
	}
	return original
}

func (t tradeRun) afterWaitLimit(original time.Duration) time.Duration {
	if t.timing.abi == 4 {
		return max(original, epayPollAllowance)
	}
	return original
}

// A verification that payment requests while the simulator query is held
// faulty fails, and reconciliation verifies again only on a later payment poll
// (about 20 minutes on the native stack). On ABI v4 the first independent
// observation therefore gets one more poll allowance.
func (t tradeRun) firstUnpaidLimit(original time.Duration) time.Duration {
	if t.timing.abi == 4 {
		return t.afterWaitLimit(original) + epayPollAllowance
	}
	return original
}

func (t tradeRun) reportWait(threshold time.Time) {
	start := time.Now().UTC()
	pollFrom := threshold
	if start.After(pollFrom) {
		pollFrom = start
	}
	t.d.evidence("real_time_wait", object{"start": start, "threshold": threshold, "deadline": pollFrom.Add(epayPollAllowance),
		"upstream_created_at": t.timing.created, "pay_before": t.timing.payBefore, "unpaid_timeout_seconds": t.timing.unpaidSeconds})
	t.d.report()
}

// Portal sessions expire while idle. After a long real-time wait, forget the
// recorded session deadlines so the next portal call signs in again.
const sessionIdleRisk = 10 * time.Minute

func (d *driver) sleepUntil(at time.Time) {
	if remaining := time.Until(at); remaining > 0 {
		d.sleep(remaining)
		if remaining >= sessionIdleRisk {
			d.forgetSessions()
		}
	}
}

func (d *driver) forgetSessions() {
	changed := false
	for k := range d.data {
		if strings.HasPrefix(k, "session-until/") {
			delete(d.data, k)
			changed = true
		}
	}
	if changed {
		d.save()
	}
}

func (t tradeRun) waitUntil(threshold time.Time) {
	t.reportWait(threshold)
	t.d.sleepUntil(threshold)
}
