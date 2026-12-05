package main

import (
	"encoding/json"
	"fmt"
	"strconv"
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
	return t.d.setupTimeout(t.channel).secondsFromCreation()
}
