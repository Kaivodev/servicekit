package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

func referenceChannel(code string) bool {
	return code == wechatChannel || code == epayV2Channel
}

func wechatCallbackTemplate(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" &&
		raw == u.Scheme+"://"+u.Host+"/callback/c/{callback_key}"
}

// Reference packages select configuration by role from public simulator values.
func referenceConfig(manifest object, values map[string]string) object {
	code := str(manifest, "code")
	require(num(manifest, "abi_version") == 4, code+" requires ABI v4")
	config := object{}
	for name, field := range obj(manifest["config"]) {
		rule := obj(field)
		value, ok := values[name]
		if !ok {
			require(rule["required"] != true, code+" requires configuration field "+name)
			continue
		}
		valid := false
		switch rule["type"] {
		case "base_url":
			// Both reference protocols sign paths relative to this origin.
			u, err := url.Parse(value)
			valid = err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && value == u.Scheme+"://"+u.Host
		case "string":
			valid = value != "" && int64(len(value)) <= num(rule, "max") && strings.IndexFunc(value, unicode.IsControl) == -1
		case "digits":
			valid = value != "" && int64(len(value)) <= num(rule, "max") && strings.Trim(value, "0123456789") == ""
		case "enum":
			choices, _ := rule["values"].([]any)
			valid = slices.Contains(choices, any(value))
		}
		require(valid, code+" has invalid simulator configuration for "+name)
		config[name] = value
	}
	return config
}

func referenceAccount(code string, config []byte) object {
	var sim struct{ Accounts []object }
	decode(config, &sim)
	for _, account := range sim.Accounts {
		if account["id"] == simulatorAccount(code) && account["style"] == strings.ReplaceAll(code, "_", "-") {
			return account
		}
	}
	stop("missing native simulator account for %s", code)
	return nil
}

func referenceSpec(code, address string, account, trade, verify object) channelSpec {
	dir := "handoff/" + strings.ReplaceAll(code, "_", "-") + "/"
	values := map[string]string{"gateway": address, "product_name": "Demo payment"}
	s := channelSpec{priority: 0, tradeFile: dir + "trade.json", queryFile: dir + "verify.json"}
	if code == wechatChannel {
		s.name, s.method, s.minAmount, s.maxAmount = "Demo WeChat Pay v3", "wxpay", "301", "310"
		for _, field := range []string{"appid", "mchid", "merchant_serial_no", "query_serial_no"} {
			values[field] = str(account, field)
		}
	} else {
		s.name, s.method, s.minAmount, s.maxAmount = "Demo EPay V2", "alipay", "311", "320"
		values["pid"] = strconv.FormatInt(num(account, "pid"), 10)
		values["api_method"] = "jump"
	}
	s.tradeConfig = referenceConfig(trade, values)
	s.queryConfig = referenceConfig(verify, values)
	return s
}

// Only these native runs can request a reference channel. The full scenario
// name remains the report and checkpoint namespace.
func referenceScenario(name string) (base, channel string) {
	for _, code := range []string{wechatChannel, epayV2Channel} {
		if base, ok := strings.CutSuffix(name, "-"+strings.ReplaceAll(code, "_", "-")); ok {
			switch base {
			case "main", "duplicates", "refund-before-release", kQueryTransient, "cancel":
				return base, code
			}
		}
	}
	return name, ""
}

func (t tradeRun) wireOrderID() string {
	if t.channel == wechatChannel {
		return strings.ReplaceAll(t.order, "-", "")
	}
	return t.order
}

// A controller handoff carries one private signer for each role. Bind the
// attestation to the query public key actually installed in the simulator.
func referenceWitness(code, signer string, account object) string {
	private, _ := pem.Decode([]byte(signer))
	public, _ := pem.Decode([]byte(str(account, "query_public_key_pem")))
	require(private != nil && public != nil, "invalid query signer handoff")
	key, err := x509.ParsePKCS8PrivateKey(private.Bytes)
	require(err == nil, "invalid query private key")
	rsaKey, ok := key.(*rsa.PrivateKey)
	expected, err := x509.ParsePKIXPublicKey(public.Bytes)
	require(ok && err == nil && rsaKey.PublicKey.Equal(expected) && account["request_public_key_pem"] != account["query_public_key_pem"],
		"query handoff does not match the independent simulator signer")
	return "upstream-sim/" + simulatorAccount(code) + "/query_public_key_pem"
}

func (d *driver) referenceCredentials(code, path string) (map[string]string, string) {
	var creds map[string]string
	decode(d.input(path), &creds)
	declaration := obj(d.setupManifest(code)["credentials"])
	require(len(creds) == len(declaration), "handoff differs from registered credential declaration: "+code)
	var signer string
	for name, kind := range declaration {
		require(creds[name] != "", "missing declared credential: "+code)
		if kind == "rsa-private" {
			signer = creds[name]
		}
	}
	require(signer != "", "missing declared RSA signer: "+code)
	return creds, signer
}

// A successful merchant close triggers an independent query. Reconciliation
// then observes CLOSED twice before the ledger can return the reserved funds.
func (t tradeRun) wechatCloseEvidence() {
	calls := t.d.facts("payment", "WeChat close and query", `SELECT c.exchange_id AS close_id, q.exchange_id AS query_id
        FROM payment_gateway_executions c JOIN payment_gateway_executions q ON q.order_id=c.order_id
        WHERE c.order_id=$1 AND c.operation='close_payment' AND c.category='succeeded'
          AND q.operation='query_payment' AND q.category='succeeded' AND q.occurred_at>=c.occurred_at
        ORDER BY q.occurred_at LIMIT 1`, t.order)
	require(len(calls) == 1, "missing successful WeChat close followed by a trade query")
}
