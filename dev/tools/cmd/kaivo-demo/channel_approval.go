package main

import (
	"bytes"
	"encoding/hex"
	"maps"
	"net/url"
	"strings"

	pay "github.com/Kaivodev/protobuf/gen/go/aipay/payment/v1"
	"github.com/Kaivodev/servicekit/approval"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	approvalVisibility = "approval-visibility"
	channelConfigKeys  = "channel-config-keys"
	gatewayExecutions  = "gateway-executions"
	channelRequests    = "/channel-accounts/requests"
)

func (d *driver) gatewayExecutionCounts() {
	d.step("Gateway execution counts", func() {
		d.facts("payment", "gateway executions", `SELECT operation,category,error_code,count(*)::text AS n
    FROM payment_gateway_executions GROUP BY operation,category,error_code ORDER BY operation,category,error_code`)
	})
}

func (d *driver) checkChannelApproval() {
	op := d.browser("operations")
	spec := channelSetup(md5Channel, d.addresses().gateway, "")
	spec.name = "Channel approval review"
	channel := d.key(d.scope + "/channel-account")
	d.step("Prepare the channel approval", func() {
		d.login("operations")
		secret := d.value(d.scope+"/credential", func() string { return hex.EncodeToString(random(24)) })
		creds := encoded(object{spec.tradeKey: secret})
		seal := op.write("seal", "/channel-accounts/credentials", func() object {
			return object{"channel_account_id": channel, "channel_code": md5Channel, "credentials_json": b64.EncodeToString(creds)}
		})
		config := d.channelConfiguration(spec, channel, md5Channel, str(seal, "credentials_ref"), verifiedCredentialDigest(seal, creds), false)
		d.put(d.scope+"/change", object{"expected_control_version": 0, "configuration": config})
	})
	var change object
	require(d.read(d.scope+"/change", &change), "missing prepared channel change")
	if d.history.Scenario == channelConfigKeys {
		d.step("Refuse an undeclared configuration key", func() {
			d.login("operations")
			const key = "undeclared_key"
			config := obj(change["configuration"])
			var plugin object
			decode(raw(str(config, "config_json")), &plugin)
			plugin[key] = "x"
			bad := maps.Clone(change)
			modified := maps.Clone(config)
			modified["config_json"] = b64.EncodeToString(encoded(plugin))
			bad["configuration"] = modified
			refusal, refused := portalMethodRefusal("POST", channelRequests, func() { op.api("POST", channelRequests, d.key(d.scope+"/undeclared"), object{"change": bad}) }, 409)
			require(refused, "payment accepted an undeclared configuration key")
			require(!strings.Contains(refusal.message, key), "the refusal names the undeclared key")
			d.evidence("business_code", refusal.businessCode)
		})
	}
	d.step("Accept the declared configuration", func() {
		d.login("operations")
		r := op.write("declared", channelRequests, func() object { return object{"change": change} })
		require(matchesProposal(obj(obj(r["material"])["channel_account"]), change), "approval differs from the submitted channel change")
		d.evidence("approval_id", str(obj(r["approval_request"]), "id"))
	})
	if d.history.Scenario != approvalVisibility {
		return
	}
	var submitted object
	require(d.read("write/"+d.scope+"/declared/result", &submitted), "missing submitted channel approval")
	header := obj(submitted["approval_request"])
	aid := str(header, "id")
	reviewer := approvers[0]
	d.step("Find the submitted bytes in the unified inbox", func() {
		d.login(reviewer)
		const path = "/approvals?owner_service=payment&limit=50"
		seen := map[string]bool{}
		for next := path; ; {
			page := d.browser(reviewer).api("GET", next, "", nil)
			for _, item := range ledgerList(page, "items") {
				row := obj(item)
				r := obj(row["request"])
				if r["id"] == aid {
					require(row["owner_service"] == "payment" && bytes.Equal(raw(str(r, "request_bytes")), raw(str(header, "request_bytes"))), "inbox request differs from the submitted approval")
					return
				}
			}
			cursor, _ := page["next_cursor"].(string)
			require(cursor != "", "channel approval missing from the unified inbox")
			require(!seen[cursor], "repeated approval inbox cursor")
			seen[cursor] = true
			next = path + "&cursor=" + url.QueryEscape(cursor)
		}
	})
	d.step("Verify the approval detail against the signing challenge", func() {
		d.login(reviewer)
		view := d.browser(reviewer).api("GET", "/approvals/payment/"+aid, "", nil)
		r := obj(view["request"])
		require(view["owner_service"] == "payment" && r["id"] == aid, "unexpected approval detail")
		digest := approval.Digest(raw(str(r, "request_bytes")))
		require(bytes.Equal(digest[:], raw(str(r, "request_digest"))) && bytes.Equal(digest[:], challenge("payment", d.required("user/operations"), submitted)), "approval detail digest differs from the signing challenge")
		checkShownChannel(str(view, "canonical_material_json"), obj(submitted["material"]))
		d.evidence("request_digest", hex.EncodeToString(digest[:]))
	})
}

func checkShownChannel(shown string, submitted object) {
	// The portal names monetary amounts in minor units. Protojson accepts both
	// standard padded base64 and the portal's unpadded URL-safe bytes. A
	// submitted name that protobuf does not know is dropped, so a renamed field
	// fails the comparison instead of passing it.
	material := maps.Clone(submitted)
	change := maps.Clone(obj(material["channel_account"]))
	config := maps.Clone(obj(change["configuration"]))
	for _, key := range []string{"min_amount_fiat", "max_amount_fiat", "daily_limit_fiat"} {
		config[key] = str(config, key+"_minor")
		delete(config, key+"_minor")
	}
	change["configuration"] = config
	material["channel_account"] = change
	var want, got pay.PaymentApprovalMaterial
	require(protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(encoded(material), &want) == nil, "invalid submitted channel material")
	require(protojson.Unmarshal([]byte(shown), &got) == nil && proto.Equal(&want, &got), "displayed approval material differs from the submitted channel change")
}
