package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	pay "github.com/Kaivodev/protobuf/gen/go/aipay/payment/v1"
	"github.com/Kaivodev/servicekit/approval"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Both alphabets differ for this value and standard base64 requires padding.
func TestDisplayedChannelMaterial(t *testing.T) {
	data := []byte{0xfb, 0xff}
	wire := b64.EncodeToString(data)
	c := &pay.ChannelAccountConfiguration{ChannelAccountId: "channel", ChannelCode: md5Channel, Name: "Review", SellerAccountId: "seller",
		SellerReviewSha256: data, PaymentMethods: []string{"alipay"}, FiatCurrency: "CNY", MinAmountFiat: 1, MaxAmountFiat: 100, DailyLimitFiat: 200,
		Priority: 1, Weight: 1, CredentialsRef: "ref", CredentialsSha256: data, ConfigJson: data, Enabled: proto.Bool(false), CallbackSourceCidrs: []string{"127.0.0.1/32"}}
	m := &pay.PaymentApprovalMaterial{Kind: "channel_account", Operation: &pay.PaymentApprovalMaterial_ChannelAccount{ChannelAccount: &pay.ChannelAccountChange{Configuration: c}}}
	submitted := object{"kind": "channel_account", "channel_account": object{"configuration": object{
		"channel_account_id": "channel", "channel_code": md5Channel, "name": "Review", "seller_account_id": "seller", "seller_review_sha256": wire,
		"payment_methods": []string{"alipay"}, "fiat_currency": "CNY", "min_amount_fiat_minor": "1", "max_amount_fiat_minor": "100", "daily_limit_fiat_minor": "200",
		"priority": 1, "weight": 1, "credentials_ref": "ref", "credentials_sha256": wire, "config_json": wire, "enabled": false, "callback_source_cidrs": []string{"127.0.0.1/32"},
	}}}
	shown, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	check(err)
	if wire != "-_8" || !bytes.Contains(shown, []byte("+/8=")) {
		t.Fatal("fixture must exercise both alphabets")
	}
	checkShownChannel(string(shown), submitted)
	var view object
	decode(shown, &view)
	config := obj(obj(view["channel_account"])["configuration"])
	for field, changed := range (object{"channel_account_id": "other", "channel_code": "other", "name": "other", "seller_account_id": "other", "seller_review_sha256": "AA==",
		"payment_methods": []string{"other"}, "fiat_currency": "other", "min_amount_fiat": "2", "max_amount_fiat": "99", "daily_limit_fiat": "199", "weight": 2, "priority": 2,
		"credentials_ref": "other", "credentials_sha256": "AA==", "config_json": "AA==", "enabled": true, "callback_source_cidrs": []string{}}) {
		old := config[field]
		config[field] = changed
		if msg := failureText(func() { checkShownChannel(string(encoded(view)), submitted) }); msg == "" {
			t.Errorf("accepted changed %s", field)
		}
		config[field] = old
	}
	config["unknown_field"] = "x"
	expectFailure(t, func() { checkShownChannel(string(encoded(view)), submitted) })
	delete(config, "unknown_field")
	// A portal-only name is ignored. A field under another name is a difference.
	sent := obj(obj(submitted["channel_account"])["configuration"])
	sent["portal_only"] = "x"
	checkShownChannel(string(encoded(view)), submitted)
	sent["renamed_ref"] = sent["credentials_ref"]
	delete(sent, "credentials_ref")
	expectFailure(t, func() { checkShownChannel(string(encoded(view)), submitted) })
	sent["credentials_ref"] = "ref"
	delete(config, "enabled")
	expectFailure(t, func() { checkShownChannel(string(encoded(view)), submitted) })
}

type channelApprovalFixture struct {
	nativeEnvironment
	t                     *testing.T
	channels, credentials []string
	rejected              object
	header, material      object
	calls, counts         int
	accept, name          bool                 // Break the refusal of the undeclared key.
	tamper                func(string, object) // Changes a reply.
}

func (f *channelApprovalFixture) input(name string) []byte {
	if name != "seller-reviews.json" {
		f.t.Fatalf("unexpected input %s", name)
	}
	return encoded([]object{{"seller_account_id": "seller", "review_sha256": strings.Repeat("fb", 32)}})
}
func (f *channelApprovalFixture) doHTTP(_ *http.Client, req *http.Request) (*http.Response, error) {
	f.calls++
	path := strings.TrimPrefix(req.URL.Path, "/api/v1/platform")
	var body object
	if req.Method == "POST" {
		b, err := io.ReadAll(req.Body)
		check(err)
		decode(b, &body)
	}
	code := 200
	data := object{}
	switch path {
	case "/auth/csrf":
		data["token"] = "csrf"
	case "/channel-accounts/credentials":
		f.channels = append(f.channels, str(body, "channel_account_id"))
		creds := str(body, "credentials_json")
		f.credentials = append(f.credentials, creds)
		digest := sha256.Sum256(raw(creds))
		data = object{"credentials_ref": id(), "credentials_sha256": b64.EncodeToString(digest[:])}
	case channelRequests:
		change := obj(body["change"])
		config := obj(change["configuration"])
		var plugin object
		decode(raw(str(config, "config_json")), &plugin)
		if plugin["undeclared_key"] != nil && !f.accept {
			f.rejected = body
			code = 409
			break
		}
		if f.rejected != nil {
			bad := obj(obj(f.rejected["change"])["configuration"])
			var invalid object
			decode(raw(str(bad, "config_json")), &invalid)
			delete(invalid, "undeclared_key")
			bad["config_json"] = b64.EncodeToString(encoded(invalid))
			if !bytes.Equal(encoded(f.rejected), encoded(body)) {
				f.t.Fatal("refusal probe changed more than one key")
			}
			f.rejected = nil
		}
		aid := id()
		now := time.Now().UTC().Truncate(time.Second)
		f.material = normalized(object{"kind": "channel_account", "approval_request_id": aid, "requested_by": "operations", "requested_at": now, "expires_at": now.Add(time.Hour), "channel_account": change})
		content := materialBytes(appendField(nil, "aipay.payment.admin.v1"), (&pay.PaymentApprovalMaterial{}).ProtoReflect().Descriptor(), f.material)
		digest := approval.Digest(content)
		f.header = object{"kind": "channel_account", "id": aid, "requested_by": "operations", "required_approvals": 2, "requested_at": now, "expires_at": now.Add(time.Hour), "request_bytes": b64.EncodeToString(content), "request_digest": b64.EncodeToString(digest[:])}
		data = object{"material": f.material, "approval_request": f.header}
	case "/approvals":
		if req.URL.Query().Get("cursor") == "" {
			data = object{"items": []object{}, "next_cursor": "another+page"}
		} else {
			data["items"] = []object{{"owner_service": "payment", "request": f.header}}
		}
	default:
		if f.header == nil || path != "/approvals/payment/"+str(f.header, "id") {
			f.t.Fatalf("unexpected portal request %s", path)
		}
		shown := normalized(f.material)
		c := obj(obj(shown["channel_account"])["configuration"])
		for _, field := range []string{"config_json", "seller_review_sha256", "credentials_sha256"} {
			c[field] = base64.StdEncoding.EncodeToString(raw(str(c, field)))
		}
		for _, field := range []string{"min_amount_fiat", "max_amount_fiat", "daily_limit_fiat"} {
			c[field] = c[field+"_minor"]
			delete(c, field+"_minor")
		}
		data = object{"owner_service": "payment", "request": f.header, "canonical_material_json": string(encoded(shown))}
	}
	msg := "invalid configuration"
	if f.name {
		msg = "unknown key undeclared_key"
	}
	data = normalized(data)
	if f.tamper != nil {
		f.tamper(path, data)
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(encoded(object{"code": code, "msg": msg, "data": data})))}, nil
}

func (f *channelApprovalFixture) queryRows(_ context.Context, owner, source, query string, args ...any) ([]object, error) {
	f.counts++
	want := "SELECT operation,category,error_code,count(*)::text AS n FROM payment_gateway_executions GROUP BY operation,category,error_code ORDER BY operation,category,error_code"
	if owner != "payment" || strings.Join(strings.Fields(query), " ") != want || len(args) != 0 {
		f.t.Fatalf("unexpected evidence read %s", source)
	}
	return []object{{"operation": "create", "n": "1"}}, nil
}

func TestChannelScenariosAfterSetup(t *testing.T) {
	for _, first := range []string{approvalVisibility, channelConfigKeys} {
		root := t.TempDir()
		f := &channelApprovalFixture{t: t}
		names := []string{approvalVisibility, channelConfigKeys}
		if first == channelConfigKeys {
			slices.Reverse(names)
		}
		for _, name := range append([]string{gatewayExecutions}, names...) {
			d := newDriver(root, "", name)
			if name != gatewayExecutions {
				d = channelApprovalDriver(root, f, name)
			}
			d.demoEnvironment = f
			if msg := failureText(func() { d.run(name) }); msg != "" {
				t.Fatalf("%s: %s", name, msg)
			}
			calls := f.calls
			if name == gatewayExecutions && calls != 0 {
				t.Fatal("gateway counts called the portal")
			}
			resumed := newDriver(root, "", name)
			resumed.demoEnvironment = f
			resumed.run(name)
			if f.calls != calls || f.counts != 1 {
				t.Fatal("completed scenario did work again")
			}
		}
		if len(f.channels) != 2 || len(f.credentials) != 2 || f.channels[0] == f.channels[1] || f.credentials[0] == f.credentials[1] {
			t.Fatal("channel scenarios must use distinct identities and credentials")
		}
	}
}

func channelApprovalDriver(root string, f *channelApprovalFixture, name string) *driver {
	d := newDriver(root, "", name)
	d.demoEnvironment = f
	d.put("seller-account", "seller")
	for _, person := range []string{"operations", approvers[0]} {
		d.browser(person).cookies["__Host-kaivo_platform_session"] = person
		d.put("session-until/"+person, time.Now().Add(time.Minute))
		d.put("user/"+person, person)
	}
	return d
}

func TestChannelScenariosRefuseChangedReplies(t *testing.T) {
	other := b64.EncodeToString([]byte("other"))
	request := func(data object) object { return obj(data["request"]) }
	detail := func(change func(object)) func(string, object) {
		return func(path string, data object) {
			if strings.HasPrefix(path, "/approvals/payment/") {
				change(data)
			}
		}
	}
	for _, tc := range []struct {
		scenario, want string
		f              channelApprovalFixture
	}{
		{channelConfigKeys, "accepted an undeclared", channelApprovalFixture{accept: true}},
		{channelConfigKeys, "names the undeclared key", channelApprovalFixture{name: true}},
		{approvalVisibility, "inbox request differs", channelApprovalFixture{tamper: func(path string, data object) {
			for _, item := range itemsOf(data) {
				if path == "/approvals" {
					request(obj(item))["request_bytes"] = other
				}
			}
		}}},
		{approvalVisibility, "missing from the unified inbox", channelApprovalFixture{tamper: func(path string, data object) {
			if path == "/approvals" {
				data["items"] = []any{}
				delete(data, "next_cursor")
			}
		}}},
		{approvalVisibility, "detail digest differs", channelApprovalFixture{tamper: detail(func(data object) { request(data)["request_bytes"] = other })}},
		{approvalVisibility, "detail digest differs", channelApprovalFixture{tamper: detail(func(data object) { request(data)["request_digest"] = other })}},
		{approvalVisibility, "detail digest differs", channelApprovalFixture{tamper: detail(func(data object) {
			// Consistent content, but not what the proposer submitted.
			digest := approval.Digest([]byte("other"))
			request(data)["request_bytes"], request(data)["request_digest"] = other, b64.EncodeToString(digest[:])
		})}},
		{approvalVisibility, "displayed approval material differs", channelApprovalFixture{tamper: detail(func(data object) {
			data["canonical_material_json"] = strings.Replace(str(data, "canonical_material_json"), "Channel approval review", "Another name", 1)
		})}},
	} {
		f := tc.f
		f.t = t
		d := channelApprovalDriver(t.TempDir(), &f, tc.scenario)
		if msg := failureText(func() { d.run(tc.scenario) }); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.scenario, msg, tc.want)
		}
	}
}

func itemsOf(data object) []any { items, _ := data["items"].([]any); return items }
