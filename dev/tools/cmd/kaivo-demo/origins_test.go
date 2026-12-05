package main

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPortalOrigins(t *testing.T) {
	const platform, seller = "AIPAY_PLATFORM_ORIGIN", "AIPAY_SELLER_ORIGIN"
	defaults := portalOrigins{merchant: "https://merchant.aipay.test", platform: "https://admin.aipay.test", seller: "https://seller.aipay.test"}
	custom := "https://" + strings.Repeat("a", 63) + ".web-9.demo"
	for _, tc := range []struct {
		env  map[string]string
		want portalOrigins
	}{
		{map[string]string{"AIPAY_CASHIER_ORIGIN": custom}, portalOrigins{defaults.platform, defaults.seller, custom, defaults.merchant}},
		{nil, defaults}, {map[string]string{platform: "", seller: ""}, defaults},
		{map[string]string{platform: custom}, portalOrigins{merchant: defaults.merchant, platform: custom, seller: defaults.seller}},
		{map[string]string{seller: custom}, portalOrigins{merchant: defaults.merchant, platform: defaults.platform, seller: custom}},
	} {
		if readPortalOrigins(tc.env) != tc.want {
			t.Fatal("unexpected portal origins")
		}
	}
	expectFailure(t, func() { readPortalOrigins(map[string]string{platform: defaults.seller}) })
	for _, key := range []string{platform, seller, "AIPAY_CASHIER_ORIGIN", "AIPAY_TOTP_ENROLLMENT_ORIGIN"} {
		for _, value := range []string{"HTTP://a.b", "http://a.b", "https://A.b", "https://local", "https://a.b:443",
			"https://a.b/", "https://a.b?", "https://a.b#", "https://u@a.b", "https://a.b.", "https://*.b", "https://a-.b",
			"https://a.-b", "https://a..b", "https://a_b.c", "https://a.b\n", "https://é.test", "https://127.0.0.1",
			"https://127.1", "https://0x7f.0x1", "https://" + strings.Repeat("a", 64) + ".b",
			"https://" + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 63)} {
			if msg := failureText(func() { readPortalOrigins(map[string]string{key: value}) }); !strings.Contains(msg, key) {
				t.Errorf("%s accepted or misidentified invalid origin %q", key, value)
			}
		}
	}
}

func TestPreparedBrowserOrigins(t *testing.T) {
	d := newDriver(t.TempDir(), "", "setup")
	d.origins = readPortalOrigins(map[string]string{
		"AIPAY_PLATFORM_ORIGIN": "https://admin.partner.test", "AIPAY_SELLER_ORIGIN": "https://portal.partner.test", "AIPAY_TOTP_ENROLLMENT_ORIGIN": "https://merchant.partner.test",
	})
	for name, host := range map[string]string{"admin1": "admin.partner.test", "seller": "portal.partner.test", "merchant": "merchant.partner.test"} {
		r := d.browser(name).request("POST", "/totp/enroll/test", "", nil, nil)
		if r.Host != host || r.Header.Get("Origin") != "https://"+host {
			t.Error("incorrect browser origin or host", name)
		}
	}
}

func TestPreparedApproverDeclarations(t *testing.T) {
	d := newDriver(t.TempDir(), "", "setup")
	d.origins = readPortalOrigins(map[string]string{"AIPAY_PLATFORM_ORIGIN": "https://admin.partner.test"})
	t.Setenv("AIPAY_DEMO_REGISTRATION_VALIDITY", "2160h")
	d.pinSettings("setup", "registry")
	var ledgerRows []object
	for _, n := range []string{"approver1", "approver2", "approver3"} {
		d.put("user/"+n, n)
		key := d.credential(n)
		ledgerRows = append(ledgerRows, object{
			"id": id(), "approver_id": d.key("person/" + n), "iam_user_id": n,
			"credential_id_sha256": fmt.Sprintf("%x", sha256.Sum256(key.ID)),
			"public_key_sha256":    fmt.Sprintf("%x", sha256.Sum256(key.cose())),
		})
	}
	var registered []string
	fingerprints := map[string]string{}
	d.demoEnvironment = ledgerOwnerFixture{d.demoEnvironment, func(service, dbvar string, args ...string) []byte {
		if service == "ledger" {
			return encoded(ledgerRows)
		}
		if slices.Contains(args, "list") {
			return []byte("[]")
		}
		var decl object
		decode(file(args[len(args)-1]), &decl)
		from, err := time.Parse(time.RFC3339, str(decl, "valid_from"))
		until, untilErr := time.Parse(time.RFC3339, str(decl, "valid_until"))
		if err != nil || untilErr != nil || until.Sub(from) != 2160*time.Hour {
			t.Fatal("incorrect approval declaration validity", service)
		}
		if decl["rp_id"] != "admin.partner.test" {
			t.Fatal("incorrect RP ID in", service, args[0])
		}
		if service == "payment" {
			registered = append(registered, service)
			key := d.credential(str(decl, "iam_user_id"))
			priv, err := x509.ParseECPrivateKey(key.Key)
			check(err)
			fingerprints[str(decl, "iam_user_id")] = spkiFingerprint(&priv.PublicKey)
			decl["key_id"], decl["spki_sha256"] = id(), spkiFingerprint(&priv.PublicKey)
			return encoded([]object{decl})
		}
		registered = append(registered, args[1])
		decl["credential_id_sha256"] = fmt.Sprintf("%x", sha256.Sum256(standard(str(decl, "credential_id"))))
		decl["public_key_sha256"] = fmt.Sprintf("%x", sha256.Sum256(standard(str(decl, "public_key"))))
		return encoded([]object{decl})
	}}
	d.registration()
	want := []string{"payment", "approvers", "dispute-approvers", "payment", "approvers", "dispute-approvers"}
	if !slices.Equal(registered, want) {
		t.Fatal("missing approver declarations", registered)
	}

	// Reuse the payment and reconciliation checkpoints in the Kubernetes
	// registrar. Its owner Pod must run the same backend CLI as native.
	t.Setenv(backendApproversKey, "true")
	k := fakeKube(t)
	k.dir = d.dir
	d.demoEnvironment = k
	root := os.Getenv("DEMO_TEST_ROOT")
	check(atomic(filepath.Join(root, "ledger-approvers.json"), encoded(ledgerRows)))
	check(atomic(filepath.Join(root, "backend-fingerprints.json"), encoded(fingerprints)))
	// Still active for this state, though older than the original seven days.
	d.put("registry-start", time.Now().Add(-8*24*time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339))
	d.registration()
	calls := string(file(filepath.Join(root, "calls")))
	if strings.Count(calls, `"get", "deployment", "backend"`) != 2*len(approvers) {
		t.Fatal("missing backend owner list/register calls")
	}
}

func TestMerchantOriginCannotSharePortalOrCashierHost(t *testing.T) {
	for _, key := range []string{"AIPAY_PLATFORM_ORIGIN", "AIPAY_SELLER_ORIGIN", "AIPAY_CASHIER_ORIGIN"} {
		expectFailure(t, func() {
			readPortalOrigins(map[string]string{key: "https://merchant.demo.test", "AIPAY_TOTP_ENROLLMENT_ORIGIN": "https://merchant.demo.test"})
		})
	}
	d, k := kubePoolDriver(t, map[string]string{"AIPAY_TOTP_ENROLLMENT_ORIGIN": "https://alternate.example", "AIPAY_INGRESS_DOMAIN_POOL_FILE": testPoolFile}, testPool)
	if msg := failureText(func() { d.loadOrigins(k) }); !strings.Contains(msg, "pool cashier host") {
		t.Fatal("accepted a pooled cashier host for enrollment")
	}
	t.Setenv(cashierOriginKey, "https://sim.beta.test:8443")
	d, k = kubePoolDriver(t, map[string]string{"AIPAY_TOTP_ENROLLMENT_ORIGIN": "https://sim.beta.test"}, "")
	if msg := failureText(func() { d.loadOrigins(k) }); !strings.Contains(msg, "simulator cashier host") {
		t.Fatal("accepted the simulator cashier host for enrollment")
	}

}

func TestEnrollmentUsesMerchantOrigin(t *testing.T) {
	d := newDriver(t.TempDir(), "", "setup")
	d.origins = readPortalOrigins(map[string]string{"AIPAY_TOTP_ENROLLMENT_ORIGIN": "https://merchant.beta.test"})
	saved := localHTTP
	defer func() { localHTTP = saved }()
	calls := 0
	localHTTP = &http.Client{Transport: startWebhook(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Host != "merchant.beta.test" || r.URL.Path != "/totp/enroll/demo-token" {
			t.Fatal("wrong enrollment request")
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	for _, origin := range []string{"https://merchant.aipay.test", "https://merchantXbeta.test", "https://merchant.beta.test.invalid"} {
		if msg := failureText(func() { d.enrollBotTOTP("merchant", origin+"/totp/enroll/demo-token") }); msg == "" || calls != 0 {
			t.Fatal("accepted foreign enrollment link")
		}
	}
	if msg := failureText(func() { d.enrollBotTOTP("merchant", d.origins.merchant+"/totp/enroll/demo-token") }); msg != "enrollment page rejected" || calls != 1 {
		t.Fatal("configured enrollment link did not reach the merchant listener", msg)
	}
}
