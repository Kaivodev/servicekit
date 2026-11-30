package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kaivodev/servicekit/signing"
)

var testTime = time.Date(2026, 11, 19, 12, 30, 10, 765000123, time.UTC)

// Keep the consumer contract independent of the producer's inventory.
var contract = map[objectID]string{
	{"kaivo-business", "Secret", "backend-private"}:                "bot-token epay.der portal-cookie-key telegram-upstream-webhook-secret telegram-webhook-secret upstream-bot-token",
	{"kaivo-business", "Secret", "iam-private"}:                    "data-key epay.der sealer.key signing.pem",
	{"kaivo-business", "Secret", "payment-private"}:                "epay.der signing.pem",
	{"kaivo-ledger", "Secret", "ledger-private"}:                   "report.pem signing.pem",
	{"kaivo-reconciliation", "Secret", "reconciliation-private"}:   "signing.pem",
	{"kaivo-reconciliation", "Secret", "reconciliation-handoff"}:   "epay.json query.json",
	{"kaivo-sim", "ConfigMap", "deposit-dataset"}:                  "chain.json",
	{"kaivo-sim", "Secret", "collection-private"}:                  "collection.jwks signing.pem",
	{"kaivo-sim", "Secret", "demo-fixtures-private"}:               "bot-token upstream-bot-token",
	{"kaivo-sim", "Secret", "upstream-sim-private"}:                "config.json",
	{"kaivo-business", "ConfigMap", "backend-inputs"}:              "bot-api-base-url",
	{"kaivo-business", "ConfigMap", "iam-inputs"}:                  "routes.json signer-valid-from",
	{"kaivo-business", "ConfigMap", "payment-inputs"}:              "rate.json seller-reviews.json",
	{"kaivo-business", "ConfigMap", "notifier-inputs"}:             "allowed-hosts egress-proxy",
	{"kaivo-ledger", "ConfigMap", "ledger-inputs"}:                 "usd-rates.json",
	{"kaivo-reconciliation", "ConfigMap", "reconciliation-inputs"}: "coverage.json market.json",
	{"kaivo-business", "ConfigMap", "kaivo-signing-public"}:        publicFiles,
	{"kaivo-ledger", "ConfigMap", "kaivo-signing-public"}:          publicFiles,
	{"kaivo-reconciliation", "ConfigMap", "kaivo-signing-public"}:  publicFiles,
}

const publicFiles = "collection.jwks iam.jwks ledger-report-public.pem ledger.jwks payment.jwks platform-public.pem reconciliation.jwks"

type cluster map[objectID]manifest

func setupKubectl(t *testing.T) {
	t.Helper()
	t.Setenv("KAIVO_STAGING_KMS_DIR", "")
	t.Setenv("KUBECTL", "sh  testdata/kubectl.sh shell kaivo-k3s sudo k3s kubectl")
	t.Setenv("SEED_TEST_CALLS", filepath.Join(t.TempDir(), "calls"))
	t.Setenv("SEED_TEST_FAILURE", "")
	t.Setenv("SEED_TEST_COLLISION", "")
}

func serve(t *testing.T, c cluster, market bool) {
	t.Helper()
	mode := "seed"
	if market {
		mode = "market"
	}
	t.Setenv("SEED_TEST_MODE", mode)
	for ns, env := range map[string]string{business: "SEED_TEST_BUSINESS", ledger: "SEED_TEST_LEDGER", recon: "SEED_TEST_RECON", sim: "SEED_TEST_SIM"} {
		items := []manifest{}
		for id, item := range c {
			if id.namespace == ns && (!market || slices.Contains(marketObjects, id)) {
				items = append(items, item)
			}
		}
		t.Setenv(env, jsonFile(map[string]any{"items": items}))
	}
}

func generate(t *testing.T, c cluster, now time.Time, args ...string) cluster {
	t.Helper()
	serve(t, c, len(args) > 0)
	var out, diag bytes.Buffer
	if cli(args, &out, &diag, now) != 0 || diag.Len() != 0 {
		t.Fatalf("generation failed: %s", diag.String())
	}
	data := out.String()
	if !strings.HasPrefix(data, "---\n") {
		t.Fatal("missing YAML document marker")
	}
	got := cluster{}
	for doc := range strings.SplitSeq(strings.TrimPrefix(data, "---\n"), "---\n") {
		var obj manifest
		dec := json.NewDecoder(strings.NewReader(doc))
		dec.DisallowUnknownFields()
		if !json.Valid([]byte(doc)) || dec.Decode(&obj) != nil {
			t.Fatal("unexpected stdout or manifest field")
		}
		id := objectID{obj.Metadata.Namespace, obj.Kind, obj.Metadata.Name}
		if _, ok := got[id]; ok {
			t.Fatal("duplicate manifest")
		}
		if obj.APIVersion != "v1" || !maps.Equal(obj.Metadata.Labels, fields{managedBy: manager}) {
			t.Fatal("incorrect metadata")
		}
		got[id] = obj
	}
	return got
}

func checkInventory(t *testing.T, c cluster, want map[objectID]string) {
	t.Helper()
	if len(c) != len(want) {
		t.Fatalf("got %d objects, want %d", len(c), len(want))
	}
	for id, keys := range want {
		got := slices.Sorted(maps.Keys(c[id].Data))
		if strings.Join(got, " ") != keys {
			t.Fatalf("incorrect keys for %s/%s", id.namespace, id.name)
		}
	}
}

func raw(t *testing.T, c cluster, id objectID, key string) string {
	t.Helper()
	value := c[id].Data[key]
	if id.kind != secret {
		return value
	}
	b, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		t.Fatalf("invalid base64 for %s/%s", id.name, key)
	}
	return string(b)
}

func decoded[T any](t *testing.T, raw string) T {
	t.Helper()
	var v T
	if json.Unmarshal([]byte(raw), &v) != nil {
		t.Fatal("invalid JSON file")
	}
	return v
}

func privateKey(t *testing.T, data []byte) any {
	t.Helper()
	key, err := x509.ParsePKCS8PrivateKey(data)
	if err != nil {
		t.Fatal("invalid PKCS#8")
	}
	return key
}

func checkKeys(t *testing.T, c cluster) {
	t.Helper()
	for _, spec := range []struct {
		id      objectID
		service string
	}{
		{collectionPrivate, "collection"}, {iamPrivate, "iam"}, {paymentPrivate, "payment"}, {ledgerPrivate, "ledger"}, {reconPrivate, "reconciliation"},
	} {
		block, _ := pem.Decode([]byte(raw(t, c, spec.id, "signing.pem")))
		if block == nil || block.Type != "PRIVATE KEY" {
			t.Fatal("invalid signing PEM")
		}
		key := privateKey(t, block.Bytes).(*ecdsa.PrivateKey)
		for _, id := range registries {
			keys, err := signing.ParseJWKS([]byte(c[id].Data[spec.service+".jwks"]))
			pub, found := keys.Lookup(spec.service + "-dev")
			if err != nil || keys.Len() != 1 || !found || key.Curve != elliptic.P256() || !pub.Equal(&key.PublicKey) {
				t.Fatal("signing key mismatch")
			}
		}
	}
	der := raw(t, c, backendPrivate, "epay.der")
	key := privateKey(t, []byte(der)).(*rsa.PrivateKey)
	if key.N.BitLen() < 2048 || der != raw(t, c, iamPrivate, "epay.der") || der != raw(t, c, paymentPrivate, "epay.der") {
		t.Fatal("EPay key mismatch")
	}
	report := privateKey(t, pemDER(raw(t, c, ledgerPrivate, "report.pem"), "PRIVATE KEY")).(*ecdsa.PrivateKey)
	if report.Curve != elliptic.P256() || report.Equal(privateKey(t, pemDER(raw(t, c, ledgerPrivate, "signing.pem"), "PRIVATE KEY"))) {
		t.Fatal("invalid report key")
	}
	for _, id := range registries {
		rsaPub, err := x509.ParsePKIXPublicKey(pemDER(c[id].Data["platform-public.pem"], "PUBLIC KEY"))
		if err != nil || !key.PublicKey.Equal(rsaPub) {
			t.Fatal("EPay public key mismatch")
		}
		pub, err := x509.ParsePKIXPublicKey(pemDER(c[id].Data["ledger-report-public.pem"], "PUBLIC KEY"))
		if err != nil || !report.PublicKey.Equal(pub) {
			t.Fatal("report public key mismatch")
		}
	}
	if len(raw(t, c, iamPrivate, "sealer.key")) != 32 || !encoded32(base64.StdEncoding, raw(t, c, iamPrivate, "data-key")) {
		t.Fatal("invalid IAM sealer or data key")
	}
	for name, prefix := range map[string]string{"bot-token": "10001:", "upstream-bot-token": "10002:"} {
		token := raw(t, c, backendPrivate, name)
		suffix, ok := strings.CutPrefix(token, prefix)
		if !ok || !encoded32(base64.RawURLEncoding, suffix) || raw(t, c, fixturePrivate, name) != token {
			t.Fatalf("invalid or unpaired %s", name)
		}
	}
	for _, name := range []string{"portal-cookie-key", "telegram-webhook-secret", "telegram-upstream-webhook-secret"} {
		if !encoded32(base64.RawURLEncoding, raw(t, c, backendPrivate, name)) {
			t.Fatalf("invalid %s", name)
		}
	}
	if raw(t, c, backendPrivate, "telegram-webhook-secret") == raw(t, c, backendPrivate, "telegram-upstream-webhook-secret") {
		t.Fatal("bots share a webhook secret")
	}
	checkPair(t, c)
}

func checkPair(t *testing.T, c cluster) {
	t.Helper()
	cfg := decoded[simConfig](t, raw(t, c, simPrivate, "config.json"))
	if cfg.Environment != "test" || cfg.Listen != "0.0.0.0:9080" || cfg.BaseURL != "http://127.0.0.1:9080" || len(cfg.Accounts) != 2 || !encoded32(base64.RawURLEncoding, cfg.Control) {
		t.Fatal("invalid simulator config")
	}
	a := cfg.Accounts[0]
	query := decoded[fields](t, raw(t, c, handoff, "query.json"))["query_key"]
	if a.ID != "md5-demo" || a.Style != "form-md5" || a.Query != query || a.Query == a.Shared {
		t.Fatal("simulator credential mismatch")
	}
	for _, s := range []string{query, a.Shared} {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatal("invalid simulator secret format")
		}
	}
	// The simulator rejects a query_shared_secret field on EPay (even empty).
	wire := decoded[struct{ Accounts []map[string]any }](t, raw(t, c, simPrivate, "config.json"))
	epay := cfg.Accounts[1]
	key := decoded[fields](t, raw(t, c, handoff, "epay.json"))
	if epay.ID != "epay-demo" || epay.Style != "epay-v1" || epay.PID != 1001 || !validMerchantKey(epay.Shared) ||
		len(key) != 1 || key["merchant_key"] != epay.Shared || len(wire.Accounts[1]) != 4 {
		t.Fatal("invalid EPay simulator account or merchant key handoff")
	}
}

func TestBootstrapAndReplay(t *testing.T) {
	setupKubectl(t)
	c := generate(t, nil, testTime)
	checkInventory(t, c, contract)
	checkKeys(t, c)
	routes := map[string]string{
		"GET /api/v1/seller/telegram/binding":                                  "iam.profile.read",
		"DELETE /api/v1/seller/telegram/binding":                               "iam.profile.manage",
		"POST /upstream-bot/channels/:id/online":                               "payment.channel.online",
		"GET /upstream-bot/balance":                                            "ledger.balance.read",
		"POST /api/v1/platform/channel-accounts/credentials":                   "payment.channel.manage",
		"GET /api/v1/platform/orders/:order_id/forced-close":                   "payment.order.force_close.read",
		"POST /api/v1/platform/orders/:order_id/forced-close-requests":         "payment.order.force_close.submit",
		"POST /api/v1/platform/forced-closes/approvals/:id/assertions":         "payment.order.force_close.approve",
		"GET /api/v1/platform/ledger/read-only-exit":                           "ledger.read_only_exit.read",
		"POST /api/v1/platform/ledger/read-only-exit/requests":                 "ledger.read_only_exit.submit",
		"POST /api/v1/platform/ledger/read-only-exit/approvals/:id/assertions": "ledger.read_only_exit.approve",
		"GET /api/v1/platform/ledger/carryovers":                               "ledger.carryover.read",
		"POST /api/v1/platform/ledger/carryovers/requests":                     "ledger.carryover.submit",
		"POST /api/v1/platform/ledger/carryovers/approvals/:id/assertions":     "ledger.carryover.approve",
		"GET /api/v1/platform/approvals/ledger":                                "ledger.approval.read",
		"GET /api/v1/platform/approvals/ledger/:id":                            "ledger.approval.read",
		"GET /api/v1/platform/ledger/adjustments":                              "ledger.adjustment.read",
		"GET /api/v1/platform/ledger/adjustments/:id":                          "ledger.adjustment.read",
		"GET /api/v1/platform/ledger/adjustments/:id/evidence/:file_no":        "ledger.adjustment.read",
		"POST /api/v1/platform/ledger/adjustments/requests":                    "ledger.adjustment.submit",
		"POST /api/v1/platform/ledger/adjustments/approvals/:id/assertions":    "ledger.adjustment.approve",

		"GET /api/v1/platform/telegram-bots":                                "backend.telegram_bot.read",
		"GET /api/v1/platform/telegram-bots/:bot_id":                        "backend.telegram_bot.read",
		"GET /api/v1/platform/telegram-bots/:bot_id/impact":                 "backend.telegram_bot.read",
		"POST /api/v1/platform/telegram-bots/requests":                      "backend.telegram_bot.submit",
		"POST /api/v1/platform/telegram-bots/approvals/:id/assertions":      "backend.telegram_bot.approve",
		"POST /api/v1/platform/telegram-bots/:bot_id/disable":               "backend.telegram_bot.emergency",
		"POST /api/v1/platform/telegram-bots/:bot_id/retire":                "backend.telegram_bot.emergency",
		"POST /api/v1/platform/telegram-bots/:bot_id/webhook/register":      "backend.telegram_bot.emergency",
		"POST /api/v1/platform/telegram-bots/:bot_id/webhook/rotate-secret": "backend.telegram_bot.emergency",
		"GET /api/v1/platform/ingress-domains":                              "backend.ingress_domain.read",
		"GET /api/v1/platform/ingress-domains/:host":                        "backend.ingress_domain.read",
		"GET /api/v1/platform/ingress-domains/:host/usage":                  "backend.ingress_domain.read",
		"POST /api/v1/platform/ingress-domains/requests":                    "backend.ingress_domain.submit",
		"POST /api/v1/platform/ingress-domains/:host/emergency":             "backend.ingress_domain.emergency",
		"GET /api/v1/platform/ingress-assignments":                          "backend.ingress_domain.read",
		"GET /api/v1/platform/ingress-assignments/:target_type/:target_id":  "backend.ingress_domain.read",
		"POST /api/v1/platform/ingress-assignments/requests":                "backend.ingress_domain.submit",
		"GET /api/v1/platform/ingress-effective":                            "backend.ingress_domain.read",
		"POST /api/v1/platform/ingress-domains/approvals/:id/assertions":    "backend.ingress_domain.approve",
		"GET /api/v1/platform/approvals/backend":                            "backend.approval.read",
		"GET /api/v1/platform/approvals/backend/:id":                        "backend.approval.read",

		"GET /api/v1/platform/orders/:order_id/risk-extensions":                                    "payment.risk_extension.read",
		"POST /api/v1/platform/orders/:order_id/risk-extension-requests":                           "payment.risk_extension.submit",
		"GET /api/v1/platform/risk-extensions":                                                     "payment.risk_extension.read",
		"POST /api/v1/platform/risk-extensions/approvals/:id/assertions":                           "payment.risk_extension.approve",
		"POST /api/v1/platform/risk-extensions/:id/rejection":                                      "payment.risk_extension.approve",
		"POST /api/v1/platform/risk-extensions/:id/withdrawal":                                     "payment.risk_extension.submit",
		"GET /api/v1/platform/amount-mismatches":                                                   "payment.amount_mismatch.read",
		"GET /api/v1/platform/orders/:order_id/amount-mismatch":                                    "payment.amount_mismatch.read",
		"POST /api/v1/platform/orders/:order_id/amount-mismatch-recoveries":                        "payment.amount_mismatch.submit",
		"POST /api/v1/platform/amount-mismatch-recoveries/approvals/:id/assertions":                "payment.amount_mismatch.approve",
		"POST /api/v1/seller/accounts/:seller_account_id/orders/:order_id/risk-extension-requests": "payment.risk_extension.request",
		"GET /api/v1/seller/accounts/:seller_account_id/risk-extensions":                           "payment.order.read",
		"POST /api/v1/seller/accounts/:seller_account_id/risk-extensions/:id/withdrawal":           "payment.risk_extension.request",
	}
	checkRoutes := func(rows []map[string]any, total int) {
		t.Helper()
		if len(rows) != total {
			t.Errorf("got %d route bindings, want %d", len(rows), total)
		}
		counts := map[string]int{}
		for _, row := range rows {
			key := row["method"].(string) + " " + row["path"].(string)
			if permission, ok := routes[key]; ok {
				counts[key]++
				audience, _, _ := strings.Cut(permission, ".")
				if row["permission"] != permission || !reflect.DeepEqual(row["audiences"], []any{audience}) {
					t.Errorf("incorrect policy for %s", key)
				}
			}
		}
		for key := range routes {
			if counts[key] != 1 {
				t.Errorf("found %d entries for %s", counts[key], key)
			}
		}
	}
	portal, err := os.ReadFile("../../../portal-routes.json")
	if err != nil {
		t.Fatal(err)
	}
	checkRoutes(decoded[[]map[string]any](t, string(portal)), 223)
	checkRoutes(decoded[[]map[string]any](t, raw(t, c, iamInputs, "routes.json")), 235)
	calls, err := os.ReadFile(os.Getenv("SEED_TEST_CALLS"))
	if err != nil || !slices.Equal(strings.Fields(string(calls)), []string{business, ledger, recon, sim}) {
		t.Fatal("wrong kubectl namespaces")
	}
	if c[iamInputs].Data["signer-valid-from"] != "2026-11-19T12:30:10.765000Z" {
		t.Fatal("IAM requires microsecond signer validity")
	}
	if c[backendInputs].Data["bot-api-base-url"] != "http://demo-fixtures.kaivo-sim.svc.cluster.local:8081" ||
		c[notifierInputs].Data["egress-proxy"] != "http://demo-fixtures.kaivo-sim.svc.cluster.local:3128" ||
		c[notifierInputs].Data["allowed-hosts"] != "demo-fixtures.kaivo-sim.svc.cluster.local" {
		t.Fatal("incorrect fixture DNS")
	}
	if raw(t, c, paymentInputs, "seller-reviews.json") != "[]\n" {
		t.Fatal("expected empty seller reviews")
	}
	c[paymentInputs].Data["seller-reviews.json"] = `[{"seller_account_id":"reviewed"}]`
	// An unchanged resourceVersion permits reapplying the current chain only.
	// Seller files are owned by the demo driver and stay outside the seed manifest.
	c[bootstrapDataset].Data["chain.json"] = strings.Replace(c[bootstrapDataset].Data["chain.json"], `"timestamp":"0x0"`, `"timestamp":"0x1"`, 1)
	for id, obj := range c {
		obj.Metadata.ResourceVersion = "42"
		c[id] = obj
	}
	replay := generate(t, c, testTime.Add(time.Hour))
	if !reflect.DeepEqual(c, replay) {
		t.Fatal("bootstrap replaced existing data or lost resourceVersion")
	}
}

func TestUpgradeMerchantOnlySeed(t *testing.T) {
	setupKubectl(t)
	legacy := generate(t, nil, testTime)
	delete(legacy[backendPrivate].Data, "upstream-bot-token")
	delete(legacy[fixturePrivate].Data, "upstream-bot-token")
	delete(legacy[backendPrivate].Data, "telegram-upstream-webhook-secret")

	next := generate(t, legacy, testTime.Add(time.Hour))
	checkInventory(t, next, contract)
	checkKeys(t, next)
	if !reflect.DeepEqual(next, generate(t, next, testTime.Add(2*time.Hour))) {
		t.Fatal("replay changed the upgraded seed")
	}
	delete(next[backendPrivate].Data, "upstream-bot-token")
	delete(next[fixturePrivate].Data, "upstream-bot-token")
	delete(next[backendPrivate].Data, "telegram-upstream-webhook-secret")
	if !reflect.DeepEqual(legacy, next) {
		t.Fatal("upstream bot upgrade changed existing materials")
	}
}

func TestUpgradeFormMD5Seed(t *testing.T) {
	setupKubectl(t)
	c := generate(t, nil, testTime)
	cfg := decoded[map[string]any](t, raw(t, c, simPrivate, "config.json"))
	accounts := cfg["accounts"].([]any)[:1]
	accounts[0].(map[string]any)["scenario"] = map[string]any{"query_unknown": true}
	cfg["accounts"] = accounts
	c[simPrivate].Data["config.json"] = base64.StdEncoding.EncodeToString([]byte(jsonFile(cfg)))
	delete(c[handoff].Data, "epay.json")

	next := generate(t, c, testTime.Add(time.Hour))
	checkPair(t, next)
	upgraded := decoded[map[string]any](t, raw(t, next, simPrivate, "config.json"))
	upgraded["accounts"] = upgraded["accounts"].([]any)[:1]
	if !reflect.DeepEqual(upgraded, cfg) ||
		next[handoff].Data["query.json"] != c[handoff].Data["query.json"] {
		t.Fatal("upgrade changed existing simulator credentials")
	}
	if !reflect.DeepEqual(next, generate(t, next, testTime.Add(2*time.Hour))) {
		t.Fatal("repeated upgrade changed staged materials")
	}
}

func refuseSimulator(t *testing.T, c cluster, id objectID, file string) {
	t.Helper()
	serve(t, c, false)
	var out, diag bytes.Buffer
	if cli(nil, &out, &diag, testTime) == 0 || out.Len() != 0 || strings.TrimSpace(diag.String()) != invalid(id, file).Error() {
		t.Fatal("expected a redacted simulator profile mismatch and empty stdout")
	}
}

func TestRecoverTradeKeyFromPartialLegacySeed(t *testing.T) {
	setupKubectl(t)
	c := generate(t, nil, testTime)
	md5 := decoded[simConfig](t, raw(t, c, simPrivate, "config.json")).Accounts[0]
	delete(c, simPrivate)
	legacy := jsonFile(map[string]any{"credentials": map[string]any{"sim-md5-v1": map[string]any{
		"secrets": fields{"shared": base64.StdEncoding.EncodeToString([]byte(md5.Shared))},
	}}})
	c[paymentPrivate].Data["plugins.json"] = base64.StdEncoding.EncodeToString([]byte(legacy))
	c[reconPrivate].Data["sealer.key"] = c[iamPrivate].Data["sealer.key"]
	next := generate(t, c, testTime)
	checkInventory(t, next, contract)
	got := decoded[simConfig](t, raw(t, next, simPrivate, "config.json")).Accounts[0]
	if got.Shared != md5.Shared || got.Query != md5.Query {
		t.Fatal("partial seed lost the simulator credentials")
	}
}

func TestPartialApplication(t *testing.T) {
	setupKubectl(t)
	original := generate(t, nil, testTime)
	for _, tc := range []struct {
		name string
		ids  []objectID
	}{
		{"simulator alone", []objectID{simPrivate}},
		{"handoff alone", []objectID{handoff}},
		{"fixture tokens alone", []objectID{fixturePrivate}},
		{"backend tokens alone", []objectID{backendPrivate}},
		{"EPay surviving in IAM", []objectID{iamPrivate}},
		{"registry and all source keys", []objectID{registries[1], iamPrivate, paymentPrivate, ledgerPrivate, reconPrivate, collectionPrivate}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			partial := cluster{}
			for _, id := range tc.ids {
				partial[id] = original[id]
			}
			result := generate(t, partial, testTime)
			checkInventory(t, result, contract)
			checkKeys(t, result)
			for id, obj := range partial {
				if !maps.Equal(obj.Data, result[id].Data) {
					t.Fatalf("replaced surviving %s", id.name)
				}
			}
		})
	}
	// Individual keys can also be missing in an otherwise existing object.
	delete(original[iamPrivate].Data, "epay.der")
	delete(original[registries[0]].Data, "iam.jwks")
	checkKeys(t, generate(t, original, testTime))
}

func expectFailure(t *testing.T, args ...string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli(args, &stdout, &stderr, testTime)
	if code == 0 || stdout.Len() != 0 || stderr.Len() == 0 || strings.Contains(stderr.String(), "secret-in-") {
		t.Fatal("expected nonzero exit, empty stdout and a redacted stderr diagnostic")
	}
}

func TestRejectConflict(t *testing.T) {
	setupKubectl(t)
	original := generate(t, nil, testTime)
	other := generate(t, nil, testTime)
	for _, tc := range []struct {
		name   string
		change func(cluster)
	}{
		{"EPay mismatch", func(c cluster) { c[iamPrivate].Data["epay.der"] = other[iamPrivate].Data["epay.der"] }},
		{"JWKS mismatch", func(c cluster) { c[registries[1]].Data["iam.jwks"] = other[registries[1]].Data["iam.jwks"] }},
		{"wrong kid", func(c cluster) {
			c[registries[0]].Data["ledger.jwks"] = strings.ReplaceAll(c[registries[0]].Data["ledger.jwks"], "ledger-dev", "wrong-dev")
		}},
		{"report public mismatch", func(c cluster) {
			c[registries[2]].Data["ledger-report-public.pem"] = other[registries[2]].Data["ledger-report-public.pem"]
		}},
		{"platform public mismatch", func(c cluster) {
			c[registries[0]].Data["platform-public.pem"] = other[registries[0]].Data["platform-public.pem"]
		}},
		{"collection public mismatch in sim", func(c cluster) {
			c[collectionPrivate].Data["collection.jwks"] = other[collectionPrivate].Data["collection.jwks"]
		}},
		{"collection private missing", func(c cluster) { delete(c, collectionPrivate) }},
		{"fixture token mismatch", func(c cluster) { c[fixturePrivate].Data["bot-token"] = other[fixturePrivate].Data["bot-token"] }},
		{"upstream fixture token mismatch", func(c cluster) {
			c[fixturePrivate].Data["upstream-bot-token"] = other[fixturePrivate].Data["upstream-bot-token"]
		}},
		{"identical bot tokens", func(c cluster) {
			for _, id := range []objectID{backendPrivate, fixturePrivate} {
				c[id].Data["upstream-bot-token"] = c[id].Data["bot-token"]
			}
		}},
		{"identical webhook secrets", func(c cluster) {
			c[backendPrivate].Data["telegram-upstream-webhook-secret"] = c[backendPrivate].Data["telegram-webhook-secret"]
		}},
		{"malformed upstream webhook secret", func(c cluster) {
			c[backendPrivate].Data["telegram-upstream-webhook-secret"] = base64.StdEncoding.EncodeToString([]byte("secret-in-webhook"))
		}},
		{"malformed merchant token in backend", func(c cluster) {
			delete(c[fixturePrivate].Data, "bot-token")
			c[backendPrivate].Data["bot-token"] = base64.StdEncoding.EncodeToString([]byte("10001:secret-in-token"))
		}},
		{"malformed upstream token in fixtures", func(c cluster) {
			delete(c[backendPrivate].Data, "upstream-bot-token")
			c[fixturePrivate].Data["upstream-bot-token"] = base64.StdEncoding.EncodeToString([]byte("10002:secret-in-token"))
		}},
		{"lost signer", func(c cluster) { delete(c, iamPrivate) }},
		{"lost RSA", func(c cluster) {
			for _, id := range []objectID{backendPrivate, iamPrivate, paymentPrivate} {
				delete(c[id].Data, "epay.der")
			}
		}},
		{"signer reused for reports", func(c cluster) {
			c[ledgerPrivate].Data["report.pem"] = c[ledgerPrivate].Data["signing.pem"]
			for _, id := range registries {
				delete(c, id)
			}
		}},
		{"EPay merchant key mismatch", func(c cluster) { c[handoff].Data["epay.json"] = other[handoff].Data["epay.json"] }},
		{"malformed EPay handoff", func(c cluster) {
			c[handoff].Data["epay.json"] = base64.StdEncoding.EncodeToString([]byte(`{"merchant_key":"secret-in-handoff"}`))
		}},
		{"query mismatch", func(c cluster) { c[handoff].Data["query.json"] = other[handoff].Data["query.json"] }},
		{"query reused for transactions", func(c cluster) {
			cfg := decoded[simConfig](t, raw(t, c, simPrivate, "config.json"))
			cfg.Accounts[0].Query = cfg.Accounts[0].Shared
			c[simPrivate].Data["config.json"] = base64.StdEncoding.EncodeToString([]byte(jsonFile(cfg)))
			delete(c, handoff)
		}},
		{"broken existing Secret", func(c cluster) { c[backendPrivate].Data["bot-token"] = "secret-in-base64" }},
		{"empty existing key", func(c cluster) { c[iamPrivate].Data["data-key"] = "" }},
		{"invalid signer timestamp precision", func(c cluster) { c[iamInputs].Data["signer-valid-from"] = "2026-11-19T12:30:10.765000123Z" }},
		{"unrecoverable legacy trade key", func(c cluster) {
			delete(c, simPrivate)
			c[paymentPrivate].Data["plugins.json"] = base64.StdEncoding.EncodeToString([]byte("secret-in-plugins"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cluster{}
			for id, obj := range original {
				obj.Data = maps.Clone(obj.Data)
				c[id] = obj
			}
			tc.change(c)
			serve(t, c, false)
			expectFailure(t)
		})
	}
}

func TestReadFailuresAndUsage(t *testing.T) {
	setupKubectl(t)
	serve(t, nil, false)
	t.Run("kubectl stderr", func(t *testing.T) { t.Setenv("SEED_TEST_FAILURE", sim); expectFailure(t) })
	t.Run("malformed response", func(t *testing.T) { t.Setenv("SEED_TEST_RECON", "secret-in-response"); expectFailure(t) })
	t.Run("absent items", func(t *testing.T) { t.Setenv("SEED_TEST_BUSINESS", "{}"); expectFailure(t) })
	t.Run("unmanaged name collision", func(t *testing.T) { t.Setenv("SEED_TEST_COLLISION", "secret/backend-private"); expectFailure(t) })
	t.Run("unknown argument", func(t *testing.T) { expectFailure(t, "secret-in-argument") })
}

func TestNamespaceOverrides(t *testing.T) {
	setupKubectl(t)
	for _, name := range []string{"business", "ledger", "reconciliation", "sim"} {
		t.Setenv("AIPAY_DEMO_NS_"+strings.ToUpper(name), "custom-"+name)
	}
	c := generate(t, nil, testTime)
	if c[objectID{"custom-business", configMap, "notifier-inputs"}].Data["allowed-hosts"] != "demo-fixtures.custom-sim.svc.cluster.local" {
		t.Fatal("sim namespace not applied to notifier target")
	}
	market := generate(t, nil, testTime, "market")
	for _, id := range marketObjects {
		id.namespace = namespace(id.namespace)
		if _, ok := market[id]; !ok {
			t.Fatal("market manifest targeted a different namespace")
		}
	}
}

func setBetaProfile(t *testing.T) {
	t.Helper()
	t.Setenv("KAIVO_STAGING_PROFILE", "beta")
	t.Setenv("KAIVO_STAGING_SIM_ORIGIN", "https://sim.beta.012100.xyz")
	t.Setenv("KAIVO_STAGING_NOTIFIER_HOSTS", "merchant.beta.012100.xyz,notify.beta.012100.xyz")
	t.Setenv("KAIVO_STAGING_NOTIFIER_PROXY", "http://egress.beta-business.svc:3128")
}

func TestBetaBootstrapAndProfileReplay(t *testing.T) {
	setupKubectl(t)
	staging := generate(t, nil, testTime)
	setBetaProfile(t)
	refuseSimulator(t, staging, simPrivate, "config.json")
	beta := generate(t, nil, testTime)
	cfg := decoded[simConfig](t, raw(t, beta, simPrivate, "config.json"))
	if cfg.BaseURL != os.Getenv("KAIVO_STAGING_SIM_ORIGIN") || len(cfg.Accounts) != 1 || cfg.Accounts[0].ID != "md5-demo" ||
		len(beta[handoff].Data) != 1 || decoded[fields](t, raw(t, beta, handoff, "query.json"))["query_key"] != cfg.Accounts[0].Query ||
		len(beta[backendInputs].Data) != 0 || beta[notifierInputs].Data["egress-proxy"] != os.Getenv("KAIVO_STAGING_NOTIFIER_PROXY") ||
		beta[notifierInputs].Data["allowed-hosts"] != os.Getenv("KAIVO_STAGING_NOTIFIER_HOSTS") {
		t.Fatal("incorrect beta simulator, handoff or fixture settings")
	}
	for _, key := range []string{"bot-token", "upstream-bot-token"} {
		if value := raw(t, beta, fixturePrivate, key); value == "" || value != raw(t, beta, backendPrivate, key) {
			t.Fatal("fixture credentials missing")
		}
	}
	if !reflect.DeepEqual(beta, generate(t, beta, testTime.Add(time.Hour))) {
		t.Fatal("repeated beta bootstrap changed material")
	}
	t.Run("EPay account at beta origin", func(t *testing.T) {
		mixed := decoded[simConfig](t, raw(t, staging, simPrivate, "config.json"))
		mixed.BaseURL = cfg.BaseURL
		prior := beta[simPrivate].Data["config.json"]
		defer func() { beta[simPrivate].Data["config.json"] = prior }()
		beta[simPrivate].Data["config.json"] = base64.StdEncoding.EncodeToString([]byte(jsonFile(mixed)))
		refuseSimulator(t, beta, simPrivate, "config.json")
	})
	t.Run("EPay handoff at beta origin", func(t *testing.T) {
		beta[handoff].Data["epay.json"] = staging[handoff].Data["epay.json"]
		defer delete(beta[handoff].Data, "epay.json")
		refuseSimulator(t, beta, handoff, "epay.json")
	})
	t.Run("temporary mock bot", func(t *testing.T) {
		t.Setenv("KAIVO_STAGING_BOT_API_BASE_URL", "fixture")
		withMock := generate(t, beta, testTime)
		if withMock[backendInputs].Data["bot-api-base-url"] != staging[backendInputs].Data["bot-api-base-url"] {
			t.Fatal("mock bot API origin differs from staging")
		}
		beta = withMock
	})
	replayed := generate(t, beta, testTime)
	if _, ok := replayed[backendInputs].Data["bot-api-base-url"]; ok {
		t.Fatal("obsolete derived bot API field retained")
	}
	t.Run("changed beta origin", func(t *testing.T) {
		t.Setenv("KAIVO_STAGING_SIM_ORIGIN", "https://other.beta.012100.xyz")
		refuseSimulator(t, beta, simPrivate, "config.json")
	})
	for _, k := range []string{"KAIVO_STAGING_SIM_ORIGIN", "KAIVO_STAGING_NOTIFIER_HOSTS", "KAIVO_STAGING_NOTIFIER_PROXY"} {
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("KAIVO_STAGING_PROFILE", "staging")
	refuseSimulator(t, beta, simPrivate, "config.json")
	t.Setenv("KAIVO_STAGING_PROFILE", "invalid")
	generate(t, staging, testTime.Add(time.Minute), "market")
}

func TestBootstrapProfileValidation(t *testing.T) {
	for key, bad := range map[string][]string{
		"KAIVO_STAGING_NOTIFIER_PROXY": {"", "http://proxy.ns:8080", "http://proxy.ns.svc", "https://proxy.ns.svc:8080",
			"http://demo-fixtures.kaivo-sim.svc:3128", "http://proxy.ns.svc.cluster.local:0", "http://user:secret@proxy.ns.svc:3128", "http://proxy.ns.svc:3128/"},
		"KAIVO_STAGING_NOTIFIER_HOSTS": {"", "z.example.com,a.example.com", "x.example.com,x.example.com", "*.example.com", "localhost",
			"127.0.0.1", "x.127", "X.example.com", "demo-fixtures.ns.svc.cluster.local", "example.com:443", "user:secret@example.com"},
		"KAIVO_STAGING_SIM_ORIGIN": {"", "http://sim.example.com", "https://sim.example.com:443", "https://sim.example.com/", "https://127.0.0.1",
			"https://sim.ns.svc", "https://user:secret@sim.example.com", "https://SIM.example.com", "https://sim.example.com?"},
		"KAIVO_STAGING_BOT_API_BASE_URL": {"", "http://localhost:9081"},
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "")
			if _, err := bootstrapProfile(); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatal("staging accepted beta setting")
			}
			setBetaProfile(t)
			for _, value := range bad {
				t.Setenv(key, value)
				if _, err := bootstrapProfile(); err == nil || !strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "secret") {
					t.Fatal("invalid beta setting accepted or leaked")
				}
			}
		})
	}
	setBetaProfile(t)
	t.Setenv("KAIVO_STAGING_NOTIFIER_PROXY", "http://egress.beta.svc.cluster.local:3128")
	t.Setenv("KAIVO_STAGING_SIM_ORIGIN", "https://sim.beta.012100.xyz:8443")
	if _, err := bootstrapProfile(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KAIVO_STAGING_PROFILE", "")
	if _, err := bootstrapProfile(); err == nil {
		t.Fatal("empty profile accepted")
	}
}
