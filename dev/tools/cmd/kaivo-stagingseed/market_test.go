package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMarketOnly(t *testing.T) {
	setupKubectl(t)
	c := generate(t, nil, testTime)
	next := generate(t, c, testTime.Add(time.Minute), "market")
	checkInventory(t, next, map[objectID]string{reconInputs: "coverage.json market.json", ledgerInputs: "usd-rates.json", paymentInputs: "rate.json"})
	for _, file := range []struct {
		id        objectID
		name      string
		perMinute int
	}{
		{reconInputs, "market.json", 2}, {ledgerInputs, "usd-rates.json", 1},
	} {
		before := decoded[[]json.RawMessage](t, c[file.id].Data[file.name])
		after := decoded[[]json.RawMessage](t, next[file.id].Data[file.name])
		if len(before) != file.perMinute || len(after) != 2*file.perMinute || !reflect.DeepEqual(before, after[:len(before)]) {
			t.Fatal("lost or duplicated historical observations")
		}
	}
	again := generate(t, next, testTime.Add(time.Minute), "market")
	if !reflect.DeepEqual(next, again) {
		t.Fatal("market refresh not idempotent within one instant")
	}

	// A failed apply left only one source for the current minute. Rebuild the
	// missing observation without adding a second ledger rate or changing the quote ID.
	rows := decoded[[]json.RawMessage](t, next[reconInputs].Data["market.json"])
	next[reconInputs].Data["market.json"] = jsonFile(rows[:3])
	retry := generate(t, next, testTime.Add(65*time.Second), "market")
	if retry[reconInputs].Data["market.json"] != again[reconInputs].Data["market.json"] ||
		retry[paymentInputs].Data["rate.json"] != again[paymentInputs].Data["rate.json"] ||
		retry[ledgerInputs].Data["usd-rates.json"] != again[ledgerInputs].Data["usd-rates.json"] {
		t.Fatal("partial market refresh changed previous observations or snapshot ID")
	}
}

func TestMarketLimits(t *testing.T) {
	for _, tc := range []struct {
		id        objectID
		file, row string
		limit     int
	}{
		{ledgerInputs, "usd-rates.json", `{"asset":"USDT","observed_at":"2026-01-01T00:00:00Z","source_a":"dev-a","rate_a":"1.0000","source_b":"dev-b","rate_b":"0.9999"}`, ledgerLimit},
		{reconInputs, "market.json", `{"source":"okx","minute":"2026-01-01T00:00:00Z","median":"7.2","samples":10}`, marketLimit},
	} {
		for _, bad := range []string{"null", "{}", "[{}]", "secret-in-malformed-history",
			"[" + strings.Repeat(tc.row+",", (tc.limit-3)/(len(tc.row)+1)-1) + tc.row + "]"} {
			old := materials{tc.id: {tc.file: bad}}
			if marketInputs(old, newMaterials(marketObjects), testTime, true) == nil {
				t.Fatalf("accepted invalid or full %s", tc.file)
			}
		}
	}
}

func TestStackParity(t *testing.T) {
	// Exercise the reference implementation at two UTC minutes. Python writes
	// only public market observations in its temporary directory.
	cmd := exec.Command("python3", "-B", "-c", `
import json, pathlib, sys, tempfile
from datetime import datetime, timedelta, timezone
sys.path.insert(0, '../../..')
import stack_config as cfg
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    for service in ('payment', 'ledger', 'reconciliation'):
        (root / 'inputs' / service).mkdir(parents=True)
    now = datetime(2026, 11, 19, 12, 30, 10, 765000, tzinfo=timezone.utc)
    cfg.refresh(root, now)
    cfg.refresh(root, now + timedelta(minutes=1))
    data = {f.name: json.loads(f.read_text()) for f in (root / 'inputs').glob('*/*.json')}
    print(json.dumps(dict(data, routes=cfg.routes())))
`)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal("could not run development stack reference")
	}
	ref := decoded[map[string]json.RawMessage](t, string(out))
	if !reflect.DeepEqual(decoded[any](t, routesJSON), decoded[any](t, string(ref["routes"]))) {
		t.Fatal("embedded IAM routes differ from stack_config.routes(); run go generate")
	}
	first := newMaterials(marketObjects)
	if err := marketInputs(nil, first, testTime, true); err != nil {
		t.Fatal(err)
	}
	second := newMaterials(marketObjects)
	if err := marketInputs(first, second, testTime.Add(time.Minute), true); err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, fields := range second {
		for name, value := range fields {
			files = append(files, name)
			if !reflect.DeepEqual(decoded[any](t, value), decoded[any](t, string(ref[name]))) {
				t.Fatalf("reference mismatch for %s", name)
			}
		}
	}
	slices.Sort(files)
	if strings.Join(files, " ") != "coverage.json market.json rate.json usd-rates.json" {
		t.Fatal("incorrect set of market files")
	}
}

func TestCoverageCommands(t *testing.T) {
	t.Setenv("KAIVO_STAGING_PROFILE", "invalid")
	t.Setenv("KUBECTL", filepath.Join(t.TempDir(), "no-kubectl"))
	for _, mode := range []string{"", "production", "Development"} {
		t.Setenv("AIPAY_ENVIRONMENT", mode)
		for _, args := range [][]string{{"coverage"}, {"coverage", "apply"}} {
			var out bytes.Buffer
			if err := run(args, &out, testTime); err == nil || !strings.Contains(err.Error(), "AIPAY_ENVIRONMENT") || out.Len() != 0 {
				t.Fatal("coverage command accepted non-development environment")
			}
		}
	}
	t.Setenv("AIPAY_ENVIRONMENT", "development")
	for _, ns := range []string{"", "beta-reconciliation"} {
		t.Setenv("AIPAY_DEMO_NS_RECONCILIATION", ns)
		var out bytes.Buffer
		if err := run([]string{"coverage"}, &out, testTime); err != nil {
			t.Fatal(err)
		}
		if ns == "" {
			ns = "kaivo-reconciliation"
		}
		want := fmt.Sprintf(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"reconciliation-inputs","namespace":%q},"data":{"coverage.json":%q}}`,
			ns, "{\"as_of\":\"2026-11-19T12:30:10.765000Z\",\"covered\":true,\"expires_at\":\"2026-11-19T13:30:10.765000Z\"}\n")
		if !reflect.DeepEqual(decoded[map[string]any](t, out.String()), decoded[map[string]any](t, want)) {
			t.Fatal("unexpected coverage manifest fields or expiry")
		}
	}
}

func TestCoverageApplyTLS(t *testing.T) {
	t.Setenv("AIPAY_ENVIRONMENT", "development")
	t.Setenv("AIPAY_DEMO_NS_RECONCILIATION", "beta-reconciliation")
	var body bytes.Buffer
	if err := run([]string{"coverage"}, &body, testTime); err != nil {
		t.Fatal(err)
	}
	var calls, status atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		got, err := io.ReadAll(r.Body)
		if r.Method != "PATCH" || r.URL.RequestURI() != "/api/v1/namespaces/beta-reconciliation/configmaps/reconciliation-inputs?fieldManager=kaivo-coverage&force=true" ||
			r.Header.Get("Authorization") != "Bearer test-secret" || r.Header.Get("Content-Type") != "application/apply-patch+yaml" ||
			err != nil || !bytes.Equal(got, bytes.TrimSpace(body.Bytes())) {
			t.Error("unexpected Kubernetes apply request")
		}
		w.Header().Set("Location", "/credential-sentinel")
		w.WriteHeader(int(status.Load()))
		io.WriteString(w, "sensitive-response")
	}))
	defer srv.Close()
	t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port))
	dir := t.TempDir()
	apply := func() error { return coverage(io.Discard, testTime, true, dir) }
	write := func(key string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, key), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	if err := apply(); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatal("missing token accepted")
	}
	write("token", []byte("test-secret\n"))
	for _, key := range []string{"KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "")
			if err := apply(); err == nil {
				t.Fatal("missing API endpoint accepted")
			}
		})
	}
	for i, code := range []int32{200, 201, 307, 403, 500} {
		status.Store(code)
		err := apply()
		if calls.Load() != int32(i+1) || (code < 300) != (err == nil) || err != nil && err.Error() != fmt.Sprintf("coverage apply HTTP %d", code) {
			t.Fatal("unexpected request count or status diagnostic")
		}
	}
	write("ca.crt", []byte("not a CA"))
	if err := apply(); err == nil {
		t.Fatal("missing trusted CA accepted")
	}
}
