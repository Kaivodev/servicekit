package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fakeKube(t *testing.T) *kubeEnvironment {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AIPAY_DEMO_CONFIGMAP_SYNC", "1ms")
	t.Setenv("DEMO_TEST_ROOT", dir)
	t.Setenv("KUBECTL", "python3 -B testdata/fake_kubectl.py wrapper")
	return newKubeEnvironment(t.Context(), dir, func(line string) { t.Log(line) })
}
func failureText(f func()) (msg string) {
	defer func() {
		if v := recover(); v != nil {
			msg = v.(failure).reason
		}
	}()
	f()
	return
}

func TestKubeFactsAndRedaction(t *testing.T) {
	k := fakeKube(t)
	k.namespaces["business"] = "custom-business"
	dsn := "postgresql://iam:secret-sentinel@business-pg-rw:5432/aipay_iam?sslmode=require"
	t.Setenv("DEMO_TEST_VALUE", dsn)
	c := k.database("iam")
	if c.Host != "127.0.0.1" || int(c.Port) != k.base+5 || c.User != "iam" || c.Password != "secret-sentinel" || c.RuntimeParams["default_transaction_read_only"] != "on" || c.TLSConfig == nil {
		t.Fatal("lost owner credentials, TLS or read-only session")
	}
	if string(k.field("custom-business", "configmap", "test", "key")) != "fresh" {
		t.Fatal("configmap data")
	}
	msg := failureText(func() { k.kubectl(nil, "custom-business", "not-a-verb") })
	args := string(file(filepath.Join(k.dir, "calls")))
	if !strings.Contains(args, "custom-business") || strings.Contains(args, "sentinel") || msg == "" || strings.Contains(msg, "sentinel") {
		t.Fatal("kubectl argv or diagnostics")
	}
	t.Setenv("DEMO_TEST_VALUE", "%secret-sentinel")
	msg = failureText(func() { k.database("payment") })
	if msg == "" || strings.Contains(msg, "sentinel") {
		t.Fatal("DSN parse error exposed input")
	}
}
func TestKubeOwnerLifecycle(t *testing.T) {
	k := fakeKube(t)
	var original object
	decode(file("testdata/deployment.json"), &original)
	spec0 := obj(obj(obj(original["spec"])["template"])["spec"])
	c0 := obj(spec0["containers"].([]any)[0])
	manifest := filepath.Join(k.dir, "declarations", "bootstrap.json")
	declaration := []byte("{\n \"witness\": \"demo\"\n}\n")
	check(atomic(manifest, declaration))
	owner := func() []byte {
		return k.owner("iam", "AIPAY_IAM_BOOTSTRAP_DATABASE_URL", "bootstrap", "--manifest", manifest)
	}
	if string(owner()) != "private-pod-log-sentinel\n" {
		t.Fatal("owner result")
	}
	var pod object
	decode(file(filepath.Join(k.dir, "pod")), &pod)
	spec := obj(pod["spec"])
	meta := obj(pod["metadata"])
	c := obj(spec["containers"].([]any)[0])
	if obj(meta["labels"])["app.kubernetes.io/name"] != "iam-admin" || spec["serviceAccountName"] != "iam-migrate" || spec["serviceAccount"] != nil || spec["restartPolicy"] != "Never" || obj(meta["annotations"])["kaivo.dev/declaration"] != string(declaration) {
		t.Fatal("owner Pod identity or declaration")
	}
	for _, field := range []string{"securityContext", "imagePullSecrets", "initContainers", "automountServiceAccountToken"} {
		if !reflect.DeepEqual(spec[field], spec0[field]) {
			t.Fatal(field)
		}
	}
	for _, field := range []string{"image", "imagePullPolicy", "securityContext", "envFrom"} {
		if !reflect.DeepEqual(c[field], c0[field]) {
			t.Fatal(field)
		}
	}
	if c["startupProbe"] != nil || c["livenessProbe"] != nil || c["readinessProbe"] != nil || len(spec["volumes"].([]any)) != 2 || len(c["volumeMounts"].([]any)) != 2 || c["args"].([]any)[2] != "/run/kaivo/declaration/input.json" {
		t.Fatal("owner execution or mounts")
	}
	mapped := 0
	for _, v := range c["env"].([]any) {
		e := obj(v)
		if e["name"] == "AIPAY_DATABASE_URL" || e["name"] == "AIPAY_IAM_BOOTSTRAP_DATABASE_URL" {
			ref := obj(obj(e["valueFrom"])["secretKeyRef"])
			if ref["name"] != "pg-iam" || ref["key"] != "uri" || e["value"] != nil {
				t.Fatal("owner URI reference")
			}
			mapped++
		}
	}
	if mapped != 2 {
		t.Fatal("missing database environment override")
	}
	t.Setenv("POD_PHASE", "Failed")
	msg := failureText(func() { owner() })
	calls := string(file(filepath.Join(k.dir, "calls")))
	if msg == "" || strings.Contains(msg, "sentinel") || strings.Count(calls, `"delete"`) != 2 || strings.Count(calls, `"logs"`) != 2 || strings.Contains(calls, manifest) {
		t.Fatal("failed owner cleanup or private data in argv")
	}
}

func TestKubeMarketPipe(t *testing.T) {
	k := fakeKube(t)
	k.seed = filepath.Join(k.dir, "seed")
	err := os.WriteFile(k.seed, []byte("#!/bin/sh\n[ \"$1\" = market ] || exit 2\nprintf '%s\\n' '---' 'market stream'\nexit \"${FAIL_SEED:-0}\"\n"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	k.syncDelay = 15 * time.Millisecond
	start := time.Now()
	k.refreshMarket()
	calls := string(file(filepath.Join(k.dir, "calls")))
	if time.Since(start) < k.syncDelay || strings.Contains(calls, `"exec"`) {
		t.Fatal("market projection wait")
	}
	for _, env := range []string{"FAIL_SEED", "FAIL_APPLY"} {
		t.Run(env, func(t *testing.T) {
			t.Setenv(env, "1")
			if failureText(k.applyMarket) == "" {
				t.Fatal("pipeline hid a failed stage")
			}
		})
	}
}

func TestKubeLedgerRateWaitDevFile(t *testing.T) {
	k := fakeKube(t)
	k.configs["ledger"] = map[string]string{"AIPAY_LEDGER_DEV_USD_RATES_FILE": "/inputs/usd-rates.json"}
	minute := time.Date(2026, 11, 28, 10, 17, 0, 0, time.UTC)
	cm := object{"data": object{"rate.json": string(encoded(object{"minute": minute}))}}
	check(atomic(filepath.Join(k.dir, k.namespaces["business"]+"_payment-inputs.json"), encoded(cm)))

	wait := k.ledgerRateWait()
	if wait.limit != time.Minute || wait.query != "SELECT version FROM ledger_usd_rates WHERE asset='USDT' AND observed_at=$1 LIMIT 1" || !reflect.DeepEqual(wait.args, []any{minute}) {
		t.Fatalf("unexpected development rate wait: %+v", wait)
	}
}

func TestKubeLedgerRateWaitCollector(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"absent": {},
		"empty":  {"AIPAY_LEDGER_DEV_USD_RATES_FILE": ""},
	} {
		t.Run(name, func(t *testing.T) {
			k := fakeKube(t)
			k.configs["ledger"] = env
			wait := k.ledgerRateWait()
			if wait.limit != 15*time.Minute || !strings.Contains(wait.description, "ledger market collector") {
				t.Fatalf("unexpected collector wait: %+v", wait)
			}
			query := strings.Join(strings.Fields(wait.query), " ")
			if query != "SELECT version FROM ledger_usd_rates WHERE asset='USDT' AND NOT carried_over AND observed_at BETWEEN now() - interval '15 minutes' AND now() LIMIT 1" || len(wait.args) != 0 {
				t.Fatalf("unexpected collector query: %s %v", query, wait.args)
			}
		})
	}
}

// Each candidate covers the eight driver ports and the simulator. Keep the
// entire block out of the range used by automatic outbound and listener binds.
func forwardTestBlocks(t *testing.T) []int {
	t.Helper()
	first, last := 49152, 65535 // Darwin's default ephemeral range.
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fscan(bytes.NewReader(data), &first, &last); err != nil || first < 1 || last < first || last > 65535 {
			t.Fatalf("invalid Linux ephemeral port range %q", data)
		}
	}
	var bases []int
	for _, span := range [][2]int{{1024, first - 1}, {max(1024, last+1), 65535}} {
		for base := span[0]; base+8 <= span[1]; base += 9 {
			bases = append(bases, base)
		}
	}
	if len(bases) == 0 {
		t.Fatalf("no nine-port block outside ephemeral range %d-%d", first, last)
	}
	rand.Shuffle(len(bases), func(i, j int) { bases[i], bases[j] = bases[j], bases[i] })
	return bases[:min(3, len(bases))]
}

func forwardBindConflict(t *testing.T, k *kubeEnvironment, msg string) bool {
	t.Helper()
	if service, _, exited := strings.Cut(msg, " exited before binding "); exited {
		// Only the fake's bind syscall can create this service's marker.
		service = strings.TrimPrefix(service, "port-forward for ")
		err := os.Remove(filepath.Join(k.dir, service+".eaddrinuse"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return err == nil
	}
	for offset := range 9 {
		if msg == fmt.Sprintf("local port %d already in use", k.base+offset) {
			// The driver's preflight uses this message for any listen error.
			l, err := net.Listen("tcp4", k.local(offset))
			if err == nil {
				l.Close()
			}
			return errors.Is(err, syscall.EADDRINUSE)
		}
	}
	return false
}

func TestKubeForwards(t *testing.T) {
	for _, fail := range []string{"", "service/ledger-pg-rw"} {
		t.Run("failed="+fail, func(t *testing.T) {
			k := fakeKube(t)
			t.Setenv("FAIL_FORWARD", fail)
			defer k.closeForwards()
			var msg string
			for _, base := range forwardTestBlocks(t) {
				k.base, k.simPort = base, base+8
				msg = failureText(k.startForwards)
				if !forwardBindConflict(t, k, msg) {
					break
				}
				t.Logf("port conflict in block %d-%d: %s", base, base+8, msg)
				k.closeForwards()
			}
			want := ""
			if fail != "" {
				want = fmt.Sprintf("port-forward for ledger-pg-rw exited before binding %d:5432: exit code 1: bind … failed", k.base+6)
				if _, err := os.Stat(filepath.Join(k.dir, "failed-forward")); err != nil {
					t.Fatalf("expected %s to trigger FAIL_FORWARD, got %q", fail, msg)
				}
			}
			if msg != want {
				t.Fatalf("startForwards: got %q, want %q", msg, want)
			}
			if fail == "" && len(k.forwards) != 7 {
				t.Fatal("missing port-forward")
			}
			if !strings.Contains(string(file(filepath.Join(k.dir, "calls"))), fmt.Sprintf(`"service/upstream-sim", "%d:9080"`, k.simPort)) {
				t.Fatal("incorrect upstream-sim port mapping")
			}
			k.closeForwards()
			for _, port := range []string{k.local(0), k.local(3), k.local(7), k.local(8)} {
				if c, e := net.DialTimeout("tcp", port, time.Second); e == nil {
					c.Close()
					t.Fatal("listener survived", port)
				}
			}
		})
	}
}
func TestKubeMailpit(t *testing.T) {
	k := fakeKube(t)
	token := b64.EncodeToString(make([]byte, 32))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/messages":
			id := "unrelated"
			if r.URL.Query().Get("start") == "1" {
				id = "expected"
			}
			fmt.Fprintf(w, `{"total":2,"messages":[{"ID":"%s","To":[{"Address":"admin1@demo.aipay.test"}]}]}`, id)
		case "/api/v1/message/unrelated":
			fmt.Fprint(w, `{"Text":"another email"}`)
		case "/api/v1/message/expected":
			json.NewEncoder(w).Encode(object{"Text": string(encoded(iamMail{"admin1@demo.aipay.test", "重置密码", "令牌：" + token}))})
		default:
			t.Error("unexpected Mailpit path")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	k.base = port - 3
	d := newDriver(t.TempDir(), "", "setup")
	d.demoEnvironment = k
	if d.mail(d.email("admin1"), "重置密码") != token {
		t.Fatal("IAM mail token")
	}
}
func TestKubeRejectsNativeScenarios(t *testing.T) {
	t.Setenv("AIPAY_DEMO_TARGET", "k8s")
	t.Setenv("KUBECTL", "missing-kubectl")
	for _, s := range []string{"duplicates", "ledger-reader", "ledger-matches"} {
		dir := t.TempDir()
		out := filepath.Join(dir, "report.md")
		e := executeContext(context.Background(), []string{dir, ".", "run", s, "-o", out})
		if e == nil || !strings.Contains(e.Error(), "native stack only") || !bytes.Contains(file(out), []byte("native stack only")) {
			t.Fatal(s, e)
		}
	}
}

func TestKubeCashier(t *testing.T) {
	k := fakeKube(t)
	d := newDriver(t.TempDir(), "", "main")
	d.demoEnvironment = k
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	k.simPort = l.Addr().(*net.TCPAddr).Port
	calls := make(chan string, 2)
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls <- r.Method; w.WriteHeader(200) })}
	go srv.Serve(l)
	defer srv.Close()
	d.cashier("http://127.0.0.1:9080/cashier/fixture", true)
	if <-calls != "GET" || <-calls != "POST" {
		t.Fatal("cashier request order")
	}
	if failureText(func() { d.cashier("http://localhost:9080/cashier/private", false) }) != "unexpected cashier link" {
		t.Fatal("unexpected cashier host accepted")
	}
}

func TestKubeFixtureCredentialHandoff(t *testing.T) {
	k := fakeKube(t)
	t.Setenv("DEMO_TEST_VALUE", "bot-secret-sentinel")
	k.configs["backend"] = map[string]string{"AIPAY_TOTP_ENROLLMENT_ORIGIN": "https://merchant.beta.012100.xyz"}
	check(atomic(filepath.Join(k.dir, "merchant-key.json"), encoded(object{"PID": "123", "Key": "merchant-secret-sentinel"})))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var cfg fixtureConfig
		if r.URL.Path != "/config" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer bot-secret-sentinel" || json.NewDecoder(r.Body).Decode(&cfg) != nil || cfg.Webhook != "https://merchant.beta.012100.xyz/telegram/webhook" || cfg.Token != "" || !bytes.Contains(cfg.V1, []byte("merchant-secret-sentinel")) {
			t.Error("invalid fixture handoff")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	k.base = port - 4
	k.syncMerchantKeys()
	calls := string(file(filepath.Join(k.dir, "calls")))
	if strings.Contains(calls, "sentinel") || strings.Contains(calls, `"exec"`) {
		t.Fatal("credential handoff arguments")
	}
	check(os.Remove(filepath.Join(k.dir, "calls")))
	k.installSmokeKeys(k.configs["backend"])
	calls = string(file(filepath.Join(k.dir, "calls")))
	if !strings.Contains(calls, "demo-fixtures-private") || strings.Contains(calls, "backend-private") || strings.Contains(calls, "sentinel") {
		t.Fatal("smoke handoff must use only the fixture token", calls)
	}
	entries, e := os.ReadDir(k.dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, item := range entries {
		if item.Name() != "merchant-key.json" && strings.Contains(string(file(filepath.Join(k.dir, item.Name()))), "sentinel") {
			t.Fatal("private fixture handoff persisted")
		}
	}
}

func TestKubeOwnerSharesPVCNode(t *testing.T) {
	var deployment object
	decode(file("testdata/deployment.json"), &deployment)
	spec := obj(obj(obj(deployment["spec"])["template"])["spec"])
	spec["volumes"] = append(spec["volumes"].([]any), object{"name": "data", "persistentVolumeClaim": object{"claimName": "evidence"}})
	pod := ownerPod(deployment, "business", "iam-admin-test", "iam", sellersDatabase, t.TempDir(), []string{"sellers", "list"})
	affinity := obj(obj(obj(pod["spec"])["affinity"])["podAffinity"])
	terms := affinity["requiredDuringSchedulingIgnoredDuringExecution"].([]any)
	term := obj(terms[0])
	if term["topologyKey"] != "kubernetes.io/hostname" || obj(obj(term["labelSelector"])["matchLabels"])["app.kubernetes.io/name"] != "iam" {
		t.Fatal("owner may be scheduled away from the mounted PVC")
	}
}

func TestKubeOwnerKeepsWorkloadIdentity(t *testing.T) {
	var deployment object
	decode(file("testdata/deployment.json"), &deployment)
	spec := obj(obj(obj(deployment["spec"])["template"])["spec"])
	gcp := object{"serviceAccountToken": object{"audience": "https://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/cluster", "expirationSeconds": 3600, "path": "token"}}
	rpc := object{"serviceAccountToken": object{"audience": "kaivo:ledger", "expirationSeconds": 600, "path": "ledger"}}
	spec["volumes"] = append(spec["volumes"].([]any),
		object{"name": "gcp-token", "projected": object{"sources": []any{gcp}}},
		object{"name": "peer-tokens", "projected": object{"sources": []any{rpc}}})
	pod := ownerPod(deployment, "business", "iam-admin-test", "iam", sellersDatabase, t.TempDir(), []string{"sellers", "list"})
	podSpec := obj(pod["spec"])
	if podSpec["serviceAccountName"] != "iam" {
		t.Fatal("owner with a GCP token must use the service's own ServiceAccount")
	}
	for _, v := range podSpec["volumes"].([]any) {
		volume := obj(v)
		switch volume["name"] {
		case "gcp-token":
			if sources := obj(volume["projected"])["sources"].([]any); len(sources) != 1 {
				t.Fatal("owner lost the GCP workload identity token")
			}
		case "peer-tokens":
			if volume["projected"] != nil || volume["emptyDir"] == nil {
				t.Fatal("owner kept a service RPC token")
			}
		}
	}
	plain := ownerPod(func() object { var d object; decode(file("testdata/deployment.json"), &d); return d }(), "business", "iam-admin-test", "iam", sellersDatabase, t.TempDir(), []string{"sellers", "list"})
	if obj(plain["spec"])["serviceAccountName"] != "iam-migrate" {
		t.Fatal("owner without a GCP token must keep the migrate ServiceAccount")
	}
}

func TestOwnerPodSelectsNamedContainer(t *testing.T) {
	for _, tc := range []struct {
		names []string
		ok    bool
	}{
		{[]string{"backend"}, true}, {[]string{"nginx", "backend"}, true}, {[]string{"nginx"}, false}, {[]string{"backend", "backend"}, false},
	} {
		var deployment object
		decode(file("testdata/deployment.json"), &deployment)
		spec := obj(obj(obj(deployment["spec"])["template"])["spec"])
		var containers []any
		for _, name := range tc.names {
			containers = append(containers, object{"name": name, "image": name + ":test"})
		}
		spec["containers"] = containers
		spec["initContainers"] = []any{object{"name": "init"}, object{"name": "edge", "restartPolicy": "Always"}, object{"name": "prepare"}}
		msg := failureText(func() {
			pod := ownerPod(deployment, "beta", "backend-admin", "backend", "AIPAY_BACKEND_APPROVERS_DATABASE_URL", t.TempDir(), []string{"approvers", "list"})
			got := obj(pod["spec"])
			cs := got["containers"].([]any)
			init := got["initContainers"].([]any)
			if len(cs) != 1 || obj(cs[0])["image"] != "backend:test" || len(init) != 2 || obj(init[0])["name"] != "init" || obj(init[1])["name"] != "prepare" {
				t.Fatal("owner Pod retained sidecars or lost init containers")
			}
		})
		if (msg == "") != tc.ok {
			t.Fatal("unexpected owner Pod validation", tc.names)
		}
	}
}
