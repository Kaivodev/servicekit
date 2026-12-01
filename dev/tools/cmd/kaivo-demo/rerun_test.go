package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRiskHoldSetting(t *testing.T) {
	for _, bad := range []string{"", "2", "119s", "121.5s", "1h1s", "-2m"} {
		if msg := failureText(func() { riskHoldDuration(bad) }); !strings.Contains(msg, riskHoldKey) {
			t.Fatalf("%q: %q", bad, msg)
		}
	}
	for _, good := range []string{"120s", "2m1s", "1h"} {
		want, _ := time.ParseDuration(good)
		if got := riskHoldDuration(good); got != want {
			t.Fatalf("%q: %s", good, got)
		}
	}
	root := t.TempDir()
	kube := func(scope string) *driver {
		d := newDriver(root, "", scope)
		d.demoEnvironment = &kubeEnvironment{}
		return d
	}
	d := kube("setup")
	t.Setenv(riskHoldKey, "10m")
	for _, serving := range []bool{false, true} {
		if msg := failureText(func() { checkTargetSettings(false, serving) }); !strings.Contains(msg, riskHoldKey) {
			t.Fatal(msg)
		}
	}
	if newDriver(root, "", "setup").riskHold() != 20*time.Second {
		t.Fatal("wrong native hold")
	}
	d.pinSettings("setup", "")
	for _, s := range []string{"smoke", "invite", "main"} {
		if got := kube(s).releaseWaitLimit(nil, time.Now(), time.Minute); got != 11*time.Minute {
			t.Fatalf("%s: %s", s, got)
		}
	}
	t.Setenv(riskHoldKey, "600s")
	d.pinSettings("run", "main")
	t.Setenv(riskHoldKey, "2m")
	if msg := failureText(func() { d.pinSettings("run", "main") }); !strings.Contains(msg, "10m") {
		t.Fatal(msg)
	}
	check(os.Unsetenv(riskHoldKey))
	d.pinSettings("setup", "")
	if d.riskHold() != 10*time.Minute {
		t.Fatal("lost pin")
	}
	root = t.TempDir()
	d = kube("setup")
	d.put("registry-start", "present")
	t.Setenv(riskHoldKey, "10m")
	if msg := failureText(func() { d.pinSettings("setup", "") }); !strings.Contains(msg, "2m") {
		t.Fatal(msg)
	}
	check(os.Unsetenv(riskHoldKey))
	d.pinSettings("setup", "")
	if d.riskHold() != 2*time.Minute || d.data["risk-hold"] == nil {
		t.Fatal("legacy hold was not pinned")
	}
}

func TestTaggedScenarioReports(t *testing.T) {
	for _, name := range []string{"main", "refund-after-release"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			d := newDriver(root, "", name)
			base, scope := d.reportPath(), d.scope
			original := d.key(scope + "/order")
			d.step("original", func() {})
			beforeJSON, beforeMD := file(base+".json"), file(base+".md")
			d = newDriver(root, "", name)
			d.output = filepath.Join(root, "export.json")
			d.repeat("r1")
			if d.scope != scope+"/r1" || d.history.Scenario != name || len(d.history.Steps) != 0 || d.reportPath() != base+".r1" {
				t.Fatalf("wrong tagged driver %s %s", d.scope, d.reportPath())
			}
			order := d.key(d.scope + "/order")
			if order == original {
				t.Fatal("reused original order")
			}
			d.step("rerun", func() {})
			if !bytes.Equal(file(base+".r1.json"), file(d.output)) || len(file(base+".r1.md")) == 0 {
				t.Fatal("missing tagged export")
			}
			d = newDriver(root, "", name)
			d.repeat("r1")
			if d.key(d.scope+"/order") != order || len(d.history.Steps) != 1 || d.history.Steps[0].Name != "rerun" {
				t.Fatal("did not load tagged run")
			}
			d.step("rerun", func() { t.Fatal("repeated completed step") })
			if !bytes.Equal(beforeJSON, file(base+".json")) || !bytes.Equal(beforeMD, file(base+".md")) {
				t.Fatal("changed original report")
			}
			d = newDriver(root, "", name)
			d.output = base + ".md"
			expectFailure(t, func() { d.repeat("r2") })
		})
	}
}

func TestRepeatableScenarios(t *testing.T) {
	allowed := []string{"main", "cancel", "refund-before-release", "refund-after-release", "dispute", "dispute-refund-before-release", "dispute-refund-after-release", disputePaidRelease, disputePaidRefund, "manual-refund", "manual-refund-failure", "late-payment"}
	for name := range scenarios {
		d := newDriver(t.TempDir(), "", name)
		msg := failureText(func() { d.repeat("12345678") })
		if (msg == "") != slices.Contains(allowed, name) || msg != "" && !strings.Contains(msg, name) {
			t.Fatalf("%s: %q", name, msg)
		}
	}
	for _, tag := range []string{"", "a/b", "a.b", "a-b", "A", "å", "123456789"} {
		d := newDriver(t.TempDir(), "", "main")
		expectFailure(t, func() { d.repeat(tag) })
	}
}

func TestRerunOutputArguments(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		root := t.TempDir()
		out := filepath.Join(root, "export.json")
		flags := []string{"--rerun", "r1", "-o", out}
		if reversed {
			flags = []string{"-o", out, "--rerun", "r1"}
		}
		// Missing gateway configuration fails after the tagged report is selected.
		err := execute(append([]string{root, ".", "run", "main"}, flags...))
		if err == nil || !bytes.Equal(file(out), file(filepath.Join(root, "demo/reports/main.r1.json"))) {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(root, "demo/reports/main.json")); !os.IsNotExist(err) {
			t.Fatal("wrote base report")
		}
	}
}

func TestPrintedRerunReport(t *testing.T) {
	root := t.TempDir()
	d := newDriver(root, "", "main")
	d.put("finished/main/r1", true)
	check(atomic(filepath.Join(root, "env/payment.env"), []byte("AIPAY_UPSTREAM_GATEWAY_ADDRESS=trade")))
	check(atomic(filepath.Join(root, "env/backend.env"), nil))
	out, err := os.CreateTemp(root, "stdout-")
	check(err)
	saved := os.Stdout
	defer func() { os.Stdout = saved; out.Close() }()
	os.Stdout = out
	if err := execute([]string{root, ".", "run", "main", "--rerun", "r1"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d.dir, "reports", "main.r1.md")
	if string(file(out.Name())) != path+"\n" || len(file(path)) == 0 {
		t.Fatal("did not print the tagged report path")
	}
}

func TestMarketAfterLongWait(t *testing.T) {
	f := &smokeFixture{local: true}
	d := newDriver(t.TempDir(), "", "smoke")
	d.demoEnvironment = f
	// A live feed is never seeded, even after a wait.
	d.refreshStaleMarket()
	if f.refreshes != 0 {
		t.Fatal("unexpected market seed")
	}
	d.refreshMarket()
	d.refreshStaleMarket()
	if f.refreshes != 1 {
		t.Fatal("refreshed a current quote")
	}
	d.marketRefreshed = time.Now().Add(-10 * time.Minute)
	d.refreshStaleMarket()
	if f.refreshes != 2 {
		t.Fatal("did not replace an expired quote")
	}
}
