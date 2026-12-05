package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testGatewayCaps = "enabled_capabilities = [\"op.query_payment@1\",\"query.inferred-close@1\"]\n"

type fakePluginctl struct {
	calls       [][]string
	fail        string
	receipt     string
	siblingHead string
	edit        func(object)
}

func newFakePluginctl(t *testing.T, d *driver) *fakePluginctl {
	t.Helper()
	check(os.MkdirAll(d.gatewayRepo(), 0700))
	f := &fakePluginctl{receipt: strings.Repeat("a5", 32), siblingHead: v4TestCommit}
	old := runPluginCommand
	t.Cleanup(func() { runPluginCommand = old })
	runPluginCommand = func(dir string, env []string, bin string, args ...string) []byte {
		switch filepath.Base(bin) {
		case "git":
			if args[0] == "rev-parse" {
				if dir == d.gatewayRepo() {
					return []byte(f.siblingHead)
				}
				return []byte(v4TestCommit)
			}
			return nil
		case "cargo":
			if !reflect.DeepEqual(args, []string{"build", "--release", "--locked", "-p", "pluginctl"}) {
				t.Fatal(args)
			}
			return nil
		}
		if filepath.Base(bin) != "pluginctl" {
			t.Fatal(bin)
		}
		f.calls = append(f.calls, args)
		if args[0] == f.fail {
			stop("pluginctl %s failed", args[0])
		}
		switch args[0] {
		case "build":
			var manifest object
			decode(file(filepath.Join(dir, args[2], "manifest.json")), &manifest)
			manifest["build"] = object{"source_commit": v4TestCommit}
			check(atomic(filepath.Join(args[4], "manifest.json"), encoded(manifest)))
		case "package":
			writeTestGatewayPackage(filepath.Dir(args[4]), filepath.Base(args[4]), file(filepath.Join(args[2], "manifest.json")))
			return nil // ABI v4 reports the digest from replay.
		case "replay":
			return []byte("package_sha256 " + f.receipt + "\n")
		case "inspect":
			var m object
			decode(file(filepath.Join(args[2], "manifest.json")), &m)
			view := object{"schema": "kaivo.plugin.inspect.v1", "package": object{"code": m["code"], "type": m["type"], "version": m["version"], "package_sha256": strings.Repeat("a5", 32)},
				"derived": object{"endpoints": []object{{"name": "inspected", "fixed": nil, "config": "gateway", "hosts": []string{"inspect.example"}}},
					"capabilities": []object{{"name": "op.query_payment@1", "source": "operation", "tier": "A", "risk": "None"}, {"name": "query.inferred-close@1", "source": "requires", "tier": "A", "risk": "None"}}}}
			if f.edit != nil {
				f.edit(view)
			}
			return encoded(view)
		case "lint", "verify":
		default:
			t.Fatalf("unexpected pluginctl command %v", args)
		}
		return nil
	}
	return f
}

func TestGatewayV4Pluginctl(t *testing.T) {
	root := t.TempDir()
	d := newDriver(root, filepath.Join(root, "servicekit"), "setup")
	f := newFakePluginctl(t, d)
	t.Setenv(pluginABIEnv, "4")
	t.Setenv("CARGO_TARGET_DIR", "")
	source := filepath.Join(d.dir, "upstream-gateway-"+v4TestCommit)
	layout := v4PluginDir(md5Channel)
	m := builtV4Manifest("sim-form-md5-trade")
	m["version"] = "0.1.0"
	check(atomic(filepath.Join(source, layout, "manifest.json"), encoded(m)))
	check(atomic(filepath.Join(root, "inputs/upstream-gateway-trade/gateway.toml"), []byte(testGatewayCaps+`development_hosts=["127.0.0.1:9080"]`)))
	build := func() { d.buildGatewayPackages("", "", md5Channel) }
	build()
	dist := filepath.Join(source, "dist/v4")
	pkg := filepath.Join(dist, "packages", md5Channel)
	out := filepath.Join(dist, "build", md5Channel)
	want := [][]string{
		{"build", "--plugin", layout, "--out", out},
		{"package", "--dir", out, "--out", pkg},
		{"replay", "--dir", pkg, "--out", filepath.Join(dist, md5Channel+"-replay.json")},
		{"lint", "--dir", pkg},
		{"verify", "--dir", pkg, "--repo", source},
		{"inspect", "--dir", pkg, "--format", "json"},
	}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("commands %v", f.calls)
	}
	sum := bytes.Repeat([]byte{0xa5}, 32)
	f.calls = nil
	if d.required("hash/"+md5Channel) != hex.EncodeToString(sum) || !bytes.Equal(raw(str(d.upload(md5Channel), "package_sha256")), sum) || !reflect.DeepEqual(f.calls, want[3:]) {
		t.Fatal("upload did not reverify and submit inspect digest", f.calls)
	}
	for _, cmd := range []string{"lint", "verify", "inspect"} {
		f.fail = cmd
		expectFailure(t, build)
		expectFailure(t, func() { d.upload(md5Channel) })
	}
	f.fail = ""
	f.receipt = strings.Repeat("ff", 32)
	if msg := failureText(build); !strings.Contains(msg, "differs from pluginctl replay") {
		t.Fatal(msg)
	}
	for _, edit := range []func(object){
		func(v object) { v["schema"] = "old" },
		func(v object) { obj(v["package"])["package_sha256"] = "00" },
		func(v object) { obj(v["package"])["type"] = "verification" },
		func(v object) { obj(v["package"])["code"] = "other" },
		func(v object) { obj(v["package"])["version"] = "9.9.9" },
		func(v object) { delete(obj(v["derived"]), "capabilities") },
		func(v object) { obj(v["derived"])["endpoints"] = []object{{"name": "bad", "hosts": []int{1}}} },
		func(v object) {
			obj(v["derived"])["endpoints"] = []object{{"name": "only-in-inspect", "fixed": "https://example.test"}}
		},
	} {
		f.edit = edit
		expectFailure(t, func() { d.upload(md5Channel) })
	}
	prebuilt := filepath.Join(t.TempDir(), "packages")
	writeTestGatewayPackage(prebuilt, md5Channel, encoded(m))
	f.edit = nil
	f.calls = nil
	f.siblingHead = strings.Repeat("f", 40)
	d.buildGatewayPackages(prebuilt, "", md5Channel)
	wantChecks := [][]string{{"lint", "--dir", filepath.Join(prebuilt, md5Channel)}, {"verify", "--dir", filepath.Join(prebuilt, md5Channel), "--repo", source}, {"inspect", "--dir", filepath.Join(prebuilt, md5Channel), "--format", "json"}}
	if !reflect.DeepEqual(f.calls, wantChecks) {
		t.Fatal("prebuilt package must use its source commit, not sibling HEAD", f.calls)
	}
	other := newDriver(t.TempDir(), filepath.Join(t.TempDir(), "servicekit"), "setup")
	if msg := failureText(func() { other.buildGatewayPackages(prebuilt, "", md5Channel) }); !strings.Contains(msg, "sibling upstream-gateway") {
		t.Fatal(msg)
	}
}
