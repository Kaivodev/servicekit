package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var runPluginCommand = pluginCommand

type gatewayTools struct {
	source, bin string
	env         []string
}

func (t gatewayTools) run(args ...string) []byte {
	return runPluginCommand(t.source, t.env, t.bin, args...)
}

// Use an isolated checkout of the package's source commit even if the sibling
// checkout has since advanced. Never switch the operator's working tree.
func (d *driver) gatewayCheckout(commit, ref string) string {
	source := filepath.Join(d.dir, "upstream-gateway-"+commit)
	if ref != "" {
		source = filepath.Join(d.dir, "gateway-revisions", commit)
	}
	if _, err := os.Stat(source); os.IsNotExist(err) {
		check(os.MkdirAll(filepath.Dir(source), 0700))
		clone, err := os.MkdirTemp(filepath.Dir(source), ".gateway-source-")
		check(err)
		defer os.RemoveAll(clone)
		runPluginCommand(d.dir, os.Environ(), "git", "clone", "--no-local", "--no-checkout", "--", d.gatewayRepo(), clone)
		runPluginCommand(clone, os.Environ(), "git", "checkout", "--detach", commit)
		check(os.Rename(clone, source))
	}
	got := runPluginCommand(source, os.Environ(), "git", "rev-parse", "HEAD")
	require(strings.TrimSpace(string(got)) == commit, "cloned upstream-gateway HEAD differs from package source commit")
	require(len(runPluginCommand(source, os.Environ(), "git", "status", "--porcelain", "--untracked-files=all")) == 0, "demo upstream-gateway clone has uncommitted changes")
	return source
}

func buildPluginctl(source, ref string) gatewayTools {
	target := os.Getenv("CARGO_TARGET_DIR")
	if target == "" || ref != "" {
		target = "target"
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(source, target)
	}
	t := gatewayTools{source: source, bin: filepath.Join(target, "release", "pluginctl"), env: append(os.Environ(), "CARGO_TARGET_DIR="+target)}
	runPluginCommand(source, t.env, "cargo", "build", "--release", "--locked", "-p", "pluginctl")
	return t
}

func (d *driver) gatewayToolsFor(stagedDir string) func(string) gatewayTools {
	var last gatewayTools
	var revision string
	return func(commit string) gatewayTools {
		if commit != revision {
			builtDir := filepath.Join(d.dir, "upstream-gateway-"+commit, "dist", "v4", "packages", filepath.Base(stagedDir))
			if stagedDir != builtDir {
				info, err := os.Stat(d.gatewayRepo())
				require(err == nil && info.IsDir(), "prebuilt v4 package verification requires the sibling upstream-gateway checkout containing source commit "+commit)
			}
			last = buildPluginctl(d.gatewayCheckout(commit, ""), "")
			revision = commit
		}
		return last
	}
}

type inspectedEndpoint struct {
	Name, Config string
	Fixed        *string
	Hosts        []string
}

func (d *driver) inspectV4Package(code, pkg string, manifest object, tool gatewayTools) []byte {
	tool.run("lint", "--dir", pkg)
	tool.run("verify", "--dir", pkg, "--repo", tool.source)
	var view struct {
		Schema  string
		Package struct {
			Code, Type, Version string
			SHA256              string `json:"package_sha256"`
		}
		Derived struct {
			Endpoints    []inspectedEndpoint
			Capabilities []struct{ Name string }
		}
	}
	decode(tool.run("inspect", "--dir", pkg, "--format", "json"), &view)
	require(view.Schema == "kaivo.plugin.inspect.v1", "unexpected pluginctl inspect schema for "+code)
	p := view.Package
	require(p.Code == code && p.Type == pluginWorld(code) && p.Version == str(manifest, "version"), "pluginctl inspect package identity differs from manifest for "+code)
	digest, err := hex.DecodeString(p.SHA256)
	require(err == nil && len(digest) == sha256.Size, "invalid pluginctl inspect package_sha256 for "+code)
	name, config := d.servingGatewayConfig(code)
	enabled := parseGatewayList(config, "enabled_capabilities", []string{"abi.v3@1"})
	require(len(view.Derived.Capabilities) > 0, "pluginctl inspect returned no capabilities for "+code)
	var missing []string
	for _, capability := range view.Derived.Capabilities {
		require(capability.Name != "", "unnamed pluginctl capability for "+code)
		if !slices.Contains(enabled, capability.Name) {
			missing = append(missing, capability.Name)
		}
	}
	require(len(missing) == 0, fmt.Sprintf("%s requires capabilities missing from %s enabled_capabilities: %s", code, name, strings.Join(missing, ", ")))
	d.checkGatewayEndpoints(code, view.Derived.Endpoints, parseGatewayList(config, "development_hosts", nil))
	return digest
}
