package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	md5Channel    = "sim_form_md5"
	epayChannel   = "epay_v1"
	wechatChannel = "wechat_v3"
	epayV2Channel = "epay_v2"
)

func pluginWorld(code string) string {
	if strings.HasSuffix(code, "_verify") {
		return "verification"
	}
	return "payment"
}

var releaseVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func versionAtLeast(version, minimum string) bool {
	got, want := releaseVersion.FindStringSubmatch(version), releaseVersion.FindStringSubmatch(minimum)
	if got == nil || want == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		// Canonical decimal integers compare by length, then lexically at equal length.
		if len(got[i]) != len(want[i]) {
			return len(got[i]) > len(want[i])
		}
		if got[i] != want[i] {
			return got[i] > want[i]
		}
	}
	return true
}

func (d *driver) requireGateways() {
	const payment = "AIPAY_UPSTREAM_GATEWAY_ADDRESS"
	const verification = "AIPAY_RECONCILIATION_UPSTREAM_GATEWAY_ADDRESS"
	if d.native() {
		if _, err := os.Stat(filepath.Join(d.root, "env/payment.env")); os.IsNotExist(err) {
			stop("payment.env is missing. Prepare a fresh stack before running the demo.")
		}
		require(d.env("payment")[payment] != "", "payment.env requires "+payment+". Prepare a fresh stack before running the demo.")
		return
	}
	trade := d.env("payment")[payment] != ""
	verify := d.env("reconciliation")[verification] != ""
	require(trade == verify, "partial gateway overlay: payment-config/"+payment+" and reconciliation-config/"+verification+" must both be configured")
	require(trade, "deploy the trade and verification gateways and configure both gateway addresses before running the demo")
}

func (d *driver) gatewayRepo() string {
	return filepath.Join(filepath.Dir(d.repo), "upstream-gateway")
}

func (d *driver) gatewayRevision(ref string, required bool) string {
	repo := d.gatewayRepo()
	if _, err := os.Stat(repo); os.IsNotExist(err) {
		require(!required, "Rust plugin builds require the sibling upstream-gateway repository or KAIVO_DEMO_PLUGIN_PACKAGES")
		return ""
	} else {
		check(err)
	}
	if ref == "" {
		ref = "HEAD"
	}
	return strings.TrimSpace(string(runPluginCommand(repo, os.Environ(), "git", "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")))
}

type gatewayPackageInfo struct {
	abi      int64
	commit   string
	digest   []byte
	manifest object
}

func (d *driver) checkGatewayPackage(code, pkg string, manifest, wasm []byte, head string, expectedABI int64, toolsFor func(string) gatewayTools) gatewayPackageInfo {
	p := gatewayPackage(code, manifest, wasm, "")
	require(expectedABI == 0 || p.abi == expectedABI, fmt.Sprintf("%s manifest ABI v%d differs from selected ABI v%d", code, p.abi, expectedABI))
	if p.abi == 4 {
		tool := toolsFor(p.commit)
		p.digest = d.inspectV4Package(code, pkg, p.manifest, tool)
	} else if head != "" && p.commit != head {
		stop("source_commit differs from upstream-gateway revision: %s", code)
	} else if !d.native() {
		var m struct {
			Version string
			Domains []string
		}
		decode(manifest, &m)
		minimum := "0.3.1"
		if code == epayChannel+"_verify" {
			minimum = "0.2.1"
		}
		require(versionAtLeast(m.Version, minimum), fmt.Sprintf("%s requires version %s or newer in Kubernetes (manifest version %q)", code, minimum, m.Version))
		sim, err := url.Parse(d.addresses().gateway)
		check(err)
		require(slices.Contains(m.Domains, sim.Hostname()), fmt.Sprintf("%s manifest domains must include %s", code, sim.Hostname()))
	}
	return p
}

// Read the exact bytes written by Rust pluginctl. Go's JSON escaping rules differ.
func gatewayPackage(code string, manifest, wasm []byte, expectedCommit string) gatewayPackageInfo {
	var m object
	decode(manifest, &m)
	abi := num(m, "abi_version")
	require(abi == 3 || abi == 4, "unsupported plugin ABI (expected v3 or v4): "+code)
	var canonical bytes.Buffer
	writeGatewayJSON(&canonical, m)
	require(bytes.Equal(canonical.Bytes(), manifest), fmt.Sprintf("manifest.json must contain canonical v%d bytes: %s", abi, code))
	require(str(m, "type") == pluginWorld(code), "wrong plugin world: "+code)
	require(str(m, "code") == code, "wrong plugin code: "+code)
	if referenceChannel(strings.TrimSuffix(code, "_verify")) {
		require(abi == 4, code+" requires ABI v4")
	}
	if abi == 4 {
		require(m["abi_rc"] == json.Number("1"), code+" requires abi_rc 1")
	}
	if code == epayChannel || code == epayChannel+"_verify" {
		timeoutDeclaration(m, abi)
		if abi == 3 {
			minimum := "0.3.0"
			if pluginWorld(code) == "verification" {
				minimum = "0.2.0"
			}
			v, _ := m["version"].(string)
			require(versionAtLeast(v, minimum), fmt.Sprintf("%s requires version %s or newer (manifest version %q)", code, minimum, v))
		}
	}
	commit := str(obj(m["build"]), "source_commit")
	_, err := hex.DecodeString(commit)
	require((len(commit) == 40 || len(commit) == 64) && err == nil, "invalid source_commit for "+code)
	require(expectedCommit == "" || commit == expectedCommit, "source_commit differs from upstream-gateway revision: "+code)
	require(len(wasm) > 0, "empty plugin.wasm: "+code)
	p := gatewayPackageInfo{abi: abi, commit: commit, manifest: m}
	if abi == 3 {
		h := sha256.New()
		h.Write(manifest)
		h.Write(wasm)
		p.digest = h.Sum(nil)
	}
	return p
}

// Only public build tools use this runner. Preserve their toolchain diagnostics.
func pluginCommand(dir string, env []string, bin string, args ...string) []byte {
	c := exec.Command(bin, args...)
	c.Dir, c.Env, c.Stderr = dir, env, os.Stderr
	out, err := c.Output()
	if err != nil {
		stop("%s %s failed (%v). Check upstream-gateway/build-config.json and rust-toolchain.toml for the required Rust, wasm32 target, wasm-tools and Python versions", filepath.Base(bin), args[0], err)
	}
	return out
}

func (d *driver) packages() {
	d.requireGateways()
	var codes []string
	for _, channel := range d.selectedChannels() {
		codes = append(codes, channel, channel+"_verify")
	}
	d.buildGatewayPackages(os.Getenv("KAIVO_DEMO_PLUGIN_PACKAGES"), "", codes...)
}

func packageKey(code, ref string) string {
	if ref == "" {
		return code
	}
	return ref + "/" + code
}

const pluginABIEnv = "KAIVO_DEMO_PLUGIN_ABI"

func requestedPluginABI(ref string) int64 {
	setting := os.Getenv(pluginABIEnv)
	require(setting == "" || setting == "3" || setting == "4", pluginABIEnv+" must be empty, 3 or 4")
	if ref != "" || setting == "3" {
		return 3
	}
	if setting == "4" {
		return 4
	}
	return 0
}

func packageABI(code string, requested int64) int64 {
	if referenceChannel(strings.TrimSuffix(code, "_verify")) {
		return 4
	}
	return requested
}

func v4PluginDir(code string) string {
	family := strings.TrimSuffix(code, "_verify")
	role := "trade"
	if family != code {
		role = "verify"
	}
	return filepath.Join("plugins", strings.ReplaceAll(family, "_", "-"), role)
}

type pluginLayout struct {
	abi    int64
	dir    string
	exists bool
}

func gatewayLayouts(source, code string) []pluginLayout {
	layouts := []pluginLayout{{abi: 3, dir: filepath.Join("guest", "plugins", code)}, {abi: 4, dir: v4PluginDir(code)}}
	for i, layout := range layouts {
		info, err := os.Stat(filepath.Join(source, layout.dir, "manifest.json"))
		if !os.IsNotExist(err) {
			check(err)
			layouts[i].exists = info.Mode().IsRegular()
		}
	}
	return layouts
}

func selectPluginLayout(source, code string, abi int64) pluginLayout {
	var missing []string
	for _, layout := range gatewayLayouts(source, code) {
		if abi == 0 || layout.abi == abi {
			if layout.exists {
				return layout
			}
			missing = append(missing, filepath.Join(layout.dir, "manifest.json"))
		}
	}
	stop("%s: missing gateway plugin manifest in checkout %s (expected %s)", code, source, strings.Join(missing, " or "))
	return pluginLayout{}
}

// Packages staged by older drivers were always v3.
func (d *driver) recordedPluginABI(key string) int64 {
	var abi int64
	if !d.read("abi/"+key, &abi) {
		return 3
	}
	require(abi == 3 || abi == 4, "invalid recorded plugin ABI: "+key)
	return abi
}

func partnerCode(code string) string {
	if partner, ok := strings.CutSuffix(code, "_verify"); ok {
		return partner
	}
	return code + "_verify"
}

func requireMatchingPartner(code string, abi, partnerABI int64) {
	require(abi == partnerABI, fmt.Sprintf("%s (ABI v%d) and %s (ABI v%d) must use the same ABI", code, abi, partnerCode(code), partnerABI))
}

func (d *driver) checkRecordedPartner(code, ref string, abi int64) {
	partner := packageKey(partnerCode(code), ref)
	if d.data["package/"+partner] != nil {
		requireMatchingPartner(code, abi, d.recordedPluginABI(partner))
	}
}

func (d *driver) buildGatewayPackages(prebuilt, ref string, codes ...string) {
	requested := requestedPluginABI(ref)
	require(ref == "" || prebuilt == "" || os.Getenv(pluginABIEnv) != "4", "historical prebuilt packages require ABI v3")
	head := d.gatewayRevision(ref, prebuilt == "")
	toolsFor := d.gatewayToolsFor("")
	var tool gatewayTools
	packages := prebuilt
	layouts := map[string]pluginLayout{}
	if prebuilt == "" {
		source := d.gatewayCheckout(head, ref)
		for _, code := range codes {
			layouts[code] = selectPluginLayout(source, code, packageABI(code, requested))
		}
		tool = buildPluginctl(source, ref)
		toolsFor = func(commit string) gatewayTools {
			require(commit == head, "source_commit differs from upstream-gateway build revision")
			return tool
		}
	} else {
		var err error
		packages, err = filepath.Abs(prebuilt)
		check(err)
	}
	type stagedPackage struct {
		path, hash string
		abi        int64
	}
	staged := map[string]stagedPackage{}
	for _, code := range codes {
		step := "Rust 插件 " + code
		if ref != "" {
			step = "Build " + code + " from " + ref
		}
		d.liveStep(step, func() {
			pkg := filepath.Join(packages, code)
			expectedABI := packageABI(code, requested)
			var receipt []byte
			receiptCommand := "package"
			if prebuilt == "" {
				layout := layouts[code]
				expectedABI = layout.abi
				dist := filepath.Join(tool.source, "dist")
				if layout.abi == 4 {
					dist = filepath.Join(dist, "v4")
				}
				pkg = filepath.Join(dist, "packages", code)
				build := filepath.Join(dist, "build", code)
				tool.run("build", "--plugin", layout.dir, "--out", build)
				receipt = tool.run("package", "--dir", build, "--out", pkg)
				replay := tool.run("replay", "--dir", pkg, "--out", filepath.Join(dist, code+"-replay.json"))
				if layout.abi == 4 {
					receiptCommand, receipt = "replay", replay
				}
			}
			p := d.checkGatewayPackage(code, pkg, file(filepath.Join(pkg, "manifest.json")), file(filepath.Join(pkg, "plugin.wasm")), head, expectedABI, toolsFor)
			fixtures, err := os.ReadDir(filepath.Join(pkg, "fixtures"))
			check(err)
			require(len(fixtures) > 0, "missing gateway package fixtures: "+code)
			hash := hex.EncodeToString(p.digest)
			if prebuilt == "" {
				require(slices.Contains(strings.Split(string(receipt), "\n"), "package_sha256 "+hash), "package digest differs from pluginctl "+receiptCommand+" output")
			}
			fmt.Printf("%s source_commit %s package_sha256 %s\n", code, p.commit, hash)
			d.evidence("commit", p.commit)
			d.evidence("abi", p.abi)
			d.evidence("package_sha256", hash)
			// A full pair can switch together. A one-sided rebuild must
			// agree with the partner staged for the same revision.
			partner := partnerCode(code)
			if other, ok := staged[partner]; ok {
				requireMatchingPartner(code, p.abi, other.abi)
			} else if !slices.Contains(codes, partner) {
				d.checkRecordedPartner(code, ref, p.abi)
			}
			staged[code] = stagedPackage{path: pkg, hash: hash, abi: p.abi}
		})
	}
	for code, p := range staged {
		key := packageKey(code, ref)
		d.data["package/"+key] = encoded(p.path)
		d.data["hash/"+key] = encoded(p.hash)
		d.data["abi/"+key] = encoded(p.abi)
	}
	d.save()
}

// The gateway hashes compact UTF-8 JSON with sorted names and lowercase
// four-digit escapes for controls, including newline. There is no trailing LF.
func credentialBytes(creds map[string]string) []byte {
	values := object{}
	for name, value := range creds {
		values[name] = value
	}
	var out bytes.Buffer
	writeGatewayJSON(&out, values)
	return out.Bytes()
}

// Gateway manifests use JSON integers, booleans, strings, arrays and objects.
// Both the Rust manifest writer and the credential contract use this quoting.
func writeGatewayJSON(out *bytes.Buffer, value any) {
	switch v := value.(type) {
	case object:
		out.WriteByte('{')
		for i, key := range slices.Sorted(maps.Keys(v)) {
			if i > 0 {
				out.WriteByte(',')
			}
			writeGatewayJSON(out, key)
			out.WriteByte(':')
			writeGatewayJSON(out, v[key])
		}
		out.WriteByte('}')
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			writeGatewayJSON(out, item)
		}
		out.WriteByte(']')
	case string:
		out.WriteByte('"')
		for _, c := range v {
			switch {
			case c == '"' || c == '\\':
				out.WriteByte('\\')
				out.WriteRune(c)
			case c < 0x20:
				fmt.Fprintf(out, "\\u%04x", c)
			default:
				out.WriteRune(c)
			}
		}
		out.WriteByte('"')
	case json.Number:
		n, err := v.Int64()
		check(err)
		fmt.Fprint(out, n)
	case bool:
		fmt.Fprint(out, v)
	case nil:
		out.WriteString("null")
	default:
		stop("unexpected gateway JSON value")
	}
}

func verifiedCredentialDigest(response object, canonical []byte) string {
	expected := sha256.Sum256(canonical)
	digest := str(response, "credentials_sha256")
	require(bytes.Equal(raw(digest), expected[:]), "stored credentials_sha256 differs from the local content digest")
	return digest
}
