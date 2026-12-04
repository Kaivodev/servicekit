package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"iter"
	"net/url"
	"path/filepath"
	"slices"

	pay "github.com/Kaivodev/protobuf/gen/go/aipay/payment/v1"
	rec "github.com/Kaivodev/protobuf/gen/go/aipay/reconciliation/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// The two owners expose different version and publication-status field names.
type a144Plugin struct {
	code, minimum, owner                        string
	accountID, accountPath, accountField        string
	plugins, enables, versionField, statusField string
}

func (p a144Plugin) account(d *driver) object {
	view := d.browser("operations").api("GET", p.accountPath+"/"+p.accountID, "", nil)
	c := obj(view["configuration"])
	require(c[p.accountField] == p.accountID && c["channel_account_id"] == d.required("uuid/"+channelKey(epayChannel, "channel")), "EPay account binding mismatch")
	if p.owner == "payment" {
		require(c["enabled"] == true && c["channel_code"] == p.code, "EPay trade channel is not enabled")
	}
	return view
}

func (p a144Plugin) find(d *driver, field, value string) object {
	for row := range p.versions(d) {
		if row[field] == value {
			return row
		}
	}
	return nil
}

func (p a144Plugin) versions(d *driver) iter.Seq[object] {
	return func(yield func(object) bool) {
		seen := map[string]bool{}
		for cursor := ""; ; {
			page := d.browser("operations").api("GET", p.plugins+"?limit=100&cursor="+url.QueryEscape(cursor), "", nil)
			items, ok := page["items"].([]any)
			require(ok, "missing plugin list for "+p.code)
			for _, item := range items {
				row := obj(item)
				if row["code"] == p.code && !yield(row) {
					return
				}
			}
			cursor, _ = page["next_cursor"].(string)
			if cursor == "" {
				return
			}
			require(!seen[cursor], "plugin list returned the same cursor twice")
			seen[cursor] = true
		}
	}
}

// Plugin list rows have no ABI. The approved publication identifies the
// manifest even when an operator published the target outside this driver.
func (p a144Plugin) publishedManifest(d *driver, row object) object {
	id := str(row, "publication_approval_request_id")
	reviewer := approvers[0]
	d.login(reviewer)
	detail := d.browser(reviewer).api("GET", "/approvals/"+p.owner+"/"+id, "", nil)
	data := []byte(str(detail, "canonical_material_json"))
	var pkg interface {
		GetPluginVersionId() string
		GetPackageSha256() []byte
		GetManifestJson() []byte
	}
	if p.owner == "payment" {
		var material pay.PaymentApprovalMaterial
		check(protojson.Unmarshal(data, &material))
		pkg = material.GetPluginVersion()
	} else {
		var material rec.ReconciliationApprovalMaterial
		check(protojson.Unmarshal(data, &material))
		pkg = material.GetPluginVersion()
	}
	require(pkg.GetPluginVersionId() == str(row, "plugin_version_id") && bytes.Equal(pkg.GetPackageSha256(), raw(str(row, "package_sha256"))), "publication does not match plugin row for "+p.code)
	var m object
	decode(pkg.GetManifestJson(), &m)
	require(str(m, "code") == p.code && str(m, "version") == str(row, p.versionField), "published manifest identity mismatch for "+p.code)
	abi := num(m, "abi_version")
	require(abi == 3 || abi == 4, "unsupported published plugin ABI for "+p.code)
	return m
}

func (p a144Plugin) checkAccount(d *driver, account, manifest object) {
	c := obj(account["configuration"])
	if p.owner == "reconciliation" {
		require(account["enabled"] == true, "EPay verification account is not enabled")
	}
	if wire, _ := c["config_json"].(string); wire != "" {
		var config object
		decode(raw(wire), &config)
		require(config["gateway"] == d.addresses().gateway && config["pid"] == "1001", "EPay account does not point to the demo simulator")
		t := d.setupTimeout(epayChannel).forABI(num(manifest, "abi_version"))
		t.validate(manifest)
		require(config[unpaidTimeoutField] == t.Value, "EPay unpaid order timeout differs from the setup record for the bound ABI")
	}
}

func (p a144Plugin) enabled(d *driver) object {
	account := p.account(d)
	plugin := p.find(d, "plugin_version_id", str(account, "plugin_version_id"))
	require(plugin != nil && plugin[p.statusField] == "executed" && plugin["emergency_disabled"] == false, "no approved and enabled bound plugin found for "+p.code)
	manifest := p.publishedManifest(d, plugin)
	p.checkAccount(d, account, manifest)
	digest := raw(str(plugin, "package_sha256"))
	require(len(digest) == 32, "invalid digest for bound plugin "+p.code)
	return object{"account_id": p.accountID, "control_version": account["control_version"],
		"code": p.code, "abi": manifest["abi_version"], "version": str(plugin, p.versionField), "plugin_version_id": plugin["plugin_version_id"],
		"package_sha256": hex.EncodeToString(digest), "publication_approval_request_id": str(plugin, "publication_approval_request_id")}
}

func (p a144Plugin) upgrade(d *driver, version, ref string) string {
	op := d.browser("operations")
	digest := d.required("hash/" + packageKey(p.code, ref))
	label := p.code + "/" + digest
	var target string
	d.liveStep("核对并双批发布 "+p.code, func() {
		d.login("operations")
		plugin := p.find(d, p.versionField, version)
		if plugin != nil {
			require(hex.EncodeToString(raw(str(plugin, "package_sha256"))) == digest, "a different package digest is already registered for "+p.code+" "+version)
		}
		if plugin != nil && plugin[p.statusField] == "executed" {
			target = str(plugin, "plugin_version_id")
			d.evidence("已发布审批", str(plugin, "publication_approval_request_id"))
		} else {
			m := op.approve(label+"/publish", p.owner, p.plugins, p.plugins, d.uploadPackage(p.code, ref))
			target = str(obj(m["plugin_version"]), "plugin_version_id")
		}
		d.evidence("包摘要", digest)
	})
	p.enable(d, target, digest)
	return target
}

func (p a144Plugin) enable(d *driver, target, digest string) {
	op := d.browser("operations")
	label := p.code + "/" + digest
	step := "双批切换 " + p.code
	if isA145Scenario(d.scope) {
		step = "Enable " + p.code + " version " + target
	}
	d.liveStep(step, func() {
		d.login("operations")
		account := p.account(d)
		plugin := p.find(d, "plugin_version_id", target)
		require(plugin != nil && plugin[p.statusField] == "executed" && plugin["emergency_disabled"] == false, "plugin is unpublished or disabled: "+p.code)
		require(hex.EncodeToString(raw(str(plugin, "package_sha256"))) == digest, "published package digest changed before binding")
		manifest := p.publishedManifest(d, plugin)
		abi := num(manifest, "abi_version")
		boundABI := abi
		if bound := p.find(d, "plugin_version_id", str(account, "plugin_version_id")); bound != nil {
			boundABI = num(p.publishedManifest(d, bound), "abi_version")
		}
		// An ABI change in either direction (A145 returns a v4 channel to a
		// historical v3 package) and every v4 enable carry the target ABI's
		// configuration. Same-ABI v3 switches keep their original requests.
		explicit := explicitConfiguration(abi, boundABI)
		var spec channelSpec
		pending := "verification-switch/" + p.accountID
		if explicit {
			t := d.setupTimeout(epayChannel).forABI(abi)
			t.validate(manifest)
			spec = channelSetup(epayChannel, d.addresses().gateway, t.Value)
			if p.owner == "reconciliation" {
				// Changing query configuration disables the account. Save the
				// target first so a restart can finish the second approval.
				d.put(pending, object{"target": target, "digest": digest})
				c := obj(account["configuration"])
				want := d.queryAccountConfig(epayChannel, str(c, "channel_account_id"), p.accountID, str(c, "name"), spec.queryConfig)
				account = ensureVerificationConfig(op, fmt.Sprintf("%s/v%d", label, abi), account, want)
			}
		}
		if account["plugin_version_id"] != target || p.owner == "reconciliation" && account["enabled"] != true {
			version := num(account, "control_version")
			pluginVersion := num(plugin, "control_version")
			body := object{p.accountField: p.accountID, "expected_control_version": version, "plugin_version_id": target, "expected_plugin_control_version": pluginVersion}
			enable := fmt.Sprintf("%s/enable/%d/%d", label, version, pluginVersion)
			if p.owner == "payment" {
				enable = d.paymentEnable(enable, body, abi, explicit, epayChannel, spec.tradeConfig)
			} else if explicit {
				enable += fmt.Sprintf("/v%d", abi)
			}
			op.approve(enable, p.owner, p.enables+"/requests", p.enables, body)
		}
		current := p.enabled(d)
		d.evidence("启用后绑定", current)
		require(current["plugin_version_id"] == target && current["package_sha256"] == digest, "active plugin does not match the approved package for "+p.code)
		if p.owner == "reconciliation" && explicit {
			delete(d.data, pending)
			d.save()
		}
	})
}

// Resolve server-side bindings before the order exists. Setup checkpoints only
// identify the demo accounts; they cannot establish which packages are live.
func (d *driver) a144PluginAccounts() []a144Plugin {
	return []a144Plugin{
		{
			code: epayChannel, minimum: "0.4.0", owner: "payment",
			accountID: d.required("uuid/" + channelKey(epayChannel, "channel")), accountPath: "/channel-accounts", accountField: "channel_account_id",
			plugins: "/plugins", enables: "/plugin-enables", versionField: "version", statusField: "publication_status",
		}, {
			code: epayChannel + "_verify", minimum: "0.3.0", owner: "reconciliation",
			accountID: d.required("uuid/" + channelKey(epayChannel, "verify-account")), accountPath: "/verification/accounts", accountField: "verification_account_id",
			plugins: "/verification/plugins", enables: "/verification/enables", versionField: "semver", statusField: "status",
		},
	}
}

func (d *driver) a144Plugins() map[string]string {
	plugins := d.a144PluginAccounts()
	pins := map[string]string{}
	var outdated []string
	for _, p := range plugins {
		var pending object
		if p.owner == "reconciliation" && d.read("verification-switch/"+p.accountID, &pending) {
			p.enable(d, str(pending, "target"), str(pending, "digest"))
		}
	}
	d.liveStep("核对交易与核验插件", func() {
		for _, p := range plugins {
			current := p.enabled(d)
			d.evidence(p.code, current)
			pins[p.code] = str(current, "plugin_version_id")
			if num(current, "abi") == 3 && !versionAtLeast(str(current, "version"), p.minimum) {
				outdated = append(outdated, p.code)
			}
		}
	})
	if len(outdated) == 0 {
		return pins
	}
	d.buildGatewayPackages("", "", outdated...)
	versions := map[string]string{}
	d.liveStep("核对升级包版本", func() {
		for _, p := range plugins {
			if !slices.Contains(outdated, p.code) {
				continue
			}
			var manifest object
			decode(file(filepath.Join(d.required("package/"+p.code), "manifest.json")), &manifest)
			v := str(manifest, "version")
			require(num(manifest, "abi_version") == 4 || versionAtLeast(v, p.minimum), fmt.Sprintf("upstream-gateway HEAD has %s version %s, requires %s or later", p.code, v, p.minimum))
			versions[p.code] = v
		}
		d.evidence("待升级版本", versions)
	})
	for _, p := range plugins {
		if v, ok := versions[p.code]; ok {
			p.upgrade(d, v, "")
		}
	}
	d.liveStep("制包审批后刷新行情", d.refreshMarket)
	d.liveStep("下单前确认生效包", func() {
		for _, p := range plugins {
			current := p.enabled(d)
			d.evidence(p.code, current)
			require(num(current, "abi") == 4 || versionAtLeast(str(current, "version"), p.minimum), p.code+" bound version is too old")
			pins[p.code] = str(current, "plugin_version_id")
		}
	})
	return pins
}
