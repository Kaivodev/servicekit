package main

import (
	"fmt"
	"path/filepath"
)

func (d *driver) stagedManifest(code string) object {
	var m object
	decode(file(filepath.Join(d.required("package/"+code), "manifest.json")), &m)
	require(str(m, "code") == code, "staged manifest code mismatch for "+code)
	return m
}

type setupPluginSwitch struct {
	channelPlugin
	abi           int64
	digest, label string
	before        object
}

func (d *driver) planPluginSwitch(code, accountKey string) *setupPluginSwitch {
	// Only an account allocated on a previous run can already have a binding.
	var id string
	if !d.read("uuid/"+accountKey, &id) || d.data["package/"+code] == nil {
		return nil
	}
	p := pluginAccount(code, id)
	abi := d.recordedPluginABI(code)
	digest := d.required("hash/" + code)
	label := fmt.Sprintf("%s/v%d/%s", p.code, abi, digest)
	s := &setupPluginSwitch{channelPlugin: p, abi: abi, digest: digest, label: label}
	if d.read("switch/"+label+"/before", &s.before) {
		return s
	}
	path := p.accountPath + "/" + p.accountID
	var account object
	if _, missing := portalMethodRefusal("GET", path, func() { account = d.browser("operations").api("GET", path, "", nil) }, 404); missing {
		return nil // The original setup allocated the ID before creating the account.
	}
	if id, _ := account["plugin_version_id"].(string); id == "" {
		return nil // The initial binding uses the original setup ceremony.
	}
	s.before = p.binding(d, account, false)
	if num(s.before, "abi") == abi {
		return nil
	}
	// Replacing a query configuration may disable or unbind the account.
	// Keep the original binding until both approvals and the report are durable.
	d.put("switch/"+label+"/before", s.before)
	return s
}

func (s *setupPluginSwitch) apply(d *driver) {
	manifest := d.stagedManifest(s.code)
	require(num(manifest, "abi_version") == s.abi, "staged manifest ABI changed since setup packages: "+s.code)
	var target string
	name := fmt.Sprintf("%s ABI v%d", s.code, s.abi)
	d.liveStep("Publish "+name, func() {
		d.evidence("package_sha256", s.digest)
		var existing string
		target, existing = s.publish(d, str(manifest, "version"), "", s.label)
		if existing != "" {
			d.evidence("publication_approval_request_id", existing)
		}
	})
	d.liveStep("Switch "+name, func() {
		d.evidence("before", s.before)
		d.evidence("after", s.bind(d, target, s.digest, s.label, s.abi))
	})
	delete(d.data, "switch/"+s.label+"/before")
	d.save()
}
