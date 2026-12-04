package main

import (
	"crypto/sha256"
	"fmt"
	"maps"
)

func accountConfigJSON(values object) string {
	return b64.EncodeToString(encoded(values))
}

func (d *driver) registeredConfig(variant, role string, values object) object {
	digest := d.required(channelKey(variant, role+"-digest"))
	require(len(raw(digest)) == sha256.Size, "invalid registered "+role+" credential digest")
	return object{
		"config_json":        accountConfigJSON(values),
		"credentials_ref":    d.required(channelKey(variant, role+"-ref")),
		"credentials_sha256": digest,
	}
}

// explicitConfiguration reports whether an enable must carry the target ABI's
// configuration: every v4 target, and any change of ABI in either direction.
func explicitConfiguration(target, bound int64) bool {
	return target == 4 || target != bound
}

// payment refuses an ABI change in either direction without an explicit
// configuration, and every v4 enable carries one. Other v3 enables keep the
// original body and label.
func (d *driver) paymentEnable(label string, body object, abi int64, explicit bool, variant string, values object) string {
	if explicit {
		body["configuration"] = d.registeredConfig(variant, "trade", values)
		return fmt.Sprintf("%s/v%d", label, abi)
	}
	return label
}

func (d *driver) queryAccountConfig(variant, channelID, verificationID, name string, values object) object {
	c := d.registeredConfig(variant, "query", values)
	c["channel_account_id"], c["verification_account_id"], c["name"] = channelID, verificationID, name
	return c
}

func ensureVerificationConfig(op *browser, label string, account, want object) object {
	if maps.Equal(obj(account["configuration"]), want) {
		return account
	}
	const path = "/verification/accounts"
	version := num(account, "control_version")
	op.approve(fmt.Sprintf("%s/config/%d", label, version), "reconciliation", path+"/requests", path,
		object{"change": object{"expected_control_version": version, "configuration": want}})
	account = op.api("GET", path+"/"+str(want, "verification_account_id"), "", nil)
	require(num(account, "control_version") > version && maps.Equal(obj(account["configuration"]), want),
		"verification account did not apply the approved query configuration")
	return account
}
