package main

import (
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	allChannels         = md5Channel + "," + epayChannel
	riskHoldKey         = "AIPAY_DEMO_RISK_HOLD"
	defaultRiskHold     = 2 * time.Minute
	defaultValidity     = 168 * time.Hour
	publicOriginKey     = "AIPAY_DEMO_PUBLIC_ORIGIN"
	upstreamOriginKey   = "AIPAY_DEMO_UPSTREAM_ORIGIN"
	cashierOriginKey    = "AIPAY_DEMO_CASHIER_ORIGIN"
	notifyOriginKey     = "AIPAY_DEMO_NOTIFY_ORIGIN"
	callbackCIDRsKey    = "AIPAY_DEMO_CALLBACK_CIDRS"
	backendApproversKey = "AIPAY_DEMO_BACKEND_APPROVERS"
)

func checkTargetSettings(kube, serving bool) {
	if kube {
		return
	}
	for _, key := range []string{publicOriginKey, upstreamOriginKey, cashierOriginKey, notifyOriginKey, callbackCIDRsKey, backendApproversKey, riskHoldKey} {
		_, set := os.LookupEnv(key)
		require(!set || serving && key == notifyOriginKey, key+" requires AIPAY_DEMO_TARGET=k8s")
	}
}

func registrationDuration(raw string) time.Duration {
	v, err := time.ParseDuration(raw)
	require(err == nil && v >= time.Hour && v <= 8760*time.Hour && v%time.Second == 0,
		"AIPAY_DEMO_REGISTRATION_VALIDITY must be a whole number of seconds from 1h to 8760h")
	return v
}

func riskHoldDuration(raw string) time.Duration {
	v, err := time.ParseDuration(raw)
	require(err == nil && v >= defaultRiskHold && v <= time.Hour && v%time.Second == 0,
		riskHoldKey+" must be a whole number of seconds from 2m to 1h")
	return v
}

func (d *driver) riskHold() time.Duration {
	if d.native() {
		return 20 * time.Second
	}
	hold := defaultRiskHold
	raw, explicit := os.LookupEnv(riskHoldKey)
	if explicit {
		hold = riskHoldDuration(raw)
	}
	saved := defaultRiskHold.String()
	if d.read("risk-hold", &saved) || d.data["registry-start"] != nil {
		previous := riskHoldDuration(saved)
		require(!explicit || previous == hold, "saved risk hold is "+previous.String())
		return previous
	}
	return hold
}

// Each channel code can have only one account. Creating a second stops callbacks
// for both. Channel configurations are append-only, so pin before provisioning.
func (d *driver) channelSelection(action, target string) string {
	const channelsKey = "AIPAY_DEMO_CHANNELS"
	selection, requested := os.LookupEnv(channelsKey)
	if !requested {
		selection = allChannels
	}
	require(selection == md5Channel || selection == allChannels, "invalid "+channelsKey)
	if len(d.data) > 0 {
		saved := allChannels
		d.read("channels", &saved)
		require(saved == allChannels || saved == md5Channel, "invalid saved channel selection")
		require(!requested || selection == saved, "saved channel selection is "+saved)
		selection = saved
	}
	if action == "run" || action == "setup" && target == livePhase {
		_, channel := scenarioOrder(target)
		switch target {
		case "upstream-notices", riskExtensionPlatform, riskExtensionSellerRejected, riskExtensionSuperseded, mismatchReverify, mismatchRefund, mismatchRefundFailed:
			channel = epayChannel
		}
		require(channel != epayChannel || selection == allChannels, target+" requires "+channel+"; pinned channel selection is "+selection)
	}

	return selection
}

func (d *driver) pinSettings(action, target string) {
	selection := d.channelSelection(action, target)
	if k, ok := d.demoEnvironment.(*kubeEnvironment); ok && strings.HasPrefix(k.addresses().gateway, "https://") {
		require(selection == md5Channel, upstreamOriginKey+" with HTTPS requires AIPAY_DEMO_CHANNELS="+md5Channel)
	}
	raw, set := os.LookupEnv("AIPAY_DEMO_REGISTRATION_VALIDITY")
	validity := defaultValidity
	if set {
		validity = registrationDuration(raw)
	}
	pinned := defaultValidity.String()
	if d.read("registration-validity", &pinned) || d.data["registry-start"] != nil {
		previous := registrationDuration(pinned)
		require(!set || previous == validity, "saved registrations use "+previous.String())
		validity = previous
	}
	hold := d.riskHold()
	d.selection = d.value("channels", func() string { return selection })
	d.value("registration-validity", func() string { return validity.String() })
	if !d.native() {
		d.value("risk-hold", func() string { return hold.String() })
	}
	d.validity = validity
}

func kubeOrigin(key, fallback string) string {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	u, err := url.Parse(raw)
	msg := "invalid " + key + " (expected a canonical origin)"
	require(err == nil && u.Host != "" && raw == u.Scheme+"://"+u.Host, msg)
	host, port := u.Hostname(), u.Port()
	authority := host
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		require(err == nil && n > 0 && strconv.FormatUint(n, 10) == port &&
			!(u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80), msg)
		authority += ":" + port
	}
	cluster := strings.HasSuffix(host, ".svc.cluster.local") && validPublicHost(host)
	require(u.Host == authority && (u.Scheme == "https" && validPublicHost(host) ||
		u.Scheme == "http" && (cluster || key == cashierOriginKey && host == "127.0.0.1" && port != "")), msg)
	return raw
}

func callbackPrefixes(raw string) []string {
	cidrs := strings.Split(raw, ",")
	for i, item := range cidrs {
		p, err := netip.ParsePrefix(item)
		require(err == nil && p.Bits() > 0 && p.Masked().String() == item, "invalid "+callbackCIDRsKey)
		require(i == 0 || cidrs[i-1] < item, callbackCIDRsKey+" must be sorted and unique")
	}
	return cidrs
}

func (d *driver) selectedChannels() []string {
	channels := strings.Split(d.selection, ",")
	if !d.native() {
		return channels
	}
	// The controller writes the marker after installing the simulator
	// account, both private handoffs and the verification plugin mapping.
	for _, code := range []string{wechatChannel, epayV2Channel} {
		marker := strings.ReplaceAll(code, "_", "-") + ".enabled"
		info, err := os.Lstat(filepath.Join(d.root, marker))
		if os.IsNotExist(err) {
			continue
		}
		check(err)
		require(info.Mode().IsRegular(), "invalid native channel marker: "+marker)
		channels = append(channels, code)
	}
	return channels
}
