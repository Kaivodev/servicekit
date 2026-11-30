package main

import (
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type portalOrigins struct{ platform, seller, cashier, merchant string }

// Browsers parse a numeric final label as IPv4, including short and hex forms.
var numericHostSuffix = regexp.MustCompile(`^(?:[0-9]+|0x[0-9a-f]*)$`)

func validPublicHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) > 63 || !dnsLabel.MatchString(label) {
			return false
		}
	}
	return !numericHostSuffix.MatchString(host[strings.LastIndexByte(host, '.')+1:])
}

func (d *driver) loadOrigins(kube *kubeEnvironment) {
	d.configureOrigins(d.env("backend"), kube)
}

func (d *driver) configureOrigins(env map[string]string, kube *kubeEnvironment) {
	d.origins = readPortalOrigins(env)
	if kube != nil {
		simCashier, err := url.Parse(kube.cashier)
		require(err == nil && strings.TrimPrefix(d.origins.merchant, "https://") != simCashier.Hostname(),
			"AIPAY_TOTP_ENROLLMENT_ORIGIN must differ from the simulator cashier host")
	}
	d.managedTelegram = d.native() && env["AIPAY_TELEGRAM_MANAGED"] == "true"
	poolFile := env["AIPAY_INGRESS_DOMAIN_POOL_FILE"]
	if poolFile == "" {
		return
	}
	require(d.origins.cashier == "", "domain pool file "+poolFile+" conflicts with AIPAY_CASHIER_ORIGIN")
	var raw []byte
	if kube != nil {
		raw = kube.readPoolFile(poolFile)
	} else {
		if !filepath.IsAbs(poolFile) {
			poolFile = filepath.Join(d.root, poolFile)
		}
		raw = file(poolFile)
		_, port, err := net.SplitHostPort(env["AIPAY_HTTP_ADDR"])
		require(err == nil && port != "", "pool mode requires a backend public listener")
		d.poolPublicAddr = net.JoinHostPort("127.0.0.1", port)
	}
	d.pool = parsePoolHosts(raw, poolFile)
	require(!slices.Contains(d.pool.cashierOrigins, d.origins.merchant), "AIPAY_TOTP_ENROLLMENT_ORIGIN conflicts with a pool cashier host")
}

func readPortalOrigins(env map[string]string) portalOrigins {
	origin := func(key, fallback string) string {
		value := env[key]
		if value == "" {
			value = fallback
		}
		host, https := strings.CutPrefix(value, "https://")
		require(https && validPublicHost(host),
			key+" must be a canonical HTTPS origin with a lowercase DNS hostname")
		return value
	}
	o := portalOrigins{
		merchant: origin("AIPAY_TOTP_ENROLLMENT_ORIGIN", "https://merchant.aipay.test"),
		platform: origin("AIPAY_PLATFORM_ORIGIN", "https://admin.aipay.test"),
		seller:   origin("AIPAY_SELLER_ORIGIN", "https://seller.aipay.test"),
	}
	require(o.platform != o.seller, "AIPAY_PLATFORM_ORIGIN and AIPAY_SELLER_ORIGIN must have different hosts")
	// Older prepared stacks have only the two portal origins.
	if env["AIPAY_CASHIER_ORIGIN"] != "" {
		o.cashier = origin("AIPAY_CASHIER_ORIGIN", "")
		require(o.cashier != o.platform && o.cashier != o.seller, "AIPAY_CASHIER_ORIGIN must have a distinct host")
	}
	require(o.merchant != o.platform && o.merchant != o.seller && o.merchant != o.cashier, "AIPAY_TOTP_ENROLLMENT_ORIGIN must have a distinct host")
	return o
}

func (o portalOrigins) rpID() string { return strings.TrimPrefix(o.platform, "https://") }
