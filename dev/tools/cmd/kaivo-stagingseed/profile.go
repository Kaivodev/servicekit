package main

import (
	"errors"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type seedProfile struct {
	beta                            bool
	proxy, hosts, simOrigin, botAPI string
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
var numericSuffix = regexp.MustCompile(`^(?:[0-9]+|0x[0-9a-f]*)$`)

func validLabel(s string) bool { return len(s) <= 63 && dnsLabel.MatchString(s) }

func publicDNS(s string) bool {
	labels := strings.Split(s, ".")
	if len(s) > 253 || len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !validLabel(l) {
			return false
		}
	}
	last := labels[len(labels)-1]
	return last != "local" && last != "svc" && last != "localhost" && last != "internal" && !numericSuffix.MatchString(last)
}

func canonicalOrigin(raw, scheme string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != scheme || raw != scheme+"://"+u.Host {
		return nil, false
	}
	host := u.Hostname()
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port || scheme == "https" && n == 443 {
			return nil, false
		}
		host += ":" + port
	}
	return u, host == u.Host
}

func bootstrapProfile() (seedProfile, error) {
	const proxy = "KAIVO_STAGING_NOTIFIER_PROXY"
	const hosts = "KAIVO_STAGING_NOTIFIER_HOSTS"
	const simOrigin = "KAIVO_STAGING_SIM_ORIGIN"
	const botAPI = "KAIVO_STAGING_BOT_API_BASE_URL"
	fixture := "demo-fixtures." + namespace(sim) + ".svc.cluster.local"
	p := seedProfile{proxy: "http://" + fixture + ":3128", hosts: fixture,
		simOrigin: "http://127.0.0.1:9080", botAPI: "http://" + fixture + ":8081"}
	profile, set := os.LookupEnv("KAIVO_STAGING_PROFILE")
	if !set || profile == "staging" {
		for _, key := range []string{proxy, hosts, simOrigin, botAPI} {
			if _, ok := os.LookupEnv(key); ok {
				return p, errors.New(key + " requires KAIVO_STAGING_PROFILE=beta")
			}
		}
		return p, nil
	}
	if profile != "beta" {
		return p, errors.New("KAIVO_STAGING_PROFILE must be staging or beta")
	}
	p.beta = true
	p.proxy, p.hosts, p.simOrigin = os.Getenv(proxy), os.Getenv(hosts), os.Getenv(simOrigin)
	u, ok := canonicalOrigin(p.proxy, "http")
	if !ok || u.Port() == "" {
		return p, errors.New("invalid " + proxy)
	}
	labels := strings.Split(strings.TrimSuffix(u.Hostname(), ".cluster.local"), ".")
	if len(labels) != 3 || !validLabel(labels[0]) || !validLabel(labels[1]) || labels[2] != "svc" || (labels[0] == "demo-fixtures" && labels[1] == namespace(sim)) {
		return p, errors.New("invalid " + proxy)
	}
	var previous string
	for h := range strings.SplitSeq(p.hosts, ",") {
		if !publicDNS(h) || previous >= h {
			return p, errors.New(hosts + " requires sorted, unique public DNS names")
		}
		previous = h
	}
	u, ok = canonicalOrigin(p.simOrigin, "https")
	if !ok || !publicDNS(u.Hostname()) {
		return p, errors.New("invalid " + simOrigin)
	}
	if v, set := os.LookupEnv(botAPI); !set {
		p.botAPI = ""
	} else if v != "fixture" {
		return p, errors.New(botAPI + " must be fixture when set")
	}
	return p, nil
}
