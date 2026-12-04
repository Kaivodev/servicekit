package main

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const hostString = `"[\x20-\x21\x23-\x5b\x5d-\x7e]*"`

var (
	gatewayArray    = regexp.MustCompile(`^[ \t]*\[[ \t]*(?:` + hostString + `[ \t]*(?:,[ \t]*` + hostString + `[ \t]*)*,?[ \t]*)?\][ \t]*$`)
	gatewayListItem = regexp.MustCompile(hostString)
)

// Track the TOML constructs that can span lines before the first table.
type tomlLineContext struct {
	multiline byte
	depth     int
}

func (ctx *tomlLineContext) scan(line string) {
	quote := ctx.multiline
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote == 0 {
			switch c {
			case '#':
				return
			case '[', '{':
				ctx.depth++
			case ']', '}':
				ctx.depth--
			}
		}
		if quote == '"' && c == '\\' {
			i++
			continue
		}
		if c != '"' && c != '\'' || quote != 0 && c != quote {
			continue
		}
		if quote != 0 && ctx.multiline == 0 {
			quote = 0
			continue
		}
		if i+2 < len(line) && line[i+1] == c && line[i+2] == c {
			i += 2
			if ctx.multiline == 0 {
				quote, ctx.multiline = c, c
			} else {
				// A multiline value may end with one or two quote characters.
				for i+1 < len(line) && line[i+1] == c {
					i++
				}
				quote, ctx.multiline = 0, 0
			}
		} else if ctx.multiline == 0 {
			quote = c
		}
	}
}

func parseGatewayList(config []byte, key string, fallback []string) []string {
	var hosts []string
	var ctx tomlLineContext
	inTable, seen := false, false
	for line := range strings.SplitSeq(string(config), "\n") {
		line = strings.TrimSuffix(line, "\r")
		atStatement := ctx.multiline == 0 && ctx.depth == 0
		if atStatement && strings.HasPrefix(strings.TrimLeft(line, " \t"), "[") {
			inTable = true
		}
		if strings.Contains(line, key) {
			name, value, assigned := strings.Cut(line, "=")
			require(!seen && !inTable && atStatement && assigned && strings.Trim(name, " \t") == key && gatewayArray.MatchString(value),
				"gateway.toml "+key+" must be a single top-level array of double-quoted ASCII strings on one line")
			seen = true
			for _, quoted := range gatewayListItem.FindAllString(line, -1) {
				hosts = append(hosts, quoted[1:len(quoted)-1])
			}
		}
		if !inTable {
			ctx.scan(line)
		}
	}
	if !seen {
		return fallback
	}
	return hosts
}

func (d *driver) servingGatewayConfig(code string) (string, []byte) {
	role, namespace := "trade", "business"
	if pluginWorld(code) == "verification" {
		role, namespace = "verification", "reconciliation"
	}
	name := "upstream-gateway-" + role
	if k, ok := d.demoEnvironment.(*kubeEnvironment); ok {
		return name, k.field(k.namespaces[namespace], "configmap", name+"-config", "gateway.toml")
	}
	return name, file(filepath.Join(d.root, "inputs", name, "gateway.toml"))
}

func (d *driver) checkGatewayEndpoints(code string, endpoints []inspectedEndpoint, dev []string) {
	sim, err := url.Parse(d.addresses().gateway)
	check(err)
	require(len(endpoints) > 0, fmt.Sprintf("%s needs endpoints for simulator %s (hosts [], development_hosts %q)", code, sim.Host, dev))
	for _, endpoint := range endpoints {
		name, hosts := endpoint.Name, endpoint.Hosts
		detail := fmt.Sprintf("%s endpoint %q for simulator %s (hosts %q, development_hosts %q)", code, name, sim.Host, hosts, dev)
		if endpoint.Fixed != nil {
			stop("%s: the simulator cannot serve a fixed endpoint", detail)
		}
		require(endpoint.Config == "gateway", detail+": the demo sets only the gateway endpoint config key")
		require(hosts != nil, detail+": expected a hosts array of strings")
		development := slices.Contains(dev, sim.Host)
		require(development || slices.Contains(hosts, sim.Hostname()), detail+": domain_forbidden")
		require(development || sim.Scheme == "https", detail+": https_required")
	}
}
