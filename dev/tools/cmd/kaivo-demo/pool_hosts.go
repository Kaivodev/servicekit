package main

import (
	"fmt"
	"net/http"
	"path"
)

type poolHosts struct {
	api            string
	cashierOrigins []string
}

func parsePoolHosts(raw []byte, file string) poolHosts {
	var pool struct {
		Schema  int
		Domains []struct {
			Host, Kind    string
			Serial        int64
			InitialWeight *int `json:"initial_weight"`
		}
	}
	require(decodeJSON(raw, &pool) == nil && pool.Schema == 1 && pool.Domains != nil, "invalid domain pool file "+file+" (expected schema 1 and domains)")
	var hosts poolHosts
	seen := make(map[string]bool)
	for _, d := range pool.Domains {
		require(validPublicHost(d.Host) && !seen[d.Host] && d.Serial > 0 && (d.Kind == "api" || d.Kind == "cashier"), "invalid domain entry in "+file)
		seen[d.Host] = true
		if d.InitialWeight != nil {
			require(*d.InitialWeight >= 1 && *d.InitialWeight <= 1000, "invalid initial_weight for "+d.Kind+" host in "+file)
		}
		if d.Kind == "cashier" {
			// Backend can issue links on any cashier activated after bootstrap.
			hosts.cashierOrigins = append(hosts.cashierOrigins, "https://"+d.Host)
		} else if d.InitialWeight != nil && hosts.api == "" {
			// Backend bootstraps weighted entries as active, shared defaults.
			hosts.api = d.Host
		}
	}
	require(hosts.api != "", "domain pool file "+file+" has no default api host with initial_weight")
	require(len(hosts.cashierOrigins) > 0, "domain pool file "+file+" has no cashier host")
	return hosts
}

func (k *kubeEnvironment) readPoolFile(file string) []byte {
	ns := k.namespaces["business"]
	if path.Dir(file) == "/run/kaivo/domain-pool" {
		// The keeper's volume projects each key under its own filename.
		raw, err := k.invoke(k.ctx, nil, "-n", ns, "get", "configmap", "domain-pool", "-o", "json")
		source := "ConfigMap " + ns + "/domain-pool"
		if err != nil {
			stop("cannot read %s from %s: %v", file, source, err)
		}
		var cm struct{ Data map[string]string }
		require(decodeJSON(raw, &cm) == nil, "invalid "+source+" for "+file)
		value := cm.Data[path.Base(file)]
		require(value != "", "missing "+file+" in "+source)
		return []byte(value)
	}
	// A file elsewhere in the backend container can have the same basename.
	raw, err := k.invoke(k.ctx, nil, "-n", ns, "exec", "deployment/backend", "-c", "backend", "--", "cat", "--", file)
	if err != nil {
		stop("cannot read domain pool file %s in backend: %v", file, err)
	}
	return raw
}

func (b *browser) sendEPay(req *http.Request, path, host string) (int, []byte, http.Header) {
	poolHost := ""
	if host == "" {
		poolHost = b.d.pool.api
		host = poolHost
	}
	res, err := b.doEPay(req, host)
	code, body, headers := b.response(req, path, res, err)
	checkEPayPool(poolHost, code, headers)
	return code, body, headers
}

func (b *browser) doEPay(req *http.Request, host string) (*http.Response, error) {
	if host != "" {
		req.Host = host
	}
	return b.d.doHTTP(localHTTP, req)
}

// Backend owns the current ingress assignment. Stop on a rotation hint even
// when the response body is incomplete and the create could otherwise be retried.
func checkEPayPool(host string, code int, headers http.Header) {
	if msg := epayPoolProblem(host, code, headers); msg != "" {
		stop("%s", msg)
	}
}

func epayPoolProblem(host string, code int, headers http.Header) string {
	if host == "" {
		return ""
	}
	if headers.Get("Kaivo-API-Base") != "" {
		return fmt.Sprintf("EPay host %s returned Kaivo-API-Base (HTTP %d). Check the current ingress assignment and order outcome before retrying", host, code)
	}
	if code == http.StatusMisdirectedRequest {
		return fmt.Sprintf("EPay host %s returned HTTP 421. Check the current ingress state and merchant assignment", host)
	}
	return ""
}
