package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

func coverageFile(now time.Time) string {
	return jsonFile(map[string]any{"covered": true, "as_of": stamp(now), "expires_at": stamp(now.Add(time.Hour))})
}

func coverage(out io.Writer, now time.Time, apply bool, dir string) error {
	if os.Getenv("AIPAY_ENVIRONMENT") != "development" {
		return errors.New("coverage requires AIPAY_ENVIRONMENT=development")
	}
	ns := namespace(recon)
	if !validLabel(ns) {
		return errors.New("invalid AIPAY_DEMO_NS_RECONCILIATION")
	}
	body, err := json.Marshal(manifest{APIVersion: "v1", Kind: configMap, Metadata: metadata{Name: reconInputs.name, Namespace: ns},
		Data: fields{"coverage.json": coverageFile(now)}})
	if err != nil {
		return errors.New("could not encode coverage manifest")
	}
	if !apply {
		_, err := out.Write(append(body, '\n'))
		if err != nil {
			return errors.New("write coverage manifest failed")
		}
		return nil
	}
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	n, err := strconv.ParseUint(port, 10, 16)
	if host == "" || strings.ContainsAny(host, "/@?#%[]") || err != nil || n == 0 {
		return errors.New("coverage apply requires a Kubernetes service host and port")
	}
	endpoint := url.URL{Scheme: "https", Host: net.JoinHostPort(host, port),
		Path: "/api/v1/namespaces/" + ns + "/configmaps/" + reconInputs.name, RawQuery: "fieldManager=kaivo-coverage&force=true"}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid Kubernetes service account CA")
	}
	token, err := os.ReadFile(filepath.Join(dir, "token"))
	if err != nil || len(bytes.TrimSpace(token)) == 0 {
		return errors.New("missing Kubernetes service account token")
	}
	req, err := http.NewRequest(http.MethodPatch, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid Kubernetes service endpoint")
	}
	req.Header.Set("Content-Type", "application/apply-patch+yaml")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	res, err := client.Do(req)
	if err != nil {
		return errors.New("coverage apply request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("coverage apply HTTP %d", res.StatusCode)
	}
	_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if err != nil {
		return errors.New("coverage apply response read failed")
	}
	return nil
}
