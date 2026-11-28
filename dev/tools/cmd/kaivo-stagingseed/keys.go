package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Kaivodev/servicekit/signing"
)

func pemDER(value, kind string) []byte {
	raw := bytes.TrimSpace([]byte(value))
	// pem.Decode alone skips leading text and malformed PEM blocks.
	header, _, _ := bytes.Cut(raw, []byte("\n"))
	if string(bytes.TrimSuffix(header, []byte("\r"))) != "-----BEGIN "+kind+"-----" || bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil
	}
	return block.Bytes
}

func invalid(id objectID, key string) error {
	return fmt.Errorf("invalid or conflicting %s/%s %s", id.namespace, id.name, key)
}

func (m materials) published(name string) bool {
	for _, id := range registries {
		if _, ok := m[id][name]; ok {
			return true
		}
	}
	return false
}

func signingKey(old materials, id objectID, file, publicFile string) (*ecdsa.PrivateKey, string, error) {
	if value, ok := old[id][file]; ok {
		parsed, err := x509.ParsePKCS8PrivateKey(pemDER(value, "PRIVATE KEY"))
		key, ok := parsed.(*ecdsa.PrivateKey)
		if err != nil || !ok || key.Curve != elliptic.P256() {
			return nil, "", invalid(id, file)
		}
		return key, value, nil
	}
	_, localPublic := old[id][publicFile]
	if localPublic || old.published(publicFile) {
		return nil, "", fmt.Errorf("%s/%s %s missing for registered public key", id.namespace, id.name, file)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", errors.New("generate signing key failed")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", errors.New("encode signing key failed")
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func publicKeyPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

type legacyPEMCheck func(fields, crypto.PublicKey) bool

func publishPEM(old, result materials, name string, key crypto.PublicKey, allowLegacy legacyPEMCheck) error {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return errors.New("encode public key failed")
	}
	value := publicKeyPEM(der)
	for _, id := range registries {
		if saved, ok := old[id][name]; ok {
			savedDER := pemDER(saved, "PUBLIC KEY")
			if !bytes.Equal(savedDER, der) {
				pub, err := x509.ParsePKIXPublicKey(savedDER)
				if err != nil || allowLegacy == nil || !allowLegacy(old[id], pub) {
					return invalid(id, name)
				}
			}
		}
		result[id][name] = value
	}
	return nil
}

// Each namespace transitions independently during server-side apply. A report
// registry already containing a KMS kid rules out the legacy PEM exception.
func unmigratedReport(legacy *ecdsa.PublicKey) legacyPEMCheck {
	return func(data fields, pub crypto.PublicKey) bool {
		saved, exists := data[reportRegistry]
		return legacy.Equal(pub) && (!exists || registrySubset(saved, publicKeys{"ledger-report-dev": legacy}, true))
	}
}

func epayKey(old, result materials, kms *kmsMaterials) error {
	holders := []objectID{backendPrivate, iamPrivate, paymentPrivate}
	const file = "epay.der"
	var key *rsa.PrivateKey
	var der string
	for _, id := range holders {
		value, ok := old[id][file]
		if !ok {
			continue
		}
		parsed, err := x509.ParsePKCS8PrivateKey([]byte(value))
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if err != nil || !ok || rsaKey.N.BitLen() < 2048 || rsaKey.Validate() != nil {
			return invalid(id, file)
		}
		if key != nil && der != value {
			return invalid(id, file)
		}
		key, der = rsaKey, value
	}
	if key == nil {
		if old.published(platformPEM) {
			return errors.New("EPay private key missing for registered public key")
		}
		var err error
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return errors.New("generate EPay key failed")
		}
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return errors.New("encode EPay key failed")
		}
		der = string(raw)
	}
	for _, id := range holders {
		result[id][file] = der
	}
	return publishPlatformPEM(old, result, &key.PublicKey, kms)
}

// The platform key has no JWKS kid. Record its version in the same ConfigMap
// as its PEM so one namespace can migrate even if another is still on epay.der.
const platformVersionFile = "platform-kms-version"

func publishPlatformPEM(old, result materials, dev *rsa.PublicKey, kms *kmsMaterials) error {
	if kms == nil || kms.platformKey == nil {
		if old.published(platformVersionFile) {
			return errors.New("registered KMS platform key missing from spec")
		}
		return publishPEM(old, result, platformPEM, dev, nil)
	}
	for _, id := range registries {
		if version, migrated := old[id][platformVersionFile]; migrated {
			if version != kms.platformVersion {
				return invalid(id, platformVersionFile)
			}
			if _, present := old[id][platformPEM]; !present {
				return invalid(id, platformPEM)
			}
		}
		result[id][platformVersionFile] = kms.platformVersion
	}
	return publishPEM(old, result, platformPEM, kms.platformKey, func(data fields, pub crypto.PublicKey) bool {
		_, migrated := data[platformVersionFile]
		return !migrated && dev.Equal(pub)
	})
}

var devSigningKeys = []struct {
	id                    objectID
	file, publicFile, kid string
}{
	{iamPrivate, "signing.pem", "iam.jwks", "iam-dev"},
	{paymentPrivate, "signing.pem", "payment.jwks", "payment-dev"},
	{ledgerPrivate, "signing.pem", "ledger.jwks", "ledger-dev"},
	{collectionPrivate, "signing.pem", "collection.jwks", "collection-dev"},
	{reconPrivate, "signing.pem", "reconciliation.jwks", "reconciliation-dev"},
	{ledgerPrivate, "report.pem", reportPEM, "ledger-report-dev"},
}

func seedKeys(old, result materials, kms *kmsMaterials) error {
	if err := epayKey(old, result, kms); err != nil {
		return err
	}
	expected := map[string]publicKeys{}
	if kms != nil {
		for name, keys := range kms.registries {
			expected[name] = maps.Clone(keys)
		}
	}
	var seen []*ecdsa.PublicKey
	for _, service := range devSigningKeys {
		key, value, err := signingKey(old, service.id, service.file, service.publicFile)
		if err != nil {
			return err
		}
		for _, used := range seen {
			if used.Equal(&key.PublicKey) {
				return invalid(service.id, service.file)
			}
		}
		seen = append(seen, &key.PublicKey)
		result[service.id][service.file] = value
		name := service.publicFile
		if name == reportPEM {
			current := &key.PublicKey
			var legacy legacyPEMCheck
			if kms != nil && kms.reportKID != "" {
				current = expected[reportRegistry][kms.reportKID]
				legacy = unmigratedReport(&key.PublicKey)
			}
			if err := publishPEM(old, result, name, current, legacy); err != nil {
				return err
			}
			if kms == nil {
				continue
			}
			name = reportRegistry
		}
		if expected[name] == nil {
			expected[name] = publicKeys{}
		}
		expected[name][service.kid] = &key.PublicKey
	}
	return publishRegistries(old, result, expected, kms)
}

func publishRegistries(old, result materials, expected map[string]publicKeys, kms *kmsMaterials) error {
	if kms != nil {
		for _, id := range registries {
			for name := range old[id] {
				if strings.HasSuffix(name, ".jwks") && expected[name] == nil {
					return fmt.Errorf("unexpected signing registry in %s/%s", id.namespace, id.name)
				}
			}
		}
	}
	for name, keys := range expected {
		kmsRegistry := kms != nil && (kms.registries[name] != nil || name == reportRegistry)
		jwks, err := signing.MarshalJWKS(keys)
		if err != nil {
			return errors.New("encode signing registry failed")
		}
		destinations := registries
		if name == "collection.jwks" {
			destinations = append(slices.Clone(registries), collectionPrivate)
		}
		for _, id := range destinations {
			if saved, ok := old[id][name]; ok && !registrySubset(saved, keys, kmsRegistry) {
				return invalid(id, name)
			}
			result[id][name] = string(jwks)
		}
	}
	return nil
}

func registrySubset(saved string, allowed publicKeys, kmsRegistry bool) bool {
	if kmsRegistry && !jsontext.Value(saved).IsValid() {
		return false
	}
	// Receivers require at least one key. A well-formed empty set in a registry
	// being seeded from KMS can still be filled with its expected keys.
	registry, err := signing.ParseJWKS([]byte(saved))
	if err != nil {
		var set struct {
			Keys []jsontext.Value `json:"keys"`
		}
		return kmsRegistry && json.Unmarshal([]byte(saved), &set) == nil && set.Keys != nil && len(set.Keys) == 0
	}
	matched := 0
	for kid, key := range allowed {
		if existing, found := registry.Lookup(kid); found {
			if !existing.Equal(key) {
				return false
			}
			matched++
		}
	}
	return matched == registry.Len()
}

func randomBytes() []byte {
	var key [32]byte
	rand.Read(key[:])
	return key[:]
}

func encoded32(encoding *base64.Encoding, s string) bool {
	b, err := encoding.DecodeString(s)
	return err == nil && len(b) == 32 && encoding.EncodeToString(b) == s
}

func randomHex() string    { return hex.EncodeToString(randomBytes()) }
func randomURL() string    { return base64.RawURLEncoding.EncodeToString(randomBytes()) }
func randomBase64() string { return base64.StdEncoding.EncodeToString(randomBytes()) }

func opaqueKeys(old, result materials) error {
	isURL := func(s string) bool { return encoded32(base64.RawURLEncoding, s) }
	raw := func() string { return string(randomBytes()) }
	isRaw := func(s string) bool { return len(s) == 32 }
	iam := []objectID{iamPrivate}
	backend := []objectID{backendPrivate}
	bots := []objectID{backendPrivate, fixturePrivate}
	for _, spec := range []struct {
		holders      []objectID
		name, prefix string
		generate     func() string
		valid        func(string) bool
	}{
		{iam, "sealer.key", "", raw, isRaw},
		{iam, "data-key", "", randomBase64, func(s string) bool { return encoded32(base64.StdEncoding, s) }},
		{backend, "portal-cookie-key", "", randomURL, isURL},
		{backend, "telegram-webhook-secret", "", randomURL, isURL},
		{backend, "telegram-upstream-webhook-secret", "", randomURL, isURL},
		{bots, "bot-token", "10001:", randomURL, isURL},
		{bots, "upstream-bot-token", "10002:", randomURL, isURL},
	} {
		var value string
		for _, id := range spec.holders {
			saved, ok := old[id][spec.name]
			if !ok {
				continue
			}
			suffix, ok := strings.CutPrefix(saved, spec.prefix)
			if !ok || !spec.valid(suffix) || (value != "" && value != saved) {
				return invalid(id, spec.name)
			}
			value = saved
		}
		if value == "" {
			value = spec.prefix + spec.generate()
		}
		for _, id := range spec.holders {
			result[id][spec.name] = value
		}
	}
	if result[backendPrivate]["telegram-upstream-webhook-secret"] == result[backendPrivate]["telegram-webhook-secret"] {
		return invalid(backendPrivate, "telegram-upstream-webhook-secret")
	}
	return nil
}
