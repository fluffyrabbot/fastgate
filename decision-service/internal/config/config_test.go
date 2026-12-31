package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	productionTemplate = "../../../config.production.yaml"
	developmentConfig  = "../../../config.yaml"
	exampleConfig      = "../../config.example.yaml"
	freshSecret        = "q2Hk6v9hY3pW1nC8tR5uX0zA7bE4dG2jL6mN9sV3wQ8="
	otherFreshSecret   = "Zm9yZ2V0LW1lLW5vdC10aGlzLWlzLWEtZnJlc2gta2V5"
)

func clearSecretEnv(t *testing.T) {
	t.Helper()
	t.Setenv(TokenSecretEnv, "")
	t.Setenv(ClusterSecretEnv, "")
	t.Setenv(InternalAuthTokenEnv, "")
	t.Setenv(TaxiiPasswordEnv, "")
	t.Setenv(TaxiiTokenEnv, "")
	t.Setenv("FASTGATE_ALLOW_TEST_KEYS", "")
}

func TestProductionTemplateHoldsNoSecrets(t *testing.T) {
	clearSecretEnv(t)
	cfg, err := Load(productionTemplate)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for kid, key := range cfg.Token.Keys {
		if key != "" {
			t.Errorf("token.keys[%s] is set in the committed template", kid)
		}
	}
	if cfg.Cluster.SecretKey != "" {
		t.Error("cluster.secret_key is set in the committed template")
	}
}

func TestSecretEnvFillsProductionTemplate(t *testing.T) {
	clearSecretEnv(t)
	t.Setenv(TokenSecretEnv, freshSecret)
	t.Setenv(ClusterSecretEnv, otherFreshSecret)
	cfg, err := Load(productionTemplate)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Token.Keys[cfg.Token.CurrentKID]; got != freshSecret {
		t.Errorf("token key = %q, want value of %s", got, TokenSecretEnv)
	}
	if cfg.Cluster.SecretKey != otherFreshSecret {
		t.Errorf("cluster.secret_key = %q, want value of %s", cfg.Cluster.SecretKey, ClusterSecretEnv)
	}
}

func TestValidateIndependentWriteAndProxyTimeouts(t *testing.T) {
	clearSecretEnv(t)
	t.Setenv(TokenSecretEnv, freshSecret)
	t.Setenv(ClusterSecretEnv, otherFreshSecret)
	cfg, err := Load(productionTemplate)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		writeMs, proxyMs int
		invalidField     string
	}{
		{1, 300_000, ""},
		{300_000, 1, ""},
		{0, 100, "server.write_timeout_ms"},
		{300_001, 100, "server.write_timeout_ms"},
		{100, 0, "proxy.timeout_ms"},
		{100, 300_001, "proxy.timeout_ms"},
	} {
		cfg.Server.WriteTimeoutMs = tc.writeMs
		cfg.Proxy.TimeoutMs = tc.proxyMs
		err := cfg.Validate()
		if tc.invalidField == "" {
			if err != nil {
				t.Errorf("write=%d proxy=%d: %v", tc.writeMs, tc.proxyMs, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.invalidField) {
			t.Errorf("write=%d proxy=%d: Validate() = %v, want invalid field %q", tc.writeMs, tc.proxyMs, err, tc.invalidField)
		}
	}
}

func TestValidateRejectsEmptyTokenKey(t *testing.T) {
	clearSecretEnv(t)
	t.Setenv(ClusterSecretEnv, freshSecret)
	cfg, err := Load(productionTemplate)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), TokenSecretEnv) {
		t.Fatalf("Validate() = %v, want an error naming %s", err, TokenSecretEnv)
	}
}

func TestValidateRejectsEmptyClusterSecret(t *testing.T) {
	clearSecretEnv(t)
	t.Setenv(TokenSecretEnv, freshSecret)
	cfg, err := Load(productionTemplate)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), ClusterSecretEnv) {
		t.Fatalf("Validate() = %v, want an error naming %s", err, ClusterSecretEnv)
	}
}

func TestValidateRejectsPublishedKeys(t *testing.T) {
	for key, name := range publishedKeys {
		t.Run(name, func(t *testing.T) {
			clearSecretEnv(t)
			t.Setenv(TokenSecretEnv, key)
			t.Setenv(ClusterSecretEnv, freshSecret)
			cfg, err := Load(developmentConfig)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			err = cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("Validate() = %v, want rejection of %s", err, name)
			}
		})
	}
}

func TestExampleConfigHoldsNoSecrets(t *testing.T) {
	clearSecretEnv(t)
	cfg, err := Load(exampleConfig)
	if err != nil {
		t.Fatalf("Load(%s): %v", exampleConfig, err)
	}
	for kid, key := range cfg.Token.Keys {
		if key != "" {
			t.Errorf("token.keys[%s] must be empty in config.example.yaml", kid)
		}
	}
}

func TestValidateRejectsExampleKeyAndAllBase64Variants(t *testing.T) {
	const exampleKey = "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA"
	if _, ok := publishedKeys[exampleKey]; !ok {
		t.Fatal("example key missing from publishedKeys")
	}

	encs := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for key, name := range publishedKeys {
		raw, err := decodeSecretBytes(key)
		if err != nil {
			t.Fatalf("published key %q failed to decode: %v", name, err)
		}
		for i, enc := range encs {
			variant := enc.EncodeToString(raw)
			clearSecretEnv(t)
			t.Setenv(TokenSecretEnv, variant)
			t.Setenv(ClusterSecretEnv, freshSecret)
			cfg, err := Load(developmentConfig)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			err = cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("key %s variant %d (%q): Validate() = %v, want rejection", name, i, variant, err)
			}
		}
	}
}

func TestValidateRejectsPlaceholderSecret(t *testing.T) {
	candidates := []string{
		"REPLACE_WITH_ACTUAL_SECRET",
		"replace_with_actual_secret",
		base64.RawURLEncoding.EncodeToString([]byte("REPLACE_WITH_ACTUAL_SECRET")),
		base64.StdEncoding.EncodeToString([]byte("REPLACE_WITH_ACTUAL_SECRET")),
	}
	for _, cand := range candidates {
		clearSecretEnv(t)
		t.Setenv(TokenSecretEnv, cand)
		t.Setenv(ClusterSecretEnv, freshSecret)
		cfg, err := Load(developmentConfig)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "placeholder") {
			t.Fatalf("token placeholder %q: got %v, want placeholder rejection", cand, err)
		}

		clearSecretEnv(t)
		t.Setenv(TokenSecretEnv, freshSecret)
		t.Setenv(ClusterSecretEnv, cand)
		cfg, err = Load(developmentConfig)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "placeholder") {
			t.Fatalf("cluster placeholder %q: got %v, want placeholder rejection", cand, err)
		}
	}
}

func TestValidateRejectsHTTPThreatIntelPeerInEnforceMode(t *testing.T) {
	clearSecretEnv(t)
	t.Setenv(TokenSecretEnv, freshSecret)
	t.Setenv(ClusterSecretEnv, otherFreshSecret)
	cfg, err := Load(developmentConfig)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg.ThreatIntel.Enabled = true
	cfg.ThreatIntel.CacheCapacity = 10000
	cfg.ThreatIntel.Peers = []ThreatIntelPeer{
		{
			Name:         "peer1",
			URL:          "http://peer.example.com/taxii2",
			CollectionID: "fastgate",
		},
	}

	cfg.Modes.Enforce = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected https:// error in enforce mode, got %v", err)
	}

	cfg.Modes.Enforce = false
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected http:// peer allowed in observe mode, got %v", err)
	}

	cfg.Modes.Enforce = true
	cfg.ThreatIntel.Peers[0].URL = "https://peer.example.com/taxii2"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected https:// peer accepted in enforce mode, got %v", err)
	}
}

func TestLoadRejectsUnknownYAMLFields(t *testing.T) {
	clearSecretEnv(t)
	dir := t.TempDir()
	cases := []struct {
		name string
		yaml string
	}{
		{"unknown_top_level", "version: v1\nunknown_key: true\n"},
		{"removed_max_retries", "version: v1\nchallenge:\n  max_retries: 2\n"},
		{"removed_store_capacity", "version: v1\nchallenge:\n  store_capacity: 1000\n"},
		{"removed_cluster_bind_addr", "version: v1\ncluster:\n  bind_addr: \"0.0.0.0:7946\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(p); err == nil {
				t.Fatalf("Load accepted YAML with unknown field (%s)", tc.name)
			}
		})
	}
}

func TestLoadStage2FieldsAndEnv(t *testing.T) {
	clearSecretEnv(t)
	t.Setenv(InternalAuthTokenEnv, "internal-secret-token")
	t.Setenv(TaxiiPasswordEnv, "taxii-pass")
	t.Setenv(TaxiiTokenEnv, "taxii-bearer")
	dir := t.TempDir()
	p := filepath.Join(dir, "cfg.yaml")
	content := `version: v1
policy:
  policy_epoch: "2026-12"
webauthn:
  trusted_attestation_roots_file: "/etc/fastgate/roots.pem"
proxy:
  routes:
    - host: "admin.example.com"
      origin: "http://localhost:9000"
      audience: "admin-origin"
threat_intel:
  server_auth:
    username: "peer"
`
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.InternalAuthToken != "internal-secret-token" {
		t.Errorf("InternalAuthToken = %q", cfg.Server.InternalAuthToken)
	}
	if cfg.Policy.PolicyEpoch != "2026-12" {
		t.Errorf("PolicyEpoch = %q", cfg.Policy.PolicyEpoch)
	}
	if cfg.WebAuthn.TrustedAttestationRootsFile != "/etc/fastgate/roots.pem" {
		t.Errorf("TrustedAttestationRootsFile = %q", cfg.WebAuthn.TrustedAttestationRootsFile)
	}
	if len(cfg.Proxy.Routes) != 1 || cfg.Proxy.Routes[0].Audience != "admin-origin" {
		t.Errorf("Proxy.Routes = %+v", cfg.Proxy.Routes)
	}
	if cfg.ThreatIntel.ServerAuth.Username != "peer" ||
		cfg.ThreatIntel.ServerAuth.Password != "taxii-pass" ||
		cfg.ThreatIntel.ServerAuth.BearerToken != "taxii-bearer" {
		t.Errorf("ServerAuth = %+v", cfg.ThreatIntel.ServerAuth)
	}
}
