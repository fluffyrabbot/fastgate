package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"fastgate/decision-service/internal/config"
	"gopkg.in/yaml.v3"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return root
}

func renderKustomize(t *testing.T, dir string) []map[string]any {
	t.Helper()
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Fatalf("kubectl is required to validate k8s manifests: %v", err)
	}
	cmd := exec.Command(kubectl, "kustomize", dir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("kubectl kustomize %s failed: %v\nstderr: %s", dir, err, stderr.String())
	}

	var docs []map[string]any
	dec := yaml.NewDecoder(&stdout)
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode YAML from %s: %v", dir, err)
		}
		if len(doc) > 0 {
			docs = append(docs, doc)
		}
	}
	if len(docs) == 0 {
		t.Fatalf("kubectl kustomize %s rendered zero documents", dir)
	}
	return docs
}

func asMap(t *testing.T, v any, label string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s: expected map, got %T", label, v)
	}
	return m
}

func asSlice(t *testing.T, v any, label string) []any {
	t.Helper()
	s, ok := v.([]any)
	if !ok {
		t.Fatalf("%s: expected slice, got %T", label, v)
	}
	return s
}

func freshSecret(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func docKindName(doc map[string]any) (string, string) {
	kind, _ := doc["kind"].(string)
	meta, _ := doc["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	return kind, name
}

func TestK8sManifests(t *testing.T) {
	root := repoRoot(t)

	variants := []struct {
		name           string
		relDir         string
		wantScheme     string
		wantDiffBits   int
		wantEnforce    bool
		wantLogLevel   string
		wantTLSEnabled bool
		wantCookieSec  bool
	}{
		{
			name:           "base",
			relDir:         "k8s/base",
			wantScheme:     "HTTPS",
			wantDiffBits:   16,
			wantEnforce:    true,
			wantLogLevel:   "info",
			wantTLSEnabled: true,
			wantCookieSec:  true,
		},
		{
			name:           "production",
			relDir:         "k8s/overlays/production",
			wantScheme:     "HTTPS",
			wantDiffBits:   18,
			wantEnforce:    true,
			wantLogLevel:   "info",
			wantTLSEnabled: true,
			wantCookieSec:  true,
		},
		{
			name:           "development",
			relDir:         "k8s/overlays/development",
			wantScheme:     "HTTP",
			wantDiffBits:   12,
			wantEnforce:    false,
			wantLogLevel:   "debug",
			wantTLSEnabled: false,
			wantCookieSec:  false,
		},
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			docs := renderKustomize(t, filepath.Join(root, tc.relDir))

			var configYAML string
			var deployment map[string]any
			var netpol map[string]any
			var sa map[string]any
			var svc map[string]any
			var sm map[string]any
			var promRule map[string]any

			for _, doc := range docs {
				kind, name := docKindName(doc)
				switch kind {
				case "Secret":
					t.Fatalf("FG-16: rendered manifest must not emit Secret %q", name)
				case "Role", "RoleBinding":
					t.Fatalf("FG-47: rendered manifest must not emit unused %s %q", kind, name)
				case "ConfigMap":
					if name == "fastgate-config" || strings.HasPrefix(name, "fastgate-config-") {
						data := asMap(t, doc["data"], "ConfigMap.data")
						raw, ok := data["config.yaml"].(string)
						if !ok || strings.TrimSpace(raw) == "" {
							t.Fatalf("FG-40: ConfigMap %q missing data.config.yaml", name)
						}
						configYAML = raw
					}
				case "Deployment":
					if name == "fastgate" {
						deployment = doc
					}
				case "NetworkPolicy":
					if name == "fastgate" {
						netpol = doc
					}
				case "ServiceAccount":
					if name == "fastgate" {
						sa = doc
					}
				case "Service":
					if name == "fastgate" {
						svc = doc
					}
				case "ServiceMonitor":
					if name == "fastgate" {
						sm = doc
					}
				case "PrometheusRule":
					if name == "fastgate-alerts" {
						promRule = doc
					}
				}
			}

			// FG-40, FG-15, H13: ConfigMap loads cleanly via config.Load and validates.
			if configYAML == "" {
				t.Fatal("FG-40: fastgate-config ConfigMap not found")
			}
			for _, removed := range []string{"sliding_window_sec", "max_retries", "bind_addr"} {
				if strings.Contains(configYAML, removed) {
					t.Fatalf("H13: config.yaml still contains removed key %q", removed)
				}
			}
			cfgPath := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(cfgPath, []byte(configYAML), 0600); err != nil {
				t.Fatalf("write temp config.yaml: %v", err)
			}
			t.Setenv("FASTGATE_ALLOW_TEST_KEYS", "")
			t.Setenv(config.TokenSecretEnv, freshSecret(t))
			t.Setenv(config.ClusterSecretEnv, freshSecret(t))
			cfg, err := config.Load(cfgPath)
			if err != nil {
				t.Fatalf("config.Load failed: %v", err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("config.Validate failed: %v", err)
			}
			if len(cfg.Server.TrustedProxies) != 0 {
				t.Fatalf("FG-15: expected empty trusted_proxies, got %v", cfg.Server.TrustedProxies)
			}
			if cfg.Challenge.DifficultyBits != tc.wantDiffBits {
				t.Fatalf("difficulty_bits = %d, want %d", cfg.Challenge.DifficultyBits, tc.wantDiffBits)
			}
			if cfg.Modes.Enforce != tc.wantEnforce {
				t.Fatalf("modes.enforce = %v, want %v", cfg.Modes.Enforce, tc.wantEnforce)
			}
			if cfg.Logging.Level != tc.wantLogLevel {
				t.Fatalf("logging.level = %q, want %q", cfg.Logging.Level, tc.wantLogLevel)
			}
			if cfg.Server.TLSEnabled != tc.wantTLSEnabled {
				t.Fatalf("server.tls_enabled = %v, want %v", cfg.Server.TLSEnabled, tc.wantTLSEnabled)
			}
			if cfg.Cookie.Secure != tc.wantCookieSec {
				t.Fatalf("cookie.secure = %v, want %v", cfg.Cookie.Secure, tc.wantCookieSec)
			}

			// FG-40, FG-41, FG-47, H14, collateral (b): Deployment invariants.
			if deployment == nil {
				t.Fatal("Deployment/fastgate not found")
			}
			tmpl := asMap(t, asMap(t, deployment["spec"], "deployment.spec")["template"], "template")
			tmplMeta := asMap(t, tmpl["metadata"], "template.metadata")
			if ann, ok := tmplMeta["annotations"].(map[string]any); ok {
				for _, key := range []string{"prometheus.io/scrape", "prometheus.io/port", "prometheus.io/path"} {
					if _, exists := ann[key]; exists {
						t.Fatalf("FG-41: stale pod annotation %q still present", key)
					}
				}
			}
			podSpec := asMap(t, tmpl["spec"], "template.spec")
			if initContainers, exists := podSpec["initContainers"]; exists && initContainers != nil {
				if len(asSlice(t, initContainers, "initContainers")) != 0 {
					t.Fatalf("FG-40/H14: Deployment must have zero initContainers")
				}
			}
			podSec := asMap(t, podSpec["securityContext"], "pod.securityContext")
			if _, exists := podSec["allowPrivilegeEscalation"]; exists {
				t.Fatal("collateral (b): pod-level securityContext must not set allowPrivilegeEscalation")
			}
			if automount, ok := podSpec["automountServiceAccountToken"].(bool); !ok || automount {
				t.Fatalf("FG-47: pod automountServiceAccountToken must be false, got %v", podSpec["automountServiceAccountToken"])
			}

			for _, vol := range asSlice(t, podSpec["volumes"], "volumes") {
				vm := asMap(t, vol, "volume")
				if vm["name"] == "secrets" || vm["name"] == "cache" {
					t.Fatalf("H14: unused volume %q still present", vm["name"])
				}
			}

			containers := asSlice(t, podSpec["containers"], "containers")
			if len(containers) != 1 {
				t.Fatalf("expected 1 container, got %d", len(containers))
			}
			c := asMap(t, containers[0], "container")
			cSec := asMap(t, c["securityContext"], "container.securityContext")
			if ape, ok := cSec["allowPrivilegeEscalation"].(bool); !ok || ape {
				t.Fatalf("container allowPrivilegeEscalation must be false, got %v", cSec["allowPrivilegeEscalation"])
			}
			var hasOperatorArg bool
			for _, a := range asSlice(t, c["args"], "container.args") {
				if a == "-operator-listen=127.0.0.1:9091" {
					hasOperatorArg = true
				}
			}
			if !hasOperatorArg {
				t.Fatalf("FG-41: missing -operator-listen=127.0.0.1:9091 arg, got %v", c["args"])
			}
			for _, e := range asSlice(t, c["env"], "container.env") {
				em := asMap(t, e, "env")
				switch em["name"] {
				case "POD_NAME", "POD_NAMESPACE", "POD_IP":
					t.Fatalf("H14: unused env var %q still present", em["name"])
				}
			}
			for _, m := range asSlice(t, c["volumeMounts"], "container.volumeMounts") {
				mm := asMap(t, m, "volumeMount")
				if mm["name"] == "secrets" || mm["name"] == "cache" {
					t.Fatalf("H14: unused volumeMount %q still present", mm["name"])
				}
			}
			for _, probeName := range []string{"livenessProbe", "readinessProbe", "startupProbe"} {
				probe := asMap(t, c[probeName], probeName)
				httpGet := asMap(t, probe["httpGet"], probeName+".httpGet")
				if httpGet["scheme"] != tc.wantScheme {
					t.Fatalf("FG-40: %s scheme = %v, want %s", probeName, httpGet["scheme"], tc.wantScheme)
				}
			}

			// FG-15, H13: NetworkPolicy invariants.
			if netpol == nil {
				t.Fatal("NetworkPolicy/fastgate not found")
			}
			npSpec := asMap(t, netpol["spec"], "netpol.spec")
			ingressRules := asSlice(t, npSpec["ingress"], "netpol.spec.ingress")
			if len(ingressRules) == 0 {
				t.Fatal("NetworkPolicy must declare ingress rules")
			}
			for i, ruleAny := range ingressRules {
				rule := asMap(t, ruleAny, "ingress rule")
				peers := asSlice(t, rule["from"], "ingress.from")
				if len(peers) == 0 {
					t.Fatalf("FG-15: ingress rule %d has empty from", i)
				}
				for j, peerAny := range peers {
					peer := asMap(t, peerAny, "ingress peer")
					ns, hasNS := peer["namespaceSelector"].(map[string]any)
					ps, hasPS := peer["podSelector"].(map[string]any)
					if !hasNS || !hasPS || len(ns) == 0 || len(ps) == 0 {
						t.Fatalf("FG-15: ingress rule %d peer %d must combine non-empty namespaceSelector and podSelector, got %+v", i, j, peer)
					}
				}
			}
			for i, ruleAny := range asSlice(t, npSpec["egress"], "netpol.spec.egress") {
				rule := asMap(t, ruleAny, "egress rule")
				for _, portAny := range asSlice(t, rule["ports"], "egress.ports") {
					port := asMap(t, portAny, "egress port")
					if port["port"] == 7946 {
						t.Fatalf("H13: unused gossip port 7946 still present in egress rule %d", i)
					}
					if port["port"] == 53 {
						peers := asSlice(t, rule["to"], "dns egress.to")
						for _, pAny := range peers {
							peer := asMap(t, pAny, "dns peer")
							ns, hasNS := peer["namespaceSelector"].(map[string]any)
							ps, hasPS := peer["podSelector"].(map[string]any)
							if !hasNS || !hasPS || len(ns) == 0 || len(ps) == 0 {
								t.Fatalf("FG-15: DNS egress peer must combine namespaceSelector and podSelector, got %+v", peer)
							}
						}
					}
				}
			}

			// FG-47: ServiceAccount invariants.
			if sa == nil {
				t.Fatal("ServiceAccount/fastgate not found")
			}
			if automount, ok := sa["automountServiceAccountToken"].(bool); !ok || automount {
				t.Fatalf("FG-47: ServiceAccount automountServiceAccountToken must be false, got %v", sa["automountServiceAccountToken"])
			}

			// FG-45, collateral (c): Service invariants.
			if svc == nil {
				t.Fatal("Service/fastgate not found")
			}
			svcAnn := asMap(t, asMap(t, svc["metadata"], "service.metadata")["annotations"], "service.annotations")
			if svcAnn["service.beta.kubernetes.io/aws-load-balancer-backend-protocol"] != "https" {
				t.Fatalf("collateral (c): expected aws-load-balancer-backend-protocol=https, got %v", svcAnn["service.beta.kubernetes.io/aws-load-balancer-backend-protocol"])
			}
			if svcAnn["service.beta.kubernetes.io/aws-load-balancer-healthcheck-protocol"] != "HTTPS" {
				t.Fatalf("collateral (c): expected aws-load-balancer-healthcheck-protocol=HTTPS, got %v", svcAnn["service.beta.kubernetes.io/aws-load-balancer-healthcheck-protocol"])
			}
			svcSpec := asMap(t, svc["spec"], "service.spec")
			if svcSpec["sessionAffinity"] != "ClientIP" {
				t.Fatalf("FG-45: expected sessionAffinity=ClientIP, got %v", svcSpec["sessionAffinity"])
			}
			affCfg := asMap(t, svcSpec["sessionAffinityConfig"], "sessionAffinityConfig")
			clientIPCfg := asMap(t, affCfg["clientIP"], "clientIP")
			if clientIPCfg["timeoutSeconds"] != 300 {
				t.Fatalf("FG-45: expected timeoutSeconds=300, got %v", clientIPCfg["timeoutSeconds"])
			}

			// FG-41: ServiceMonitor targets isolated operator-metrics port and alerts remain intact.
			if sm == nil {
				t.Fatal("ServiceMonitor/fastgate not found")
			}
			endpoints := asSlice(t, asMap(t, sm["spec"], "sm.spec")["endpoints"], "sm.spec.endpoints")
			if len(endpoints) == 0 || asMap(t, endpoints[0], "endpoint")["port"] != "operator-metrics" {
				t.Fatalf("FG-41: ServiceMonitor must target operator-metrics port, got %+v", endpoints)
			}
			if promRule == nil {
				t.Fatal("PrometheusRule/fastgate-alerts missing")
			}
		})
	}

	// FG-39 / H04: Docker build context and smoke script allowlist embedded policy JSONs and exclude *_test.go.
	dockerignore, err := os.ReadFile(filepath.Join(root, ".dockerignore"))
	if err != nil {
		t.Fatalf("read .dockerignore: %v", err)
	}
	diText := string(dockerignore)
	for _, needle := range []string{
		"!decision-service/internal/policy/decision_tree.json",
		"!decision-service/internal/policy/PROVENANCE.json",
		"decision-service/**/*_test.go",
	} {
		if !strings.Contains(diText, needle) {
			t.Fatalf("FG-39/H04: .dockerignore missing %q", needle)
		}
	}

	smoke, err := os.ReadFile(filepath.Join(root, "tools", "tests", "package-smoke.py"))
	if err != nil {
		t.Fatalf("read package-smoke.py: %v", err)
	}
	smokeText := string(smoke)
	for _, needle := range []string{
		"'decision-service/internal/policy/decision_tree.json'",
		"'decision-service/internal/policy/PROVENANCE.json'",
		"not name.endswith('_test.go')",
	} {
		if !strings.Contains(smokeText, needle) {
			t.Fatalf("FG-39/H04: package-smoke.py missing %q", needle)
		}
	}
}
