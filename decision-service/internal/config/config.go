package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type ServerCfg struct {
	Listen            string       `yaml:"listen"`
	InternalAuthToken string       `yaml:"internal_auth_token"`
	TLSEnabled        bool         `yaml:"tls_enabled"`
	TLSCertFile       string       `yaml:"tls_cert_file"`
	TLSKeyFile        string       `yaml:"tls_key_file"`
	ReadTimeoutMs     int          `yaml:"read_timeout_ms"`
	WriteTimeoutMs    int          `yaml:"write_timeout_ms"` // Default for local endpoints. The integrated proxy sets its own deadline.
	TrustedProxies    []string     `yaml:"trusted_proxies"`  // CIDR ranges of trusted proxies (e.g., ["10.0.0.0/8", "172.16.0.0/12"])
	TrustedProxyCIDRs []*net.IPNet `yaml:"-"`                // Parsed CIDR ranges (populated during Load)
}

type ModesCfg struct {
	Enforce     bool `yaml:"enforce"`
	FailOpen    bool `yaml:"fail_open"`
	UnderAttack bool `yaml:"under_attack"`
}

type CookieCfg struct {
	Name      string `yaml:"name"`
	Domain    string `yaml:"domain"`
	Path      string `yaml:"path"`
	MaxAgeSec int    `yaml:"max_age_sec"`
	SameSite  string `yaml:"same_site"` // Lax | None
	Secure    bool   `yaml:"secure"`
	HTTPOnly  bool   `yaml:"http_only"`
}

type TokenCfg struct {
	Alg        string            `yaml:"alg"`
	Keys       map[string]string `yaml:"keys"`
	CurrentKID string            `yaml:"current_kid"`
	Issuer     string            `yaml:"issuer"`
	SkewSec    int               `yaml:"skew_sec"`
}

type PathRule struct {
	Pattern string `yaml:"pattern"`
	Base    int    `yaml:"base"`
	Re      *regexp.Regexp
}

type PolicyCfg struct {
	ChallengeThreshold int        `yaml:"challenge_threshold"`
	BlockThreshold     int        `yaml:"block_threshold"`
	PolicyEpoch        string     `yaml:"policy_epoch"`
	Paths              []PathRule `yaml:"paths"`
	IPRPSThreshold     int        `yaml:"ip_rps_threshold"`
	TokenRPSThreshold  int        `yaml:"token_rps_threshold"`
	WSConcurrency      struct {
		PerIP    int `yaml:"per_ip"`
		PerToken int `yaml:"per_token"`
	} `yaml:"ws_concurrency_limits"`
}

type ChallengeCfg struct {
	DifficultyBits int     `yaml:"difficulty_bits"`
	TTLSec         int     `yaml:"ttl_sec"`
	NonceRPSLimit  float64 `yaml:"nonce_rps_limit"` // Per-IP RPS limit for /challenge/nonce
	RetryAfterSec  int     `yaml:"retry_after_sec"` // Retry-After header value
}

type LoggingCfg struct {
	Level string `yaml:"level"` // info|debug
}

type WebAuthnCfg struct {
	Enabled                     bool     `yaml:"enabled"`
	RPID                        string   `yaml:"rp_id"`
	RPName                      string   `yaml:"rp_name"`
	RPOrigins                   []string `yaml:"rp_origins"`
	TTLSec                      int      `yaml:"ttl_sec"`
	TrustedAttestationRootsFile string   `yaml:"trusted_attestation_roots_file"`
}

type ThreatIntelServerAuthCfg struct {
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
	BearerToken string `yaml:"bearer_token"`
}

type ThreatIntelPeer struct {
	Name            string `yaml:"name"`
	URL             string `yaml:"url"`
	CollectionID    string `yaml:"collection_id"`
	Username        string `yaml:"username"`
	Password        string `yaml:"password"`
	PollIntervalSec int    `yaml:"poll_interval_sec"`
}

type ThreatIntelCfg struct {
	Enabled       bool                     `yaml:"enabled"`
	CacheCapacity int                      `yaml:"cache_capacity"`
	ServerAuth    ThreatIntelServerAuthCfg `yaml:"server_auth"`
	Peers         []ThreatIntelPeer        `yaml:"peers"`
	AutoPublish   struct {
		Enabled       bool `yaml:"enabled"`
		MinConfidence int  `yaml:"min_confidence"`
		TTLHours      int  `yaml:"ttl_hours"`
	} `yaml:"auto_publish"`
}

type ProxyRoute struct {
	Host     string `yaml:"host"`
	Path     string `yaml:"path"`
	Origin   string `yaml:"origin"`
	Audience string `yaml:"audience"`
	PathRe   *regexp.Regexp
}

type ProxyCfg struct {
	Enabled             bool         `yaml:"enabled"`
	Mode                string       `yaml:"mode"`
	Origin              string       `yaml:"origin"`
	Routes              []ProxyRoute `yaml:"routes"`
	ChallengePath       string       `yaml:"challenge_path"`
	TimeoutMs           int          `yaml:"timeout_ms"` // Includes uploads and WebSocket handshakes. Upgraded tunnels have no request deadline.
	IdleTimeoutMs       int          `yaml:"idle_timeout_ms"`
	MaxIdleConns        int          `yaml:"max_idle_conns"`
	MaxIdleConnsPerHost int          `yaml:"max_idle_conns_per_host"`
	MaxConnsPerHost     int          `yaml:"max_conns_per_host"`
	MaxBodySizeMB       int          `yaml:"max_body_size_mb"`

	// Circuit breaker configuration
	CircuitBreaker struct {
		Enabled                 bool `yaml:"enabled"`
		FailureThreshold        int  `yaml:"failure_threshold"`
		SuccessThreshold        int  `yaml:"success_threshold"`
		TimeoutSec              int  `yaml:"timeout_sec"`
		MinimumRequestThreshold int  `yaml:"minimum_request_threshold"`
	} `yaml:"circuit_breaker"`
}

// ClusterCfg defines the Sovereign Mesh configuration.
type ClusterCfg struct {
	Enabled   bool   `yaml:"enabled"`
	SecretKey string `yaml:"secret_key"` // Shared secret (32-byte base64)
}

type Config struct {
	Version     string         `yaml:"version"`
	Server      ServerCfg      `yaml:"server"`
	Cluster     ClusterCfg     `yaml:"cluster"` // New!
	Modes       ModesCfg       `yaml:"modes"`
	Cookie      CookieCfg      `yaml:"cookie"`
	Token       TokenCfg       `yaml:"token"`
	Policy      PolicyCfg      `yaml:"policy"`
	Challenge   ChallengeCfg   `yaml:"challenge"`
	Logging     LoggingCfg     `yaml:"logging"`
	WebAuthn    WebAuthnCfg    `yaml:"webauthn"`
	ThreatIntel ThreatIntelCfg `yaml:"threat_intel"`
	Proxy       ProxyCfg       `yaml:"proxy"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if len(bytes.TrimSpace(b)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil {
			return nil, err
		}
	}
	applySecretEnv(&cfg)

	// Version defaults and validation
	if cfg.Version == "" {
		cfg.Version = "v1"
	}
	if cfg.Version != "v1" {
		return nil, fmt.Errorf("unsupported config version: %s (expected v1)", cfg.Version)
	}

	// Server defaults
	if cfg.Server.Listen == "" {
		cfg.Server.Listen = ":8080"
	}
	// Parse trusted proxy CIDR ranges. Empty means trust only the socket peer.
	for _, cidr := range cfg.Server.TrustedProxies {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted_proxies CIDR %q: %w", cidr, err)
		}
		cfg.Server.TrustedProxyCIDRs = append(cfg.Server.TrustedProxyCIDRs, ipNet)
	}
	// Cookie defaults
	if cfg.Cookie.Name == "" {
		cfg.Cookie.Name = "Clearance"
	}
	if cfg.Cookie.Path == "" {
		cfg.Cookie.Path = "/"
	}
	if cfg.Cookie.MaxAgeSec == 0 {
		cfg.Cookie.MaxAgeSec = 21600
	}
	// Token defaults
	if cfg.Token.Alg == "" {
		cfg.Token.Alg = "HS256"
	}
	if cfg.Token.Issuer == "" {
		cfg.Token.Issuer = "fastgate"
	}
	if cfg.Token.SkewSec == 0 {
		cfg.Token.SkewSec = 30
	}
	for i := range cfg.Policy.Paths {
		re, err := regexp.Compile(cfg.Policy.Paths[i].Pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid path pattern %q: %w", cfg.Policy.Paths[i].Pattern, err)
		}
		cfg.Policy.Paths[i].Re = re
	}
	if cfg.Logging.Level == "" {
		cfg.Logging.Level = "info"
	}
	// WebAuthn defaults
	if cfg.WebAuthn.RPName == "" {
		cfg.WebAuthn.RPName = "FastGate"
	}
	if cfg.WebAuthn.TTLSec == 0 {
		cfg.WebAuthn.TTLSec = 60
	}
	// Challenge defaults
	if cfg.Challenge.NonceRPSLimit == 0 {
		cfg.Challenge.NonceRPSLimit = 3.0
	}
	if cfg.Challenge.RetryAfterSec == 0 {
		cfg.Challenge.RetryAfterSec = 2
	}
	// Proxy defaults
	if cfg.Proxy.Mode == "" {
		cfg.Proxy.Mode = "integrated"
	}
	if cfg.Proxy.ChallengePath == "" {
		cfg.Proxy.ChallengePath = "/__uam"
	}
	if cfg.Proxy.TimeoutMs == 0 {
		cfg.Proxy.TimeoutMs = 30000
	}
	if cfg.Proxy.IdleTimeoutMs == 0 {
		cfg.Proxy.IdleTimeoutMs = 90000
	}
	if cfg.Proxy.MaxIdleConns == 0 {
		cfg.Proxy.MaxIdleConns = 100
	}
	if cfg.Proxy.MaxIdleConnsPerHost == 0 {
		cfg.Proxy.MaxIdleConnsPerHost = 20
	}
	if cfg.Proxy.MaxConnsPerHost == 0 {
		cfg.Proxy.MaxConnsPerHost = 100
	}
	if cfg.Proxy.MaxBodySizeMB == 0 {
		cfg.Proxy.MaxBodySizeMB = 100
	}
	// Circuit breaker defaults
	if cfg.Proxy.CircuitBreaker.FailureThreshold == 0 {
		cfg.Proxy.CircuitBreaker.FailureThreshold = 5
	}
	if cfg.Proxy.CircuitBreaker.SuccessThreshold == 0 {
		cfg.Proxy.CircuitBreaker.SuccessThreshold = 2
	}
	if cfg.Proxy.CircuitBreaker.TimeoutSec == 0 {
		cfg.Proxy.CircuitBreaker.TimeoutSec = 30
	}
	if cfg.Proxy.CircuitBreaker.MinimumRequestThreshold == 0 {
		cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 3
	}
	// Compile route path patterns
	for i := range cfg.Proxy.Routes {
		if cfg.Proxy.Routes[i].Path != "" {
			re, err := regexp.Compile(cfg.Proxy.Routes[i].Path)
			if err != nil {
				return nil, fmt.Errorf("invalid proxy route path pattern %q: %w", cfg.Proxy.Routes[i].Path, err)
			}
			cfg.Proxy.Routes[i].PathRe = re
		}
	}
	return &cfg, nil
}

// Environment variables that supply secrets, so they need not be written
// into a configuration file.
const (
	// TokenSecretEnv replaces the token key for token.current_kid.
	TokenSecretEnv = "FASTGATE_TOKEN_SECRET"
	// ClusterSecretEnv replaces cluster.secret_key.
	ClusterSecretEnv = "FASTGATE_CLUSTER_SECRET"
	// InternalAuthTokenEnv sets server.internal_auth_token for NGINX /v1/authz authentication.
	InternalAuthTokenEnv = "FASTGATE_INTERNAL_AUTH_TOKEN"
	// TaxiiPasswordEnv sets threat_intel.server_auth.password.
	TaxiiPasswordEnv = "FASTGATE_TAXII_PASSWORD"
	// TaxiiTokenEnv sets threat_intel.server_auth.bearer_token.
	TaxiiTokenEnv = "FASTGATE_TAXII_TOKEN"
)

const placeholderSecret = "REPLACE_WITH_ACTUAL_SECRET"

var secretEncodings = []*base64.Encoding{
	base64.RawURLEncoding,
	base64.URLEncoding,
	base64.RawStdEncoding,
	base64.StdEncoding,
}

func decodeSecretBytes(s string) ([]byte, error) {
	for _, enc := range secretEncodings {
		if dec, err := enc.DecodeString(s); err == nil {
			return dec, nil
		}
	}
	return nil, errors.New("not valid base64 or base64url")
}

// publishedKeys are secrets that have appeared in this public repository.
// They are rejected unless FASTGATE_ALLOW_TEST_KEYS=true.
var publishedKeys = map[string]string{
	"dGhpc2lzYXRlc3RrZXlkb25vdHVzZWlucHJvZHVjdGlvbg": "default test key",
	"c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA": "config.example.yaml example key",
	"fVh1Q67FXH0UxknQAlD5oY81V7W8Zc/r4kk71fUzL4w=":   "former config.production.yaml example key",
	"9Oe1WU4wl9ZxOGdniVMQdPBUxA4W1W13Pu1J0LXNy9U=":   "former config.production.yaml example key",
	"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=":   "former config.yaml backup key",
	"n2QPMu8s62OVTZyIPnuHs6kA3sQgO1DWywx0kLfpqDA=":   "former config.yaml backup key",
}

var publishedKeyHashes map[[32]byte]string

func init() {
	publishedKeyHashes = make(map[[32]byte]string, len(publishedKeys))
	for key, name := range publishedKeys {
		if dec, err := decodeSecretBytes(key); err == nil {
			publishedKeyHashes[sha256.Sum256(dec)] = name
		}
	}
}

func isPlaceholderSecret(raw string) bool {
	if strings.EqualFold(strings.TrimSpace(raw), placeholderSecret) {
		return true
	}
	if dec, err := decodeSecretBytes(raw); err == nil {
		if strings.EqualFold(strings.TrimSpace(string(dec)), placeholderSecret) {
			return true
		}
	}
	return false
}

func lookupPublishedKey(raw string) (string, bool) {
	if name, ok := publishedKeys[raw]; ok {
		return name, true
	}
	if dec, err := decodeSecretBytes(raw); err == nil {
		if name, ok := publishedKeyHashes[sha256.Sum256(dec)]; ok {
			return name, true
		}
	}
	return "", false
}

func applySecretEnv(cfg *Config) {
	if v := os.Getenv(TokenSecretEnv); v != "" && cfg.Token.CurrentKID != "" {
		if cfg.Token.Keys == nil {
			cfg.Token.Keys = make(map[string]string)
		}
		cfg.Token.Keys[cfg.Token.CurrentKID] = v
	}
	if v := os.Getenv(ClusterSecretEnv); v != "" {
		cfg.Cluster.SecretKey = v
	}
	if v := os.Getenv(InternalAuthTokenEnv); v != "" {
		cfg.Server.InternalAuthToken = v
	}
	if v := os.Getenv(TaxiiPasswordEnv); v != "" {
		cfg.ThreatIntel.ServerAuth.Password = v
	}
	if v := os.Getenv(TaxiiTokenEnv); v != "" {
		cfg.ThreatIntel.ServerAuth.BearerToken = v
	}
}

func (c *Config) CookieMaxAge() time.Duration {
	return time.Duration(c.Cookie.MaxAgeSec) * time.Second
}

// RequestTimeout bounds an HTTP exchange or the handshake of a WebSocket.
func (p ProxyCfg) RequestTimeout() time.Duration {
	return time.Duration(p.TimeoutMs) * time.Millisecond
}

// EffectivePolicyEpoch returns the policy epoch bound into clearance tokens.
// During UnderAttack mode, a distinct ":uam" suffix invalidates pre-attack
// clearances while allowing newly solved UAM clearances to succeed.
func (c *Config) EffectivePolicyEpoch() string {
	if c == nil {
		return ""
	}
	if c.Modes.UnderAttack {
		return c.Policy.PolicyEpoch + ":uam"
	}
	return c.Policy.PolicyEpoch
}

// MatchRouteHost reports whether reqHost matches a configured route host.
// An empty routeHost matches any host; otherwise comparison is case-insensitive
// per RFC 9110 §7.2.
func MatchRouteHost(routeHost, reqHost string) bool {
	return routeHost == "" || strings.EqualFold(reqHost, routeHost)
}

// RouteAudience resolves the configured audience for a multi-origin proxy route
// matching host and canonicalPath using the same conjunction semantics as proxy.
func (c *Config) RouteAudience(host, canonicalPath string) string {
	if c == nil || c.Proxy.Origin != "" {
		return ""
	}
	for _, route := range c.Proxy.Routes {
		if !MatchRouteHost(route.Host, host) {
			continue
		}
		if route.PathRe != nil && !route.PathRe.MatchString(canonicalPath) {
			continue
		}
		return route.Audience
	}
	return ""
}

func (c *Config) Validate() error {
	// SECURITY (FG-16): Always reject placeholder secret literals (raw or base64-encoded).
	if isPlaceholderSecret(c.Cluster.SecretKey) {
		return fmt.Errorf("SECURITY: placeholder secret detected in cluster.secret_key - set %s to a real secret", ClusterSecretEnv)
	}
	for kid, key := range c.Token.Keys {
		if isPlaceholderSecret(key) {
			return fmt.Errorf("SECURITY: placeholder secret detected in token.keys[%s] - set %s to a real secret", kid, TokenSecretEnv)
		}
	}
	if c.Server.InternalAuthToken != "" && isPlaceholderSecret(c.Server.InternalAuthToken) {
		return fmt.Errorf("SECURITY: placeholder secret detected in server.internal_auth_token - set %s to a real secret", InternalAuthTokenEnv)
	}

	// SECURITY (FG-05): Reject known published keys across all base64 encodings.
	// Can be bypassed with FASTGATE_ALLOW_TEST_KEYS=true for development/testing only.
	allowTestKeys := os.Getenv("FASTGATE_ALLOW_TEST_KEYS") == "true"

	if !allowTestKeys {
		if name, ok := lookupPublishedKey(c.Cluster.SecretKey); ok {
			return fmt.Errorf("SECURITY: %s detected in cluster.secret_key - set %s to a new secret (use 'openssl rand -base64 32')", name, ClusterSecretEnv)
		}

		for kid, key := range c.Token.Keys {
			if name, ok := lookupPublishedKey(key); ok {
				return fmt.Errorf("SECURITY: %s detected in token.keys[%s] - set %s to a new secret (use 'openssl rand -base64 32')", name, kid, TokenSecretEnv)
			}
		}
	} else {
		fmt.Println("⚠️  WARNING: Running with FASTGATE_ALLOW_TEST_KEYS=true - test keys are ALLOWED")
		fmt.Println("⚠️  This is UNSAFE for production. Only use for development/testing.")
	}

	// Validate write and proxy budgets independently. The proxy sets its own
	// write deadline with room to send a timeout response after the budget.
	const maxRequestTimeoutMs = 300_000
	if c.Server.ReadTimeoutMs <= 0 || c.Server.ReadTimeoutMs > 60000 {
		return fmt.Errorf("server.read_timeout_ms must be in (0, 60000], got %d", c.Server.ReadTimeoutMs)
	}
	if c.Server.WriteTimeoutMs <= 0 || c.Server.WriteTimeoutMs > maxRequestTimeoutMs {
		return fmt.Errorf("server.write_timeout_ms must be in (0, %d], got %d", maxRequestTimeoutMs, c.Server.WriteTimeoutMs)
	}

	// TLS validation
	if c.Server.TLSEnabled {
		if c.Server.TLSCertFile == "" {
			return errors.New("server.tls_cert_file required when tls_enabled=true")
		}
		if c.Server.TLSKeyFile == "" {
			return errors.New("server.tls_key_file required when tls_enabled=true")
		}
	}

	// SECURITY: Cookie security misconfiguration check
	if c.Cookie.Secure && !c.Server.TLSEnabled {
		if c.Modes.Enforce {
			// In enforce mode, this is a critical misconfiguration
			return errors.New("cookie.secure=true requires server.tls_enabled=true in enforce mode (production)")
		}
		// Still warn in observe/dev mode
		fmt.Println("WARNING: cookie.secure=true but TLS not enabled - cookies won't be sent")
	}

	// Cluster validation
	if c.Cluster.Enabled {
		if c.Cluster.SecretKey == "" {
			return fmt.Errorf("cluster.secret_key required (32-byte base64) - set it in the config file or through %s", ClusterSecretEnv)
		}
	}

	// Policy thresholds
	if c.Policy.BlockThreshold <= c.Policy.ChallengeThreshold {
		return fmt.Errorf("policy.block_threshold (%d) must be > challenge_threshold (%d)", c.Policy.BlockThreshold, c.Policy.ChallengeThreshold)
	}
	if c.Policy.ChallengeThreshold < 0 || c.Policy.BlockThreshold < 0 {
		return fmt.Errorf("policy thresholds must be non-negative")
	}
	if c.Policy.WSConcurrency.PerIP < 0 || c.Policy.WSConcurrency.PerToken < 0 {
		return fmt.Errorf("ws_concurrency_limits must be >= 0")
	}

	// Cookie validation
	switch strings.ToLower(c.Cookie.SameSite) {
	case "lax", "none":
	default:
		return fmt.Errorf("cookie.same_site must be 'Lax' or 'None', got %q", c.Cookie.SameSite)
	}
	if c.Cookie.Domain != "" {
		if !strings.HasPrefix(c.Cookie.Domain, ".") && strings.Contains(c.Cookie.Domain, ".") {
			if strings.ContainsAny(c.Cookie.Domain, " /\\@:") {
				return errors.New("cookie.domain contains invalid characters")
			}
		}
	}

	// Challenge validation
	if c.Challenge.DifficultyBits < 12 || c.Challenge.DifficultyBits > 26 {
		return fmt.Errorf("challenge.difficulty_bits must be between 12 and 26, got %d", c.Challenge.DifficultyBits)
	}
	if c.Challenge.TTLSec <= 0 || c.Challenge.TTLSec > 300 {
		return fmt.Errorf("challenge.ttl_sec must be in (0, 300], got %d", c.Challenge.TTLSec)
	}

	// Token validation
	if c.Token.CurrentKID == "" || len(c.Token.Keys) == 0 {
		return errors.New("token.keys and token.current_kid required")
	}
	if _, ok := c.Token.Keys[c.Token.CurrentKID]; !ok {
		return errors.New("token.current_kid not found in token.keys")
	}
	for kid, key := range c.Token.Keys {
		if key == "" {
			return fmt.Errorf("token.keys[%s] is empty - set it in the config file or, for token.current_kid, through %s", kid, TokenSecretEnv)
		}
	}

	// WebAuthn validation
	if c.WebAuthn.Enabled {
		if c.WebAuthn.RPID == "" {
			return errors.New("webauthn.rp_id required when webauthn.enabled")
		}
		if len(c.WebAuthn.RPOrigins) == 0 {
			return errors.New("webauthn.rp_origins required when webauthn.enabled")
		}
		for _, origin := range c.WebAuthn.RPOrigins {
			if !strings.HasPrefix(origin, "http://") && !strings.HasPrefix(origin, "https://") {
				return fmt.Errorf("webauthn.rp_origins must be full URLs: %s", origin)
			}
		}
		if c.WebAuthn.TTLSec <= 0 || c.WebAuthn.TTLSec > 300 {
			return errors.New("webauthn.ttl_sec must be in (0, 300]")
		}
	}

	// Threat Intel validation
	if c.ThreatIntel.Enabled {
		if c.ThreatIntel.CacheCapacity < 1000 || c.ThreatIntel.CacheCapacity > 10000000 {
			return errors.New("threat_intel.cache_capacity must be in [1000, 10000000]")
		}
		for i, peer := range c.ThreatIntel.Peers {
			if peer.Name == "" {
				return fmt.Errorf("threat_intel.peers[%d].name required", i)
			}
			if peer.URL == "" {
				return fmt.Errorf("threat_intel.peers[%d].url required", i)
			}
			if !strings.HasPrefix(peer.URL, "http://") && !strings.HasPrefix(peer.URL, "https://") {
				return fmt.Errorf("threat_intel.peers[%d].url must start with http:// or https://", i)
			}
			if c.Modes.Enforce && !strings.HasPrefix(peer.URL, "https://") {
				return fmt.Errorf("threat_intel.peers[%d].url must use https:// in enforce mode", i)
			}
			if peer.CollectionID == "" {
				return fmt.Errorf("threat_intel.peers[%d].collection_id required", i)
			}
			if peer.PollIntervalSec < 0 || peer.PollIntervalSec > 86400 {
				return fmt.Errorf("threat_intel.peers[%d].poll_interval_sec must be in [0, 86400]", i)
			}
		}
		if c.ThreatIntel.AutoPublish.Enabled {
			if c.ThreatIntel.AutoPublish.MinConfidence < 0 || c.ThreatIntel.AutoPublish.MinConfidence > 100 {
				return errors.New("threat_intel.auto_publish.min_confidence must be in [0, 100]")
			}
			if c.ThreatIntel.AutoPublish.TTLHours <= 0 || c.ThreatIntel.AutoPublish.TTLHours > 720 {
				return errors.New("threat_intel.auto_publish.ttl_hours must be in (0, 720]")
			}
		}
	}

	// Proxy validation
	if c.Proxy.Enabled {
		if c.Proxy.Mode != "integrated" && c.Proxy.Mode != "nginx" {
			return fmt.Errorf("proxy.mode must be 'integrated' or 'nginx', got %q", c.Proxy.Mode)
		}
		if c.Proxy.TimeoutMs <= 0 || c.Proxy.TimeoutMs > maxRequestTimeoutMs {
			return fmt.Errorf("proxy.timeout_ms must be in (0, %d], got %d", maxRequestTimeoutMs, c.Proxy.TimeoutMs)
		}
		if c.Proxy.IdleTimeoutMs <= 0 || c.Proxy.IdleTimeoutMs > 600000 {
			return errors.New("proxy.idle_timeout_ms must be in (0, 600000]")
		}
		if c.Proxy.ChallengePath != "" {
			if !strings.HasPrefix(c.Proxy.ChallengePath, "/") {
				return errors.New("proxy.challenge_path must start with /")
			}
			if strings.Contains(c.Proxy.ChallengePath, "..") {
				return errors.New("proxy.challenge_path must not contain ..")
			}
			if strings.Contains(c.Proxy.ChallengePath, "//") {
				return errors.New("proxy.challenge_path must not contain //")
			}
		}
		if c.Proxy.Origin == "" && len(c.Proxy.Routes) == 0 {
			return errors.New("proxy.origin or proxy.routes required when proxy.enabled")
		}
		if c.Proxy.Origin != "" {
			if !strings.HasPrefix(c.Proxy.Origin, "http://") && !strings.HasPrefix(c.Proxy.Origin, "https://") {
				return fmt.Errorf("proxy.origin must start with http:// or https://, got %q", c.Proxy.Origin)
			}
		}
		for i, route := range c.Proxy.Routes {
			if route.Host == "" && route.Path == "" {
				return fmt.Errorf("proxy.routes[%d]: either host or path required", i)
			}
			if route.Origin == "" {
				return fmt.Errorf("proxy.routes[%d].origin required", i)
			}
			if !strings.HasPrefix(route.Origin, "http://") && !strings.HasPrefix(route.Origin, "https://") {
				return fmt.Errorf("proxy.routes[%d].origin must start with http:// or https://", i)
			}
		}

		// Circuit breaker validation (if enabled)
		if c.Proxy.CircuitBreaker.Enabled {
			if c.Proxy.CircuitBreaker.FailureThreshold <= 0 || c.Proxy.CircuitBreaker.FailureThreshold > 100 {
				return fmt.Errorf("proxy.circuit_breaker.failure_threshold must be in (0, 100], got %d", c.Proxy.CircuitBreaker.FailureThreshold)
			}
			if c.Proxy.CircuitBreaker.SuccessThreshold <= 0 || c.Proxy.CircuitBreaker.SuccessThreshold > 100 {
				return fmt.Errorf("proxy.circuit_breaker.success_threshold must be in (0, 100], got %d", c.Proxy.CircuitBreaker.SuccessThreshold)
			}
			if c.Proxy.CircuitBreaker.TimeoutSec <= 0 || c.Proxy.CircuitBreaker.TimeoutSec > 600 {
				return fmt.Errorf("proxy.circuit_breaker.timeout_sec must be in (0, 600], got %d", c.Proxy.CircuitBreaker.TimeoutSec)
			}
			if c.Proxy.CircuitBreaker.MinimumRequestThreshold < 0 || c.Proxy.CircuitBreaker.MinimumRequestThreshold > 1000 {
				return fmt.Errorf("proxy.circuit_breaker.minimum_request_threshold must be in [0, 1000], got %d", c.Proxy.CircuitBreaker.MinimumRequestThreshold)
			}
		}
	}

	return nil
}
