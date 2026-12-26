package proxy

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fastgate/decision-service/internal/authz"
	"fastgate/decision-service/internal/config"
	internalhttp "fastgate/decision-service/internal/httputil"
	"fastgate/decision-service/internal/metrics"
	"fastgate/decision-service/internal/token"

	"github.com/gorilla/websocket"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
)

// mockKeyring creates a keyring for testing
func mockKeyring(t *testing.T) *token.Keyring {
	alg := "HS256"
	currentKID := "testkid"
	keys := map[string]string{
		currentKID: base64.RawURLEncoding.EncodeToString([]byte("supersecretkeythatisatleast16byteslong")),
	}
	issuer := "fastgate-test"
	skew := 0
	kr, err := token.NewKeyring(alg, keys, currentKID, issuer, skew)
	if err != nil {
		t.Fatalf("failed to create keyring: %v", err)
	}
	return kr
}

// mockConfig creates a standard test config for proxy
func mockConfig() *config.Config {
	cfg := &config.Config{
		Server: config.ServerCfg{
			Listen: ":8080",
		},
		Cookie: config.CookieCfg{
			Name:      "clearance",
			Domain:    "localhost",
			MaxAgeSec: 3600,
			Secure:    false,
			HTTPOnly:  true,
		},
		Modes: config.ModesCfg{
			Enforce:     true,
			UnderAttack: false,
		},
		Policy: config.PolicyCfg{
			ChallengeThreshold: 50,
			BlockThreshold:     100,
			IPRPSThreshold:     100,
			Paths: []config.PathRule{
				{Pattern: "^/admin", Base: 60, Re: regexp.MustCompile("^/admin")},
				{Pattern: "^/login", Base: 30, Re: regexp.MustCompile("^/login")},
			},
			WSConcurrency: struct {
				PerIP    int `yaml:"per_ip"`
				PerToken int `yaml:"per_token"`
			}{
				PerIP:    10,
				PerToken: 10,
			},
		},
		Token: config.TokenCfg{
			Alg:        "HS256",
			CurrentKID: "testkid",
			Keys: map[string]string{
				"testkid": base64.RawURLEncoding.EncodeToString([]byte("supersecretkeythatisatleast16byteslong")),
			},
			Issuer:  "fastgate-test",
			SkewSec: 0,
		},
		Logging: config.LoggingCfg{
			Level: "debug",
		},
		Challenge: config.ChallengeCfg{
			DifficultyBits: 16,
			TTLSec:         60,
		},
		Proxy: config.ProxyCfg{
			Enabled:       true,
			Origin:        "http://example.com",
			ChallengePath: "/__uam",
			TimeoutMs:     1000,
			MaxBodySizeMB: 10,
		},
	}
	return cfg
}

func TestHandler_ServeHTTP_ProxyToOrigin(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("upstream response"))
	}))
	defer upstream.Close()

	cfg := mockConfig()
	cfg.Proxy.Origin = upstream.URL
	cfg.Modes.Enforce = false

	kr := mockKeyring(t)
	authzHandler := authz.NewHandler(cfg, kr)

	h, err := NewHandler(cfg, authzHandler)
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}

	req := httptest.NewRequest("GET", "/data", nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 OK, got %d", w.Code)
	}
	if w.Body.String() != "upstream response" {
		t.Errorf("expected 'upstream response', got %q", w.Body.String())
	}
}

func TestHandler_ServeHTTP_Block(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream should not be hit")
	}))
	defer upstream.Close()

	cfg := mockConfig()
	cfg.Proxy.Origin = upstream.URL
	cfg.Modes.Enforce = true
	cfg.Policy.BlockThreshold = 10

	kr := mockKeyring(t)
	authzHandler := authz.NewHandler(cfg, kr)
	h, _ := NewHandler(cfg, authzHandler)

	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden, got %d", w.Code)
	}
	if w.Body.String() == "upstream response" {
		t.Error("request was proxied despite block")
	}
}

func TestHandler_ServeHTTP_Challenge(t *testing.T) {
	cfg := mockConfig()
	cfg.Proxy.Origin = "http://example.com"
	cfg.Proxy.ChallengePath = "/challenge"
	cfg.Modes.Enforce = true
	cfg.Policy.ChallengeThreshold = 10
	cfg.Policy.BlockThreshold = 100

	kr := mockKeyring(t)
	authzHandler := authz.NewHandler(cfg, kr)
	h, _ := NewHandler(cfg, authzHandler)

	req := httptest.NewRequest("GET", "/app", nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Errorf("expected 302 Found (Redirect), got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if loc == "" {
		t.Fatal("missing Location header")
	}
	if !strings.HasPrefix(loc, "/challenge?u=") {
		t.Errorf("location %q expected prefix /challenge?u=", loc)
	}
	parsed, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if got := parsed.Query().Get("u"); got != "/app" {
		t.Errorf("u query param = %q, want /app", got)
	}
}

func TestWebSocketLeaseReleasedAfterProxy(t *testing.T) {
	upgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}
	var seenUpstream bool
	var upgradeErr error
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUpstream = true
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			upgradeErr = err
			http.Error(w, "upgrade failed", http.StatusBadRequest)
			return
		}
		defer conn.Close()

		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if err := conn.WriteMessage(websocket.TextMessage, append([]byte("echo:"), msg...)); err != nil {
			return
		}
		conn.ReadMessage()
	}))
	defer upstream.Close()

	_, loopback4, _ := net.ParseCIDR("127.0.0.1/32")
	_, loopback6, _ := net.ParseCIDR("::1/128")

	cfg := mockConfig()
	cfg.Server.TrustedProxyCIDRs = []*net.IPNet{loopback4, loopback6}
	cfg.Proxy.Origin = upstream.URL
	cfg.Modes.Enforce = true
	cfg.Policy.WSConcurrency.PerIP = 1
	cfg.Policy.WSConcurrency.PerToken = 1
	cfg.Proxy.TimeoutMs = 5000

	kr := mockKeyring(t)
	authzHandler := authz.NewHandler(cfg, kr)
	h, err := NewHandler(cfg, authzHandler)
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}

	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	tokenStr, err := kr.Sign("low", cfg.CookieMaxAge())
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	wsURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	wsURL.Scheme = "ws"
	wsURL.Path = "/ws"

	dialer := websocket.Dialer{}
	headers := http.Header{}
	headers.Set("Cookie", cfg.Cookie.Name+"="+tokenStr)
	clientIP := "203.0.113.10"
	headers.Set("X-Forwarded-For", clientIP)

	conn, resp, err := dialer.Dial(wsURL.String(), headers)
	if err != nil {
		if resp != nil {
			bodyBytes, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("websocket dial failed: %v (status %d, body %q, upstreamSeen=%v, upgradeErr=%v)", err, resp.StatusCode, string(bodyBytes), seenUpstream, upgradeErr)
		}
		t.Fatalf("websocket dial failed: %v", err)
	}
	defer conn.Close()

	if upgradeErr != nil {
		t.Fatalf("upstream upgrade error: %v", upgradeErr)
	}

	// Prove the real IP lease key ("ip:203.0.113.10") and session jti token key are actively held while open.
	claims, ok, err := kr.Verify(tokenStr, 0)
	if !ok || err != nil || claims == nil || claims.ID == "" {
		t.Fatalf("expected valid token with jti, ok=%v err=%v", ok, err)
	}
	ipKey := "ip:" + clientIP
	if ok, cur := authzHandler.WSConcIP.Acquire(ipKey, 1); ok || cur != 1 {
		t.Fatalf("expected active IP lease for %s while socket open; ok=%v cur=%d", ipKey, ok, cur)
	}
	tokKey := "jti:" + claims.ID
	if ok, cur := authzHandler.WSConcTok.Acquire(tokKey, 1); ok || cur != 1 {
		t.Fatalf("expected active token lease while socket open; ok=%v cur=%d", ok, cur)
	}

	if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	_, reply, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if string(reply) != "echo:ping" {
		t.Fatalf("unexpected reply: %q", string(reply))
	}

	_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
	_ = conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		okIP, _ := authzHandler.WSConcIP.Acquire(ipKey, 1)
		if okIP {
			authzHandler.WSConcIP.Release(ipKey)
			okTok, curTok := authzHandler.WSConcTok.Acquire(tokKey, 1)
			if !okTok {
				t.Fatalf("expected token lease to be released; current count=%d", curTok)
			}
			authzHandler.WSConcTok.Release(tokKey)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for IP lease %s to be released", ipKey)
}

func mockConfigWithCB() *config.Config {
	cfg := mockConfig()
	cfg.Proxy.CircuitBreaker.Enabled = true
	cfg.Proxy.CircuitBreaker.FailureThreshold = 3
	cfg.Proxy.CircuitBreaker.SuccessThreshold = 2
	cfg.Proxy.CircuitBreaker.TimeoutSec = 1
	cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 2
	return cfg
}

func TestHandler_MatchRoute_HostAndPath(t *testing.T) {
	up1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("origin-one"))
	}))
	defer up1.Close()

	up2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("origin-two"))
	}))
	defer up2.Close()

	up3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("origin-three"))
	}))
	defer up3.Close()

	cfg := mockConfig()
	cfg.Proxy.Origin = ""
	cfg.Proxy.Routes = []config.ProxyRoute{
		{Host: "admin.example.com", Path: "^/internal/", Origin: up3.URL},
		{Host: "game.example.com", Origin: up1.URL},
		{Path: "^/api/", Origin: up2.URL},
	}
	cfg.Modes.Enforce = false

	kr := mockKeyring(t)
	authzH := authz.NewHandler(cfg, kr)
	h, err := NewHandler(cfg, authzH)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	tests := []struct {
		name       string
		host       string
		path       string
		wantBody   string
		wantStatus int
	}{
		{"host+path both match", "admin.example.com", "/internal/x", "origin-three", 200},
		{"host only does not match AND route", "admin.example.com", "/public", "", 404},
		{"path only does not match AND route", "public.example.com", "/internal/x", "", 404},
		{"host match", "game.example.com", "/play", "origin-one", 200},
		{"path match", "shop.example.com", "/api/users", "origin-two", 200},
		{"trailing slash preserved", "shop.example.com", "/api/", "origin-two", 200},
		{"no match", "other.example.com", "/foo", "", 404},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.path, nil)
			req.Host = tc.host
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", w.Code, tc.wantStatus)
			}
			if tc.wantBody != "" && w.Body.String() != tc.wantBody {
				t.Errorf("body = %q, want %q", w.Body.String(), tc.wantBody)
			}
		})
	}
}

func TestHandler_CanonicalPathAndAmbiguousRejection(t *testing.T) {
	var upstreamHit atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := mockConfig()
	cfg.Proxy.Origin = upstream.URL
	cfg.Modes.Enforce = true
	cfg.Policy.ChallengeThreshold = 50
	cfg.Policy.BlockThreshold = 200

	kr := mockKeyring(t)
	authzH := authz.NewHandler(cfg, kr)
	h, err := NewHandler(cfg, authzH)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Encoded /%61dmin must trigger ^/admin risk rule (score >= 60 -> 302 challenge).
	req := httptest.NewRequest("GET", "/%61dmin/delete", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept-Language", "en-US")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("expected /%%61dmin/delete to challenge (302), got %d", w.Code)
	}

	// /public?next=/admin must NOT trigger ^/admin path rule.
	reqPublic := httptest.NewRequest("GET", "/public?next=/admin", nil)
	reqPublic.Header.Set("User-Agent", "Mozilla/5.0")
	reqPublic.Header.Set("Accept-Language", "en-US")
	wPublic := httptest.NewRecorder()
	h.ServeHTTP(wPublic, reqPublic)
	if wPublic.Code != http.StatusOK {
		t.Fatalf("expected /public?next=/admin to allow (200), got %d", wPublic.Code)
	}

	// Ambiguous/traversal paths must fail closed with 400 without hitting upstream.
	upstreamHit.Store(false)
	for _, bad := range []string{"/%2fadmin", "/%5cadmin", "/..", "/a/../admin", "/%2e%2e", "/%00", "/%zz"} {
		rBad := &http.Request{
			Method:     "GET",
			RequestURI: bad,
			URL:        &url.URL{Path: bad},
			Header:     make(http.Header),
		}
		wBad := httptest.NewRecorder()
		h.ServeHTTP(wBad, rBad)
		if wBad.Code != http.StatusBadRequest {
			t.Fatalf("path %q: got status %d, want 400", bad, wBad.Code)
		}
	}
	if upstreamHit.Load() {
		t.Fatal("upstream must not be reached on ambiguous paths")
	}
}

func TestHandler_PartialWebSocketUpgradeRejected(t *testing.T) {
	var hit atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Store(true)
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	defer upstream.Close()

	cfg := mockConfig()
	cfg.Proxy.Origin = upstream.URL
	cfg.Modes.Enforce = false

	h, err := NewHandler(cfg, authz.NewHandler(cfg, mockKeyring(t)))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	req := httptest.NewRequest("GET", "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	// Intentionally omit Connection: upgrade.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for partial websocket upgrade, got %d", w.Code)
	}
	if hit.Load() {
		t.Fatal("upstream must not be hit on malformed websocket upgrade")
	}
}

func TestHandler_ForgedXWSUpgradeClearedAndNoLeak(t *testing.T) {
	var seenHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeader = r.Header.Get("X-WS-Upgrade")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := mockConfig()
	cfg.Proxy.Origin = upstream.URL
	cfg.Modes.Enforce = true
	cfg.Policy.ChallengeThreshold = 1000
	cfg.Policy.BlockThreshold = 2000
	cfg.Policy.WSConcurrency.PerIP = 1

	az := authz.NewHandler(cfg, mockKeyring(t))
	h, err := NewHandler(cfg, az)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	req := httptest.NewRequest("GET", "/normal", nil)
	req.RemoteAddr = "198.51.100.7:1234"
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept-Language", "en-US")
	req.Header.Set("X-WS-Upgrade", "websocket")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if seenHeader != "" {
		t.Fatalf("expected X-WS-Upgrade stripped upstream, got %q", seenHeader)
	}
	if ok, cur := az.WSConcIP.Acquire("ip:198.51.100.7", 1); !ok || cur != 1 {
		t.Fatalf("expected 0 leaked WS IP slots, got ok=%v cur=%d", ok, cur)
	}
	az.WSConcIP.Release("ip:198.51.100.7")
}

func TestHandler_ForwardingHeadersAndCookieStrip(t *testing.T) {
	type captured struct {
		xff, xfp, xfh, fwd, xRealIP, xClientIP, cookie string
	}
	var got captured
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = captured{
			xff:       strings.Join(r.Header.Values("X-Forwarded-For"), "|"),
			xfp:       r.Header.Get("X-Forwarded-Proto"),
			xfh:       r.Header.Get("X-Forwarded-Host"),
			fwd:       r.Header.Get("Forwarded"),
			xRealIP:   r.Header.Get("X-Real-IP"),
			xClientIP: r.Header.Get("X-Client-IP"),
			cookie:    r.Header.Get("Cookie"),
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	_, trustedLB, _ := net.ParseCIDR("10.0.0.0/8")
	cfg := mockConfig()
	cfg.Proxy.Origin = upstream.URL
	cfg.Modes.Enforce = false
	cfg.Server.TrustedProxyCIDRs = []*net.IPNet{trustedLB}

	h, err := NewHandler(cfg, authz.NewHandler(cfg, mockKeyring(t)))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Trusted LB: preserve real external client IP + https proto, strip Forwarded/X-Real-IP/X-Client-IP and clearance cookie.
	req := httptest.NewRequest("GET", "/app", nil)
	req.RemoteAddr = "10.1.2.3:4567"
	req.Host = "app.example.com"
	req.Header.Set("X-Forwarded-For", "203.0.113.10, 10.1.2.4")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Forwarded", "for=198.51.100.99;proto=http")
	req.Header.Set("X-Real-IP", "198.51.100.88")
	req.Header.Set("X-Client-IP", "198.51.100.77")
	req.Header.Add("Cookie", "clearance=secret-jwt; session=app-sess")
	req.Header.Add("Cookie", "clearance_extra=keep")

	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if got.xff != "203.0.113.10" {
		t.Fatalf("X-Forwarded-For = %q, want 203.0.113.10", got.xff)
	}
	if got.xfp != "https" {
		t.Fatalf("X-Forwarded-Proto = %q, want https", got.xfp)
	}
	if got.xfh != "app.example.com" {
		t.Fatalf("X-Forwarded-Host = %q, want app.example.com", got.xfh)
	}
	if got.fwd != "" || got.xRealIP != "" || got.xClientIP != "" {
		t.Fatalf("spoof headers leaked: Forwarded=%q X-Real-IP=%q X-Client-IP=%q", got.fwd, got.xRealIP, got.xClientIP)
	}
	if got.cookie != "session=app-sess; clearance_extra=keep" {
		t.Fatalf("Cookie = %q, want %q", got.cookie, "session=app-sess; clearance_extra=keep")
	}

	// Untrusted peer with only clearance cookie: spoof headers ignored/stripped and Cookie header removed.
	req2 := httptest.NewRequest("GET", "/app", nil)
	req2.RemoteAddr = "192.0.2.55:4567"
	req2.Host = "app.example.com"
	req2.Header.Set("X-Forwarded-For", "203.0.113.99")
	req2.Header.Set("X-Forwarded-Proto", "https")
	req2.Header.Set("Forwarded", "for=203.0.113.99")
	req2.Header.Set("X-Real-IP", "203.0.113.99")
	req2.Header.Set("Cookie", "clearance=only-token")
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w2.Code)
	}
	if got.xff != "192.0.2.55" || got.xfp != "http" || got.fwd != "" || got.xRealIP != "" || got.cookie != "" {
		t.Fatalf("untrusted leak/corruption: %+v", got)
	}
}

func TestHandler_ChunkedUploadMaxBytesAndSingleCBFailureCount(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := mockConfigWithCB()
	cfg.Proxy.Origin = upstream.URL
	cfg.Proxy.MaxBodySizeMB = 1
	cfg.Proxy.CircuitBreaker.FailureThreshold = 5
	cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1
	cfg.Modes.Enforce = false

	h, err := NewHandler(cfg, authz.NewHandler(cfg, mockKeyring(t)))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Streaming/chunked body without Content-Length exceeding 1 MiB.
	req := httptest.NewRequest("POST", "/upload", io.NopCloser(strings.NewReader(strings.Repeat("x", 2*1024*1024))))
	req.ContentLength = -1
	req.Header.Del("Content-Length")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for chunked oversized body, got %d", w.Code)
	}
	cb := h.circuitBreakers.GetOrCreate(upstream.URL)
	if got := cb.Stats().Failures; got != 0 {
		t.Fatalf("expected 0 CB failures for MaxBytesError, got %d", got)
	}

	// Single transport error (closed listener) must record exactly 1 failure, not 2.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	cfg.Proxy.Origin = deadURL
	hDead, _ := NewHandler(cfg, authz.NewHandler(cfg, mockKeyring(t)))
	wDead := httptest.NewRecorder()
	hDead.ServeHTTP(wDead, httptest.NewRequest("GET", "/down", nil))
	if wDead.Code != http.StatusServiceUnavailable && wDead.Code != http.StatusBadGateway {
		t.Fatalf("expected 502/503 for dead origin, got %d", wDead.Code)
	}
	if got := hDead.circuitBreakers.GetOrCreate(deadURL).Stats().Failures; got != 1 {
		t.Fatalf("expected exactly 1 CB failure for single transport error, got %d", got)
	}
}

func TestHandler_ProxyTimeoutAndClientCancelBreakerSemantics(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(release)
		upstream.Close()
	}()

	cfg := mockConfigWithCB()
	cfg.Proxy.Origin = upstream.URL
	cfg.Proxy.TimeoutMs = 80
	cfg.Proxy.CircuitBreaker.FailureThreshold = 5
	cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1
	cfg.Modes.Enforce = false

	h, err := NewHandler(cfg, authz.NewHandler(cfg, mockKeyring(t)))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// 1. Slow upstream hitting TimeoutMs -> 504 + 1 CB failure (never 200 / RecordSuccess).
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/slow", nil))
	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 on proxy timeout, got %d", w.Code)
	}
	cb := h.circuitBreakers.GetOrCreate(upstream.URL)
	if got := cb.Stats().Failures; got != 1 {
		t.Fatalf("expected 1 CB failure after timeout, got %d", got)
	}

	// 2. Client disconnect before upstream responds -> neither success nor failure (keeps Failures=1).
	cfg.Proxy.TimeoutMs = 2000
	ctx, cancel := context.WithCancel(context.Background())
	reqCancel := httptest.NewRequest("GET", "/cancel", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(httptest.NewRecorder(), reqCancel)
	}()
	<-started
	cancel()
	<-done

	if got := cb.Stats().Failures; got != 1 {
		t.Fatalf("client cancel must not reset or increment CB failures; got %d, want 1", got)
	}
}

func TestHandler_GetOrCreateProxyConcurrentMisses(t *testing.T) {
	cfg := mockConfig()
	h, err := NewHandler(cfg, authz.NewHandler(cfg, mockKeyring(t)))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	defer h.Shutdown(context.Background())

	const workers = 32
	origin := "http://127.0.0.1:9999"
	results := make([]*httputil.ReverseProxy, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx] = h.getOrCreateProxy(origin)
		}(i)
	}
	close(start)
	wg.Wait()

	first := results[0]
	if first == nil {
		t.Fatal("expected non-nil proxy")
	}
	for i, p := range results {
		if p != first {
			t.Fatalf("worker %d got distinct proxy pointer; concurrent misses were not coalesced", i)
		}
	}

	h.proxiesMu.RLock()
	mapLen := len(h.proxies)
	lruLen := h.proxiesLRU.Len()
	h.proxiesMu.RUnlock()
	if mapLen != 1 || lruLen != 1 {
		t.Fatalf("expected 1:1 cache invariant (1,1), got map=%d lru=%d", mapLen, lruLen)
	}

	// Expire entry and ensure concurrent replacement keeps 1:1 invariant.
	h.proxiesMu.Lock()
	h.proxies[origin].createdAt = time.Now().Add(-proxyCacheTTL - time.Second)
	h.proxiesMu.Unlock()

	start = make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx] = h.getOrCreateProxy(origin)
		}(i)
	}
	close(start)
	wg.Wait()

	h.proxiesMu.RLock()
	mapLen = len(h.proxies)
	lruLen = h.proxiesLRU.Len()
	h.proxiesMu.RUnlock()
	if mapLen != 1 || lruLen != 1 {
		t.Fatalf("after expiry, expected (1,1), got map=%d lru=%d", mapLen, lruLen)
	}
	if results[0] == first {
		t.Fatal("expected fresh proxy instance after TTL expiration")
	}
}

func TestHandler_CircuitBreaker_OpensAndRejects(t *testing.T) {
	metrics.MustRegister()

	failures := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		failures++
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("boom"))
	}))
	defer upstream.Close()

	cfg := mockConfigWithCB()
	cfg.Proxy.Origin = upstream.URL
	cfg.Modes.Enforce = false

	kr := mockKeyring(t)
	authzH := authz.NewHandler(cfg, kr)
	h, err := NewHandler(cfg, authzH)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	for i := 0; i < 5; i++ {
		req := httptest.NewRequest("GET", "/cb-test", nil)
		req = req.WithContext(internalhttp.WithLogger(req.Context(), func() *zerolog.Logger { l := zerolog.Nop(); return &l }()))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
	}

	start := time.Now()
	req := httptest.NewRequest("GET", "/cb-test", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	elapsed := time.Since(start)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 after circuit open, got %d", w.Code)
	}
	if elapsed > 100*time.Millisecond {
		t.Errorf("503 response took too long (%v); circuit breaker did not fail fast", elapsed)
	}

	mfs, _ := prometheus.DefaultGatherer.Gather()
	for _, mf := range mfs {
		if mf.GetName() == "fastgate_proxy_circuit_open_total" {
			for _, m := range mf.Metric {
				for _, l := range m.Label {
					if l.GetName() == "origin" && strings.Contains(l.GetValue(), upstream.URL) {
						if m.Counter.GetValue() == 0 {
							t.Error("expected ProxyCircuitOpen > 0 for the failing origin")
						}
					}
				}
			}
		}
	}
}

func TestHandler_BodySizeLimit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream should not be reached when body is too large")
	}))
	defer upstream.Close()

	cfg := mockConfig()
	cfg.Proxy.Origin = upstream.URL
	cfg.Proxy.MaxBodySizeMB = 1
	cfg.Modes.Enforce = false

	kr := mockKeyring(t)
	authzH := authz.NewHandler(cfg, kr)
	h, _ := NewHandler(cfg, authzH)

	bigBody := strings.NewReader(strings.Repeat("x", 2*1024*1024))
	req := httptest.NewRequest("POST", "/upload", bigBody)
	req.ContentLength = 2 * 1024 * 1024
	req.Header.Set("Content-Length", "2097152")

	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413 Request Entity Too Large, got %d", w.Code)
	}
}

func TestHandler_RouteAudienceScopingAndSingleMetricIncrement(t *testing.T) {
	metrics.MustRegister()

	upA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("app-a"))
	}))
	defer upA.Close()

	upB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("app-b"))
	}))
	defer upB.Close()

	cfg := mockConfig()
	cfg.Proxy.Origin = ""
	cfg.Proxy.Routes = []config.ProxyRoute{
		{Host: "a.example.com", Origin: upA.URL, Audience: "aud-a"},
		{Host: "b.example.com", Origin: upB.URL, Audience: "aud-b"},
	}
	cfg.Modes.Enforce = true
	cfg.Policy.ChallengeThreshold = 50
	cfg.Policy.BlockThreshold = 200

	kr := mockKeyring(t)
	h, err := NewHandler(cfg, authz.NewHandler(cfg, kr))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	readAllowCount := func() float64 {
		mfs, err := prometheus.DefaultGatherer.Gather()
		if err != nil {
			t.Fatalf("gather metrics: %v", err)
		}
		for _, mf := range mfs {
			if mf.GetName() == "fastgate_authz_decision_total" {
				for _, m := range mf.Metric {
					for _, l := range m.Label {
						if l.GetName() == "action" && l.GetValue() == "allow" {
							return m.Counter.GetValue()
						}
					}
				}
			}
		}
		return 0
	}

	// Mint token scoped to aud-a via normal allowed request to a.example.com.
	before := readAllowCount()
	reqA := httptest.NewRequest("GET", "/hello", nil)
	reqA.Host = "a.example.com"
	reqA.Header.Set("User-Agent", "Mozilla/5.0")
	reqA.Header.Set("Accept-Language", "en-US")
	wA := httptest.NewRecorder()
	h.ServeHTTP(wA, reqA)
	if wA.Code != http.StatusOK {
		t.Fatalf("expected 200 on app-a, got %d", wA.Code)
	}
	after := readAllowCount()
	if delta := after - before; delta != 1 {
		t.Fatalf("FG-44: expected exactly 1 AuthzDecision allow increment per integrated request, got %v", delta)
	}

	var audACookie *http.Cookie
	for _, c := range wA.Result().Cookies() {
		if c.Name == cfg.Cookie.Name {
			audACookie = c
		}
	}
	if audACookie == nil {
		t.Fatal("expected clearance cookie scoped to aud-a")
	}

	// Same token must be accepted on /admin on a.example.com (aud-a) ...
	reqAAdmin := httptest.NewRequest("GET", "/admin/ok", nil)
	reqAAdmin.Host = "a.example.com"
	reqAAdmin.Header.Set("User-Agent", "Mozilla/5.0")
	reqAAdmin.Header.Set("Accept-Language", "en-US")
	reqAAdmin.AddCookie(audACookie)
	wAAdmin := httptest.NewRecorder()
	h.ServeHTTP(wAAdmin, reqAAdmin)
	if wAAdmin.Code != http.StatusOK {
		t.Fatalf("expected aud-a token to bypass challenge on a.example.com, got %d", wAAdmin.Code)
	}

	// ... and rejected on /admin on b.example.com (aud-b).
	reqBAdmin := httptest.NewRequest("GET", "/admin/secret", nil)
	reqBAdmin.Host = "b.example.com"
	reqBAdmin.Header.Set("User-Agent", "Mozilla/5.0")
	reqBAdmin.Header.Set("Accept-Language", "en-US")
	reqBAdmin.AddCookie(audACookie)
	wBAdmin := httptest.NewRecorder()
	h.ServeHTTP(wBAdmin, reqBAdmin)
	if wBAdmin.Code != http.StatusFound {
		t.Fatalf("expected aud-a token to be challenged on b.example.com (aud-b), got %d", wBAdmin.Code)
	}
}
