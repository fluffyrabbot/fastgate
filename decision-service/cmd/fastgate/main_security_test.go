package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"fastgate/decision-service/internal/authz"
	"fastgate/decision-service/internal/challenge"
	"fastgate/decision-service/internal/config"
	"fastgate/decision-service/internal/intel"
	"fastgate/decision-service/internal/proxy"
	"fastgate/decision-service/internal/rate"
	"fastgate/decision-service/internal/token"
)

func testMainConfig(t *testing.T) (*config.Config, *token.Keyring, *challenge.StatelessIssuer) {
	t.Helper()
	secret := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	cfg := &config.Config{
		Version: "v1",
		Server: config.ServerCfg{
			Listen:         ":0",
			ReadTimeoutMs:  200,
			WriteTimeoutMs: 2000,
		},
		Modes: config.ModesCfg{Enforce: true},
		Cookie: config.CookieCfg{
			Name:      "Clearance",
			Path:      "/",
			MaxAgeSec: 3600,
			SameSite:  "Lax",
			HTTPOnly:  true,
		},
		Token: config.TokenCfg{
			Alg:        "HS256",
			Keys:       map[string]string{"v1": secret},
			CurrentKID: "v1",
			Issuer:     "fastgate-test",
			SkewSec:    30,
		},
		Challenge: config.ChallengeCfg{
			DifficultyBits: 12,
			TTLSec:         60,
			NonceRPSLimit:  3.0,
			RetryAfterSec:  2,
		},
		Policy: config.PolicyCfg{
			ChallengeThreshold: 30,
			BlockThreshold:     100,
			PolicyEpoch:        "epoch-1",
		},
		Proxy: config.ProxyCfg{
			Enabled:       true,
			Mode:          "integrated",
			Origin:        "http://127.0.0.1:1",
			ChallengePath: "/__uam",
			TimeoutMs:     500,
			IdleTimeoutMs: 1000,
		},
	}
	cfg.Proxy.CircuitBreaker.Enabled = true
	cfg.Proxy.CircuitBreaker.FailureThreshold = 1
	cfg.Proxy.CircuitBreaker.SuccessThreshold = 1
	cfg.Proxy.CircuitBreaker.TimeoutSec = 1
	cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1

	kr, err := token.NewKeyring(cfg.Token.Alg, cfg.Token.Keys, cfg.Token.CurrentKID, cfg.Token.Issuer, cfg.Token.SkewSec)
	if err != nil {
		t.Fatal(err)
	}
	chIssuer, err := challenge.NewIssuer(secret)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, kr, chIssuer
}

func TestChallengeAssetsStrictCSPInPublicHandler(t *testing.T) {
	cfg, kr, chIssuer := testMainConfig(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	assets, err := newChallengeAssets(dir)
	if err != nil {
		t.Fatal(err)
	}
	az := authz.NewHandler(cfg, kr)
	h := buildPublicHandler(publicHandlerOpts{
		cfg:             cfg,
		chIssuer:        chIssuer,
		chNonceRPS:      rate.NewSlidingRPS(10),
		kr:              kr,
		authzHandler:    az,
		challengeAssets: assets,
	})
	for _, path := range []string{"/__uam/", "/__uam/index.html", "/__uam"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if got := w.Header().Get("Content-Security-Policy"); got != challengeCSP {
			t.Errorf("%s CSP = %q, want %q", path, got, challengeCSP)
		}
	}
}

func TestAuthzListenIsolatesPublicMux(t *testing.T) {
	cfg, kr, chIssuer := testMainConfig(t)
	cfg.Proxy.Mode = "nginx"
	az := authz.NewHandler(cfg, kr)

	publicHandler := buildPublicHandler(publicHandlerOpts{
		cfg:          cfg,
		chIssuer:     chIssuer,
		chNonceRPS:   rate.NewSlidingRPS(10),
		kr:           kr,
		authzHandler: az,
		authzListen:  "127.0.0.1:8081",
	})
	w := httptest.NewRecorder()
	publicHandler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/authz", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("public /v1/authz with -authz-listen = %d, want 404", w.Code)
	}
	if az.StrictAuthzPeer {
		t.Fatal("StrictAuthzPeer should not be forced when /v1/authz is isolated on dedicated listener")
	}

	// Dedicated listener still serves /v1/authz.
	internalHandler := buildAuthzHandler(cfg, az)
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/authz", nil)
	req.Header.Set("X-Original-URI", "/")
	internalHandler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent && w.Code != http.StatusUnauthorized {
		t.Fatalf("internal /v1/authz status = %d", w.Code)
	}

	// Without -authz-listen, public mux enforces StrictAuthzPeer.
	az2 := authz.NewHandler(cfg, kr)
	sharedHandler := buildPublicHandler(publicHandlerOpts{
		cfg:          cfg,
		chIssuer:     chIssuer,
		chNonceRPS:   rate.NewSlidingRPS(10),
		kr:           kr,
		authzHandler: az2,
	})
	if !az2.StrictAuthzPeer {
		t.Fatal("expected StrictAuthzPeer=true when -authz-listen is empty in NGINX mode")
	}
	reqRemote := httptest.NewRequest(http.MethodGet, "/v1/authz", nil)
	reqRemote.RemoteAddr = "198.51.100.7:12345"
	w = httptest.NewRecorder()
	sharedHandler.ServeHTTP(w, reqRemote)
	if w.Code != http.StatusForbidden {
		t.Fatalf("untrusted peer on shared /v1/authz = %d, want 403", w.Code)
	}
}

func TestChallengeEndpointsRateLimitBeforeDecodeAndSlowPOSTTimeout(t *testing.T) {
	cfg, kr, chIssuer := testMainConfig(t)
	cfg.Server.ReadTimeoutMs = 150
	cfg.Challenge.NonceRPSLimit = 1.0
	rps := rate.NewSlidingRPS(10)

	az := authz.NewHandler(cfg, kr)
	h := buildPublicHandler(publicHandlerOpts{
		cfg:          cfg,
		chIssuer:     chIssuer,
		chNonceRPS:   rps,
		kr:           kr,
		authzHandler: az,
	})

	// Rate limit fires BEFORE JSON decoding on /v1/challenge/nonce (bad JSON still hits 429 after limit).
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/challenge/nonce", strings.NewReader("{bad"))
		req.RemoteAddr = "203.0.113.9:1000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if i == 0 && w.Code != http.StatusBadRequest {
			t.Fatalf("first bad json = %d, want 400", w.Code)
		}
		if i == 1 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("second request expected 429 before decode, got %d %s", w.Code, w.Body.String())
		}
	}

	// Slow POST body stall times out quickly on both challenge endpoints.
	cfgSlow, krSlow, chSlow := testMainConfig(t)
	cfgSlow.Server.ReadTimeoutMs = 150
	cfgSlow.Challenge.NonceRPSLimit = 100
	srv := httptest.NewServer(buildPublicHandler(publicHandlerOpts{
		cfg:          cfgSlow,
		chIssuer:     chSlow,
		chNonceRPS:   rate.NewSlidingRPS(10),
		kr:           krSlow,
		authzHandler: authz.NewHandler(cfgSlow, krSlow),
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	for _, path := range []string{"/v1/challenge/nonce", "/v1/challenge/complete"} {
		t.Run(path, func(t *testing.T) {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			start := time.Now()
			req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", path)
			if _, err := conn.Write([]byte(req)); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				t.Fatalf("expected HTTP error on stalled body, got %v", err)
			}
			if !strings.Contains(line, " 400 ") {
				t.Fatalf("expected 400 on stalled body, got %q", line)
			}
			if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
				t.Fatalf("slow POST took too long: %v", elapsed)
			}
		})
	}
}

func TestChallengeCompleteJSONAndLegacy302(t *testing.T) {
	cfg, kr, chIssuer := testMainConfig(t)
	cfg.Proxy.Origin = ""
	cfg.Proxy.Routes = []config.ProxyRoute{{Host: "admin.example.com", Path: "^/app", PathRe: regexp.MustCompile("^/app"), Origin: "http://127.0.0.1:9000", Audience: "admin-aud"}}
	rps := rate.NewSlidingRPS(10)

	solveChallenge := func(t *testing.T, ip string) (string, string, uint32) {
		t.Helper()
		tok, nonceB64, err := chIssuer.Issue(12, time.Minute, ip)
		if err != nil {
			t.Fatal(err)
		}
		nonce, _ := base64.RawURLEncoding.DecodeString(nonceB64)
		for i := uint32(0); i < 1000000; i++ {
			var buf [20]byte
			copy(buf[:], nonce)
			buf[16] = byte(i >> 24)
			buf[17] = byte(i >> 16)
			buf[18] = byte(i >> 8)
			buf[19] = byte(i)
			sum := sha256.Sum256(buf[:])
			if challenge.LeadingZeroBitsConstantTime(sum[:], 12) {
				return tok, nonceB64, i
			}
		}
		t.Fatal("failed to solve test PoW")
		return "", "", 0
	}

	// JSON Accept returns 200 + Set-Cookie + redirect_url.
	tok, nonceB64, sol := solveChallenge(t, "198.51.100.1")
	body, _ := json.Marshal(map[string]any{
		"challenge_id": tok,
		"nonce":        nonceB64,
		"solution":     sol,
		"return_url":   "/app/home?ok=1",
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/challenge/complete", bytes.NewReader(body))
	req.Host = "admin.example.com"
	req.RemoteAddr = "198.51.100.1:4444"
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	handleChallengeComplete(w, req, cfg, chIssuer, kr, rps)
	if w.Code != http.StatusOK {
		t.Fatalf("JSON Accept status = %d %s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 Set-Cookie, got %d", len(cookies))
	}
	claims, ok, err := kr.Verify(cookies[0].Value, 0)
	if err != nil || !ok {
		t.Fatalf("cookie verify failed: ok=%v err=%v", ok, err)
	}
	if claims.Mode != "enforce" || claims.PolicyEpoch != "epoch-1" {
		t.Fatalf("unexpected claims: mode=%q pe=%q", claims.Mode, claims.PolicyEpoch)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != "admin-aud" {
		t.Fatalf("unexpected audience: %v", claims.Audience)
	}
	var resp struct {
		OK          bool   `json:"ok"`
		RedirectURL string `json:"redirect_url"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.RedirectURL != "/app/home?ok=1" {
		t.Fatalf("unexpected JSON resp: %+v", resp)
	}

	// Without Accept: application/json returns legacy 302 + Location.
	tok2, nonce2, sol2 := solveChallenge(t, "198.51.100.2")
	body2, _ := json.Marshal(map[string]any{
		"challenge_id": tok2,
		"nonce":        nonce2,
		"solution":     sol2,
		"return_url":   "/legacy",
	})
	req2 := httptest.NewRequest(http.MethodPost, "/v1/challenge/complete", bytes.NewReader(body2))
	req2.RemoteAddr = "198.51.100.2:4445"
	w2 := httptest.NewRecorder()
	handleChallengeComplete(w2, req2, cfg, chIssuer, kr, rps)
	if w2.Code != http.StatusFound || w2.Header().Get("Location") != "/legacy" {
		t.Fatalf("legacy 302: status=%d location=%q", w2.Code, w2.Header().Get("Location"))
	}
	if len(w2.Result().Cookies()) != 1 {
		t.Fatalf("expected 1 cookie on 302")
	}
}

func TestReadinessBreakerNoDeadlockAndUnhealthyPoller(t *testing.T) {
	cfg, kr, chIssuer := testMainConfig(t)
	cfg.Proxy.CircuitBreaker.FailureThreshold = 1
	cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1
	cfg.Proxy.CircuitBreaker.TimeoutSec = 1

	az := authz.NewHandler(cfg, kr)
	ph, err := proxy.NewHandler(cfg, az)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ph.Shutdown(context.Background()) })
	// Trip the origin breaker with one request to closed loopback port.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	_ = httptest.NewRecorder()
	// Ensure breaker exists by hitting proxy directly with clearance cookie.
	tok, err := kr.SignWithOptions("low", time.Hour, token.SignOptions{Mode: "enforce", PolicyEpoch: cfg.EffectivePolicyEpoch()})
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "Clearance", Value: tok})
	pw := httptest.NewRecorder()
	ph.ServeHTTP(pw, req)

	// Configure a poller pointing at a closed port (never synced -> unhealthy).
	is := intel.NewStore(100)
	t.Cleanup(is.Close)
	client := intel.NewTAXIIClient("http://127.0.0.1:1", "", "")
	poller := intel.NewPollerWithName("peer-down", client, is, "fastgate", 30*time.Second)

	h := buildPublicHandler(publicHandlerOpts{
		cfg:          cfg,
		chIssuer:     chIssuer,
		chNonceRPS:   rate.NewSlidingRPS(10),
		kr:           kr,
		authzHandler: az,
		intelStore:   is,
		pollers:      []*intel.Poller{poller},
		proxyHandler: ph,
	})

	// Immediately after open: /readyz returns 200 (degraded), NOT 503 deadlock.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/readyz with open breaker = %d %s, want 200", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"status":"degraded"`) {
		t.Fatalf("expected degraded status, got %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "unhealthy pollers: peer-down") {
		t.Fatalf("expected unhealthy poller peer-down in /readyz, got %s", w.Body.String())
	}

	// After breaker Timeout (1s), /readyz reports ready to probe.
	time.Sleep(1100 * time.Millisecond)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("/readyz after timeout = %d", w2.Code)
	}
	if !strings.Contains(w2.Body.String(), "1 ready to probe") {
		t.Fatalf("expected ready to probe detail after timeout, got %s", w2.Body.String())
	}
}

func TestTAXIIAuthFailClosedAndAuthorizedAccess(t *testing.T) {
	cfg, kr, chIssuer := testMainConfig(t)
	ts := intel.NewTAXIIServer()
	ts.RegisterCollection("fastgate", "FastGate", "Indicators")
	h := buildPublicHandler(publicHandlerOpts{
		cfg:          cfg,
		chIssuer:     chIssuer,
		chNonceRPS:   rate.NewSlidingRPS(10),
		kr:           kr,
		authzHandler: authz.NewHandler(cfg, kr),
		taxiiServer:  ts,
	})

	// Unconfigured auth -> fail closed 403.
	for _, path := range []string{"/taxii2/collections/", "/taxii2/collections/fastgate/objects/"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusForbidden {
			t.Fatalf("unconfigured %s = %d, want 403", path, w.Code)
		}
	}

	// Configured auth -> 401 on missing/bad creds, 200 on valid Bearer or Basic.
	ts.SetAuth("peer", "secret-pass", "secret-bearer")
	for _, path := range []string{"/taxii2/collections/", "/taxii2/collections/fastgate/objects/"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("missing creds %s = %d, want 401", path, w.Code)
		}

		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer secret-bearer")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("valid bearer %s = %d, want 200", path, w.Code)
		}

		reqBasic := httptest.NewRequest(http.MethodGet, path, nil)
		reqBasic.SetBasicAuth("peer", "secret-pass")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, reqBasic)
		if w.Code != http.StatusOK {
			t.Fatalf("valid basic %s = %d, want 200", path, w.Code)
		}
	}
}
