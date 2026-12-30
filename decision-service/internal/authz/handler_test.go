package authz

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"fastgate/decision-service/internal/config"
	"fastgate/decision-service/internal/httputil"
	"fastgate/decision-service/internal/intel"
	"fastgate/decision-service/internal/token"

	"github.com/rs/zerolog"
)

func mockKeyring(t *testing.T) *token.Keyring {
	alg := "HS256"
	currentKID := "testkid"
	keys := map[string]string{
		currentKID: base64.RawURLEncoding.EncodeToString([]byte("supersecretkeythatisatleast16byteslong")),
	}
	kr, err := token.NewKeyring(alg, keys, currentKID, "fastgate-test", 0)
	if err != nil {
		t.Fatalf("failed to create keyring: %v", err)
	}
	return kr
}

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
			TokenRPSThreshold:  5,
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
	}
	return cfg
}

func TestServeHTTP_Allow(t *testing.T) {
	cfg := mockConfig()
	kr := mockKeyring(t)
	h := NewHandler(cfg, kr)
	h.IntelStore = intel.NewStore(10)
	defer h.IntelStore.Close()

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
	req.Header.Set("Accept-Language", "en-US")
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("expected 204 No Content, got %d", w.Code)
	}
	if len(w.Result().Cookies()) == 0 {
		t.Error("expected clearance cookie, got none")
	}
}

func TestServeHTTP_Block_HighRisk(t *testing.T) {
	cfg := mockConfig()
	kr := mockKeyring(t)
	h := NewHandler(cfg, kr)
	h.IntelStore = intel.NewStore(10)
	defer h.IntelStore.Close()

	req := httptest.NewRequest("POST", "/admin/delete", nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden, got %d. Body: %s", w.Code, w.Body.String())
	}
	reason := w.Header().Get("X-FastGate-Reason")
	if !strings.Contains(reason, "mutating_method") || !strings.Contains(reason, "path_base") {
		t.Errorf("expected reasons to contain mutating_method and path_base, got %s", reason)
	}
}

func TestServeHTTP_Challenge_MediumRisk(t *testing.T) {
	cfg := mockConfig()
	kr := mockKeyring(t)
	h := NewHandler(cfg, kr)
	h.IntelStore = intel.NewStore(10)
	defer h.IntelStore.Close()

	req := httptest.NewRequest("GET", "/admin/view", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept-Language", "en-US")
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized (Challenge), got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "challenge") {
		t.Errorf("expected body to contain 'challenge', got %s", w.Body.String())
	}
}

func TestServeHTTP_ValidToken_BypassesChecks(t *testing.T) {
	cfg := mockConfig()
	kr := mockKeyring(t)
	h := NewHandler(cfg, kr)
	h.IntelStore = intel.NewStore(10)
	defer h.IntelStore.Close()

	tokenStr, _ := kr.Sign("low", time.Hour)
	req := httptest.NewRequest("POST", "/admin/delete", nil)
	req.AddCookie(&http.Cookie{Name: cfg.Cookie.Name, Value: tokenStr})

	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("expected 204 No Content (Token Bypass), got %d", w.Code)
	}
}

func TestServeHTTP_IntelBlocking(t *testing.T) {
	cfg := mockConfig()
	kr := mockKeyring(t)
	h := NewHandler(cfg, kr)
	h.IntelStore = intel.NewStore(10)
	defer h.IntelStore.Close()

	badIP := "192.0.2.66"
	h.IntelStore.Add(&intel.Indicator{
		Type:       intel.IndicatorIPv4,
		Value:      badIP,
		Confidence: 100,
		ValidUntil: time.Now().Add(time.Hour),
	})

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Client-IP", badIP)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept-Language", "en-US")

	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized (Intel Challenge), got %d", w.Code)
	}
	if reason := w.Header().Get("X-FastGate-Reason"); !strings.Contains(reason, "threat_intel_ip") {
		t.Errorf("expected reason 'threat_intel_ip', got %s", reason)
	}
}

func TestServeHTTP_PeerAuthAndStrictMode(t *testing.T) {
	cfg := mockConfig()
	cfg.Server.InternalAuthToken = "internal-secret"
	_, trusted, _ := net.ParseCIDR("10.0.0.0/8")
	cfg.Server.TrustedProxyCIDRs = []*net.IPNet{trusted}
	h := NewHandler(cfg, mockKeyring(t))

	// Missing internal token -> 403
	r1 := httptest.NewRequest("GET", "/", nil)
	r1.RemoteAddr = "10.0.0.2:1234"
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusForbidden {
		t.Fatalf("missing token: got %d, want 403", w1.Code)
	}

	// Valid token but untrusted peer -> 403
	r2 := httptest.NewRequest("GET", "/", nil)
	r2.RemoteAddr = "192.0.2.9:1234"
	r2.Header.Set("X-FastGate-Internal-Auth", "internal-secret")
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("untrusted peer: got %d, want 403", w2.Code)
	}

	// Valid token + trusted peer -> 204
	r3 := httptest.NewRequest("GET", "/", nil)
	r3.RemoteAddr = "10.0.0.2:1234"
	r3.Header.Set("X-FastGate-Internal-Auth", "internal-secret")
	r3.Header.Set("User-Agent", "Mozilla/5.0")
	r3.Header.Set("Accept-Language", "en-US")
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, r3)
	if w3.Code != http.StatusNoContent {
		t.Fatalf("trusted peer with token: got %d, want 204", w3.Code)
	}

	// StrictAuthzPeer without token/CIDRs allows only loopback.
	cfg2 := mockConfig()
	h2 := NewHandler(cfg2, mockKeyring(t))
	h2.StrictAuthzPeer = true
	rExt := httptest.NewRequest("GET", "/", nil)
	rExt.RemoteAddr = "192.0.2.9:1234"
	wExt := httptest.NewRecorder()
	h2.ServeHTTP(wExt, rExt)
	if wExt.Code != http.StatusForbidden {
		t.Fatalf("strict non-loopback: got %d, want 403", wExt.Code)
	}
	rLoop := httptest.NewRequest("GET", "/", nil)
	rLoop.RemoteAddr = "127.0.0.1:1234"
	rLoop.Header.Set("User-Agent", "Mozilla/5.0")
	rLoop.Header.Set("Accept-Language", "en-US")
	wLoop := httptest.NewRecorder()
	h2.ServeHTTP(wLoop, rLoop)
	if wLoop.Code != http.StatusNoContent {
		t.Fatalf("strict loopback: got %d, want 204", wLoop.Code)
	}
}

func TestAuthorize_ValidTokenHardControlsAndIsolation(t *testing.T) {
	cfg := mockConfig()
	cfg.Policy.PolicyEpoch = "e1"
	cfg.Policy.IPRPSThreshold = 2
	kr := mockKeyring(t)
	h := NewHandler(cfg, kr)
	h.IntelStore = intel.NewStore(10)
	defer h.IntelStore.Close()

	// 1. Observe mode does NOT mint enforce-capable clearance cookies.
	cfg.Modes.Enforce = false
	obsRes := h.Authorize(context.Background(), AuthzInput{Method: "GET", CanonicalPath: "/", ClientIP: "198.51.100.1"})
	if obsRes.Decision != DecisionAllow || obsRes.Cookie != nil {
		t.Fatalf("observe mode must allow with nil cookie, got %+v", obsRes)
	}
	cfg.Modes.Enforce = true

	// 2. Observe-mode token rejected in enforce mode.
	obsTok, _ := kr.SignWithOptions("low", time.Hour, token.SignOptions{Mode: "observe", PolicyEpoch: "e1"})
	resObsTok := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/admin/panel", ClientIP: "198.51.100.2",
		UserAgent: "Mozilla/5.0", HasLang: true, RawToken: obsTok,
	})
	if resObsTok.Decision != DecisionChallenge {
		t.Fatalf("observe token must not bypass enforce challenge, got %v", resObsTok.Decision)
	}

	// 3. Epoch / UAM mismatch rejects old token.
	oldTok, _ := kr.SignWithOptions("low", time.Hour, token.SignOptions{Mode: "enforce", PolicyEpoch: "e1"})
	cfg.Modes.UnderAttack = true
	resUAM := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/admin/panel", ClientIP: "198.51.100.3",
		UserAgent: "Mozilla/5.0", HasLang: true, RawToken: oldTok,
	})
	if resUAM.Decision != DecisionChallenge {
		t.Fatalf("UAM epoch mismatch must reject old token, got %v", resUAM.Decision)
	}
	cfg.Modes.UnderAttack = false

	// 4. Valid token with high-confidence threat-intel IP is challenged (no blind bypass).
	badIP := "198.51.100.4"
	h.IntelStore.Add(&intel.Indicator{
		Type: intel.IndicatorIPv4, Value: badIP, Confidence: 100, ValidUntil: time.Now().Add(time.Hour),
	})
	resIntel := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/", ClientIP: badIP,
		UserAgent: "Mozilla/5.0", HasLang: true, RawToken: oldTok,
	})
	if resIntel.Decision != DecisionChallenge {
		t.Fatalf("valid token on intel-listed IP must challenge, got %v", resIntel.Decision)
	}

	// 5. Valid token exceeding IPRPS threshold challenges then blocks at >2x.
	floodIP := "198.51.100.5"
	var sawChallenge, sawBlock bool
	for i := 0; i < 6; i++ {
		res := h.Authorize(context.Background(), AuthzInput{
			Method: "GET", CanonicalPath: "/", ClientIP: floodIP,
			UserAgent: "Mozilla/5.0", HasLang: true, RawToken: oldTok,
		})
		if res.Decision == DecisionChallenge {
			sawChallenge = true
		}
		if res.Decision == DecisionBlock {
			sawBlock = true
		}
	}
	if !sawChallenge || !sawBlock {
		t.Fatalf("expected valid-token IP RPS challenge and hard block (sawChallenge=%v sawBlock=%v)", sawChallenge, sawBlock)
	}

	// 6. Valid token on WS upgrade does NOT blindly refresh/re-sign cookie.
	wsRes := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/ws", ClientIP: "198.51.100.6",
		WSUpgrade: true, UserAgent: "Mozilla/5.0", HasLang: true, RawToken: oldTok, AcquireWS: true,
	})
	if wsRes.Decision != DecisionAllow || wsRes.Cookie != nil || wsRes.WSLease == nil {
		t.Fatalf("WS valid token must allow without re-signing cookie and hold lease, got %+v", wsRes)
	}
	h.ReleaseWSLease(wsRes.WSLease)

	// 7. Audience scoping rejects mismatched or unscoped tokens.
	audTok, _ := kr.SignWithOptions("low", time.Hour, token.SignOptions{Mode: "enforce", PolicyEpoch: "e1", Audience: "app-a"})
	resAudMiss := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/admin/x", ClientIP: "198.51.100.7",
		UserAgent: "Mozilla/5.0", HasLang: true, RawToken: audTok, Audience: "app-b",
	})
	if resAudMiss.Decision != DecisionChallenge {
		t.Fatalf("mismatched audience token must not bypass, got %v", resAudMiss.Decision)
	}
	resAudHit := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/admin/x", ClientIP: "198.51.100.8",
		UserAgent: "Mozilla/5.0", HasLang: true, RawToken: audTok, Audience: "app-a",
	})
	if resAudHit.Decision != DecisionAllow {
		t.Fatalf("matching audience token must allow, got %v", resAudHit.Decision)
	}
}

func TestAuthorize_WSPerTokenRollbackNoDoubleReleaseAndNginxNoLease(t *testing.T) {
	cfg := mockConfig()
	cfg.Policy.WSConcurrency.PerIP = 2
	cfg.Policy.WSConcurrency.PerToken = 1
	kr := mockKeyring(t)
	h := NewHandler(cfg, kr)

	tok, _ := kr.SignWithOptions("low", time.Hour, token.SignOptions{SessionID: "sess-1", Mode: "enforce"})
	ip := "203.0.113.50"

	// 1st WS acquires IP (1/2) and token jti:sess-1 (1/1).
	r1 := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/ws", ClientIP: ip, WSUpgrade: true, RawToken: tok, AcquireWS: true,
	})
	if r1.Decision != DecisionAllow || r1.WSLease == nil || r1.WSLease.TokenKey != "jti:sess-1" {
		t.Fatalf("unexpected 1st WS result: %+v", r1)
	}

	// Repeated per-token rejections must NOT double-release the IP slot.
	for i := 0; i < 5; i++ {
		rej := h.Authorize(context.Background(), AuthzInput{
			Method: "GET", CanonicalPath: "/ws", ClientIP: ip, WSUpgrade: true, RawToken: tok, AcquireWS: true,
		})
		if rej.Decision != DecisionChallenge || rej.WSLease != nil {
			t.Fatalf("expected challenge with nil lease on token cap, got %+v", rej)
		}
	}

	// A 2nd distinct token from the same IP should take slot 2/2, and a 3rd must be denied.
	tok2, _ := kr.SignWithOptions("low", time.Hour, token.SignOptions{SessionID: "sess-2", Mode: "enforce"})
	r2 := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/ws", ClientIP: ip, WSUpgrade: true, RawToken: tok2, AcquireWS: true,
	})
	if r2.Decision != DecisionAllow || r2.WSLease == nil {
		t.Fatalf("expected 2nd distinct token to acquire IP slot 2/2, got %+v", r2)
	}
	tok3, _ := kr.SignWithOptions("low", time.Hour, token.SignOptions{SessionID: "sess-3", Mode: "enforce"})
	r3 := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/ws", ClientIP: ip, WSUpgrade: true, RawToken: tok3, AcquireWS: true,
	})
	if r3.Decision != DecisionChallenge {
		t.Fatalf("expected 3rd WS from same IP to fail PerIP=2, got %v", r3.Decision)
	}

	h.ReleaseWSLease(r1.WSLease)
	h.ReleaseWSLease(r2.WSLease)

	// NGINX HTTP /v1/authz mode must acquire ZERO in-process WS leases.
	reqHTTP := httptest.NewRequest("GET", "/v1/authz", nil)
	reqHTTP.Header.Set("X-Original-Method", "GET")
	reqHTTP.Header.Set("X-Original-URI", "/ws")
	reqHTTP.Header.Set("X-Client-IP", ip)
	reqHTTP.Header.Set("X-WS-Upgrade", "websocket")
	reqHTTP.AddCookie(&http.Cookie{Name: cfg.Cookie.Name, Value: tok})
	wHTTP := httptest.NewRecorder()
	h.ServeHTTP(wHTTP, reqHTTP)
	if wHTTP.Code != http.StatusNoContent {
		t.Fatalf("NGINX authz WS status=%d, want 204", wHTTP.Code)
	}
	if ok, cur := h.WSConcIP.Acquire("ip:"+ip, 1); !ok || cur != 1 {
		t.Fatalf("NGINX authz must not leak WS IP slots, got ok=%v cur=%d", ok, cur)
	}
	h.WSConcIP.Release("ip:" + ip)
}

func TestAuthorize_CanonicalPathInvalidTokenPartitionAndDefensiveClamp(t *testing.T) {
	cfg := mockConfig()
	cfg.Policy.TokenRPSThreshold = 1
	kr := mockKeyring(t)
	h := NewHandler(cfg, kr)
	h.IntelStore = intel.NewStore(10)
	defer h.IntelStore.Close()

	// FG-06: NGINX ServeHTTP canonicalizes /%61dmin and rejects ambiguous paths.
	rEnc := httptest.NewRequest("GET", "/v1/authz", nil)
	rEnc.Header.Set("X-Original-URI", "/%61dmin/panel?x=1")
	rEnc.Header.Set("User-Agent", "Mozilla/5.0")
	rEnc.Header.Set("Accept-Language", "en-US")
	wEnc := httptest.NewRecorder()
	h.ServeHTTP(wEnc, rEnc)
	if wEnc.Code != http.StatusUnauthorized {
		t.Fatalf("encoded /%%61dmin: got %d, want 401", wEnc.Code)
	}

	rBad := httptest.NewRequest("GET", "/v1/authz", nil)
	rBad.Header.Set("X-Original-URI", "/api/%2fadmin")
	wBad := httptest.NewRecorder()
	h.ServeHTTP(wBad, rBad)
	if wBad.Code != http.StatusForbidden {
		t.Fatalf("encoded slash: got %d, want 403", wBad.Code)
	}

	// FG-06 (NGINX dual-header contract): X-Original-Path ($uri) alongside X-Original-URI ($request_uri).
	for _, tc := range []struct {
		name     string
		origURI  string
		origPath string
		wantCode int
	}{
		{"traversal_bypass_attempt", "/admin/..%2fpublic", "/public", http.StatusForbidden},
		{"encoded_slash_bypass_attempt", "/api/%2fadmin", "/api/admin", http.StatusForbidden},
		{"path_mismatch_fail_closed", "/admin/delete", "/public", http.StatusForbidden},
		{"literal_percent_not_double_decoded", "/safe/%25percent", "/safe/%percent", http.StatusNoContent},
		{"encoded_admin_matches_path_rule", "/%61dmin/panel?x=1", "/admin/panel", http.StatusUnauthorized},
	} {
		t.Run("nginx_"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/v1/authz", nil)
			req.Header.Set("X-Original-URI", tc.origURI)
			req.Header.Set("X-Original-Path", tc.origPath)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("Accept-Language", "en-US")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("%s: got %d, want %d (reason=%q)", tc.name, rec.Code, tc.wantCode, rec.Header().Get("X-FastGate-Reason"))
			}
		})
	}

	// FG-04 / FG-10: Valid token with low-confidence intel hit falling through to full scoring
	// must still enforce WSConcTok (per_token) without dropping token key or double-releasing IP.
	cfgWS := mockConfig()
	cfgWS.Policy.WSConcurrency.PerIP = 5
	cfgWS.Policy.WSConcurrency.PerToken = 1
	krWS := mockKeyring(t)
	hWS := NewHandler(cfgWS, krWS)
	hWS.IntelStore = intel.NewStore(100)
	defer hWS.IntelStore.Close()
	lowIntelIP := "198.51.100.88"
	hWS.IntelStore.Add(&intel.Indicator{
		Type: intel.IndicatorIPv4, Value: lowIntelIP, Confidence: 20, ValidUntil: time.Now().Add(time.Hour),
	})
	tokWS, err := krWS.Sign("low", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	resWS1 := hWS.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/ws", ClientIP: lowIntelIP,
		WSUpgrade: true, AcquireWS: true, UserAgent: "Mozilla/5.0", HasLang: true, RawToken: tokWS,
	})
	if resWS1.Decision != DecisionAllow || resWS1.WSLease == nil || resWS1.WSLease.TokenKey == "" {
		t.Fatalf("expected 1st low-intel WS upgrade to acquire IP+token lease, got %+v", resWS1)
	}
	defer hWS.ReleaseWSLease(resWS1.WSLease)
	resWS2 := hWS.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/ws", ClientIP: lowIntelIP,
		WSUpgrade: true, AcquireWS: true, UserAgent: "Mozilla/5.0", HasLang: true, RawToken: tokWS,
	})
	if resWS2.Decision != DecisionChallenge || resWS2.WSLease != nil || !slices.Contains(resWS2.Reasons, "ws_concurrency_token") {
		t.Fatalf("expected 2nd same-token low-intel WS upgrade denied by per_token, got %+v", resWS2)
	}

	// S4: Comma-separated Upgrade header tokens (e.g. "websocket, x") must still trigger ws_upgrade scoring.
	reqWS := httptest.NewRequest("GET", "/v1/authz", nil)
	reqWS.Header.Set("X-Original-Method", "GET")
	reqWS.Header.Set("X-Original-URI", "/admin/x")
	reqWS.Header.Set("X-Client-IP", "198.51.100.89")
	reqWS.Header.Set("X-WS-Upgrade", "websocket, x")
	reqWS.Header.Set("User-Agent", "Mozilla/5.0")
	reqWS.Header.Set("Accept-Language", "en-US")
	recWS := httptest.NewRecorder()
	h.ServeHTTP(recWS, reqWS)
	if !strings.Contains(recWS.Header().Get("X-FastGate-Reason"), "ws_upgrade") {
		t.Fatalf("expected ws_upgrade reason for comma-separated Upgrade header, got status=%d reason=%q",
			recWS.Code, recWS.Header().Get("X-FastGate-Reason"))
	}
	// Verify IP slot count remained 1 (not decremented to 0 by double-release).
	ok, cur := hWS.WSConcIP.Acquire("ip:"+lowIntelIP, 5)
	if !ok || cur != 2 {
		t.Fatalf("expected IP count=2 after probe (1 live + 1 probe), got ok=%v cur=%d", ok, cur)
	}
	hWS.WSConcIP.Release("ip:" + lowIntelIP)

	// FG-17: Defensive clamp in authz prevents negative confidence from subtracting risk.
	negIP := "198.51.100.77"
	h.IntelStore.Add(&intel.Indicator{
		Type: intel.IndicatorIPv4, Value: negIP, Confidence: -200, ValidUntil: time.Now().Add(time.Hour),
	})
	resNeg := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/admin/panel", ClientIP: negIP, UserAgent: "Mozilla/5.0", HasLang: true,
	})
	if resNeg.Score < 60 || resNeg.Decision != DecisionChallenge {
		t.Fatalf("negative intel confidence subtracted risk: score=%d decision=%v", resNeg.Score, resNeg.Decision)
	}

	// FG-24: Flooding bad tokens from attacker IP does not raise victim IP's tok_rps.
	for i := 0; i < 20; i++ {
		h.Authorize(context.Background(), AuthzInput{
			Method: "GET", CanonicalPath: "/", ClientIP: "203.0.113.1",
			UserAgent: "Mozilla/5.0", HasLang: true, RawToken: "bad.token",
		})
	}
	resVictim := h.Authorize(context.Background(), AuthzInput{
		Method: "GET", CanonicalPath: "/", ClientIP: "203.0.113.2",
		UserAgent: "Mozilla/5.0", HasLang: true, RawToken: "expired.token",
	})
	for _, reason := range resVictim.Reasons {
		if reason == "tok_rps" {
			t.Fatalf("attacker invalid-token flood leaked tok_rps to victim: %+v", resVictim)
		}
	}
}

func TestAuthorize_ThreatIntelAutoPublishIPv6BoundedAndRedactedLogs(t *testing.T) {
	cfg := mockConfig()
	cfg.ThreatIntel.AutoPublish.Enabled = false
	cfg.ThreatIntel.AutoPublish.MinConfidence = 90
	cfg.ThreatIntel.AutoPublish.TTLHours = 3
	kr := mockKeyring(t)
	h := NewHandler(cfg, kr)
	h.IntelStore = intel.NewStore(100)
	defer h.IntelStore.Close()
	h.TAXIIServer = intel.NewTAXIIServer()
	h.TAXIIServer.SetAuth("peer", "pass", "")

	// FG-43: Block log strips query string tokens/PII.
	var logBuf bytes.Buffer
	logger := zerolog.New(&logBuf)
	ctx := httputil.WithLogger(context.Background(), &logger)

	// IPv6 block with auto_publish disabled -> stored locally as IPv6, 0 TAXII objects published.
	v6 := "2001:0db8::0001"
	res := h.Authorize(ctx, AuthzInput{
		Method: "POST", CanonicalPath: "/admin/secret", RawURI: "/admin/secret?token=TOPSECRET",
		ClientIP: v6,
	})
	if res.Decision != DecisionBlock {
		t.Fatalf("expected block, got %v", res.Decision)
	}
	if strings.Contains(logBuf.String(), "TOPSECRET") {
		t.Fatalf("block log leaked query secret: %s", logBuf.String())
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if ind, ok := h.IntelStore.CheckIP(v6); ok {
			if ind.Type != intel.IndicatorIPv6 {
				t.Fatalf("expected IPv6 indicator, got %v", ind.Type)
			}
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, ok := h.IntelStore.CheckIP(v6); !ok {
		t.Fatalf("expected IPv6 indicator stored locally")
	}

	checkObjectsCount := func() string {
		req := httptest.NewRequest("GET", "/taxii2/collections/fastgate/objects/", nil)
		req.SetBasicAuth("peer", "pass")
		w := httptest.NewRecorder()
		h.TAXIIServer.HandleObjects(w, req)
		return w.Body.String()
	}
	if body := checkObjectsCount(); strings.Contains(body, "2001:db8::1") {
		t.Fatalf("auto_publish.enabled=false must not publish to TAXII: %s", body)
	}

	// Enable auto_publish and confirm IPv6 indicator is published when score >= MinConfidence.
	cfg.ThreatIntel.AutoPublish.Enabled = true
	baseGoroutines := runtime.NumGoroutine()
	for i := 0; i < 64; i++ {
		h.Authorize(context.Background(), AuthzInput{
			Method: "POST", CanonicalPath: "/admin/secret", ClientIP: fmt.Sprintf("2001:db8::%x", i+10),
		})
	}
	peakDelta := runtime.NumGoroutine() - baseGoroutines
	if peakDelta > 16 {
		t.Fatalf("expected bounded publisher goroutines (O(1)), saw delta=%d", peakDelta)
	}

	deadline = time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if strings.Contains(checkObjectsCount(), "2001:db8::a") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected TAXII server to contain published IPv6 indicator, got %s", checkObjectsCount())
}
