package authz

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"fastgate/decision-service/internal/intel"
	"fastgate/decision-service/internal/policy"
)

func TestServeHTTP_ShadowPolicyObserver_PreservesLegacyBehavior(t *testing.T) {
	cfg := mockConfig()
	cfg.Policy.IPRPSThreshold = 1
	cfg.Policy.TokenRPSThreshold = 1
	kr := mockKeyring(t)

	h := NewHandler(cfg, kr)
	h.IntelStore = intel.NewStore(10)
	defer h.IntelStore.Close()

	badIP := "192.0.2.99"
	h.IntelStore.Add(&intel.Indicator{
		Type:       intel.IndicatorIPv4,
		Value:      badIP,
		Confidence: 80,
		ValidUntil: time.Now().Add(time.Hour),
	})

	var observed []ShadowResult
	h.ShadowObserver = func(res ShadowResult) {
		observed = append(observed, res)
	}

	// 1. Clean allow request: shadow agrees with legacy 204.
	reqAllow := httptest.NewRequest("GET", "/", nil)
	reqAllow.Header.Set("User-Agent", "Mozilla/5.0")
	reqAllow.Header.Set("Accept-Language", "en-US")
	wAllow := httptest.NewRecorder()
	h.ServeHTTP(wAllow, reqAllow)
	if wAllow.Code != http.StatusNoContent {
		t.Fatalf("allow status=%d want 204", wAllow.Code)
	}
	if len(observed) != 1 || observed[0].TreeDecision != policy.DecisionAllow || observed[0].LegacyDecision != policy.DecisionAllow || !observed[0].Match {
		t.Fatalf("unexpected allow shadow result: %+v", observed)
	}

	// 2. High-risk intel + /admin + invalid cookie: shadow runs without double-counting RPS or altering 403.
	reqBlock := httptest.NewRequest("POST", "/admin/delete", nil)
	reqBlock.Header.Set("X-Client-IP", badIP)
	reqBlock.Header.Set("User-Agent", "curl/8.5")
	reqBlock.AddCookie(&http.Cookie{Name: cfg.Cookie.Name, Value: "invalid.token.value"})
	wBlock := httptest.NewRecorder()
	h.ServeHTTP(wBlock, reqBlock)
	if wBlock.Code != http.StatusForbidden {
		t.Fatalf("block status=%d want 403", wBlock.Code)
	}
	if len(observed) != 2 {
		t.Fatalf("expected 2 shadow results, got %d", len(observed))
	}
	res := observed[1]
	if res.LegacyDecision != policy.DecisionBlock || !res.Features.ClearanceInvalid || !res.Features.UAHeadless || res.Features.IntelConfidence != 80 || res.Features.PathBaseRisk != 60 {
		t.Fatalf("unexpected block shadow features: %+v", res)
	}
	if res.TreeDecision != policy.DecisionChallenge || res.Match {
		t.Fatalf("expected tree challenge vs legacy block mismatch on single invalid-token hit: %+v", res)
	}

	// Confirm the IP RPS bucket recorded exactly 1 hit (shadow mode must not double-increment).
	// Within the same second (span=1) a second Add yields 2.0; across a second boundary (span=2) it yields 1.0.
	// Double-counting during ServeHTTP would yield 3.0 (span=1) or 1.5 (span=2).
	secondRPS := h.IPRPS.Add("ip:" + badIP)
	if secondRPS != 2 && secondRPS != 1 {
		t.Fatalf("expected single hit in IP RPS bucket before probe (secondRPS 2 or 1), got %v", secondRPS)
	}

	// 3. Valid clearance token on non-WS request bypasses scoring and ShadowObserver.
	tok, err := kr.Sign("low", time.Hour)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	reqTok := httptest.NewRequest("POST", "/admin/delete", nil)
	reqTok.AddCookie(&http.Cookie{Name: cfg.Cookie.Name, Value: tok})
	wTok := httptest.NewRecorder()
	h.ServeHTTP(wTok, reqTok)
	if wTok.Code != http.StatusNoContent {
		t.Fatalf("valid token status=%d want 204", wTok.Code)
	}
	if len(observed) != 2 {
		t.Fatalf("expected valid token fast-path to skip shadow observer, got %d observations", len(observed))
	}
}
