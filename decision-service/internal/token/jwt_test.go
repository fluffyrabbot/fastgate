package token

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func mockKeyring(t *testing.T) *Keyring {
	alg := "HS256"
	currentKID := "testkid"
	keys := map[string]string{
		currentKID: base64.RawURLEncoding.EncodeToString([]byte("supersecretkeythatisatleast16byteslong")),
	}
	issuer := "fastgate-test"
	skew := 0
	kr, err := NewKeyring(alg, keys, currentKID, issuer, skew)
	if err != nil {
		t.Fatalf("NewKeyring failed: %v", err)
	}
	return kr
}

func TestKeyring_SignAndVerify(t *testing.T) {
	kr := mockKeyring(t)

	// Test: Sign a token
	scope := "user_123"
	duration := time.Minute
	tokenStr, err := kr.Sign(scope, duration)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if tokenStr == "" {
		t.Fatal("Sign returned empty token")
	}

	// Test: Verify the valid token
	claims, ok, _ := kr.Verify(tokenStr, 0)
	if !ok {
		t.Fatal("Verify failed for valid token")
	}
	if claims.Tier != scope {
		t.Errorf("expected claims.Tier %q, got %q", scope, claims.Tier)
	}
}

func TestKeyring_Expiration(t *testing.T) {
	kr := mockKeyring(t)

	// Sign a token that expires instantly (1 nanosecond)
	tokenStr, _ := kr.Sign("expired", 1*time.Nanosecond)
	
	// Sleep just a bit to ensure expiry
	time.Sleep(2 * time.Nanosecond)

	_, ok, _ := kr.Verify(tokenStr, 0)
	if ok {
		t.Error("Verify passed for expired token")
	}
}

func TestKeyring_MinLeft(t *testing.T) {
	kr := mockKeyring(t)

	// Sign a token valid for 1 minute
	tokenStr, _ := kr.Sign("almost_expired", time.Minute)

	// Verify requiring 2 minutes remaining
	_, ok, _ := kr.Verify(tokenStr, 2*time.Minute)
	if ok {
		t.Error("Verify passed despite insufficient time remaining")
	}

	// Verify requiring 30 seconds remaining (should pass)
	_, ok, _ = kr.Verify(tokenStr, 30*time.Second)
	if !ok {
		t.Error("Verify failed for valid token with sufficient time")
	}
}

func TestKeyring_TamperedToken(t *testing.T) {
	kr := mockKeyring(t)

	tokenStr, _ := kr.Sign("test", time.Minute)
	
	// Tamper with the payload (middle part of JWT)
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		t.Fatal("Invalid JWT format")
	}
	
	// Change one character in the payload
	tamperedPayload := parts[1]
	if tamperedPayload[0] == 'a' {
		tamperedPayload = "b" + tamperedPayload[1:]
	} else {
		tamperedPayload = "a" + tamperedPayload[1:]
	}
	
	tamperedToken := parts[0] + "." + tamperedPayload + "." + parts[2]

	_, ok, _ := kr.Verify(tamperedToken, 0)
	if ok {
		t.Error("Verify passed for tampered token")
	}
}

func TestNewKeyringAcceptsStandardBase64(t *testing.T) {
	// `openssl rand -base64 32` output: standard alphabet with padding.
	key := "q2Hk6v9hY3pW1nC8tR5u/0zA7bE4dG2jL6mN9sV3wQ8="
	kr, err := NewKeyring("HS256", map[string]string{"v1": key}, "v1", "fastgate", 30)
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	if len(kr.Keys["v1"]) != 32 {
		t.Fatalf("decoded key length = %d, want 32", len(kr.Keys["v1"]))
	}
}

func TestNewKeyringRejectsInvalidBase64(t *testing.T) {
	if _, err := NewKeyring("HS256", map[string]string{"v1": "not base64!"}, "v1", "fastgate", 30); err == nil {
		t.Fatal("NewKeyring accepted a key that is not base64")
	}
}

func TestKeyring_SignUniqueJTIWithinSameSecond(t *testing.T) {
	kr := mockKeyring(t)
	tok1, err := kr.Sign("low", time.Hour)
	if err != nil {
		t.Fatalf("Sign 1 failed: %v", err)
	}
	tok2, err := kr.Sign("low", time.Hour)
	if err != nil {
		t.Fatalf("Sign 2 failed: %v", err)
	}
	if tok1 == tok2 {
		t.Fatal("expected distinct tokens for two Sign calls in the same second")
	}
	c1, ok, err := kr.Verify(tok1, 0)
	if err != nil || !ok {
		t.Fatalf("Verify tok1: ok=%v err=%v", ok, err)
	}
	c2, ok, err := kr.Verify(tok2, 0)
	if err != nil || !ok {
		t.Fatalf("Verify tok2: ok=%v err=%v", ok, err)
	}
	if c1.ID == "" || c2.ID == "" || c1.ID == c2.ID {
		t.Fatalf("expected distinct non-empty jtis, got %q and %q", c1.ID, c2.ID)
	}
	if c1.Mode != "enforce" {
		t.Fatalf("expected default mode enforce, got %q", c1.Mode)
	}
}

func TestKeyring_SignWithOptionsRoundTripAndRefresh(t *testing.T) {
	kr := mockKeyring(t)
	opts := SignOptions{
		SessionID:   "stable-session-123",
		Mode:        "observe",
		PolicyEpoch: "epoch-42",
		Audience:    "https://admin.example.test",
	}
	tok, err := kr.SignWithOptions("attested", 30*time.Minute, opts)
	if err != nil {
		t.Fatalf("SignWithOptions failed: %v", err)
	}
	claims, ok, err := kr.Verify(tok, 0)
	if err != nil || !ok {
		t.Fatalf("Verify failed: ok=%v err=%v", ok, err)
	}
	if claims.ID != opts.SessionID {
		t.Errorf("jti = %q, want %q", claims.ID, opts.SessionID)
	}
	if claims.Mode != opts.Mode {
		t.Errorf("mode = %q, want %q", claims.Mode, opts.Mode)
	}
	if claims.PolicyEpoch != opts.PolicyEpoch {
		t.Errorf("pe = %q, want %q", claims.PolicyEpoch, opts.PolicyEpoch)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != opts.Audience {
		t.Errorf("aud = %v, want [%q]", claims.Audience, opts.Audience)
	}
	// Refresh preserving SessionID
	refreshed, err := kr.SignWithOptions("attested", time.Hour, SignOptions{
		SessionID:   claims.ID,
		Mode:        "enforce",
		PolicyEpoch: "epoch-42",
	})
	if err != nil {
		t.Fatalf("refresh SignWithOptions failed: %v", err)
	}
	rc, ok, err := kr.Verify(refreshed, 0)
	if err != nil || !ok {
		t.Fatalf("Verify refreshed failed: ok=%v err=%v", ok, err)
	}
	if rc.ID != opts.SessionID {
		t.Errorf("refreshed jti = %q, want %q", rc.ID, opts.SessionID)
	}
	if rc.Mode != "enforce" {
		t.Errorf("refreshed mode = %q, want enforce", rc.Mode)
	}
	if len(rc.Audience) != 0 {
		t.Errorf("expected empty audience when unset, got %v", rc.Audience)
	}
}

func TestDecodeSecretAllFourVariants(t *testing.T) {
	// Contains bytes that produce both '+'/'/' (or '-'/'_') and '=' padding.
	raw := []byte{0xfb, 0xff, 0xfe, 0x01, 0x02, 0x03, 0x04}
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for i, enc := range encodings {
		encoded := enc.EncodeToString(raw)
		got, err := DecodeSecret(encoded)
		if err != nil {
			t.Fatalf("variant %d (%q): unexpected error: %v", i, encoded, err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("variant %d (%q): got %x, want %x", i, encoded, got, raw)
		}
	}
	if _, err := DecodeSecret("not-valid!!!"); err == nil {
		t.Fatal("DecodeSecret accepted invalid base64")
	}
}
