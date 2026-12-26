package challenge

import (
	"encoding/base64"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func solveForTest(t *testing.T, nonceB64 string, bits int) uint32 {
	t.Helper()
	nonce, err := base64.RawURLEncoding.DecodeString(nonceB64)
	if err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	for i := uint32(0); i < 1000000; i++ {
		if validateSolution(nonce, bits, i) {
			return i
		}
	}
	t.Fatal("could not find solution")
	return 0
}

func TestIssuer_IssueAndVerify(t *testing.T) {
	secret := "YV8zMl9ieXRlX3NlY3JldF9mb3JfdGVzdGluZ18xMjM" // "a_32_byte_secret_for_testing_123"
	issuer, err := NewIssuer(secret)
	if err != nil {
		t.Fatalf("NewIssuer failed: %v", err)
	}

	bits := 12
	ttl := time.Minute
	ip := "1.2.3.4"

	tok, nonceB64, err := issuer.Issue(bits, ttl, ip)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if tok == "" || nonceB64 == "" {
		t.Fatal("Issue returned empty token or nonce")
	}
	solution := solveForTest(t, nonceB64, bits)

	// Wrong IP is rejected before consumption so it cannot burn a victim's challenge.
	ok, reason, err := issuer.Verify(tok, solution, "5.6.7.8")
	if err != nil {
		t.Fatalf("Verify wrong IP error: %v", err)
	}
	if ok || reason != "ip_mismatch" {
		t.Fatalf("expected (false, ip_mismatch), got (%v, %q)", ok, reason)
	}

	// Valid redemption succeeds once.
	ok, reason, err = issuer.Verify(tok, solution, ip)
	if err != nil {
		t.Fatalf("Verify valid error: %v", err)
	}
	if !ok || reason != "ok" {
		t.Fatalf("expected (true, ok), got (%v, %q)", ok, reason)
	}

	// Replaying the solved challenge is rejected.
	ok, reason, err = issuer.Verify(tok, solution, ip)
	if err != nil {
		t.Fatalf("Verify replay error: %v", err)
	}
	if ok || reason != "challenge_replayed" {
		t.Fatalf("expected (false, challenge_replayed), got (%v, %q)", ok, reason)
	}

	// Invalid solution fails and consumes that challenge (single-use before PoW verification).
	tok2, nonce2, err := issuer.Issue(bits, ttl, ip)
	if err != nil {
		t.Fatalf("Issue 2 failed: %v", err)
	}
	sol2 := solveForTest(t, nonce2, bits)
	ok, reason, err = issuer.Verify(tok2, sol2+1, ip)
	if err != nil {
		t.Fatalf("Verify invalid solution error: %v", err)
	}
	if ok || reason != "invalid_solution" {
		t.Fatalf("expected (false, invalid_solution), got (%v, %q)", ok, reason)
	}
	ok, reason, err = issuer.Verify(tok2, sol2, ip)
	if err != nil {
		t.Fatalf("Verify retry after invalid solution error: %v", err)
	}
	if ok || reason != "challenge_replayed" {
		t.Fatalf("expected (false, challenge_replayed) on retry, got (%v, %q)", ok, reason)
	}
}

func TestIssuer_ConcurrentSingleWinner(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	issuer, err := NewIssuer(secret)
	if err != nil {
		t.Fatalf("NewIssuer failed: %v", err)
	}
	tok, nonceB64, err := issuer.Issue(12, time.Minute, "10.0.0.1")
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	sol := solveForTest(t, nonceB64, 12)

	const attempts = 32
	var ready, done sync.WaitGroup
	ready.Add(attempts)
	done.Add(attempts)
	type result struct {
		ok     bool
		reason string
		err    error
	}
	results := make(chan result, attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			defer done.Done()
			ready.Done()
			ready.Wait()
			ok, reason, err := issuer.Verify(tok, sol, "10.0.0.1")
			results <- result{ok: ok, reason: reason, err: err}
		}()
	}
	done.Wait()
	close(results)

	winners := 0
	replays := 0
	for res := range results {
		if res.err != nil {
			t.Errorf("unexpected error: %v", res.err)
		}
		if res.ok && res.reason == "ok" {
			winners++
		} else if !res.ok && res.reason == "challenge_replayed" {
			replays++
		} else {
			t.Errorf("unexpected result: %+v", res)
		}
	}
	if winners != 1 || replays != attempts-1 {
		t.Fatalf("winners=%d replays=%d, want 1 and %d", winners, replays, attempts-1)
	}
}

func TestIssuer_Expired(t *testing.T) {
	secret := "YV8zMl9ieXRlX3NlY3JldF9mb3JfdGVzdGluZ18xMjM"
	issuer, err := NewIssuer(secret)
	if err != nil {
		t.Fatalf("NewIssuer failed: %v", err)
	}

	tok, nonceB64, err := issuer.Issue(12, -1*time.Minute, "1.2.3.4")
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	solution := solveForTest(t, nonceB64, 12)

	ok, reason, _ := issuer.Verify(tok, solution, "1.2.3.4")
	if ok || reason != "invalid_token" {
		t.Fatalf("expected (false, invalid_token), got (%v, %q)", ok, reason)
	}
}

func TestIssuer_AllBase64EncodingsAndAlgPinning(t *testing.T) {
	// 32 bytes that contain '+'/'/' (or '-'/'_') and require '=' padding in padded encodings.
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(0xfb - i)
	}
	encs := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for i, enc := range encs {
		issuer, err := NewIssuer(enc.EncodeToString(raw))
		if err != nil {
			t.Fatalf("encoding %d failed: %v", i, err)
		}
		tok, nonceB64, err := issuer.Issue(12, time.Minute, "1.2.3.4")
		if err != nil {
			t.Fatalf("encoding %d Issue: %v", i, err)
		}
		sol := solveForTest(t, nonceB64, 12)
		if ok, reason, err := issuer.Verify(tok, sol, "1.2.3.4"); err != nil || !ok {
			t.Fatalf("encoding %d Verify: ok=%v reason=%q err=%v", i, ok, reason, err)
		}
	}

	// Reject <32 byte secrets.
	short := base64.RawURLEncoding.EncodeToString(make([]byte, 31))
	if _, err := NewIssuer(short); err == nil {
		t.Fatal("NewIssuer accepted a 31-byte secret")
	}

	// Pin HS256: reject HS384 token signed with the same secret.
	issuer, err := NewIssuer(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	claims := ChallengeClaims{
		Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 16)),
		Bits:  12,
		IP:    "1.2.3.4",
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "test-jti-hs384",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	wrongAlgTok, err := jwt.NewWithClaims(jwt.SigningMethodHS384, claims).SignedString(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason, _ := issuer.Verify(wrongAlgTok, 0, "1.2.3.4"); ok || reason != "invalid_token" {
		t.Fatalf("expected HS384 token rejection, got ok=%v reason=%q", ok, reason)
	}
}

func TestLeadingZeroBitsConstantTime(t *testing.T) {
	if !LeadingZeroBitsConstantTime([]byte{0x00, 0x0f, 0xff}, 12) {
		t.Fatal("expected 12 leading zero bits")
	}
	if LeadingZeroBitsConstantTime([]byte{0x00, 0x10, 0x00}, 12) {
		t.Fatal("expected fewer than 12 leading zero bits")
	}
	if !LeadingZeroBitsConstantTime([]byte{0xff}, 0) {
		t.Fatal("expected 0 leading zero bits to pass")
	}
}
