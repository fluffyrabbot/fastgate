package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	testAAGUID        = [16]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01}
	oidFIDOAAGUIDTest = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}
)

type testAttestationCA struct {
	pool     *x509.CertPool
	caDER    []byte
	leafDER  []byte
	leafPriv *ecdsa.PrivateKey
}

func newTestAttestationCA(t *testing.T, aaguid [16]byte) *testAttestationCA {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"FastGate Test CA"},
			CommonName:   "FastGate Test Attestation Root CA",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aaguidExt, err := asn1.Marshal(aaguid[:])
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"FastGate Test Authenticator"},
			OrganizationalUnit: []string{"Authenticator Attestation"},
			CommonName:         "FastGate Test Packed Leaf",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
		ExtraExtensions: []pkix.Extension{
			{Id: oidFIDOAAGUIDTest, Critical: false, Value: aaguidExt},
		},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &testAttestationCA{
		pool:     pool,
		caDER:    caDER,
		leafDER:  leafDER,
		leafPriv: leafPriv,
	}
}

func buildAuthDataAndClient(t *testing.T, origin, challenge string, aaguid [16]byte, pub *ecdsa.PublicKey) ([]byte, []byte, [32]byte) {
	t.Helper()
	key, err := cbor.Marshal(map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: pub.X.FillBytes(make([]byte, 32)),
		-3: pub.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte("localhost"))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, 0x45, 0, 0, 0, 0) // UP, UV, AT; zero sign count.
	auth = append(auth, aaguid[:]...)
	auth = append(auth, 0, 1, 1) // 1-byte credential ID.
	auth = append(auth, key...)
	client, err := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challenge,
		"origin":    origin,
	})
	if err != nil {
		t.Fatal(err)
	}
	return auth, client, sha256.Sum256(client)
}

func marshalCreationBody(t *testing.T, att map[string]any, client []byte) []byte {
	t.Helper()
	attBytes, err := cbor.Marshal(att)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	body, err := json.Marshal(map[string]any{
		"id":    b64([]byte{1}),
		"rawId": b64([]byte{1}),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(client),
			"attestationObject": b64(attBytes),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// packedX5CCreation encodes a real signed packed x5c attestation chained to ca.
func packedX5CCreation(t *testing.T, ca *testAttestationCA, origin, challenge string, aaguid [16]byte) []byte {
	t.Helper()
	credPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth, client, clientHash := buildAuthDataAndClient(t, origin, challenge, aaguid, &credPriv.PublicKey)
	signed := append(append([]byte{}, auth...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, ca.leafPriv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	att := map[string]any{
		"fmt":      "packed",
		"authData": auth,
		"attStmt": map[string]any{
			"alg": int64(-7),
			"sig": sig,
			"x5c": []any{ca.leafDER, ca.caDER},
		},
	}
	return marshalCreationBody(t, att, client)
}

// selfAttestedPackedCreation encodes a packed self-attestation (no x5c).
func selfAttestedPackedCreation(t *testing.T, origin, challenge string, aaguid [16]byte) []byte {
	t.Helper()
	credPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth, client, clientHash := buildAuthDataAndClient(t, origin, challenge, aaguid, &credPriv.PublicKey)
	signed := append(append([]byte{}, auth...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, credPriv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	att := map[string]any{
		"fmt":      "packed",
		"authData": auth,
		"attStmt": map[string]any{
			"alg": int64(-7),
			"sig": sig,
		},
	}
	return marshalCreationBody(t, att, client)
}

// syntheticCreation encodes a software-only, none-attestation response.
func syntheticCreation(t *testing.T, origin, challenge string) []byte {
	t.Helper()
	curve := elliptic.P256().Params()
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: curve.Gx, Y: curve.Gy}
	auth, client, _ := buildAuthDataAndClient(t, origin, challenge, [16]byte{}, pub)
	att := map[string]any{"fmt": "none", "authData": auth, "attStmt": map[string]any{}}
	return marshalCreationBody(t, att, client)
}

func completionFixture(t *testing.T) (*Handler, *testAttestationCA, string, *webauthn.SessionData) {
	t.Helper()
	ca := newTestAttestationCA(t, testAAGUID)
	h := newTestHandler(t)
	h.RateLimiter = nil
	if h.Store != nil {
		h.Store.Close()
	}
	h.Store = NewStoreWithCapacity(time.Minute, 100)
	h.TrustedAttestationRoots = ca.pool
	user := &User{ID: []byte("synthetic-user"), Name: "test", DisplayName: "test"}
	_, session, err := h.WebAuthn.BeginRegistration(user)
	if err != nil {
		t.Fatal(err)
	}
	id := h.Store.Put(session, user.ID, "https://untrusted.example/redirect")
	if id == "" {
		t.Fatal("empty challenge ID")
	}
	return h, ca, id, session
}

func finishRequest(h *Handler, id string, body []byte, accept string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/challenge/complete/webauthn?challenge_id="+id, bytes.NewReader(body))
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	h.FinishRegistration(w, req)
	return w
}

func TestFinishRegistrationConcurrentSingleWinner(t *testing.T) {
	h, ca, id, session := completionFixture(t)
	body := packedX5CCreation(t, ca, "http://localhost:8080", session.Challenge, testAAGUID)
	const attempts = 32
	var ready, done sync.WaitGroup
	ready.Add(attempts)
	done.Add(attempts)
	results := make(chan *httptest.ResponseRecorder, attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			defer done.Done()
			ready.Done()
			ready.Wait()
			results <- finishRequest(h, id, body, "")
		}()
	}
	done.Wait()
	close(results)
	winners := 0
	for w := range results {
		if w.Code == http.StatusFound {
			winners++
			if w.Header().Get("Location") != "/" {
				t.Errorf("unsafe redirect: %q", w.Header().Get("Location"))
			}
			cookies := w.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("want one clearance cookie, got %d", len(cookies))
			}
			claims, _, err := h.Keyring.Verify(cookies[0].Value, 0)
			if err != nil {
				t.Fatal(err)
			}
			if claims.Tier != "attested" {
				t.Errorf("unexpected tier: %s", claims.Tier)
			}
			if claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time) != h.Config.CookieMaxAge() {
				t.Errorf("token TTL = %v, want %v", claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time), h.Config.CookieMaxAge())
			}
		} else if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(`"challenge_not_found"`)) {
			t.Errorf("unexpected loser: %d %s", w.Code, w.Body.String())
		}
	}
	if winners != 1 {
		t.Fatalf("got %d successful completions, want 1", winners)
	}
	if w := finishRequest(h, id, body, ""); w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(`"challenge_not_found"`)) {
		t.Fatalf("replay: %d %s", w.Code, w.Body.String())
	}
}

func TestFinishRegistrationRejectsUntrustedAttestations(t *testing.T) {
	t.Run("fmt_none", func(t *testing.T) {
		h, _, id, session := completionFixture(t)
		body := syntheticCreation(t, "http://localhost:8080", session.Challenge)
		w := finishRequest(h, id, body, "")
		if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(`"attestation_not_trusted"`)) {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("fmt=none issued cookie")
		}
	})

	t.Run("self_attestation_packed_no_x5c", func(t *testing.T) {
		h, _, id, session := completionFixture(t)
		body := selfAttestedPackedCreation(t, "http://localhost:8080", session.Challenge, testAAGUID)
		w := finishRequest(h, id, body, "")
		if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(`"attestation_not_trusted"`)) {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("self-attestation issued cookie")
		}
	})

	t.Run("untrusted_ca_packed", func(t *testing.T) {
		h, _, id, session := completionFixture(t)
		rogueCA := newTestAttestationCA(t, testAAGUID)
		body := packedX5CCreation(t, rogueCA, "http://localhost:8080", session.Challenge, testAAGUID)
		w := finishRequest(h, id, body, "")
		if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(`"attestation_not_trusted"`)) {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("untrusted CA issued cookie")
		}
	})

	t.Run("nil_trust_roots", func(t *testing.T) {
		h, ca, id, session := completionFixture(t)
		h.TrustedAttestationRoots = nil
		body := packedX5CCreation(t, ca, "http://localhost:8080", session.Challenge, testAAGUID)
		w := finishRequest(h, id, body, "")
		if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(`"attestation_not_trusted"`)) {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("nil roots issued cookie")
		}
	})

	t.Run("all_zero_aaguid", func(t *testing.T) {
		zero := [16]byte{}
		zeroCA := newTestAttestationCA(t, zero)
		h, _, id, session := completionFixture(t)
		h.TrustedAttestationRoots = zeroCA.pool
		body := packedX5CCreation(t, zeroCA, "http://localhost:8080", session.Challenge, zero)
		w := finishRequest(h, id, body, "")
		if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(`"attestation_not_trusted"`)) {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("zero AAGUID issued cookie")
		}
	})
}

func TestFinishRegistrationJSONAccept(t *testing.T) {
	h, ca, _, session := completionFixture(t)
	id := h.Store.Put(session, []byte("synthetic-user"), "/dashboard?tab=1")
	body := packedX5CCreation(t, ca, "http://localhost:8080", session.Challenge, testAAGUID)
	w := finishRequest(h, id, body, "application/json")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(w.Result().Cookies()))
	}
	var payload struct {
		OK          bool   `json:"ok"`
		RedirectURL string `json:"redirect_url"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.OK || payload.RedirectURL != "/dashboard?tab=1" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}

func TestFinishRegistrationFailureConsumesChallenge(t *testing.T) {
	for _, tc := range []struct{ name, origin, challenge, want string }{
		{"origin", "https://untrusted.example", "", "origin_not_allowed"},
		{"verification", "http://localhost:8080", "wrong-challenge", "attestation_failed"},
		{"expired", "http://localhost:8080", "", "challenge_not_found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, ca, id, session := completionFixture(t)
			challenge := session.Challenge
			if tc.challenge != "" {
				challenge = tc.challenge
			}
			if tc.name == "expired" {
				s := h.Store.(*Store)
				s.data[id].Value.(*entry).expiresAt = time.Now().Add(-time.Second)
			}
			body := packedX5CCreation(t, ca, tc.origin, challenge, testAAGUID)
			w := finishRequest(h, id, body, "")
			if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(`"`+tc.want+`"`)) {
				t.Fatalf("first attempt: %d %s", w.Code, w.Body.String())
			}
			valid := packedX5CCreation(t, ca, "http://localhost:8080", session.Challenge, testAAGUID)
			w = finishRequest(h, id, valid, "")
			if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(`"challenge_not_found"`)) {
				t.Fatalf("retry: %d %s", w.Code, w.Body.String())
			}
			if len(w.Result().Cookies()) != 0 {
				t.Error("failed completion issued cookie")
			}
		})
	}
}

func TestFinishRegistrationRedirectBoundary(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`/\attacker.invalid/path`, "/"},
		{`/%5Cattacker.invalid/path`, "/"},
		{`/%5cattacker.invalid/path`, "/"},
		{`/%2Fattacker.invalid/path`, "/"},
		{`/%zz`, "/"},
		{`/dashboard?tab=1`, `/dashboard?tab=1`},
		{`/safe/%23hash/%3Fquery?x=a%2Bb`, `/safe/%23hash/%3Fquery?x=a%2Bb`},
	} {
		t.Run(tc.in, func(t *testing.T) {
			h, ca, _, session := completionFixture(t)
			id := h.Store.Put(session, []byte("synthetic-user"), tc.in)
			body := packedX5CCreation(t, ca, "http://localhost:8080", session.Challenge, testAAGUID)
			w := finishRequest(h, id, body, "")
			if w.Code != http.StatusFound || w.Header().Get("Location") != tc.want {
				t.Fatalf("completion: status=%d location=%q", w.Code, w.Header().Get("Location"))
			}
			if replay := finishRequest(h, id, body, ""); replay.Code != http.StatusBadRequest || len(replay.Result().Cookies()) != 0 {
				t.Fatalf("replay accepted: %d", replay.Code)
			}
		})
	}
}
