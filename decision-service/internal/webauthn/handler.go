package webauthn

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"fastgate/decision-service/internal/config"
	"fastgate/decision-service/internal/httputil"
	"fastgate/decision-service/internal/metrics"
	"fastgate/decision-service/internal/rate"
	"fastgate/decision-service/internal/token"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/golang-jwt/jwt/v5"
)

const challengeIDLen = 22

var zeroAAGUID [16]byte

// Handler manages WebAuthn challenge creation and verification.
type Handler struct {
	WebAuthn                *webauthn.WebAuthn
	Store                   SessionStore
	Keyring                 *token.Keyring
	Config                  *config.Config
	RateLimiter             *rate.SlidingRPS
	TrustedAttestationRoots *x509.CertPool
}

// NewHandler creates a new WebAuthn handler.
// If cfg.WebAuthn.TrustedAttestationRootsFile is set, it loads the PEM root pool
// and fails closed if the file cannot be read or contains no certificates.
func NewHandler(cfg *config.Config, kr *token.Keyring, rateLimiter *rate.SlidingRPS) (*Handler, error) {
	wconfig := &webauthn.Config{
		RPDisplayName: cfg.WebAuthn.RPName,
		RPID:          cfg.WebAuthn.RPID,
		RPOrigins:     cfg.WebAuthn.RPOrigins,
		// Request direct attestation to inspect hardware certificate chains.
		AttestationPreference: protocol.PreferDirectAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.Platform,
			RequireResidentKey:      protocol.ResidentKeyNotRequired(),
			UserVerification:        protocol.VerificationRequired,
		},
	}

	wa, err := webauthn.New(wconfig)
	if err != nil {
		return nil, fmt.Errorf("webauthn init: %w", err)
	}

	var roots *x509.CertPool
	if cfg.WebAuthn.TrustedAttestationRootsFile != "" {
		pemBytes, err := os.ReadFile(cfg.WebAuthn.TrustedAttestationRootsFile)
		if err != nil {
			return nil, fmt.Errorf("read trusted_attestation_roots_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("trusted_attestation_roots_file contained no valid PEM certificates")
		}
		roots = pool
	}

	ttl := time.Duration(cfg.WebAuthn.TTLSec) * time.Second
	store := NewStore(ttl)

	return &Handler{
		WebAuthn:                wa,
		Store:                   store,
		Keyring:                 kr,
		Config:                  cfg,
		RateLimiter:             rateLimiter,
		TrustedAttestationRoots: roots,
	}, nil
}

// Close stops background resources held by the handler's session store.
func (h *Handler) Close() {
	if h != nil && h.Store != nil {
		h.Store.Close()
	}
}

func setBodyReadDeadline(w http.ResponseWriter, cfg *config.Config) {
	readTimeout := 5 * time.Second
	if cfg != nil && cfg.Server.ReadTimeoutMs > 0 {
		readTimeout = time.Duration(cfg.Server.ReadTimeoutMs) * time.Millisecond
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(readTimeout))
}

func isValidChallengeID(id string) bool {
	if len(id) != challengeIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func stripQuery(raw string) string {
	if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		return raw[:idx]
	}
	return raw
}

// BeginRegistration starts a WebAuthn registration ceremony (credential creation).
// POST /v1/challenge/webauthn
func (h *Handler) BeginRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	logger := httputil.GetLogger(r.Context())

	ip := clientIPFromHeaders(r)
	if ip != "" && h.RateLimiter != nil {
		if rps := h.RateLimiter.Add("webauthn-begin:" + ip); rps > 3.0 {
			metrics.RateLimitHits.WithLabelValues("webauthn_begin").Inc()
			w.Header().Set("Retry-After", "2")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
			return
		}
	}

	setBodyReadDeadline(w, h.Config)
	r.Body = http.MaxBytesReader(w, r.Body, 4*1024)
	defer r.Body.Close()

	type Req struct {
		ReturnURL string `json:"return_url"`
	}
	var req Req
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_json"})
		return
	}
	req.ReturnURL = sanitizeReturnURL(req.ReturnURL)

	user, err := NewEphemeralUser()
	if err != nil {
		logger.Error().Err(err).Msg("webauthn failed to create ephemeral user")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}

	options, session, err := h.WebAuthn.BeginRegistration(user)
	if err != nil {
		logger.Error().Err(err).Msg("webauthn begin registration failed")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}

	challengeID := h.Store.Put(session, user.ID, req.ReturnURL)
	if challengeID == "" {
		logger.Error().Msg("webauthn failed to generate challenge id")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}

	logger.Info().
		Str("challenge_id", challengeID).
		Str("rp_id", h.WebAuthn.Config.RPID).
		Str("return_path", stripQuery(req.ReturnURL)).
		Msg("webauthn registration started")

	resp := struct {
		*protocol.CredentialCreation
		ChallengeID string `json:"challenge_id"`
		ReturnURL   string `json:"return_url"`
	}{
		CredentialCreation: options,
		ChallengeID:        challengeID,
		ReturnURL:          req.ReturnURL,
	}

	writeJSON(w, http.StatusOK, resp)
}

// FinishRegistration completes a WebAuthn registration ceremony.
// POST /v1/challenge/complete/webauthn
func (h *Handler) FinishRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	logger := httputil.GetLogger(r.Context())

	ip := clientIPFromHeaders(r)
	if ip != "" && h.RateLimiter != nil {
		if rps := h.RateLimiter.Add("webauthn-finish:" + ip); rps > 3.0 {
			metrics.RateLimitHits.WithLabelValues("webauthn_finish").Inc()
			w.Header().Set("Retry-After", "2")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
			return
		}
	}

	// Validate challenge_id against strict 22-char base64url alphabet BEFORE logging.
	challengeID := r.URL.Query().Get("challenge_id")
	if !isValidChallengeID(challengeID) {
		logger.Warn().Msg("webauthn invalid challenge_id rejected")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_challenge_id"})
		return
	}

	setBodyReadDeadline(w, h.Config)
	r.Body = http.MaxBytesReader(w, r.Body, 1*1024*1024)
	defer r.Body.Close()

	parsedResponse, err := protocol.ParseCredentialCreationResponseBody(r.Body)
	if err != nil {
		logger.Warn().Str("challenge_id", challengeID).Msg("webauthn failed to parse attestation response")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_attestation"})
		return
	}

	session, userID, returnURL, ok := h.Store.Take(challengeID)
	if !ok {
		logger.Warn().Str("challenge_id", challengeID).Msg("webauthn challenge not found")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "challenge_not_found"})
		return
	}

	user := &User{
		ID:          userID,
		Name:        "anonymous",
		DisplayName: "Anonymous User",
	}

	// SECURITY: Explicitly validate origin before attestation verification (defense-in-depth).
	clientDataOrigin := parsedResponse.Response.CollectedClientData.Origin
	originValid := false
	for _, allowedOrigin := range h.WebAuthn.Config.RPOrigins {
		if clientDataOrigin == allowedOrigin {
			originValid = true
			break
		}
	}
	if !originValid {
		logger.Warn().Str("challenge_id", challengeID).Msg("webauthn origin validation failed")
		metrics.WebAuthnAttestation.WithLabelValues("failed", "origin_mismatch").Inc()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "origin_not_allowed"})
		return
	}

	credential, err := h.WebAuthn.CreateCredential(user, *session, parsedResponse)
	if err != nil {
		logger.Warn().Str("challenge_id", challengeID).Msg("webauthn attestation verification failed")
		metrics.WebAuthnAttestation.WithLabelValues("failed", "attestation_failed").Inc()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "attestation_failed"})
		return
	}

	// SECURITY (FG-03): Fail closed on "none", self-attestation, zero AAGUID,
	// missing x5c chain, or untrusted certificate chains.
	if err := verifyTrustedAttestation(credential, parsedResponse, h.TrustedAttestationRoots); err != nil {
		logger.Warn().
			Str("challenge_id", challengeID).
			Str("att_type", credential.AttestationType).
			Str("reason", err.Error()).
			Msg("webauthn attestation rejected as untrusted")
		metrics.WebAuthnAttestation.WithLabelValues("failed", "attestation_not_trusted").Inc()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "attestation_not_trusted"})
		return
	}

	tier := "attested"
	if isHardwareBacked(credential.AttestationType) {
		tier = "hardware_attested"
	}
	metrics.WebAuthnAttestation.WithLabelValues("success", tier).Inc()

	mode := "enforce"
	if !h.Config.Modes.Enforce {
		mode = "observe"
	}
	returnURL = sanitizeReturnURL(returnURL)
	audience := ""
	if canonicalRet, err := httputil.CanonicalizePath(returnURL); err == nil {
		audience = h.Config.RouteAudience(r.Host, canonicalRet)
	}
	ttl := h.Config.CookieMaxAge()
	tokenStr, err := h.Keyring.SignWithOptions(tier, ttl, token.SignOptions{
		Mode:        mode,
		PolicyEpoch: h.Config.EffectivePolicyEpoch(),
		Audience:    audience,
	})
	if err != nil {
		logger.Error().Err(err).Msg("webauthn failed to sign token")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}

	http.SetCookie(w, httputil.BuildCookie(h.Config, tokenStr))

	logger.Info().
		Str("challenge_id", challengeID).
		Str("att_type", credential.AttestationType).
		Str("tier", tier).
		Str("return_path", stripQuery(returnURL)).
		Msg("webauthn registration complete")

	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"redirect_url": returnURL,
		})
		return
	}

	w.Header().Set("Location", returnURL)
	w.WriteHeader(http.StatusFound)
}

func verifyTrustedAttestation(credential *webauthn.Credential, parsedResponse *protocol.ParsedCredentialCreationData, roots *x509.CertPool) error {
	if credential == nil || parsedResponse == nil {
		return errors.New("missing_credential")
	}
	switch credential.AttestationType {
	case "tpm", "apple", "android-safetynet", "packed":
	default:
		return errors.New("unsupported_format")
	}
	if len(credential.Authenticator.AAGUID) != 16 || bytes.Equal(credential.Authenticator.AAGUID, zeroAAGUID[:]) {
		return errors.New("zero_aaguid")
	}
	if roots == nil {
		return errors.New("missing_trust_roots")
	}

	rawCerts, err := extractAttestationX5C(credential.AttestationType, parsedResponse.Response.AttestationObject.AttStatement)
	if err != nil {
		return err
	}
	if len(rawCerts) == 0 {
		return errors.New("missing_x5c")
	}

	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, der := range rawCerts {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return errors.New("invalid_x5c_cert")
		}
		certs = append(certs, cert)
	}
	leaf := certs[0]
	if leaf.IsCA {
		return errors.New("leaf_is_ca")
	}
	intermediates := x509.NewCertPool()
	for _, ic := range certs[1:] {
		intermediates.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return errors.New("untrusted_x5c_chain")
	}
	return nil
}

func extractAttestationX5C(attType string, attStmt map[string]any) ([][]byte, error) {
	if raw, ok := attStmt["x5c"]; ok {
		items, ok := raw.([]any)
		if !ok || len(items) == 0 {
			return nil, errors.New("invalid_x5c")
		}
		out := make([][]byte, 0, len(items))
		for _, item := range items {
			der, ok := item.([]byte)
			if !ok || len(der) == 0 {
				return nil, errors.New("invalid_x5c_entry")
			}
			out = append(out, der)
		}
		return out, nil
	}

	if attType == "android-safetynet" {
		respBytes, ok := attStmt["response"].([]byte)
		if !ok || len(respBytes) == 0 {
			return nil, errors.New("missing_safetynet_response")
		}
		tok, _, err := jwt.NewParser().ParseUnverified(string(respBytes), jwt.MapClaims{})
		if err != nil {
			return nil, errors.New("invalid_safetynet_jwt")
		}
		raw, ok := tok.Header["x5c"].([]any)
		if !ok || len(raw) == 0 {
			return nil, errors.New("missing_x5c")
		}
		out := make([][]byte, 0, len(raw))
		for _, item := range raw {
			s, ok := item.(string)
			if !ok || s == "" {
				return nil, errors.New("invalid_x5c_entry")
			}
			der, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				return nil, errors.New("invalid_x5c_entry")
			}
			out = append(out, der)
		}
		return out, nil
	}

	return nil, errors.New("missing_x5c")
}

func isHardwareBacked(attestationType string) bool {
	switch attestationType {
	case "tpm", "apple", "android-safetynet":
		return true
	default:
		return false
	}
}

var (
	writeJSON           = httputil.WriteJSON
	sanitizeReturnURL   = httputil.SanitizeReturnURL
	clientIPFromHeaders = httputil.ClientIPFromHeaders
)
