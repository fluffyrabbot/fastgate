package authz

import (
	"context"
	"crypto/subtle"
	"fmt"
	"hash"
	"hash/fnv"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"fastgate/decision-service/internal/config"
	"fastgate/decision-service/internal/httputil"
	"fastgate/decision-service/internal/intel"
	"fastgate/decision-service/internal/metrics"
	"fastgate/decision-service/internal/policy"
	"fastgate/decision-service/internal/rate"
	"fastgate/decision-service/internal/token"
)

const maxPublishQueueSize = 1024

// Decision represents the authorization outcome.
// The zero value (DecisionInvalid) is fail-closed.
type Decision uint8

const (
	DecisionInvalid Decision = iota
	DecisionAllow
	DecisionChallenge
	DecisionBlock
)

// AuthzInput holds canonicalized request metadata passed directly into Authorize.
type AuthzInput struct {
	Method        string
	CanonicalPath string
	RawURI        string
	ClientIP      string
	WSUpgrade     bool
	UserAgent     string
	HasLang       bool
	RawToken      string
	Audience      string
	AcquireWS     bool
}

// AuthzResult holds the outcome of Authorize.
type AuthzResult struct {
	Decision Decision
	Cookie   *http.Cookie
	Reasons  []string
	Score    int
	WSLease  *WSLease
}

// ShadowResult captures a non-authoritative comparison between the compiled
// sparse decision tree (internal/policy) and the legacy additive score.
type ShadowResult struct {
	Features       policy.RequestFeatures
	TreeDecision   policy.Decision
	LegacyDecision policy.Decision
	LegacyScore    int
	Match          bool
}

type scoreSignals struct {
	intelConfidence int
	intelBoost      int
	intelMatched    bool
	pathBaseRisk    int
	ipRPS           float64
	tokRPS          float64
}

type threatPublishJob struct {
	ip          string
	indType     intel.IndicatorType
	score       int
	reasons     []string
	publishFeed bool
	ttl         time.Duration
}

// Pool for hash.Hash64 to reduce allocations in fallback WebSocket token keying.
var hashPool = sync.Pool{
	New: func() interface{} { return fnv.New64a() },
}

type Handler struct {
	Cfg         *config.Config
	Keyring     *token.Keyring
	IPRPS       *rate.SlidingRPS
	TokenRPS    *rate.SlidingRPS
	WSConcIP    *rate.Concurrency
	WSConcTok   *rate.Concurrency
	IntelStore  *intel.Store
	TAXIIServer *intel.TAXIIServer
	// StrictAuthzPeer, when true, requires NGINX HTTP /v1/authz callers to pass
	// InternalAuthToken, TrustedProxyCIDRs, or loopback peer checks.
	StrictAuthzPeer bool
	// ShadowObserver, when non-nil, receives shadow-mode comparisons between
	// internal/policy.Evaluate and the legacy additive threshold rule without
	// altering authz decisions or double-counting rate limiters.
	ShadowObserver func(ShadowResult)

	publishMu     sync.Mutex
	publishQueue  []threatPublishJob
	publishQueued map[string]struct{}
	publishActive bool
}

func NewHandler(cfg *config.Config, kr *token.Keyring) *Handler {
	return &Handler{
		Cfg:       cfg,
		Keyring:   kr,
		IPRPS:     rate.NewSlidingRPS(10),
		TokenRPS:  rate.NewSlidingRPS(10),
		WSConcIP:  rate.NewConcurrency(50000),
		WSConcTok: rate.NewConcurrency(50000),
	}
}

// Authorize evaluates a canonicalized request and returns a fail-closed AuthzResult.
// It is the single owner of AuthzDecision metrics and WebSocket lease acquisition/rollback.
func (h *Handler) Authorize(ctx context.Context, in AuthzInput) AuthzResult {
	start := time.Now()
	defer func() {
		metrics.AuthzDuration.Observe(time.Since(start).Seconds())
	}()

	// Observe mode: allow without minting enforce-capable clearance cookies.
	if !h.Cfg.Modes.Enforce {
		metrics.AuthzDecision.WithLabelValues("allow").Inc()
		return AuthzResult{Decision: DecisionAllow}
	}

	canonicalIP := in.ClientIP
	if _, normIP, ok := intel.ClassifyIP(in.ClientIP); ok {
		canonicalIP = normIP
	}

	// Validate existing clearance token with small safety window for WS upgrades.
	var claims *token.ClearanceClaims
	var tokValid bool
	if in.RawToken != "" {
		var ok bool
		var err error
		claims, ok, err = h.Keyring.Verify(in.RawToken, 2*time.Minute)
		if ok && err == nil && claims != nil &&
			claims.Mode != "observe" &&
			claims.PolicyEpoch == h.Cfg.EffectivePolicyEpoch() &&
			(in.Audience == "" || slices.Contains(claims.Audience, in.Audience)) {
			tokValid = true
		} else {
			metrics.InvalidTokens.Inc()
		}
	}

	// Mandatory abuse controls run BEFORE any valid-token shortcut.
	var pre scoreSignals
	if h.IntelStore != nil && canonicalIP != "" {
		if ind, found := h.IntelStore.CheckIP(canonicalIP); found {
			conf := ind.Confidence
			if conf < 0 {
				conf = 0
			} else if conf > 100 {
				conf = 100
			}
			pre.intelMatched = true
			pre.intelConfidence = conf
			pre.intelBoost = conf / 2 // clamped to [0, 50]
			metrics.ThreatIntelMatches.WithLabelValues(string(ind.Type), ind.Source).Inc()
		}
	}
	if canonicalIP != "" && h.Cfg.Policy.IPRPSThreshold > 0 {
		pre.ipRPS = h.IPRPS.Add("ip:" + canonicalIP)
		metrics.RateLimiterEntries.WithLabelValues("ip_rps").Set(float64(h.IPRPS.Len()))
	}

	if tokValid {
		if h.Cfg.Policy.IPRPSThreshold > 0 && pre.ipRPS > float64(h.Cfg.Policy.IPRPSThreshold) {
			if pre.ipRPS > float64(h.Cfg.Policy.IPRPSThreshold)*2 {
				reasons := []string{"ip_rps_hard_limit"}
				score := h.Cfg.Policy.BlockThreshold
				metrics.AuthzDecision.WithLabelValues("block").Inc()
				if in.WSUpgrade {
					metrics.WSUpgrades.WithLabelValues("deny").Inc()
				}
				h.logDecisionBlock(ctx, canonicalIP, in, score, reasons)
				h.enqueueThreatPublish(canonicalIP, score, reasons)
				return AuthzResult{
					Decision: DecisionBlock,
					Reasons:  reasons,
					Score:    score,
				}
			}
			metrics.AuthzDecision.WithLabelValues("challenge").Inc()
			if in.WSUpgrade {
				metrics.WSUpgrades.WithLabelValues("deny").Inc()
			}
			return AuthzResult{
				Decision: DecisionChallenge,
				Reasons:  []string{"ip_rps"},
				Score:    h.Cfg.Policy.ChallengeThreshold,
			}
		}

		// Clean valid token (no positive threat-intel hit): take fast path.
		if !pre.intelMatched || pre.intelBoost == 0 {
			if in.WSUpgrade {
				var lease *WSLease
				if in.AcquireWS {
					var reason string
					lease, reason = h.tryAcquireWS(canonicalIP, h.wsSessionKey(claims, in.RawToken))
					if reason != "" {
						metrics.AuthzDecision.WithLabelValues("challenge").Inc()
						metrics.WSUpgrades.WithLabelValues("deny").Inc()
						return AuthzResult{
							Decision: DecisionChallenge,
							Reasons:  []string{reason},
							Score:    0,
						}
					}
				}
				metrics.WSUpgrades.WithLabelValues("allow").Inc()
				metrics.AuthzDecision.WithLabelValues("allow").Inc()
				// Do not blindly extend/re-sign clearance cookies on WS upgrades.
				return AuthzResult{
					Decision: DecisionAllow,
					WSLease:  lease,
				}
			}
			metrics.AuthzDecision.WithLabelValues("allow").Inc()
			return AuthzResult{Decision: DecisionAllow}
		}
		// Threat-intel hit with boost > 0: fall through to full scoring reusing pre signals.
	}

	hadInvalidToken := in.RawToken != "" && !tokValid
	score, reasons, signals := h.computeScoreWithSignals(in, canonicalIP, hadInvalidToken, pre)

	if h.Cfg.Modes.UnderAttack {
		score += 15
		reasons = append(reasons, "under_attack")
	}

	if h.ShadowObserver != nil {
		features := policy.ExtractFeatures(
			in.Method,
			signals.pathBaseRisk,
			signals.intelConfidence,
			in.WSUpgrade,
			hadInvalidToken,
			in.UserAgent,
			in.HasLang,
			signals.ipRPS,
			h.Cfg.Policy.IPRPSThreshold,
			signals.tokRPS,
			h.Cfg.Policy.TokenRPSThreshold,
			h.Cfg.Modes.UnderAttack,
		)
		treeDecision := policy.Evaluate(features)
		match, legacyDecision := policy.CompareWithLegacy(treeDecision, score, h.Cfg.Policy.ChallengeThreshold, h.Cfg.Policy.BlockThreshold)
		h.ShadowObserver(ShadowResult{
			Features:       features,
			TreeDecision:   treeDecision,
			LegacyDecision: legacyDecision,
			LegacyScore:    score,
			Match:          match,
		})
	}

	if score >= h.Cfg.Policy.BlockThreshold || (pre.intelMatched && pre.intelBoost >= h.Cfg.Policy.BlockThreshold) {
		metrics.AuthzDecision.WithLabelValues("block").Inc()
		if in.WSUpgrade {
			metrics.WSUpgrades.WithLabelValues("deny").Inc()
		}
		h.logDecisionBlock(ctx, canonicalIP, in, score, reasons)
		h.enqueueThreatPublish(canonicalIP, score, reasons)
		return AuthzResult{
			Decision: DecisionBlock,
			Reasons:  reasons,
			Score:    score,
		}
	}

	if score >= h.Cfg.Policy.ChallengeThreshold || (pre.intelMatched && pre.intelBoost >= h.Cfg.Policy.ChallengeThreshold) {
		metrics.AuthzDecision.WithLabelValues("challenge").Inc()
		if in.WSUpgrade {
			metrics.WSUpgrades.WithLabelValues("deny").Inc()
		}
		if h.Cfg.Logging.Level == "debug" {
			logger := httputil.GetLogger(ctx)
			logger.Debug().
				Str("decision", "challenge").
				Str("request_id", httputil.GetRequestID(ctx)).
				Str("client_ip", canonicalIP).
				Str("user_agent", in.UserAgent).
				Int("score", score).
				Interface("reasons", reasons).
				Str("method", in.Method).
				Str("uri", logURI(in)).
				Msg("authz decision: challenge")
		}
		return AuthzResult{
			Decision: DecisionChallenge,
			Reasons:  reasons,
			Score:    score,
		}
	}

	var lease *WSLease
	if in.WSUpgrade {
		if in.AcquireWS {
			tokKey := ""
			if tokValid {
				tokKey = h.wsSessionKey(claims, in.RawToken)
			}
			var reason string
			lease, reason = h.tryAcquireWS(canonicalIP, tokKey)
			if reason != "" {
				metrics.AuthzDecision.WithLabelValues("challenge").Inc()
				metrics.WSUpgrades.WithLabelValues("deny").Inc()
				return AuthzResult{
					Decision: DecisionChallenge,
					Reasons:  append(reasons, reason),
					Score:    score,
				}
			}
		}
		metrics.WSUpgrades.WithLabelValues("allow").Inc()
	}

	var cookie *http.Cookie
	if !tokValid {
		if tokenStr, err := h.Keyring.SignWithOptions("low", h.Cfg.CookieMaxAge(), token.SignOptions{
			Mode:        "enforce",
			PolicyEpoch: h.Cfg.EffectivePolicyEpoch(),
			Audience:    in.Audience,
		}); err == nil {
			cookie = httputil.BuildCookie(h.Cfg, tokenStr)
			metrics.ClearanceIssued.Inc()
		}
	}

	metrics.AuthzDecision.WithLabelValues("allow").Inc()
	if h.Cfg.Logging.Level == "debug" {
		logger := httputil.GetLogger(ctx)
		logger.Debug().
			Str("decision", "allow").
			Str("request_id", httputil.GetRequestID(ctx)).
			Str("client_ip", canonicalIP).
			Str("user_agent", in.UserAgent).
			Int("score", score).
			Interface("reasons", reasons).
			Str("method", in.Method).
			Str("uri", logURI(in)).
			Msg("authz decision: allow")
	}

	return AuthzResult{
		Decision: DecisionAllow,
		Cookie:   cookie,
		Reasons:  reasons,
		Score:    score,
		WSLease:  lease,
	}
}

func (h *Handler) logDecisionBlock(ctx context.Context, canonicalIP string, in AuthzInput, score int, reasons []string) {
	logger := httputil.GetLogger(ctx)
	logger.Warn().
		Str("decision", "block").
		Str("request_id", httputil.GetRequestID(ctx)).
		Str("client_ip", canonicalIP).
		Str("user_agent", in.UserAgent).
		Int("score", score).
		Interface("reasons", reasons).
		Str("method", in.Method).
		Str("uri", logURI(in)).
		Msg("authz decision: blocked")
}

func logURI(in AuthzInput) string {
	if in.RawURI != "" {
		return httputil.RedactURIForLog(in.RawURI)
	}
	return in.CanonicalPath
}

func (h *Handler) authorizeHTTPPeer(r *http.Request) bool {
	if h.Cfg.Server.InternalAuthToken != "" {
		got := r.Header.Get("X-FastGate-Internal-Auth")
		if subtle.ConstantTimeCompare([]byte(got), []byte(h.Cfg.Server.InternalAuthToken)) != 1 {
			return false
		}
	}
	if len(h.Cfg.Server.TrustedProxyCIDRs) > 0 {
		return httputil.IsTrustedProxy(r, h.Cfg.Server.TrustedProxyCIDRs)
	}
	if h.StrictAuthzPeer && h.Cfg.Server.InternalAuthToken == "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	return true
}

// ServeHTTP is the NGINX HTTP /v1/authz adapter over Authorize.
// It never acquires in-process WS leases because NGINX owns socket close lifecycles.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.authorizeHTTPPeer(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	method := r.Header.Get("X-Original-Method")
	if method == "" {
		method = r.Method
	}
	// Prefer raw escaped X-Original-URI ($request_uri) so CanonicalizePath inspects
	// raw percent-encodings exactly once (preventing NGINX pre-decode bypasses and
	// double-decode false positives on literal %25). If X-Original-Path ($uri) is
	// also present, fail closed if NGINX's decoded path disagrees with canonicalPath.
	origURI := r.Header.Get("X-Original-URI")
	origPath := r.Header.Get("X-Original-Path")
	rawURI := origURI
	if rawURI == "" {
		rawURI = origPath
	}
	if rawURI == "" {
		rawURI = r.URL.RequestURI()
	}
	canonicalPath, err := httputil.CanonicalizePath(rawURI)
	if err != nil {
		metrics.AuthzDecision.WithLabelValues("block").Inc()
		setReasonHeaders(w, []string{"invalid_path"}, h.Cfg.Policy.BlockThreshold)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if origURI != "" && origPath != "" && origPath != canonicalPath {
		metrics.AuthzDecision.WithLabelValues("block").Inc()
		setReasonHeaders(w, []string{"path_mismatch"}, h.Cfg.Policy.BlockThreshold)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	var rawTok string
	if c, err := r.Cookie(h.Cfg.Cookie.Name); err == nil {
		rawTok = c.Value
	}

	res := h.Authorize(r.Context(), AuthzInput{
		Method:        method,
		CanonicalPath: canonicalPath,
		RawURI:        rawURI,
		ClientIP:      r.Header.Get("X-Client-IP"),
		WSUpgrade: slices.ContainsFunc(strings.Split(r.Header.Get("X-WS-Upgrade"), ","), func(s string) bool {
			return strings.EqualFold(strings.TrimSpace(s), "websocket")
		}),
		UserAgent:     r.Header.Get("User-Agent"),
		HasLang:       r.Header.Get("Accept-Language") != "",
		RawToken:      rawTok,
		Audience:      h.Cfg.RouteAudience(r.Host, canonicalPath),
		AcquireWS:     false,
	})

	if res.Cookie != nil {
		http.SetCookie(w, res.Cookie)
	}

	switch res.Decision {
	case DecisionAllow:
		w.WriteHeader(http.StatusNoContent)
	case DecisionChallenge:
		setReasonHeaders(w, res.Reasons, res.Score)
		http.Error(w, "challenge", http.StatusUnauthorized)
	case DecisionBlock, DecisionInvalid:
		setReasonHeaders(w, res.Reasons, res.Score)
		http.Error(w, "blocked", http.StatusForbidden)
	default:
		setReasonHeaders(w, res.Reasons, res.Score)
		http.Error(w, "blocked", http.StatusForbidden)
	}
}

func (h *Handler) computeScoreWithSignals(in AuthzInput, canonicalIP string, hadInvalidToken bool, pre scoreSignals) (int, []string, scoreSignals) {
	score := 0
	reasons := make([]string, 0, 8)
	signals := pre

	if pre.intelBoost > 0 {
		score += pre.intelBoost
		reasons = append(reasons, "threat_intel_ip")
	}

	// Path base risk matched strictly against CanonicalPath (no query pollution or escaped bypass).
	for _, pr := range h.Cfg.Policy.Paths {
		if pr.Base > 0 && pr.Re.MatchString(in.CanonicalPath) {
			signals.pathBaseRisk = pr.Base
			score += pr.Base
			reasons = append(reasons, "path_base")
			break
		}
	}

	switch in.Method {
	case "POST", "PUT", "PATCH", "DELETE":
		score += 15
		reasons = append(reasons, "mutating_method")
	}
	if in.WSUpgrade {
		score += 10
		reasons = append(reasons, "ws_upgrade")
	}

	uaLower := strings.ToLower(in.UserAgent)
	if in.UserAgent == "" {
		score += 15
		reasons = append(reasons, "ua_missing")
	} else if looksHeadless(uaLower) {
		score += 15
		reasons = append(reasons, "ua_headless")
	}
	if !in.HasLang {
		score += 10
		reasons = append(reasons, "al_missing")
	}
	if hadInvalidToken {
		score += 10
		reasons = append(reasons, "clearance_invalid")
	}

	// Reuse pre-recorded IP RPS without double-counting.
	if canonicalIP != "" && h.Cfg.Policy.IPRPSThreshold > 0 {
		if pre.ipRPS > float64(h.Cfg.Policy.IPRPSThreshold) {
			over := int(2 * (pre.ipRPS - float64(h.Cfg.Policy.IPRPSThreshold)))
			if over > 30 {
				over = 30
			}
			if over > 0 {
				score += over
				reasons = append(reasons, "ip_rps")
			}
		}
	}

	// Partition invalid-token RPS by validated client IP to prevent cross-client pollution.
	if hadInvalidToken && h.Cfg.Policy.TokenRPSThreshold > 0 {
		tokRPSKey := "tokinv:unknown"
		if canonicalIP != "" {
			tokRPSKey = "tokinv:" + canonicalIP
		}
		rps := h.TokenRPS.Add(tokRPSKey)
		metrics.RateLimiterEntries.WithLabelValues("token_rps").Set(float64(h.TokenRPS.Len()))
		signals.tokRPS = rps
		if rps > float64(h.Cfg.Policy.TokenRPSThreshold) {
			over := int(2 * (rps - float64(h.Cfg.Policy.TokenRPSThreshold)))
			if over > 30 {
				over = 30
			}
			if over > 0 {
				score += over
				reasons = append(reasons, "tok_rps")
			}
		}
	}

	return score, reasons, signals
}

func looksHeadless(ua string) bool {
	switch {
	case strings.Contains(ua, "curl"),
		strings.Contains(ua, "python-requests"),
		strings.Contains(ua, "go-http-client"),
		strings.Contains(ua, "wget"),
		strings.Contains(ua, "java"):
		return true
	default:
		return false
	}
}

// ---- WS concurrency helpers ----

// WSLease represents resources reserved for a WebSocket connection.
type WSLease struct {
	IPKey    string
	TokenKey string
}

// tryAcquireWS is the single owner for WS slot acquisition and rollback.
// On denial it rolls back any partial IP reservation internally and returns (nil, reason).
func (h *Handler) tryAcquireWS(clientIP, tokKey string) (*WSLease, string) {
	var lease WSLease
	if limit := h.Cfg.Policy.WSConcurrency.PerIP; limit > 0 && clientIP != "" {
		ipKey := h.wsIPKey(clientIP)
		if acquired, _ := h.WSConcIP.Acquire(ipKey, limit); !acquired {
			return nil, "ws_concurrency_ip"
		}
		lease.IPKey = ipKey
	}
	if tokKey != "" {
		if limit := h.Cfg.Policy.WSConcurrency.PerToken; limit > 0 {
			if acquired, _ := h.WSConcTok.Acquire(tokKey, limit); !acquired {
				if lease.IPKey != "" {
					h.WSConcIP.Release(lease.IPKey)
				}
				return nil, "ws_concurrency_token"
			}
			lease.TokenKey = tokKey
		}
	}
	if lease.IPKey == "" && lease.TokenKey == "" {
		return nil, ""
	}
	return &lease, ""
}

// ReleaseWSLease releases any acquired WebSocket concurrency slots.
func (h *Handler) ReleaseWSLease(lease *WSLease) {
	if lease == nil {
		return
	}
	if lease.IPKey != "" {
		h.WSConcIP.Release(lease.IPKey)
	}
	if lease.TokenKey != "" {
		h.WSConcTok.Release(lease.TokenKey)
	}
}

func (h *Handler) wsIPKey(ip string) string { return "ip:" + ip }

func (h *Handler) wsSessionKey(claims *token.ClearanceClaims, rawTok string) string {
	if claims != nil && claims.ID != "" {
		return "jti:" + claims.ID
	}
	return wsTokKey(rawTok)
}

// WSTokenKeyForTest exposes the internal fallback token key derivation for tests.
func WSTokenKeyForTest(rawTok string) string {
	return wsTokKey(rawTok)
}

func wsTokKey(tok string) string {
	h64 := hashPool.Get().(hash.Hash64)
	defer hashPool.Put(h64)
	h64.Reset()

	_, _ = h64.Write([]byte(tok))
	sum := h64.Sum64()

	const hexdigits = "0123456789abcdef"
	var buf [20]byte
	copy(buf[:], "tok:")
	for i := 0; i < 16; i += 2 {
		shift := uint((7 - i/2) * 8)
		b := byte(sum >> shift)
		buf[4+i] = hexdigits[b>>4]
		buf[4+i+1] = hexdigits[b&0x0f]
	}
	return string(buf[:])
}

// ---- Response headers & bounded threat-intel publishing ----

func setReasonHeaders(w http.ResponseWriter, reasons []string, score int) {
	if len(reasons) == 0 {
		w.Header().Set("X-FastGate-Reason", "unspecified")
	} else {
		w.Header().Set("X-FastGate-Reason", strings.Join(reasons, ","))
	}
	w.Header().Set("X-FastGate-Score", strconv.Itoa(score))
}

func (h *Handler) enqueueThreatPublish(rawIP string, score int, reasons []string) {
	indType, canonicalIP, ok := intel.ClassifyIP(rawIP)
	if !ok {
		return
	}

	conf := min(score, 100)
	if conf < 0 {
		conf = 0
	}
	wantLocal := h.IntelStore != nil
	wantFeed := h.TAXIIServer != nil && h.Cfg.ThreatIntel.AutoPublish.Enabled && conf >= h.Cfg.ThreatIntel.AutoPublish.MinConfidence
	if !wantLocal && !wantFeed {
		return
	}

	ttlHours := h.Cfg.ThreatIntel.AutoPublish.TTLHours
	if ttlHours <= 0 {
		ttlHours = 1
	}

	h.publishMu.Lock()
	if h.publishQueued == nil {
		h.publishQueued = make(map[string]struct{})
	}
	if _, exists := h.publishQueued[canonicalIP]; exists || len(h.publishQueue) >= maxPublishQueueSize {
		h.publishMu.Unlock()
		return
	}
	h.publishQueued[canonicalIP] = struct{}{}
	h.publishQueue = append(h.publishQueue, threatPublishJob{
		ip:          canonicalIP,
		indType:     indType,
		score:       conf,
		reasons:     slices.Clone(reasons),
		publishFeed: wantFeed,
		ttl:         time.Duration(ttlHours) * time.Hour,
	})
	if !h.publishActive {
		h.publishActive = true
		go h.runThreatPublisher()
	}
	h.publishMu.Unlock()
}

func (h *Handler) runThreatPublisher() {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "PANIC in runThreatPublisher: %v\n", r)
			h.publishMu.Lock()
			if len(h.publishQueue) > 0 {
				h.publishActive = true
				go h.runThreatPublisher()
			} else {
				h.publishActive = false
			}
			h.publishMu.Unlock()
		}
	}()

	for {
		h.publishMu.Lock()
		if len(h.publishQueue) == 0 {
			h.publishActive = false
			h.publishMu.Unlock()
			return
		}
		job := h.publishQueue[0]
		h.publishQueue[0] = threatPublishJob{}
		h.publishQueue = h.publishQueue[1:]
		if len(h.publishQueue) == 0 {
			h.publishQueue = nil
		}
		delete(h.publishQueued, job.ip)
		h.publishMu.Unlock()

		h.publishThreat(job)
	}
}

func (h *Handler) publishThreat(job threatPublishJob) {
	now := time.Now()
	ind := &intel.Indicator{
		ID:          fmt.Sprintf("indicator--%d", now.UnixNano()),
		Type:        job.indType,
		Value:       job.ip,
		Confidence:  job.score,
		ValidFrom:   now,
		ValidUntil:  now.Add(job.ttl),
		Modified:    now,
		Labels:      []string{"malicious-activity", "ddos", "layer7"},
		Source:      "fastgate",
		Description: fmt.Sprintf("Blocked with score %d: %s", job.score, strings.Join(job.reasons, ", ")),
	}

	if h.IntelStore != nil {
		h.IntelStore.Add(ind)
	}
	if job.publishFeed && h.TAXIIServer != nil {
		_ = h.TAXIIServer.PublishIndicator(ind)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
