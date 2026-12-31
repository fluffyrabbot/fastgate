package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fastgate/decision-service/internal/authz"
	"fastgate/decision-service/internal/challenge"
	"fastgate/decision-service/internal/circuitbreaker"
	"fastgate/decision-service/internal/config"
	"fastgate/decision-service/internal/httputil"
	"fastgate/decision-service/internal/intel"
	"fastgate/decision-service/internal/metrics"
	"fastgate/decision-service/internal/proxy"
	"fastgate/decision-service/internal/rate"
	"fastgate/decision-service/internal/token"
	"fastgate/decision-service/internal/webauthn"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const (
	maxJSONBytes = 4 * 1024 // 4KB body cap for challenge/nonce + challenge/complete endpoints
	challengeCSP = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)

// System uptime tracking
var startTime = time.Now()

type publicHandlerOpts struct {
	cfg             *config.Config
	chIssuer        *challenge.StatelessIssuer
	chNonceRPS      *rate.SlidingRPS
	kr              *token.Keyring
	authzHandler    *authz.Handler
	webauthnHandler *webauthn.Handler
	taxiiServer     *intel.TAXIIServer
	intelStore      *intel.Store
	pollers         []*intel.Poller
	proxyHandler    *proxy.Handler
	challengeAssets http.Handler
	authzListen     string
}

func main() {
	configFlag := flag.String("config", "", "path to config file (overrides FASTGATE_CONFIG env var)")
	operatorListen := flag.String("operator-listen", "", "optional loopback-only operator listener, e.g. 127.0.0.1:9091")
	authzListen := flag.String("authz-listen", "", "optional internal-only /v1/authz listener for NGINX mode, e.g. 127.0.0.1:8081")
	flag.Parse()
	if err := validateOperatorListen(*operatorListen); err != nil {
		log.Fatal().Err(err).Msg("invalid operator listener")
	}
	if err := validateAuthzListen(*authzListen); err != nil {
		log.Fatal().Err(err).Msg("invalid authz listener")
	}

	cfgPath := *configFlag
	if cfgPath == "" {
		cfgPath = os.Getenv("FASTGATE_CONFIG")
	}
	if cfgPath == "" {
		cfgPath = "./config.yaml"
		if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
			cfgPath = "./config.example.yaml"
		}
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to load config")
	}
	if err := cfg.Validate(); err != nil {
		log.Fatal().Err(err).Msg("invalid config")
	}

	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	if cfg.Logging.Level == "debug" {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
		log.Logger = log.Logger.Output(zerolog.ConsoleWriter{Out: os.Stdout})
	} else {
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	}

	log.Info().Msg("=== FastGate Configuration Summary ===")
	log.Info().
		Str("config_path", cfgPath).
		Str("log_level", cfg.Logging.Level).
		Str("listen", cfg.Server.Listen).
		Bool("tls_enabled", cfg.Server.TLSEnabled).
		Msg("server configuration")
	log.Info().
		Bool("enforce", cfg.Modes.Enforce).
		Bool("fail_open", cfg.Modes.FailOpen).
		Bool("under_attack", cfg.Modes.UnderAttack).
		Msg("security modes")
	log.Info().
		Int("challenge_threshold", cfg.Policy.ChallengeThreshold).
		Int("block_threshold", cfg.Policy.BlockThreshold).
		Int("difficulty_bits", cfg.Challenge.DifficultyBits).
		Int("challenge_ttl_sec", cfg.Challenge.TTLSec).
		Float64("nonce_rps_limit", cfg.Challenge.NonceRPSLimit).
		Msg("challenge configuration")
	log.Info().
		Bool("webauthn_enabled", cfg.WebAuthn.Enabled).
		Bool("threat_intel_enabled", cfg.ThreatIntel.Enabled).
		Bool("proxy_enabled", cfg.Proxy.Enabled).
		Str("proxy_mode", cfg.Proxy.Mode).
		Msg("feature flags")
	log.Info().Msg("FastGate starting...")

	kr, err := token.NewKeyring(cfg.Token.Alg, cfg.Token.Keys, cfg.Token.CurrentKID, cfg.Token.Issuer, cfg.Token.SkewSec)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to create keyring")
	}
	authzHandler := authz.NewHandler(cfg, kr)

	issuerSecret := cfg.Cluster.SecretKey
	if issuerSecret == "" {
		log.Warn().Msg("cluster.secret_key not set; generating ephemeral secret for challenge signing (will not survive restart)")
		rnd := make([]byte, 32)
		if _, err := rand.Read(rnd); err != nil {
			log.Fatal().Err(err).Msg("failed to generate ephemeral challenge secret")
		}
		issuerSecret = base64.RawURLEncoding.EncodeToString(rnd)
	}
	chIssuer, err := challenge.NewIssuer(issuerSecret)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to create challenge issuer")
	}

	chNonceRPS := rate.NewSlidingRPS(10)

	var webauthnHandler *webauthn.Handler
	if cfg.WebAuthn.Enabled {
		wh, err := webauthn.NewHandler(cfg, kr, chNonceRPS)
		if err != nil {
			log.Fatal().Err(err).Msg("failed to create webauthn handler")
		}
		webauthnHandler = wh
		log.Info().
			Str("rp_id", cfg.WebAuthn.RPID).
			Strs("rp_origins", cfg.WebAuthn.RPOrigins).
			Msg("WebAuthn enabled")
	}

	var intelStore *intel.Store
	var taxiiServer *intel.TAXIIServer
	var pollers []*intel.Poller
	if cfg.ThreatIntel.Enabled {
		intelStore = intel.NewStore(cfg.ThreatIntel.CacheCapacity)

		taxiiServer = intel.NewTAXIIServer()
		taxiiServer.RegisterCollection("fastgate", "FastGate Indicators", "L7 attack indicators")
		taxiiServer.SetAuth(
			cfg.ThreatIntel.ServerAuth.Username,
			cfg.ThreatIntel.ServerAuth.Password,
			cfg.ThreatIntel.ServerAuth.BearerToken,
		)
		hasBasic := cfg.ThreatIntel.ServerAuth.Username != "" && cfg.ThreatIntel.ServerAuth.Password != ""
		hasBearer := cfg.ThreatIntel.ServerAuth.BearerToken != ""
		if !hasBasic && !hasBearer {
			log.Warn().Msg("threat_intel.server_auth is unconfigured; TAXII endpoints will fail closed with 403")
		}

		for _, peer := range cfg.ThreatIntel.Peers {
			client := intel.NewTAXIIClientWithDialGuard(peer.URL, peer.Username, peer.Password, cfg.Modes.Enforce)
			pollInterval := time.Duration(peer.PollIntervalSec) * time.Second
			if pollInterval <= 0 {
				pollInterval = 30 * time.Second
			}
			poller := intel.NewPollerWithName(peer.Name, client, intelStore, peer.CollectionID, pollInterval)
			pollers = append(pollers, poller)
			go poller.Start()
			log.Info().
				Str("peer_name", peer.Name).
				Dur("poll_interval", pollInterval).
				Msg("threat intel poller started")
		}

		authzHandler.IntelStore = intelStore
		authzHandler.TAXIIServer = taxiiServer

		log.Info().
			Int("peers", len(cfg.ThreatIntel.Peers)).
			Int("cache_capacity", cfg.ThreatIntel.CacheCapacity).
			Msg("threat intel enabled")
	}

	var proxyHandler *proxy.Handler
	var challengeAssets http.Handler
	integrated := cfg.Proxy.Enabled && cfg.Proxy.Mode == "integrated"
	if integrated {
		log.Info().Msg("starting in integrated proxy mode")

		challengePageDir := os.Getenv("CHALLENGE_PAGE_DIR")
		if challengePageDir == "" {
			challengePageDir = "./challenge-page"
		}
		challengeAssets, err = newChallengeAssets(challengePageDir)
		if err != nil {
			log.Fatal().Err(err).Msg("failed to create challenge asset handler")
		}

		ph, err := proxy.NewHandler(cfg, authzHandler)
		if err != nil {
			log.Fatal().Err(err).Msg("failed to create proxy handler")
		}
		proxyHandler = ph

		log.Info().Msg("proxy routing configuration:")
		if cfg.Proxy.Origin != "" {
			log.Info().Str("origin", cfg.Proxy.Origin).Msg("  mode: single-origin")
		} else {
			log.Info().Int("route_count", len(cfg.Proxy.Routes)).Msg("  mode: multi-origin")
			for i, route := range cfg.Proxy.Routes {
				ev := log.Info().Int("index", i+1).Str("origin", route.Origin)
				if route.Host != "" {
					ev = ev.Str("host", route.Host)
				}
				if route.Path != "" {
					ev = ev.Str("path", route.Path)
				}
				if route.Audience != "" {
					ev = ev.Str("audience", route.Audience)
				}
				ev.Msg("    route")
			}
		}
		log.Info().
			Str("challenge_path", cfg.Proxy.ChallengePath).
			Str("challenge_dir", challengePageDir).
			Msg("  challenge configuration")
		log.Info().
			Int("local_write_timeout_ms", cfg.Server.WriteTimeoutMs).
			Int("proxy_timeout_ms", cfg.Proxy.TimeoutMs).
			Int("idle_timeout_ms", cfg.Proxy.IdleTimeoutMs).
			Msg("  timeouts")
	} else {
		log.Info().Msg("starting in NGINX mode (auth_request)")
	}

	handler := buildPublicHandler(publicHandlerOpts{
		cfg:             cfg,
		chIssuer:        chIssuer,
		chNonceRPS:      chNonceRPS,
		kr:              kr,
		authzHandler:    authzHandler,
		webauthnHandler: webauthnHandler,
		taxiiServer:     taxiiServer,
		intelStore:      intelStore,
		pollers:         pollers,
		proxyHandler:    proxyHandler,
		challengeAssets: challengeAssets,
		authzListen:     *authzListen,
	})

	log.Info().
		Bool("enforce", cfg.Modes.Enforce).
		Bool("fail_open", cfg.Modes.FailOpen).
		Bool("under_attack", cfg.Modes.UnderAttack).
		Bool("webauthn", cfg.WebAuthn.Enabled).
		Bool("threat_intel", cfg.ThreatIntel.Enabled).
		Str("proxy_mode", cfg.Proxy.Mode).
		Msg("feature configuration")

	srv := newHTTPServer(cfg.Server.Listen, handler, cfg.Server)

	serverErrors := make(chan error, 3)
	var operatorServer *http.Server
	if *operatorListen != "" {
		operatorServer = &http.Server{
			Addr:              *operatorListen,
			Handler:           operatorHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() { serverErrors <- operatorServer.ListenAndServe() }()
	}

	var authzServer *http.Server
	if !integrated && *authzListen != "" {
		authzServer = newHTTPServer(*authzListen, buildAuthzHandler(cfg, authzHandler), cfg.Server)
		go func() {
			log.Info().Str("authz_listen", *authzListen).Msg("FastGate internal /v1/authz listener started")
			serverErrors <- authzServer.ListenAndServe()
		}()
	}

	go func() {
		log.Info().
			Str("listen", cfg.Server.Listen).
			Int("difficulty", cfg.Challenge.DifficultyBits).
			Float64("rps_guard", cfg.Challenge.NonceRPSLimit).
			Msg("FastGate Decision Service listening")
		if cfg.Server.TLSEnabled {
			log.Info().
				Str("cert", cfg.Server.TLSCertFile).
				Str("key", cfg.Server.TLSKeyFile).
				Msg("starting with TLS")
			serverErrors <- srv.ListenAndServeTLS(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile)
		} else {
			log.Warn().Msg("starting without TLS (WARNING: use TLS in production)")
			serverErrors <- srv.ListenAndServe()
		}
	}()

	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-serverErrors:
		log.Fatal().Err(err).Msg("server error")
	case sig := <-shutdown:
		log.Info().Str("signal", sig.String()).Msg("received shutdown signal")

		preShutdownDelay := 5 * time.Second
		log.Info().Dur("delay", preShutdownDelay).Msg("waiting for load balancers to drain traffic")
		time.Sleep(preShutdownDelay)

		shutdownTimeout := 30 * time.Second
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()

		log.Info().Dur("timeout", shutdownTimeout).Msg("beginning graceful shutdown with connection draining")

		for _, p := range pollers {
			p.Stop()
		}
		if intelStore != nil {
			intelStore.Close()
		}
		if webauthnHandler != nil {
			webauthnHandler.Close()
		}
		if proxyHandler != nil {
			if err := proxyHandler.Shutdown(ctx); err != nil {
				log.Error().Err(err).Msg("proxy shutdown error")
			}
		}
		if authzServer != nil {
			if err := authzServer.Shutdown(ctx); err != nil {
				_ = authzServer.Close()
			}
		}
		if operatorServer != nil {
			if err := operatorServer.Shutdown(ctx); err != nil {
				_ = operatorServer.Close()
			}
		}

		log.Info().Msg("draining active HTTP connections")
		if err := srv.Shutdown(ctx); err != nil {
			log.Warn().Err(err).Msg("graceful shutdown timed out, forcing close")
			_ = srv.Close()
		} else {
			log.Info().Msg("all connections drained successfully")
		}

		log.Info().Dur("total_shutdown_time", time.Since(startTime)).Msg("shutdown complete")
	}
}

func newHTTPServer(addr string, handler http.Handler, cfg config.ServerCfg) *http.Server {
	// Keep the local write timeout for challenge and auth handlers. The
	// integrated proxy sets a separate deadline on forwarded requests.
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: time.Duration(cfg.ReadTimeoutMs) * time.Millisecond,
		WriteTimeout:      time.Duration(cfg.WriteTimeoutMs) * time.Millisecond,
		IdleTimeout:       90 * time.Second,
	}
}

func buildPublicHandler(opts publicHandlerOpts) http.Handler {
	mux := http.NewServeMux()

	mux.Handle("/v1/challenge/nonce", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleChallengeNonce(w, r, opts.cfg, opts.chIssuer, opts.chNonceRPS)
	}))
	mux.Handle("/v1/challenge/complete", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleChallengeComplete(w, r, opts.cfg, opts.chIssuer, opts.kr, opts.chNonceRPS)
	}))

	if opts.webauthnHandler != nil {
		mux.Handle("/v1/challenge/webauthn", http.HandlerFunc(opts.webauthnHandler.BeginRegistration))
		mux.Handle("/v1/challenge/complete/webauthn", http.HandlerFunc(opts.webauthnHandler.FinishRegistration))
	}

	if opts.taxiiServer != nil {
		mux.Handle("/taxii2/collections/", http.HandlerFunc(opts.taxiiServer.HandleCollections))
		mux.Handle("/taxii2/collections/fastgate/objects/", http.HandlerFunc(opts.taxiiServer.HandleObjects))
	}

	mux.Handle("/healthz", http.HandlerFunc(handleLiveness))
	mux.Handle("/readyz", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleReadiness(w, r, opts.proxyHandler, opts.intelStore, opts.pollers, opts.webauthnHandler, opts.cfg)
	}))

	metrics.MustRegister()
	denyPublicOperatorEndpoints(mux)

	challengePath := ""
	if opts.cfg.Proxy.Enabled && opts.cfg.Proxy.Mode == "integrated" {
		challengePath = opts.cfg.Proxy.ChallengePath
		mux.Handle("/v1/authz", http.NotFoundHandler())
		mux.Handle("/v1/authz/", http.NotFoundHandler())
		if challengePath != "" && opts.challengeAssets != nil {
			mux.Handle(challengePath+"/", http.StripPrefix(challengePath, opts.challengeAssets))
		}
		if opts.proxyHandler != nil {
			mux.Handle("/", opts.proxyHandler)
		}
	} else {
		if opts.authzListen != "" {
			mux.Handle("/v1/authz", http.NotFoundHandler())
			mux.Handle("/v1/authz/", http.NotFoundHandler())
		} else if opts.authzHandler != nil {
			opts.authzHandler.StrictAuthzPeer = true
			mux.Handle("/v1/authz", opts.authzHandler)
		}
	}

	return httputil.RequestIDMiddleware(log.Logger, opts.cfg.Server.TrustedProxyCIDRs)(
		withCommonHeadersForPath(challengePath)(mux),
	)
}

func buildAuthzHandler(cfg *config.Config, authzHandler *authz.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/v1/authz", authzHandler)
	return httputil.RequestIDMiddleware(log.Logger, cfg.Server.TrustedProxyCIDRs)(withCommonHeaders(mux))
}

// handleAdminStats aggregates metrics into a JSON summary for the admin dashboard.
func handleAdminStats(w http.ResponseWriter, r *http.Request) {
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "metrics_error"})
		return
	}

	stats := make(map[string]map[string]any)
	stats["decisions"] = make(map[string]any)
	stats["challenges"] = make(map[string]any)
	stats["webauthn"] = make(map[string]any)
	stats["proxy"] = make(map[string]any)
	stats["system"] = make(map[string]any)

	findMF := func(name string) *dto.MetricFamily {
		for _, mf := range mfs {
			if mf.GetName() == name {
				return mf
			}
		}
		return nil
	}

	if mf := findMF("fastgate_authz_decision_total"); mf != nil {
		for _, m := range mf.Metric {
			for _, label := range m.Label {
				if label.GetName() == "action" {
					stats["decisions"][label.GetValue()] = m.Counter.GetValue()
				}
			}
		}
	}
	if mf := findMF("fastgate_invalid_tokens_total"); mf != nil {
		if len(mf.Metric) > 0 {
			stats["decisions"]["invalid_tokens"] = mf.Metric[0].Counter.GetValue()
		}
	}

	if mf := findMF("fastgate_challenge_started_total"); mf != nil {
		if len(mf.Metric) > 0 {
			stats["challenges"]["started"] = mf.Metric[0].Counter.GetValue()
		}
	}
	if mf := findMF("fastgate_challenge_solved_total"); mf != nil {
		if len(mf.Metric) > 0 {
			stats["challenges"]["solved"] = mf.Metric[0].Counter.GetValue()
		}
	}

	if mf := findMF("fastgate_webauthn_attestation_total"); mf != nil {
		success := 0.0
		failed := 0.0
		for _, m := range mf.Metric {
			val := m.Counter.GetValue()
			for _, label := range m.Label {
				if label.GetName() == "result" {
					if label.GetValue() == "success" {
						success += val
					} else {
						failed += val
					}
				}
			}
		}
		stats["webauthn"]["success"] = success
		stats["webauthn"]["failed"] = failed
	}
	if mf := findMF("fastgate_rate_limit_hits_total"); mf != nil {
		for _, m := range mf.Metric {
			for _, label := range m.Label {
				if label.GetName() == "endpoint" && label.GetValue() == "webauthn_begin" {
					stats["webauthn"]["rate_limit_begin"] = m.Counter.GetValue()
				}
			}
		}
	}

	if mf := findMF("fastgate_proxy_errors_total"); mf != nil {
		totalErrors := 0.0
		for _, m := range mf.Metric {
			totalErrors += m.Counter.GetValue()
		}
		stats["proxy"]["errors"] = totalErrors
	}
	if mf := findMF("fastgate_proxy_cache_size"); mf != nil {
		if len(mf.Metric) > 0 {
			stats["proxy"]["cache_size"] = mf.Metric[0].Gauge.GetValue()
		}
	}

	if mf := findMF("go_goroutines"); mf != nil {
		if len(mf.Metric) > 0 {
			stats["system"]["goroutines"] = mf.Metric[0].Gauge.GetValue()
		}
	}
	stats["system"]["uptime_sec"] = time.Since(startTime).Seconds()

	writeJSON(w, http.StatusOK, stats)
}

func setBodyReadDeadline(w http.ResponseWriter, cfg *config.Config) {
	readTimeout := 5 * time.Second
	if cfg != nil && cfg.Server.ReadTimeoutMs > 0 {
		readTimeout = time.Duration(cfg.Server.ReadTimeoutMs) * time.Millisecond
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(readTimeout))
}

func handleChallengeNonce(w http.ResponseWriter, r *http.Request, cfg *config.Config, chIssuer *challenge.StatelessIssuer, chNonceRPS *rate.SlidingRPS) {
	requestID := httputil.GetRequestID(r.Context())
	logger := httputil.GetLogger(r.Context())

	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}

	// SECURITY (FG-12): Rate-limit per IP BEFORE decoding the request body.
	ip := clientIPFromHeaders(r)
	if ip != "" && chNonceRPS != nil {
		if rps := chNonceRPS.Add("nonce:" + ip); rps > cfg.Challenge.NonceRPSLimit {
			logger.Warn().
				Str("request_id", requestID).
				Str("client_ip", ip).
				Float64("rps", rps).
				Msg("challenge nonce rate limit exceeded")
			metrics.RateLimitHits.WithLabelValues("challenge_nonce").Inc()
			w.Header().Set("Retry-After", strconv.Itoa(cfg.Challenge.RetryAfterSec))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
			return
		}
	}

	setBodyReadDeadline(w, cfg)
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBytes)
	defer r.Body.Close()

	type Req struct {
		ReturnURL string `json:"return_url"`
	}
	var req Req
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_json"})
		return
	}
	retURL := sanitizeReturnURL(req.ReturnURL)

	tok, nonce, err := chIssuer.Issue(cfg.Challenge.DifficultyBits, time.Duration(cfg.Challenge.TTLSec)*time.Second, ip)
	if err != nil {
		logger.Error().Str("request_id", requestID).Err(err).Msg("failed to issue challenge")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	metrics.ChallengeStarted.Inc()

	logger.Debug().
		Str("request_id", requestID).
		Str("client_ip", ip).
		Int("difficulty_bits", cfg.Challenge.DifficultyBits).
		Msg("challenge nonce issued")

	resp := map[string]any{
		"challenge_id":    tok,
		"nonce":           nonce,
		"difficulty_bits": cfg.Challenge.DifficultyBits,
		"expires_at":      time.Now().Add(time.Duration(cfg.Challenge.TTLSec) * time.Second).UTC().Format(time.RFC3339),
		"return_url":      retURL,
	}
	writeJSON(w, http.StatusOK, resp)
}

func handleChallengeComplete(w http.ResponseWriter, r *http.Request, cfg *config.Config, chIssuer *challenge.StatelessIssuer, kr *token.Keyring, chNonceRPS *rate.SlidingRPS) {
	requestID := httputil.GetRequestID(r.Context())
	logger := httputil.GetLogger(r.Context())

	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}

	// SECURITY (FG-12): Rate-limit per IP and set read deadline BEFORE decoding body.
	clientIP := clientIPFromHeaders(r)
	if clientIP != "" && chNonceRPS != nil {
		limit := cfg.Challenge.NonceRPSLimit * 2
		if limit < 5.0 {
			limit = 5.0
		}
		if rps := chNonceRPS.Add("complete:" + clientIP); rps > limit {
			logger.Warn().
				Str("request_id", requestID).
				Str("client_ip", clientIP).
				Float64("rps", rps).
				Msg("challenge complete rate limit exceeded")
			metrics.RateLimitHits.WithLabelValues("challenge_complete").Inc()
			w.Header().Set("Retry-After", strconv.Itoa(cfg.Challenge.RetryAfterSec))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
			return
		}
	}

	setBodyReadDeadline(w, cfg)
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBytes)
	defer r.Body.Close()

	type Req struct {
		ChallengeID string `json:"challenge_id"`
		Nonce       string `json:"nonce"`
		Solution    uint32 `json:"solution"`
		ReturnURL   string `json:"return_url"`
	}
	var req Req
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		logger.Warn().Str("request_id", requestID).Err(err).Msg("invalid JSON in challenge complete")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_json"})
		return
	}
	if req.ChallengeID == "" || req.Nonce == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing_fields"})
		return
	}

	retURL := sanitizeReturnURL(req.ReturnURL)

	ok, reason, _ := chIssuer.Verify(req.ChallengeID, req.Solution, clientIP)
	if !ok {
		logger.Warn().
			Str("request_id", requestID).
			Str("reason", reason).
			Str("client_ip", clientIP).
			Str("user_agent", r.Header.Get("User-Agent")).
			Msg("challenge validation failed")

		writeJSON(w, http.StatusBadRequest, map[string]string{"error": reason})
		return
	}

	tier := "low"
	mode := "enforce"
	if !cfg.Modes.Enforce {
		mode = "observe"
	}
	canonicalRet, err := httputil.CanonicalizePath(retURL)
	if err != nil {
		canonicalRet = "/"
	}
	audience := cfg.RouteAudience(r.Host, canonicalRet)

	tokenStr, err := kr.SignWithOptions(tier, cfg.CookieMaxAge(), token.SignOptions{
		Mode:        mode,
		PolicyEpoch: cfg.EffectivePolicyEpoch(),
		Audience:    audience,
	})
	if err != nil {
		logger.Error().Str("request_id", requestID).Err(err).Msg("failed to sign clearance token")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	http.SetCookie(w, httputil.BuildCookie(cfg, tokenStr))
	metrics.ChallengeSolved.Inc()

	logger.Info().
		Str("request_id", requestID).
		Str("tier", tier).
		Str("client_ip", clientIP).
		Msg("clearance issued")

	if retURL == "" {
		retURL = "/"
	}
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"redirect_url": retURL,
		})
		return
	}
	w.Header().Set("Location", retURL)
	w.WriteHeader(http.StatusFound)
}

// newChallengeAssets validates the directory and serves assets with strict CSP (FG-01).
func newChallengeAssets(directory string) (http.Handler, error) {
	info, err := os.Stat(directory)
	if err != nil {
		return nil, fmt.Errorf("challenge page directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("challenge page path is not a directory: %s", directory)
	}
	fs := http.FileServer(http.Dir(directory))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", challengeCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		fs.ServeHTTP(w, r)
	}), nil
}

// Reserve these routes so the integrated origin catch-all cannot expose them.
func denyPublicOperatorEndpoints(mux *http.ServeMux) {
	mux.Handle("/metrics", http.NotFoundHandler())
	mux.Handle("/admin/stats", http.NotFoundHandler())
}

// validateOperatorListen requires a literal loopback address.
func validateOperatorListen(addr string) error {
	if addr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("operator listener must use a literal loopback IP")
	}
	return nil
}

func validateAuthzListen(addr string) error {
	if addr == "" {
		return nil
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return err
	}
	return nil
}

func operatorHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/admin/stats", handleAdminStats)
	return withCommonHeaders(mux)
}

func withCommonHeaders(next http.Handler) http.Handler {
	return withCommonHeadersForPath("")(next)
}

func withCommonHeadersForPath(challengePath string) func(http.Handler) http.Handler {
	cp := strings.TrimRight(challengePath, "/")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-XSS-Protection", "1; mode=block")

			if r.TLS != nil {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}

			if cp != "" && (r.URL.Path == cp || strings.HasPrefix(r.URL.Path, cp+"/")) {
				w.Header().Set("Content-Security-Policy", challengeCSP)
			} else if strings.HasPrefix(r.URL.Path, "/v1/") || strings.HasPrefix(r.URL.Path, "/taxii2/") || strings.HasPrefix(r.URL.Path, "/metrics") {
				w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; frame-ancestors 'none'")
			}

			next.ServeHTTP(w, r)
		})
	}
}

var (
	writeJSON           = httputil.WriteJSON
	sanitizeReturnURL   = httputil.SanitizeReturnURL
	clientIPFromHeaders = httputil.ClientIPFromHeaders
)

func handleLiveness(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status": "ok",
		"check":  "liveness",
	})
}

// handleReadiness reports gateway health without turning passive open origin
// breakers into a Kubernetes endpoint-removal deadlock (FG-14).
func handleReadiness(w http.ResponseWriter, r *http.Request, ph *proxy.Handler, is *intel.Store, pollers []*intel.Poller, wh *webauthn.Handler, cfg *config.Config) {
	type ComponentHealth struct {
		Status  string `json:"status"` // "ok" | "degraded" | "down"
		Details string `json:"details,omitempty"`
	}

	type ReadinessStatus struct {
		Status     string                     `json:"status"` // "ready" | "degraded"
		Components map[string]ComponentHealth `json:"components"`
		Uptime     float64                    `json:"uptime_seconds"`
	}

	status := ReadinessStatus{
		Status:     "ready",
		Components: make(map[string]ComponentHealth),
		Uptime:     time.Since(startTime).Seconds(),
	}

	status.Components["authz"] = ComponentHealth{Status: "ok"}
	status.Components["challenge"] = ComponentHealth{Status: "ok"}

	if is != nil {
		if len(pollers) == 0 {
			status.Components["threat_intel"] = ComponentHealth{Status: "ok"}
		} else {
			var unhealthy []string
			for _, p := range pollers {
				st := p.Status()
				if !st.Healthy {
					label := st.PeerName
					if st.LastError != "" {
						label += " (" + st.LastError + ")"
					}
					unhealthy = append(unhealthy, label)
				}
			}
			if len(unhealthy) > 0 {
				status.Status = "degraded"
				status.Components["threat_intel"] = ComponentHealth{
					Status:  "degraded",
					Details: fmt.Sprintf("unhealthy pollers: %s", strings.Join(unhealthy, ", ")),
				}
			} else {
				status.Components["threat_intel"] = ComponentHealth{
					Status:  "ok",
					Details: fmt.Sprintf("%d poller(s) healthy", len(pollers)),
				}
			}
		}
	}

	if wh != nil {
		status.Components["webauthn"] = ComponentHealth{Status: "ok"}
	}

	if ph != nil && cfg.Proxy.CircuitBreaker.Enabled {
		allBreakers := ph.GetCircuitBreakers()
		if len(allBreakers) == 0 {
			status.Components["proxy"] = ComponentHealth{
				Status:  "ok",
				Details: "no backends registered",
			}
		} else {
			now := time.Now()
			openCount := 0
			readyToProbeCount := 0
			halfOpenCount := 0
			totalCount := len(allBreakers)

			for backend, cb := range allBreakers {
				cbState := cb.State()
				switch cbState {
				case circuitbreaker.StateOpen:
					openCount++
					if cb.ReadyToProbe(now) {
						readyToProbeCount++
					}
					log.Debug().
						Str("backend", backend).
						Str("state", cbState.String()).
						Bool("ready_to_probe", cb.ReadyToProbe(now)).
						Msg("circuit breaker open during readiness check")
				case circuitbreaker.StateHalfOpen:
					halfOpenCount++
				}
			}

			if openCount == totalCount {
				// Stay HTTP 200 (degraded) so K8s keeps routing requests that drive half-open recovery.
				status.Status = "degraded"
				status.Components["proxy"] = ComponentHealth{
					Status:  "degraded",
					Details: fmt.Sprintf("all %d backend(s) have open circuits (%d ready to probe)", totalCount, readyToProbeCount),
				}
			} else if openCount > 0 {
				status.Status = "degraded"
				status.Components["proxy"] = ComponentHealth{
					Status:  "degraded",
					Details: fmt.Sprintf("%d/%d backends with open circuits (%d ready to probe)", openCount, totalCount, readyToProbeCount),
				}
			} else if halfOpenCount > 0 {
				status.Status = "degraded"
				status.Components["proxy"] = ComponentHealth{
					Status:  "degraded",
					Details: fmt.Sprintf("%d/%d backends in half-open state", halfOpenCount, totalCount),
				}
			} else {
				status.Components["proxy"] = ComponentHealth{
					Status:  "ok",
					Details: fmt.Sprintf("%d backend(s) healthy", totalCount),
				}
			}
		}
	} else if ph != nil {
		status.Components["proxy"] = ComponentHealth{Status: "ok"}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(status)
}
