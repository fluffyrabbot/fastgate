package proxy

import (
	"bufio"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fastgate/decision-service/internal/authz"
	"fastgate/decision-service/internal/circuitbreaker"
	"fastgate/decision-service/internal/config"
	internalhttp "fastgate/decision-service/internal/httputil"
	"fastgate/decision-service/internal/metrics"

	"github.com/rs/zerolog/log"
)

const (
	maxProxyCacheSize = 100             // Maximum number of cached reverse proxies
	proxyCacheTTL     = 5 * time.Minute // TTL for cached proxies (DNS change handling)
	proxyBufferSize   = 32 * 1024       // ReverseProxy copy buffer size
	cbWarnThrottle    = 10 * time.Second
	writeGrace        = time.Second // Leave time to send an error after the proxy deadline.
)

var (
	sanitizeReturnURL = internalhttp.SanitizeReturnURL
)

type proxyContextKey int

const (
	forwardedMetaKey proxyContextKey = iota
	proxyOutcomeKey
)

type forwardedMeta struct {
	clientIP       string
	externalScheme string
	originalHost   string
}

type proxyOutcome struct {
	origCtx           context.Context
	originURL         string
	handshakeTimer    *time.Timer
	upgradeBody       io.Closer
	clientBodyReadErr atomic.Bool // The transport reads the upload on a separate goroutine.
	errorHandled      bool
	recordFailure     bool
	cb                *circuitbreaker.CircuitBreaker
	cbGen             uint64
	probeReserved     bool
	cbFinalized       bool
}

// The reverse proxy calls ModifyResponse and ErrorHandler synchronously. A
// successful upgrade finishes the probe before ServeHTTP starts copying frames.
func (o *proxyOutcome) finalizeBreaker(status int) {
	if o.cbFinalized {
		return
	}
	o.cbFinalized = true
	if o.cb == nil {
		return
	}
	if o.probeReserved {
		defer o.cb.ReleaseGen(o.cbGen)
	}
	if o.errorHandled && !o.recordFailure {
		return
	}
	switch {
	case o.recordFailure || status >= 500:
		o.cb.RecordFailureGen(o.cbGen)
		internalhttp.GetLogger(o.origCtx).Debug().
			Str("origin", o.originURL).
			Int("status_code", status).
			Msg("circuit breaker recorded failure")
	case status == http.StatusSwitchingProtocols || (status >= 200 && status < 400):
		o.cb.RecordSuccessGen(o.cbGen)
	}
}

type clientRequestBody struct {
	io.ReadCloser
	outcome *proxyOutcome
}

func (body *clientRequestBody) Read(p []byte) (int, error) {
	n, err := body.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		var tooLarge *http.MaxBytesError
		if !errors.As(err, &tooLarge) {
			body.outcome.clientBodyReadErr.Store(true)
		}
	}
	return n, err
}

// BufferPool provides reusable 32 KiB byte slices for httputil.ReverseProxy.
type BufferPool struct {
	pool sync.Pool
}

// Get returns a 32 KiB slice for ReverseProxy body copying.
func (p *BufferPool) Get() []byte {
	if bp, ok := p.pool.Get().(*[]byte); ok && bp != nil && cap(*bp) == proxyBufferSize {
		return (*bp)[:proxyBufferSize]
	}
	return make([]byte, proxyBufferSize)
}

// Put returns a slice to the pool if its capacity matches proxyBufferSize.
func (p *BufferPool) Put(b []byte) {
	if cap(b) != proxyBufferSize {
		return
	}
	b = b[:proxyBufferSize]
	p.pool.Put(&b)
}

// cachedProxy wraps a reverse proxy with metadata
type cachedProxy struct {
	proxy      *httputil.ReverseProxy
	createdAt  time.Time
	originURL  string        // Store origin for LRU eviction
	lruElement *list.Element // Pointer to element in LRU list
}

type compiledRoute struct {
	host     string
	path     *regexp.Regexp
	origin   string
	audience string
}

// Handler is an integrated reverse proxy that performs authorization checks inline
type Handler struct {
	cfg             *config.Config
	authzHandler    *authz.Handler
	proxies         map[string]*cachedProxy
	proxiesLRU      *list.List // LRU list for cache eviction
	proxiesMu       sync.RWMutex
	circuitBreakers *circuitbreaker.Manager
	routes          []compiledRoute
	bufferPool      BufferPool
	cbLogMu         sync.Mutex
	cbLastWarnAt    map[string]time.Time

	webSockets       context.Context
	cancelWebSockets context.CancelFunc
}

// NewHandler creates a new integrated proxy handler
func NewHandler(cfg *config.Config, authzHandler *authz.Handler) (*Handler, error) {
	if !cfg.Proxy.Enabled {
		return nil, fmt.Errorf("proxy mode not enabled in config")
	}

	cbConfig := circuitbreaker.Config{
		FailureThreshold:        cfg.Proxy.CircuitBreaker.FailureThreshold,
		SuccessThreshold:        cfg.Proxy.CircuitBreaker.SuccessThreshold,
		Timeout:                 time.Duration(cfg.Proxy.CircuitBreaker.TimeoutSec) * time.Second,
		MinimumRequestThreshold: cfg.Proxy.CircuitBreaker.MinimumRequestThreshold,
	}
	circuitBreakers := circuitbreaker.NewManager(cbConfig)
	routes := make([]compiledRoute, 0, len(cfg.Proxy.Routes))
	for index, route := range cfg.Proxy.Routes {
		path := route.PathRe
		if path == nil && route.Path != "" {
			var err error
			path, err = regexp.Compile(route.Path)
			if err != nil {
				return nil, fmt.Errorf("compile proxy route %d path %q: %w", index, route.Path, err)
			}
		}
		routes = append(routes, compiledRoute{
			host:     route.Host,
			path:     path,
			origin:   route.Origin,
			audience: route.Audience,
		})
	}

	webSockets, cancelWebSockets := context.WithCancel(context.Background())
	h := &Handler{
		cfg:             cfg,
		authzHandler:    authzHandler,
		proxies:         make(map[string]*cachedProxy),
		proxiesLRU:      list.New(),
		circuitBreakers: circuitBreakers,
		routes:          routes,
		cbLastWarnAt:    make(map[string]time.Time),

		webSockets:       webSockets,
		cancelWebSockets: cancelWebSockets,
	}

	return h, nil
}

// ServeHTTP handles incoming requests with direct authorization and proxying.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	canonicalPath, err := internalhttp.CanonicalizeRequestPath(r)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	isWS := isWebSocketUpgrade(r)
	if headerHasToken(r.Header.Values("Upgrade"), "websocket") && !isWS {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	log.Debug().Str("path", canonicalPath).Str("method", r.Method).Msg("Proxy handler received request")

	origin, audience := h.matchRoute(r, canonicalPath)
	if origin == "" {
		http.Error(w, "no route matched", http.StatusNotFound)
		return
	}

	// Capture validated forwarding metadata before any header cleanup.
	meta := forwardedMeta{
		clientIP:       internalhttp.ClientIPFromHeadersWithTrustedProxies(r, h.cfg.Server.TrustedProxyCIDRs),
		externalScheme: internalhttp.ExternalScheme(r, h.cfg.Server.TrustedProxyCIDRs),
		originalHost:   r.Host,
	}

	var rawTok string
	if c, err := r.Cookie(h.cfg.Cookie.Name); err == nil {
		rawTok = c.Value
	}

	res := h.authzHandler.Authorize(r.Context(), authz.AuthzInput{
		Method:        r.Method,
		CanonicalPath: canonicalPath,
		RawURI:        r.URL.RequestURI(),
		ClientIP:      meta.clientIP,
		WSUpgrade:     isWS,
		UserAgent:     r.Header.Get("User-Agent"),
		HasLang:       r.Header.Get("Accept-Language") != "",
		RawToken:      rawTok,
		Audience:      audience,
		AcquireWS:     true,
	})
	if res.WSLease != nil {
		defer h.authzHandler.ReleaseWSLease(res.WSLease)
	}
	if res.Cookie != nil {
		http.SetCookie(w, res.Cookie)
	}

	switch res.Decision {
	case authz.DecisionBlock:
		http.Error(w, "blocked", http.StatusForbidden)
		return

	case authz.DecisionChallenge:
		returnURL := sanitizeReturnURL(r.URL.RequestURI())
		challengeURL := fmt.Sprintf("%s?u=%s", h.cfg.Proxy.ChallengePath, url.QueryEscape(returnURL))
		http.Redirect(w, r, challengeURL, http.StatusFound)
		return

	case authz.DecisionAllow:
		h.proxyToOrigin(w, r, origin, meta, isWS)
		return

	default:
		http.Error(w, "blocked", http.StatusForbidden)
		return
	}
}

// matchRoute finds the appropriate origin and optional route audience.
// When both host and path are configured on a route, both must match (AND).
func (h *Handler) matchRoute(r *http.Request, canonicalPath string) (string, string) {
	if h.cfg.Proxy.Origin != "" {
		return h.cfg.Proxy.Origin, ""
	}

	host := r.Host
	for _, route := range h.routes {
		if route.host != "" && host != route.host {
			continue
		}
		if route.path != nil && !route.path.MatchString(canonicalPath) {
			continue
		}
		return route.origin, route.audience
	}

	return "", ""
}

func (h *Handler) shouldLogCircuitOpen(originURL string, now time.Time) bool {
	h.cbLogMu.Lock()
	defer h.cbLogMu.Unlock()
	if last, ok := h.cbLastWarnAt[originURL]; ok && now.Sub(last) < cbWarnThrottle {
		return false
	}
	h.cbLastWarnAt[originURL] = now
	return true
}

// proxyToOrigin forwards the request to the upstream origin
func (h *Handler) proxyToOrigin(w http.ResponseWriter, r *http.Request, originURL string, meta forwardedMeta, isWS bool) {
	outcome := &proxyOutcome{origCtx: r.Context(), originURL: originURL}
	deadline := time.Now().Add(h.cfg.Proxy.RequestTimeout())
	controller := http.NewResponseController(w)
	// Override the local endpoint timeout only on the proxy path. A successful
	// HTTP/1 upgrade clears the connection deadlines when net/http hijacks it.
	_ = controller.SetWriteDeadline(deadline.Add(writeGrace))
	hasBody := r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody
	if hasBody {
		// Also bound net/http's drain of an unread upload on early returns.
		_ = controller.SetReadDeadline(deadline)
	}

	if h.cfg.Proxy.CircuitBreaker.Enabled {
		outcome.cb = h.circuitBreakers.GetOrCreate(originURL)
		var err error
		outcome.cbGen, outcome.probeReserved, err = outcome.cb.AllowWithGen()
		if err != nil {
			if h.shouldLogCircuitOpen(originURL, time.Now()) {
				logger := internalhttp.GetLogger(r.Context())
				logger.Warn().
					Str("origin", originURL).
					Str("state", outcome.cb.State().String()).
					Err(err).
					Msg("circuit breaker rejected request")
			}
			metrics.ProxyCircuitOpen.WithLabelValues(originURL).Inc()
			http.Error(w, "service temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		if outcome.probeReserved {
			// Release even on early returns or a streaming abort.
			defer outcome.finalizeBreaker(0)
		}
	}

	proxy := h.getOrCreateProxy(originURL)
	if proxy == nil {
		http.Error(w, "invalid origin", http.StatusInternalServerError)
		return
	}

	// SECURITY: Validate Content-Length header before reading body to prevent resource exhaustion
	maxBodySize := int64(h.cfg.Proxy.MaxBodySizeMB) * 1024 * 1024
	if contentLength := r.Header.Get("Content-Length"); contentLength != "" {
		if length, err := strconv.ParseInt(contentLength, 10, 64); err == nil {
			if length > maxBodySize {
				logger := internalhttp.GetLogger(r.Context())
				logger.Warn().
					Str("remote_addr", r.RemoteAddr).
					Int64("content_length", length).
					Int64("max_body_size", maxBodySize).
					Msg("request body exceeds max size")
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
		}
	}

	// Limit request body size to prevent memory exhaustion (chunked/streaming bodies too)
	if hasBody {
		r.Body = &clientRequestBody{
			ReadCloser: http.MaxBytesReader(w, r.Body, maxBodySize),
			outcome:    outcome,
		}
	}

	// Strip internal auth-request headers so forged client headers never reach upstream.
	r.Header.Del("X-Original-Method")
	r.Header.Del("X-Original-URI")
	r.Header.Del("X-Original-Path")
	r.Header.Del("X-Client-IP")
	r.Header.Del("X-WS-Upgrade")

	// Prevent request smuggling - detect suspicious header combinations
	if r.Header.Get("Content-Length") != "" && r.Header.Get("Transfer-Encoding") != "" {
		logger := internalhttp.GetLogger(r.Context())
		logger.Warn().
			Str("remote_addr", r.RemoteAddr).
			Msg("request smuggling attempt detected: both Content-Length and Transfer-Encoding present")
		r.Header.Del("Content-Length")
	}

	ctx := context.WithValue(outcome.origCtx, forwardedMetaKey, meta)
	ctx = context.WithValue(ctx, proxyOutcomeKey, outcome)

	if isWS {
		// Include queueing, dial and response headers in the handshake budget.
		// After a valid 101 only the caller or shutdown may cancel the tunnel.
		var cancel context.CancelCauseFunc
		ctx, cancel = context.WithCancelCause(ctx)
		defer cancel(nil)
		stopShutdown := context.AfterFunc(h.webSockets, func() { cancel(http.ErrServerClosed) })
		defer stopShutdown()
		outcome.handshakeTimer = time.AfterFunc(time.Until(deadline), func() { cancel(context.DeadlineExceeded) })
		defer outcome.handshakeTimer.Stop()
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}

	start := time.Now()
	var statusCode int
	wrappedW := &statusCapturingWriter{
		ResponseWriter: w,
		statusCode:     &statusCode,
	}

	proxy.ServeHTTP(wrappedW, r.WithContext(ctx))
	duration := time.Since(start)

	metrics.ProxyLatency.WithLabelValues(originURL).Observe(duration.Seconds())

	outcome.finalizeBreaker(statusCode)
}

// ReverseProxy writes the 101 on the hijacked connection, bypassing WriteHeader.
// Check the same upgrade contract before crediting the origin for the handshake.
func validateUpgrade(res *http.Response) error {
	if res.StatusCode != http.StatusSwitchingProtocols {
		return nil
	}
	protocol := upgradeProtocol(res.Header)
	if res.Request == nil || protocol == "" || !strings.EqualFold(protocol, upgradeProtocol(res.Request.Header)) {
		return errors.New("origin returned an unexpected protocol upgrade")
	}
	if _, ok := res.Body.(io.ReadWriteCloser); !ok {
		return errors.New("origin returned a non-writable upgrade connection")
	}
	if outcome, _ := res.Request.Context().Value(proxyOutcomeKey).(*proxyOutcome); outcome != nil {
		if outcome.handshakeTimer != nil && !outcome.handshakeTimer.Stop() {
			return context.DeadlineExceeded
		}
		outcome.upgradeBody = res.Body
		outcome.finalizeBreaker(res.StatusCode)
	}
	return nil
}

// getOrCreateProxy returns a reverse proxy for the given origin URL
func (h *Handler) getOrCreateProxy(originURL string) *httputil.ReverseProxy {
	h.proxiesMu.Lock()
	if cp, ok := h.proxies[originURL]; ok {
		if time.Since(cp.createdAt) < proxyCacheTTL {
			h.proxiesLRU.MoveToFront(cp.lruElement)
			h.proxiesMu.Unlock()
			metrics.ProxyCacheOps.WithLabelValues("hit").Inc()
			return cp.proxy
		}
		if transport, ok := cp.proxy.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
		h.proxiesLRU.Remove(cp.lruElement)
		delete(h.proxies, originURL)
		metrics.ProxyCacheOps.WithLabelValues("expiration").Inc()
		metrics.ProxyCacheSize.Set(float64(len(h.proxies)))
	}
	h.proxiesMu.Unlock()

	metrics.ProxyCacheOps.WithLabelValues("miss").Inc()

	target, err := url.Parse(originURL)
	if err != nil {
		log.Error().Str("origin", originURL).Err(err).Msg("failed to parse origin URL")
		return nil
	}

	timeoutDuration := h.cfg.Proxy.RequestTimeout()
	proxy := &httputil.ReverseProxy{
		BufferPool: &h.bufferPool,
		Transport: &http.Transport{
			MaxIdleConns:          h.cfg.Proxy.MaxIdleConns,
			MaxIdleConnsPerHost:   h.cfg.Proxy.MaxIdleConnsPerHost,
			MaxConnsPerHost:       h.cfg.Proxy.MaxConnsPerHost,
			IdleConnTimeout:       time.Duration(h.cfg.Proxy.IdleTimeoutMs) * time.Millisecond,
			ResponseHeaderTimeout: timeoutDuration,
			TLSHandshakeTimeout:   timeoutDuration / 3,
			ExpectContinueTimeout: 1 * time.Second,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			DisableCompression: false,
			ForceAttemptHTTP2:  true,
		},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)

			// ReverseProxy.Rewrite already strips Forwarded and X-Forwarded-{For,Host,Proto}.
			pr.Out.Header.Del("X-Real-IP")
			pr.Out.Header.Del("X-Client-IP")

			if requestID := internalhttp.GetRequestID(pr.In.Context()); requestID != "" {
				pr.Out.Header.Set("X-Request-ID", requestID)
			}

			if meta, ok := pr.In.Context().Value(forwardedMetaKey).(forwardedMeta); ok {
				if meta.clientIP != "" {
					pr.Out.Header.Set("X-Forwarded-For", meta.clientIP)
				}
				if meta.externalScheme != "" {
					pr.Out.Header.Set("X-Forwarded-Proto", meta.externalScheme)
				}
				if meta.originalHost != "" {
					pr.Out.Header.Set("X-Forwarded-Host", meta.originalHost)
				} else {
					pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
				}
			} else {
				pr.Out.Header.Set("X-Forwarded-Proto", internalhttp.ExternalScheme(pr.In, h.cfg.Server.TrustedProxyCIDRs))
				pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			}

			// Strip FastGate clearance cookie before forwarding to upstream origin.
			stripCookie(pr.Out.Header, h.cfg.Cookie.Name)
		},
		ModifyResponse: validateUpgrade,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger := internalhttp.GetLogger(r.Context())
			outcome, _ := r.Context().Value(proxyOutcomeKey).(*proxyOutcome)
			if outcome != nil {
				outcome.errorHandled = true
				if outcome.upgradeBody != nil {
					// The origin already upgraded. Only the downstream hijack or write failed.
					logger.Debug().Str("origin", originURL).Err(err).Msg("downstream upgrade failed")
					if captured, ok := w.(*statusCapturingWriter); ok && !captured.hijacked {
						// ReverseProxy can return before it takes ownership of the
						// upgraded body if the writer cannot be hijacked.
						_ = outcome.upgradeBody.Close()
						http.Error(w, "bad gateway", http.StatusBadGateway)
					}
					return
				}
			}

			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				logger.Warn().
					Str("origin", originURL).
					Str("error_type", "max_body").
					Int64("limit", maxBytesErr.Limit).
					Msg("request body exceeds max size")
				metrics.ProxyErrors.WithLabelValues(originURL, "max_body").Inc()
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}

			// A read deadline on the client socket can also cancel the server's
			// request context. Classify the upload before checking cancellation.
			if outcome != nil && outcome.clientBodyReadErr.Load() {
				metrics.ProxyErrors.WithLabelValues(originURL, "client_body").Inc()
				http.Error(w, "request timeout", http.StatusRequestTimeout)
				return
			}
			if errors.Is(context.Cause(r.Context()), http.ErrServerClosed) {
				http.Error(w, "server shutting down", http.StatusServiceUnavailable)
				return
			}
			if outcome != nil && outcome.origCtx.Err() == context.Canceled {
				logger.Debug().
					Str("origin", originURL).
					Str("error_type", "client_canceled").
					Msg("proxy request canceled by client")
				metrics.ProxyErrors.WithLabelValues(originURL, "context").Inc()
				return
			}

			if outcome != nil {
				outcome.recordFailure = true
			}

			var netErr net.Error
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(context.Cause(r.Context()), context.DeadlineExceeded) ||
				(errors.As(err, &netErr) && netErr.Timeout()) {
				logger.Warn().
					Str("origin", originURL).
					Str("error_type", "timeout").
					Err(err).
					Msg("proxy timeout")
				metrics.ProxyErrors.WithLabelValues(originURL, "timeout").Inc()
				http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
				return
			}

			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) {
				logger.Error().
					Str("origin", originURL).
					Str("error_type", "dns").
					Err(dnsErr).
					Msg("DNS resolution failed")
				metrics.ProxyErrors.WithLabelValues(originURL, "dns").Inc()
				http.Error(w, "service unavailable: DNS error", http.StatusServiceUnavailable)
				return
			}

			if strings.Contains(err.Error(), "connection refused") {
				logger.Error().
					Str("origin", originURL).
					Str("error_type", "connection").
					Err(err).
					Msg("connection refused")
				metrics.ProxyErrors.WithLabelValues(originURL, "connection").Inc()
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}

			logger.Error().
				Str("origin", originURL).
				Str("error_type", "other").
				Err(err).
				Msg("proxy error")
			metrics.ProxyErrors.WithLabelValues(originURL, "other").Inc()
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}

	h.proxiesMu.Lock()
	defer h.proxiesMu.Unlock()

	if existing, ok := h.proxies[originURL]; ok {
		if time.Since(existing.createdAt) < proxyCacheTTL {
			if transport, ok := proxy.Transport.(*http.Transport); ok {
				transport.CloseIdleConnections()
			}
			h.proxiesLRU.MoveToFront(existing.lruElement)
			return existing.proxy
		}
		if transport, ok := existing.proxy.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
		h.proxiesLRU.Remove(existing.lruElement)
		delete(h.proxies, originURL)
		metrics.ProxyCacheOps.WithLabelValues("expiration").Inc()
	}

	for len(h.proxies) >= maxProxyCacheSize {
		back := h.proxiesLRU.Back()
		if back == nil {
			break
		}
		evictCP := back.Value.(*cachedProxy)
		if transport, ok := evictCP.proxy.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
		delete(h.proxies, evictCP.originURL)
		h.proxiesLRU.Remove(back)
		metrics.ProxyCacheOps.WithLabelValues("eviction").Inc()
	}

	cp := &cachedProxy{
		proxy:     proxy,
		createdAt: time.Now(),
		originURL: originURL,
	}
	cp.lruElement = h.proxiesLRU.PushFront(cp)
	h.proxies[originURL] = cp
	metrics.ProxyCacheSize.Set(float64(len(h.proxies)))

	return proxy
}

// Shutdown gracefully shuts down the proxy handler
func (h *Handler) Shutdown(ctx context.Context) error {
	// http.Server.Shutdown does not close hijacked connections.
	h.cancelWebSockets()
	h.proxiesMu.Lock()
	defer h.proxiesMu.Unlock()

	for origin, cp := range h.proxies {
		if transport, ok := cp.proxy.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
			log.Info().Str("origin", origin).Msg("closed idle connections for origin")
		}
	}

	return nil
}

// GetCircuitBreakers returns all circuit breakers for health checking
func (h *Handler) GetCircuitBreakers() map[string]*circuitbreaker.CircuitBreaker {
	if h.circuitBreakers == nil {
		return nil
	}
	return h.circuitBreakers.GetAll()
}

func headerHasToken(values []string, target string) bool {
	for _, val := range values {
		for _, tok := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), target) {
				return true
			}
		}
	}
	return false
}

func upgradeProtocol(header http.Header) string {
	if !headerHasToken(header.Values("Connection"), "upgrade") {
		return ""
	}
	// ReverseProxy accepts printable ASCII only. EqualFold alone also matches
	// some non-ASCII characters to letters in a protocol name.
	protocol := header.Get("Upgrade")
	for i := 0; i < len(protocol); i++ {
		if protocol[i] < ' ' || protocol[i] > '~' {
			return ""
		}
	}
	return protocol
}

// isWebSocketUpgrade checks if the request is a valid WebSocket upgrade.
func isWebSocketUpgrade(r *http.Request) bool {
	return headerHasToken(r.Header.Values("Upgrade"), "websocket") &&
		headerHasToken(r.Header.Values("Connection"), "upgrade")
}

// stripCookie removes the named cookie from header["Cookie"] while preserving all other cookies.
func stripCookie(header http.Header, name string) {
	if name == "" {
		return
	}
	rawCookies := header.Values("Cookie")
	if len(rawCookies) == 0 {
		return
	}
	var kept []string
	for _, line := range rawCookies {
		for _, part := range strings.Split(line, ";") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			cookieName := trimmed
			if eq := strings.IndexByte(trimmed, '='); eq >= 0 {
				cookieName = strings.TrimSpace(trimmed[:eq])
			}
			if cookieName == name {
				continue
			}
			kept = append(kept, trimmed)
		}
	}
	if len(kept) == 0 {
		header.Del("Cookie")
		return
	}
	header.Set("Cookie", strings.Join(kept, "; "))
}

// statusCapturingWriter wraps http.ResponseWriter to capture the status code
type statusCapturingWriter struct {
	http.ResponseWriter
	statusCode  *int
	wroteHeader bool
	hijacked    bool
}

func (w *statusCapturingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	*w.statusCode = code
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		*w.statusCode = http.StatusOK
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

// Hijack allows upgrades (e.g., WebSocket) to take over the client connection.
func (w *statusCapturingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffer, err := http.NewResponseController(w.ResponseWriter).Hijack()
	w.hijacked = err == nil
	return conn, buffer, err
}
