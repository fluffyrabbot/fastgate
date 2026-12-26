package httputil

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"

	"fastgate/decision-service/internal/config"
	"github.com/rs/zerolog"
)

// ErrInvalidPath indicates an ambiguous or malformed request path rejected fail-closed.
var ErrInvalidPath = errors.New("invalid request path")

// Context keys for request metadata
type contextKey int

const (
	requestIDKey contextKey = iota
	loggerKey
	trustedProxiesKey
)

type reqLoggerState struct {
	base       zerolog.Logger
	requestID  string
	method     string
	path       string
	remoteAddr string
	once       sync.Once
	built      zerolog.Logger
}

// Buffer pool for JSON encoding hot path optimization
var bufferPool = sync.Pool{
	New: func() interface{} {
		return &bytes.Buffer{}
	},
}

// GenerateRequestID creates a new random request ID
func GenerateRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Fallback to timestamp-based ID if crypto/rand fails
		return hex.EncodeToString([]byte(strings.Replace(http.TimeFormat, " ", "", -1)))
	}
	return hex.EncodeToString(b)
}

// WithRequestID adds request ID to context
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey, requestID)
}

// GetRequestID retrieves request ID from context
func GetRequestID(ctx context.Context) string {
	if reqID, ok := ctx.Value(requestIDKey).(string); ok {
		return reqID
	}
	return ""
}

// WithLogger adds logger to context
func WithLogger(ctx context.Context, logger *zerolog.Logger) context.Context {
	return context.WithValue(ctx, loggerKey, logger)
}

// GetLogger retrieves logger from context, materializing lazy request-scoped
// metadata on first access.
func GetLogger(ctx context.Context) *zerolog.Logger {
	switch v := ctx.Value(loggerKey).(type) {
	case *zerolog.Logger:
		return v
	case *reqLoggerState:
		v.once.Do(func() {
			v.built = v.base.With().
				Str("request_id", v.requestID).
				Str("method", v.method).
				Str("path", v.path).
				Str("remote_addr", v.remoteAddr).
				Logger()
		})
		return &v.built
	}
	nopLogger := zerolog.Nop()
	return &nopLogger
}

// WithTrustedProxies adds trusted proxy CIDRs to context
func WithTrustedProxies(ctx context.Context, trustedProxies []*net.IPNet) context.Context {
	return context.WithValue(ctx, trustedProxiesKey, trustedProxies)
}

// GetTrustedProxies retrieves trusted proxy CIDRs from context
func GetTrustedProxies(ctx context.Context) []*net.IPNet {
	if proxies, ok := ctx.Value(trustedProxiesKey).([]*net.IPNet); ok {
		return proxies
	}
	return nil
}

// RequestIDMiddleware extracts or generates request ID and adds lazy logger
// metadata and trusted proxies to context and headers.
func RequestIDMiddleware(logger zerolog.Logger, trustedProxies []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Try to get request ID from header (for request tracing across services)
			requestID := r.Header.Get("X-Request-ID")
			if requestID == "" {
				requestID = GenerateRequestID()
			}

			// Add request ID to response header
			w.Header().Set("X-Request-ID", requestID)

			// Defer child logger allocation until GetLogger is actually called.
			state := &reqLoggerState{
				base:       logger,
				requestID:  requestID,
				method:     r.Method,
				path:       r.URL.Path,
				remoteAddr: r.RemoteAddr,
			}

			ctx := WithRequestID(r.Context(), requestID)
			ctx = context.WithValue(ctx, loggerKey, state)
			ctx = WithTrustedProxies(ctx, trustedProxies)

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// CanonicalizePath strips query/fragment and decodes a request target path into a
// single canonical form for authorization and routing. Empty, non-slash-prefixed,
// control-char, backslash, malformed-escape, encoded-slash/backslash, null-byte,
// and dot-segment ("..") paths are rejected fail-closed.
func CanonicalizePath(rawURI string) (string, error) {
	if rawURI == "" {
		return "", ErrInvalidPath
	}

	rawPath := rawURI
	if idx := strings.IndexAny(rawPath, "?#"); idx >= 0 {
		rawPath = rawPath[:idx]
	}
	if rawPath == "" || rawPath[0] != '/' {
		return "", ErrInvalidPath
	}

	if hasDotSegment(rawPath) {
		return "", ErrInvalidPath
	}

	var b strings.Builder
	hasPct := false
	for i := 0; i < len(rawPath); i++ {
		ch := rawPath[i]
		if ch < 0x20 || ch == 0x7f || ch == '\\' {
			return "", ErrInvalidPath
		}
		if ch == '%' {
			if i+2 >= len(rawPath) {
				return "", ErrInvalidPath
			}
			hi, ok1 := fromHex(rawPath[i+1])
			lo, ok2 := fromHex(rawPath[i+2])
			if !ok1 || !ok2 {
				return "", ErrInvalidPath
			}
			dec := (hi << 4) | lo
			if dec < 0x20 || dec == 0x7f || dec == '/' || dec == '\\' {
				return "", ErrInvalidPath
			}
			if !hasPct {
				hasPct = true
				b.Grow(len(rawPath))
				b.WriteString(rawPath[:i])
			}
			b.WriteByte(dec)
			i += 2
			continue
		}
		if hasPct {
			b.WriteByte(ch)
		}
	}

	decoded := rawPath
	if hasPct {
		decoded = b.String()
		if hasDotSegment(decoded) {
			return "", ErrInvalidPath
		}
	}

	cleaned := path.Clean(decoded)
	if !strings.HasPrefix(cleaned, "/") {
		return "", ErrInvalidPath
	}
	if strings.HasSuffix(decoded, "/") && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned, nil
}

// CanonicalizeRequestPath canonicalizes r.RequestURI (when non-empty and not "*")
// or r.URL.EscapedPath().
func CanonicalizeRequestPath(r *http.Request) (string, error) {
	if r == nil {
		return "", ErrInvalidPath
	}
	raw := r.RequestURI
	if raw == "" || raw == "*" {
		if r.URL == nil {
			return "", ErrInvalidPath
		}
		raw = r.URL.EscapedPath()
	} else if !strings.HasPrefix(raw, "/") {
		u, err := url.ParseRequestURI(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return "", ErrInvalidPath
		}
		raw = u.EscapedPath()
	}
	return CanonicalizePath(raw)
}

func fromHex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func hasDotSegment(p string) bool {
	start := 0
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '/' {
			if p[start:i] == ".." {
				return true
			}
			start = i + 1
		}
	}
	return false
}

// RedactURIForLog strips query parameters and fragments from a URI so tokens
// and PII in query strings are never written to logs.
func RedactURIForLog(rawURI string) string {
	if idx := strings.IndexAny(rawURI, "?#"); idx >= 0 {
		return rawURI[:idx]
	}
	return rawURI
}

// SanitizeReturnURL validates and sanitizes redirect URLs to prevent open redirect attacks.
// Accepts: "/", "/path", "/path?query", but NOT "//host", "http://", "https://".
// SECURITY: Enhanced to prevent encoding-based bypasses and protocol-relative URLs.
func SanitizeReturnURL(in string) string {
	if in == "" {
		return "/"
	}

	// SECURITY: Decode URL to prevent bypass via encoding (e.g., %2F%2Fevil.com)
	decoded, err := url.QueryUnescape(in)
	if err != nil {
		// If URL unescape fails, it's likely malformed - reject it
		return "/"
	}

	// Check decoded version for attack patterns
	// Browsers treat backslashes as slashes in special-scheme URLs. Reject them
	// after decoding so an encoded backslash cannot create an external authority.
	if strings.Contains(decoded, `\`) ||
		strings.Contains(decoded, "://") ||
		strings.HasPrefix(decoded, "//") ||
		strings.HasPrefix(decoded, "http://") ||
		strings.HasPrefix(decoded, "https://") {
		return "/"
	}

	// Parse original (not decoded) to verify well-formed
	u, err := url.ParseRequestURI(in)
	if err != nil {
		return "/"
	}

	// SECURITY: Must be a path-only URL (no host or scheme)
	if u.Host != "" || u.Scheme != "" {
		return "/"
	}

	if !strings.HasPrefix(u.Path, "/") {
		return "/"
	}

	// Preserve path escaping: decoded separators, controls and percent signs must
	// not gain URL syntax when emitted in Location or sanitized a second time.
	out := u.EscapedPath()
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

func parseRemoteIP(remoteAddr string) net.IP {
	remoteHost, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		remoteHost = remoteAddr
	}
	return net.ParseIP(remoteHost)
}

func ipInCIDRs(ip net.IP, networks []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

// IsTrustedProxy reports whether the request's immediate peer IP falls within trustedProxies.
func IsTrustedProxy(r *http.Request, trustedProxies []*net.IPNet) bool {
	return ipInCIDRs(parseRemoteIP(r.RemoteAddr), trustedProxies)
}

// ExternalScheme returns "https" or "http" for the request.
// X-Forwarded-Proto is honored only when the immediate peer is in trustedProxies.
func ExternalScheme(r *http.Request, trustedProxies []*net.IPNet) string {
	if IsTrustedProxy(r, trustedProxies) {
		if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
			if strings.EqualFold(proto, "https") {
				return "https"
			}
			if strings.EqualFold(proto, "http") {
				return "http"
			}
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// ClientIPFromHeaders extracts the client IP from request headers.
// SECURITY: Only trusts X-Forwarded-For if request came from a trusted proxy.
// This prevents attackers from spoofing XFF to bypass IP-based rate limiting.
// Uses trusted proxies from context if available.
func ClientIPFromHeaders(r *http.Request) string {
	trustedProxies := GetTrustedProxies(r.Context())
	return ClientIPFromHeadersWithTrustedProxies(r, trustedProxies)
}

// ClientIPFromHeadersWithTrustedProxies trusts forwarded hops only while each
// immediate peer is explicitly trusted. An empty list trusts no forwarded headers.
func ClientIPFromHeadersWithTrustedProxies(r *http.Request, trustedProxies []*net.IPNet) string {
	remoteIP := parseRemoteIP(r.RemoteAddr)
	if remoteIP == nil {
		return ""
	}
	if !ipInCIDRs(remoteIP, trustedProxies) {
		return remoteIP.String()
	}

	current := remoteIP
	// Walk from the socket toward the client right-to-left without Join/Split.
	xffValues := r.Header.Values("X-Forwarded-For")
	for h := len(xffValues) - 1; h >= 0; h-- {
		line := xffValues[h]
		end := len(line)
		for {
			comma := strings.LastIndexByte(line[:end], ',')
			candidate := net.ParseIP(strings.TrimSpace(line[comma+1 : end]))
			if candidate == nil {
				return remoteIP.String()
			}
			current = candidate
			if !ipInCIDRs(current, trustedProxies) {
				return current.String()
			}
			if comma < 0 {
				break
			}
			end = comma
		}
	}
	return current.String()
}

// WriteJSON writes a JSON response with proper headers and error handling.
// Uses sync.Pool for buffers to reduce hot path allocations.
func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)

	// Get buffer from pool
	buf := bufferPool.Get().(*bytes.Buffer)
	defer func() {
		buf.Reset()
		bufferPool.Put(buf)
	}()

	// Create encoder and encode to buffer
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(true)

	// Encode to buffer first to handle errors gracefully
	if err := enc.Encode(v); err != nil {
		log.Printf("ERROR: JSON encode failed: %v", err)
		return
	}

	// Write buffered output
	w.Write(buf.Bytes())
}

// BuildCookie creates a cookie with the configured security settings.
func BuildCookie(cfg *config.Config, value string) *http.Cookie {
	c := &http.Cookie{
		Name:     cfg.Cookie.Name,
		Value:    value,
		Path:     cfg.Cookie.Path,
		MaxAge:   cfg.Cookie.MaxAgeSec,
		Secure:   cfg.Cookie.Secure,
		HttpOnly: cfg.Cookie.HTTPOnly,
	}
	switch strings.ToLower(cfg.Cookie.SameSite) {
	case "none":
		c.SameSite = http.SameSiteNoneMode
	default:
		c.SameSite = http.SameSiteLaxMode
	}
	if cfg.Cookie.Domain != "" {
		c.Domain = cfg.Cookie.Domain
	}
	return c
}
