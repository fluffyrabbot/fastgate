package httputil

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rs/zerolog"
)

func TestForwardedIPTrustBoundary(t *testing.T) {
	_, trusted, _ := net.ParseCIDR("10.0.0.0/8")
	for _, tt := range []struct {
		name, peer, want string
		xffLines         []string
		proxies          []*net.IPNet
	}{
		{"direct default", "192.0.2.1:1234", "192.0.2.1", []string{"203.0.113.1"}, nil},
		{"untrusted peer", "192.0.2.1:1234", "192.0.2.1", []string{"203.0.113.1"}, []*net.IPNet{trusted}},
		{"trusted chain", "10.0.0.1:1234", "203.0.113.1", []string{"203.0.113.1, 10.0.0.2"}, []*net.IPNet{trusted}},
		{"trusted multi-line", "10.0.0.1:1234", "192.0.2.1", []string{"203.0.113.99, 192.0.2.1", "10.0.0.2"}, []*net.IPNet{trusted}},
		{"spoofed prefix", "10.0.0.1:1234", "192.0.2.1", []string{"203.0.113.99, 192.0.2.1"}, []*net.IPNet{trusted}},
		{"malformed chain", "10.0.0.1:1234", "10.0.0.1", []string{"203.0.113.99, garbage"}, []*net.IPNet{trusted}},
		{"all trusted", "10.0.0.1:1234", "10.0.0.3", []string{"10.0.0.3, 10.0.0.2"}, []*net.IPNet{trusted}},
		{"empty header value", "10.0.0.1:1234", "10.0.0.1", []string{""}, []*net.IPNet{trusted}},
		{"no header", "10.0.0.1:1234", "10.0.0.1", nil, []*net.IPNet{trusted}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tt.peer
			for _, line := range tt.xffLines {
				r.Header.Add("X-Forwarded-For", line)
			}
			if got := ClientIPFromHeadersWithTrustedProxies(r, tt.proxies); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCanonicalizePath(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"/%61pi/admin", "/api/admin", false},
		{"/admin?x=1", "/admin", false},
		{"/public?next=/admin", "/public", false},
		{"/public#section", "/public", false},
		{"/api/", "/api/", false},
		{"/", "/", false},
		{"/api//v1/", "/api/v1/", false},
		{"/safe/%25percent", "/safe/%percent", false},
		{"/%2f", "", true},
		{"/%2F", "", true},
		{"/api%2fadmin", "", true},
		{"/%5c", "", true},
		{"/%5C", "", true},
		{`/a\b`, "", true},
		{"/..", "", true},
		{"/a/../b", "", true},
		{"/%2e%2e", "", true},
		{"/a/%2e./b", "", true},
		{"/%00", "", true},
		{"/a%0ab", "", true},
		{"/a\nb", "", true},
		{"/%zz", "", true},
		{"/trailing%", "", true},
		{"", "", true},
		{"api/admin", "", true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			got, err := CanonicalizePath(tc.raw)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidPath) {
					t.Fatalf("CanonicalizePath(%q) = (%q, %v), want ErrInvalidPath", tc.raw, got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("CanonicalizePath(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("CanonicalizePath(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestCanonicalizeRequestPath(t *testing.T) {
	req := httptest.NewRequest("GET", "/%61pi/admin?secret=1", nil)
	got, err := CanonicalizeRequestPath(req)
	if err != nil || got != "/api/admin" {
		t.Fatalf("got (%q, %v), want (/api/admin, nil)", got, err)
	}

	reqNoRequestURI, _ := http.NewRequest("GET", "http://example.com/%61pi/?x=1", nil)
	got, err = CanonicalizeRequestPath(reqNoRequestURI)
	if err != nil || got != "/api/" {
		t.Fatalf("got (%q, %v), want (/api/, nil)", got, err)
	}

	badReq := httptest.NewRequest("GET", "/api/%2fadmin", nil)
	if _, err := CanonicalizeRequestPath(badReq); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for encoded slash, got %v", err)
	}
}

func TestIsTrustedProxyAndExternalScheme(t *testing.T) {
	_, trusted, _ := net.ParseCIDR("10.0.0.0/8")
	proxies := []*net.IPNet{trusted}

	trustedReq := httptest.NewRequest("GET", "/", nil)
	trustedReq.RemoteAddr = "10.0.0.5:4321"
	trustedReq.Header.Set("X-Forwarded-Proto", "https")
	if !IsTrustedProxy(trustedReq, proxies) {
		t.Fatal("expected trusted peer")
	}
	if got := ExternalScheme(trustedReq, proxies); got != "https" {
		t.Fatalf("got scheme %q, want https", got)
	}

	trustedReq.Header.Set("X-Forwarded-Proto", "javascript")
	if got := ExternalScheme(trustedReq, proxies); got != "http" {
		t.Fatalf("invalid X-Forwarded-Proto should fall back to http, got %q", got)
	}

	untrustedReq := httptest.NewRequest("GET", "/", nil)
	untrustedReq.RemoteAddr = "192.0.2.5:4321"
	untrustedReq.Header.Set("X-Forwarded-Proto", "https")
	if IsTrustedProxy(untrustedReq, proxies) {
		t.Fatal("expected untrusted peer")
	}
	if got := ExternalScheme(untrustedReq, proxies); got != "http" {
		t.Fatalf("untrusted X-Forwarded-Proto must be ignored, got %q", got)
	}

	untrustedReq.TLS = &tls.ConnectionState{}
	if got := ExternalScheme(untrustedReq, proxies); got != "https" {
		t.Fatalf("TLS request must report https, got %q", got)
	}
}

func TestRedactURIForLog(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/api/v1/items?token=secret&x=1", "/api/v1/items"},
		{"/docs#private", "/docs"},
		{"/clean/path", "/clean/path"},
		{"", ""},
	} {
		if got := RedactURIForLog(tc.in); got != tc.want {
			t.Fatalf("RedactURIForLog(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRequestIDMiddlewareLazyLogger(t *testing.T) {
	var buf bytes.Buffer
	base := zerolog.New(&buf)
	mw := RequestIDMiddleware(base, nil)

	var seenID string
	var samePtr bool
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenID = GetRequestID(r.Context())
		if _, ok := r.Context().Value(loggerKey).(*reqLoggerState); !ok {
			t.Fatalf("expected lazy *reqLoggerState in context before GetLogger")
		}
		l1 := GetLogger(r.Context())
		l2 := GetLogger(r.Context())
		samePtr = l1 == l2
		l1.Info().Msg("hello")
	}))

	req := httptest.NewRequest("GET", "/orders?token=hidden", nil)
	req.RemoteAddr = "192.0.2.9:5555"
	req.Header.Set("X-Request-ID", "req-abc")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if seenID != "req-abc" || rec.Header().Get("X-Request-ID") != "req-abc" {
		t.Fatalf("request ID mismatch: ctx=%q header=%q", seenID, rec.Header().Get("X-Request-ID"))
	}
	if !samePtr {
		t.Fatal("expected repeated GetLogger calls to reuse materialized logger")
	}
	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log: %v (%q)", err, buf.String())
	}
	if entry["request_id"] != "req-abc" || entry["method"] != "GET" || entry["path"] != "/orders" || entry["remote_addr"] != "192.0.2.9:5555" {
		t.Fatalf("unexpected log fields: %#v", entry)
	}

	// Explicit WithLogger override must take precedence over lazy state.
	var overrideBuf bytes.Buffer
	overrideLogger := zerolog.New(&overrideBuf).With().Str("custom", "yes").Logger()
	hOverride := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := WithLogger(r.Context(), &overrideLogger)
		GetLogger(ctx).Info().Msg("override")
	}))
	hOverride.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if !bytes.Contains(overrideBuf.Bytes(), []byte(`"custom":"yes"`)) {
		t.Fatalf("expected override logger output, got %q", overrideBuf.String())
	}
}

func TestSanitizeReturnURLBrowserPaths(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`/\attacker.invalid/path`, "/"},
		{`/%5Cattacker.invalid/path`, "/"},
		{`/%5cattacker.invalid/path`, "/"},
		{`/safe\path`, "/"},
		{`/%2fattacker.invalid/path`, "/"},
		{`//attacker.invalid/path`, "/"},
		{`https://attacker.invalid/path`, "/"},
		{`/%zz`, "/"},
		{`/safe/%20space/%23hash/%3Fquery/%25percent?x=a%2Bb&y=c+d`, `/safe/%20space/%23hash/%3Fquery/%25percent?x=a%2Bb&y=c+d`},
		{`/safe+path?next=%2Fhome`, `/safe+path?next=%2Fhome`},
		{`/%255Cattacker.invalid/path`, `/%255Cattacker.invalid/path`},
		{`/%0A/attacker.invalid/path`, `/%0A/attacker.invalid/path`},
		{`/dashboard?tab=1`, `/dashboard?tab=1`},
		{`/`, `/`},
		{``, `/`},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got := SanitizeReturnURL(tc.in)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if again := SanitizeReturnURL(got); again != got {
				t.Fatalf("second sanitization changed %q to %q", got, again)
			}
		})
	}
}
