package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fastgate/decision-service/internal/authz"
	"fastgate/decision-service/internal/circuitbreaker"
	"fastgate/decision-service/internal/config"

	"github.com/gorilla/websocket"
)

func lifecycleHandler(t *testing.T, cfg *config.Config, origin http.HandlerFunc) (*Handler, *circuitbreaker.CircuitBreaker) {
	t.Helper()
	upstream := httptest.NewServer(origin)
	t.Cleanup(upstream.Close)
	cfg.Proxy.Origin = upstream.URL
	h, err := NewHandler(cfg, authz.NewHandler(cfg, mockKeyring(t)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Shutdown(context.Background()) })
	return h, h.circuitBreakers.GetOrCreate(upstream.URL)
}

func sendRawRequest(t *testing.T, srv *httptest.Server, request string) *bufio.Reader {
	t.Helper()
	conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	return bufio.NewReader(conn)
}

func readResponse(t *testing.T, reader *bufio.Reader, status int, body string) {
	t.Helper()
	res, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != status || string(got) != body {
		t.Fatalf("response = %d %q, %v; want %d %q", res.StatusCode, got, err, status, body)
	}
}

func TestProxyEarlyHintsPreserveFinalStatus(t *testing.T) {
	cfg := mockConfigWithCB()
	cfg.Modes.Enforce = false
	h, cb := lifecycleHandler(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</style.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		if r.URL.Path == "/down" {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		_, _ = io.WriteString(w, "final body")
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	// Use the same breaker so a recorded success must reset the previous failure.
	for _, tc := range []struct {
		path             string
		status, failures int
	}{
		{"/down", http.StatusServiceUnavailable, 1},
		{"/up", http.StatusOK, 0},
	} {
		reader := sendRawRequest(t, srv, "GET "+tc.path+" HTTP/1.1\r\nHost: localhost\r\n\r\n")
		readResponse(t, reader, http.StatusEarlyHints, "")
		readResponse(t, reader, tc.status, "final body")
		if got := cb.Stats().Failures; got != tc.failures {
			t.Fatalf("%s: failures = %d, want %d", tc.path, got, tc.failures)
		}
	}
}

func TestStatusCapturingWriterUnwrap(t *testing.T) {
	recorder := httptest.NewRecorder()
	var status int
	w := &statusCapturingWriter{ResponseWriter: recorder, statusCode: &status}
	w.WriteHeader(http.StatusSwitchingProtocols)
	w.WriteHeader(http.StatusOK)
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("101 must be final, captured %d", status)
	}
	if err := http.NewResponseController(w).Flush(); err != nil || !recorder.Flushed {
		t.Fatalf("flush through status writer: flushed=%t err=%v", recorder.Flushed, err)
	}
}

func waitForProbe(t *testing.T, cb *circuitbreaker.CircuitBreaker) {
	t.Helper()
	stats := cb.Stats()
	if stats.State != circuitbreaker.StateOpen {
		t.Fatalf("expected open breaker, got %+v", stats)
	}
	time.Sleep(time.Until(stats.LastFailTime.Add(stats.Timeout)))
}

func TestProxyStalledClientUpload(t *testing.T) {
	for _, state := range []circuitbreaker.State{circuitbreaker.StateClosed, circuitbreaker.StateHalfOpen} {
		t.Run(state.String(), func(t *testing.T) {
			cfg := mockConfigWithCB()
			cfg.Modes.Enforce = false
			cfg.Proxy.TimeoutMs = 150
			cfg.Proxy.CircuitBreaker.FailureThreshold = 1
			cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1
			cfg.Proxy.CircuitBreaker.SuccessThreshold = 1
			h, cb := lifecycleHandler(t, cfg, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
			})
			if state == circuitbreaker.StateHalfOpen {
				gen, _, err := cb.AllowWithGen()
				if err != nil {
					t.Fatal(err)
				}
				cb.RecordFailureGen(gen)
				waitForProbe(t, cb)
			}
			before := cb.Stats()
			returned := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(w, r)
				close(returned)
			}))
			t.Cleanup(srv.Close)

			start := time.Now()
			reader := sendRawRequest(t, srv, "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n")
			readResponse(t, reader, http.StatusRequestTimeout, "request timeout\n")
			select {
			case <-returned:
			case <-time.After(time.Second):
				t.Fatal("handler still running with client connection open")
			}
			if elapsed := time.Since(start); elapsed < cfg.Proxy.RequestTimeout() || elapsed > time.Second {
				t.Fatalf("stalled upload took %v, expected the 150ms upload deadline", elapsed)
			}
			after := cb.Stats()
			if after.State != state || after.Failures != before.Failures || after.LastFailTime != before.LastFailTime || after.Successes != 0 {
				t.Fatalf("client upload affected origin health: before=%+v after=%+v", before, after)
			}
			if state == circuitbreaker.StateHalfOpen && after.Requests != 0 {
				t.Fatalf("%d half-open probes still reserved", after.Requests)
			}
		})
	}
}

func echoWebSocket(w http.ResponseWriter, r *http.Request) {
	upgrader := websocket.Upgrader{}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	for {
		kind, msg, err := conn.ReadMessage()
		if err != nil || conn.WriteMessage(kind, msg) != nil {
			return
		}
	}
}

type webSocketResult struct {
	conn   *websocket.Conn
	status int
	err    error
}

func dialWebSocket(srv *httptest.Server) webSocketResult {
	dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
	conn, resp, err := dialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws", nil)
	result := webSocketResult{conn: conn, err: err}
	if resp != nil {
		result.status = resp.StatusCode
		resp.Body.Close()
	}
	return result
}

func (result webSocketResult) requireUpgrade(t *testing.T) *websocket.Conn {
	t.Helper()
	if result.err != nil {
		t.Fatalf("upgrade returned %d: %v", result.status, result.err)
	}
	t.Cleanup(func() { _ = result.conn.Close() })
	return result.conn
}

func (result webSocketResult) requireRejection(t *testing.T, status int) {
	t.Helper()
	if result.conn != nil {
		result.conn.Close()
	}
	if !errors.Is(result.err, websocket.ErrBadHandshake) || result.status != status {
		t.Fatalf("handshake = %d, %v; want rejection with %d", result.status, result.err, status)
	}
}

func checkWebSocketEcho(t *testing.T, conn *websocket.Conn, msg string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	if err := conn.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	_, reply, err := conn.ReadMessage()
	if err != nil || string(reply) != msg {
		t.Fatalf("echo = %q, %v; want %q", reply, err, msg)
	}
}

func TestProxyWebSocketLifetime(t *testing.T) {
	cfg := mockConfigWithCB()
	cfg.Proxy.TimeoutMs = 150
	cfg.Policy.ChallengeThreshold = 1000
	cfg.Policy.BlockThreshold = 2000
	cfg.Policy.WSConcurrency.PerIP = 1
	h, cb := lifecycleHandler(t, cfg, echoWebSocket)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	conn := dialWebSocket(srv).requireUpgrade(t)
	checkWebSocketEcho(t, conn, "before timeout")
	time.Sleep(350 * time.Millisecond)
	checkWebSocketEcho(t, conn, "after timeout")
	// Breaker completion must not release the separate concurrency lease.
	dialWebSocket(srv).requireRejection(t, http.StatusFound)
	if err := h.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, _, err := conn.ReadMessage()
	var netErr net.Error
	if err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
		t.Fatalf("expected shutdown to close the tunnel, got %v", err)
	}
	if stats := cb.Stats(); stats.Failures != 0 || stats.Requests != 1 {
		t.Fatalf("unexpected breaker stats: %+v", stats)
	}
}

func TestProxyWebSocketHandshakeTimeout(t *testing.T) {
	cfg := mockConfigWithCB()
	cfg.Modes.Enforce = false
	cfg.Proxy.TimeoutMs = 150
	h, cb := lifecycleHandler(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	dialWebSocket(srv).requireRejection(t, http.StatusGatewayTimeout)
	if got := cb.Stats().Failures; got != 1 {
		t.Fatalf("handshake timeout failures = %d, want 1", got)
	}
}

func TestProxyWebSocketHalfOpenRecovery(t *testing.T) {
	cfg := mockConfigWithCB()
	cfg.Modes.Enforce = false
	cfg.Proxy.TimeoutMs = 3000
	cfg.Proxy.CircuitBreaker.FailureThreshold = 1
	cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1
	cfg.Proxy.CircuitBreaker.SuccessThreshold = 2
	var attempts atomic.Int32
	arrived := make(chan struct{}, 2)
	allowUpgrade := make(chan struct{}, 2)
	defer close(allowUpgrade)
	h, cb := lifecycleHandler(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		switch attempts.Add(1) {
		case 1:
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		case 2, 3:
			arrived <- struct{}{}
			<-allowUpgrade
		}
		echoWebSocket(w, r)
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	dialWebSocket(srv).requireRejection(t, http.StatusServiceUnavailable)
	waitForProbe(t, cb)
	results := make(chan webSocketResult, 2)
	for range 2 {
		go func() { results <- dialWebSocket(srv) }()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-time.After(2 * time.Second):
			t.Fatal("both half-open requests must reach the origin concurrently")
		}
	}
	if stats := cb.Stats(); stats.State != circuitbreaker.StateHalfOpen || stats.Requests != 2 {
		t.Fatalf("expected two reserved probes, got %+v", stats)
	}
	allowUpgrade <- struct{}{}
	first := (<-results).requireUpgrade(t)
	if stats := cb.Stats(); stats.State != circuitbreaker.StateHalfOpen || stats.Requests != 1 || stats.Successes != 1 {
		t.Fatalf("first handshake must release exactly one probe, got %+v", stats)
	}
	allowUpgrade <- struct{}{}
	second := (<-results).requireUpgrade(t)
	if stats := cb.Stats(); stats.State != circuitbreaker.StateClosed || stats.Failures != 0 {
		t.Fatalf("second handshake must close the breaker, got %+v", stats)
	}
	third := dialWebSocket(srv).requireUpgrade(t)
	for _, conn := range []*websocket.Conn{first, second, third} {
		checkWebSocketEcho(t, conn, "still connected")
	}
}

type upgradeTransport struct {
	protocol string
	body     io.ReadCloser
}

func (transport upgradeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusSwitchingProtocols,
		Request:    req,
		Header: http.Header{
			"Connection": {"keep-alive, Upgrade"},
			"Upgrade":    {transport.protocol},
		},
		Body: transport.body,
	}, nil
}

func TestProxyUpgradeErrorAccounting(t *testing.T) {
	for _, tc := range []struct {
		name, protocol string
		writable       bool
		failures       int
	}{
		{"mismatched protocol", "h2c", true, 2},
		{"non-ASCII protocol", "websoc\u212Aet", true, 2},
		{"read-only connection", "websocket", false, 2},
		{"valid handshake then local hijack failure", "WebSocket", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mockConfigWithCB()
			cfg.Modes.Enforce = false
			h, err := NewHandler(cfg, authz.NewHandler(cfg, mockKeyring(t)))
			if err != nil {
				t.Fatal(err)
			}
			defer h.Shutdown(context.Background())
			cb := h.circuitBreakers.GetOrCreate(cfg.Proxy.Origin)
			cb.RecordFailure() // Only a validated 101 should clear this failure.
			transport := upgradeTransport{protocol: tc.protocol, body: http.NoBody}
			if tc.writable {
				origin, peer := net.Pipe()
				defer origin.Close()
				defer peer.Close()
				transport.body = origin
				defer func() {
					_ = peer.SetReadDeadline(time.Now().Add(time.Second))
					if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
						t.Errorf("origin connection was not closed: %v", err)
					}
				}()
			}
			h.getOrCreateProxy(cfg.Proxy.Origin).Transport = transport
			req := httptest.NewRequest(http.MethodGet, "/ws", nil)
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			w := httptest.NewRecorder() // Cannot be hijacked.
			h.ServeHTTP(w, req)
			if w.Code != http.StatusBadGateway || cb.Stats().Failures != tc.failures {
				t.Fatalf("status=%d stats=%+v, want 502 and %d failures", w.Code, cb.Stats(), tc.failures)
			}
		})
	}
}

func TestProxyRejectsConnectAndInvalidUpgradeWithoutTrippingBreaker(t *testing.T) {
	var upstreamHits atomic.Int32
	cfg := mockConfigWithCB()
	cfg.Modes.Enforce = false
	cfg.Proxy.CircuitBreaker.FailureThreshold = 1
	cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1
	h, cb := lifecycleHandler(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name       string
		method     string
		headers    http.Header
		wantStatus int
	}{
		{
			name:       "CONNECT rejected before proxy",
			method:     http.MethodConnect,
			headers:    http.Header{},
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "non-printable Upgrade rejected",
			method:     http.MethodGet,
			headers:    http.Header{"Connection": {"Upgrade"}, "Upgrade": {"\x7f"}},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "Unicode NBSP around Upgrade rejected",
			method:     http.MethodGet,
			headers:    http.Header{"Connection": {"Upgrade"}, "Upgrade": {"\u00a0websocket\u00a0"}},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "non-websocket Upgrade rejected",
			method:     http.MethodGet,
			headers:    http.Header{"Connection": {"Upgrade"}, "Upgrade": {"h2c"}},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "multi-token Upgrade rejected",
			method:     http.MethodGet,
			headers:    http.Header{"Connection": {"Upgrade"}, "Upgrade": {"foo, websocket"}},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "duplicate Upgrade headers rejected",
			method:     http.MethodGet,
			headers:    http.Header{"Connection": {"Upgrade"}, "Upgrade": {"foo", "websocket"}},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "POST websocket upgrade rejected",
			method:     http.MethodPost,
			headers:    http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}},
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/ws", nil)
			for k, vals := range tc.headers {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantStatus)
			}
		})
	}

	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream hit %d times, want 0", upstreamHits.Load())
	}
	if stats := cb.Stats(); stats.State != circuitbreaker.StateClosed || stats.Failures != 0 || stats.Requests != 0 {
		t.Fatalf("invalid client requests mutated breaker state: %+v", stats)
	}
}

func TestProxyRejectsSmugglingAndOversizedBeforeBreakerAdmission(t *testing.T) {
	var upstreamHits atomic.Int32
	cfg := mockConfigWithCB()
	cfg.Modes.Enforce = false
	cfg.Proxy.MaxBodySizeMB = 1
	cfg.Proxy.CircuitBreaker.FailureThreshold = 1
	cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1
	h, cb := lifecycleHandler(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name       string
		buildReq   func() *http.Request
		wantStatus int
	}{
		{
			name: "CL and TE header",
			buildReq: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader("hello"))
				r.Header.Set("Content-Length", "5")
				r.Header.Set("Transfer-Encoding", "chunked")
				return r
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "CL and parsed TransferEncoding",
			buildReq: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader("hello"))
				r.TransferEncoding = []string{"chunked"}
				r.ContentLength = 5
				return r
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "conflicting Content-Length headers",
			buildReq: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader("hello"))
				r.Header.Add("Content-Length", "5")
				r.Header.Add("Content-Length", "10")
				return r
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "signed Content-Length rejected",
			buildReq: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader("hello"))
				r.Header.Set("Content-Length", "+5")
				return r
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "oversized Content-Length rejected pre-breaker",
			buildReq: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/api", nil)
				r.ContentLength = 2 * 1024 * 1024
				r.Header.Set("Content-Length", "2097152")
				return r
			},
			wantStatus: http.StatusRequestEntityTooLarge,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, tc.buildReq())
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantStatus)
			}
		})
	}

	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream hit %d times, want 0", upstreamHits.Load())
	}
	if stats := cb.Stats(); stats.State != circuitbreaker.StateClosed || stats.Failures != 0 || stats.Requests != 0 {
		t.Fatalf("framing rejections polluted breaker: %+v", stats)
	}
}

func TestProxyStreamingOriginMidBodyFailureTripsBreaker(t *testing.T) {
	for _, state := range []circuitbreaker.State{circuitbreaker.StateClosed, circuitbreaker.StateHalfOpen} {
		t.Run(state.String(), func(t *testing.T) {
			cfg := mockConfigWithCB()
			cfg.Modes.Enforce = false
			cfg.Proxy.TimeoutMs = 150
			cfg.Proxy.CircuitBreaker.FailureThreshold = 1
			cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1
			cfg.Proxy.CircuitBreaker.SuccessThreshold = 1
			h, cb := lifecycleHandler(t, cfg, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "partial")
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				// Stall mid-body past the proxy timeout so ReverseProxy aborts with ErrAbortHandler.
				<-r.Context().Done()
			})
			if state == circuitbreaker.StateHalfOpen {
				gen, _, err := cb.AllowWithGen()
				if err != nil {
					t.Fatal(err)
				}
				cb.RecordFailureGen(gen)
				waitForProbe(t, cb)
			}
			srv := httptest.NewServer(h)
			t.Cleanup(srv.Close)

			resp, err := srv.Client().Get(srv.URL + "/stream")
			if err == nil {
				_, _ = io.ReadAll(resp.Body)
				resp.Body.Close()
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if cb.State() == circuitbreaker.StateOpen {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if got := cb.State(); got != circuitbreaker.StateOpen {
				t.Fatalf("expected breaker to open on mid-body origin timeout, got %+v", cb.Stats())
			}
		})
	}
}

func TestProxySlowClientBackpressureDoesNotTripBreaker(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
		chunkSize   int
		chunks      int
	}{
		{"large chunks", "application/octet-stream", 64 * 1024, 128},
		{"small SSE chunks", "text/event-stream", 512, 16 * 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mockConfigWithCB()
			cfg.Modes.Enforce = false
			cfg.Proxy.TimeoutMs = 150
			cfg.Proxy.CircuitBreaker.FailureThreshold = 1
			cfg.Proxy.CircuitBreaker.MinimumRequestThreshold = 1
			cfg.Proxy.CircuitBreaker.SuccessThreshold = 1

			chunk := []byte(strings.Repeat("a", tc.chunkSize))
			h, cb := lifecycleHandler(t, cfg, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(http.StatusOK)
				for range tc.chunks {
					if _, err := w.Write(chunk); err != nil {
						return
					}
					if flusher, ok := w.(http.Flusher); ok && tc.contentType == "text/event-stream" {
						flusher.Flush()
					}
				}
			})
			returned := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(returned)
				h.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)

			conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := io.WriteString(conn, "GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			// Intentionally stop reading from conn so kernel TCP backpressure stalls writes/flushes.
			select {
			case <-returned:
			case <-time.After(4 * time.Second):
				t.Fatal("proxy handler did not finish on stalled slow-reader client")
			}
			if stats := cb.Stats(); stats.State != circuitbreaker.StateClosed || stats.Failures != 0 {
				t.Fatalf("slow client backpressure must not trip origin breaker: %+v", stats)
			}
		})
	}
}

func TestProxyWebSocketShutdownClosesHalfOpenClientAndRejectsNewUpgrades(t *testing.T) {
	cfg := mockConfigWithCB()
	cfg.Modes.Enforce = false
	cfg.Proxy.TimeoutMs = 2000
	cfg.Policy.ChallengeThreshold = 1000
	cfg.Policy.BlockThreshold = 2000
	cfg.Policy.WSConcurrency.PerIP = 1

	backendClosed := make(chan struct{})
	h, cb := lifecycleHandler(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		// Immediately close the backend cleanly (EOF) while the client stays silent/half-open.
		_ = conn.Close()
		close(backendClosed)
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	conn := dialWebSocket(srv).requireUpgrade(t)
	select {
	case <-backendClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("backend did not close")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown timed out waiting for half-open WebSocket client: %v", err)
	}
	_ = conn.Close()

	// New WebSocket upgrades after shutdown must fail fast with 503 without charging the breaker.
	before := cb.Stats()
	dialWebSocket(srv).requireRejection(t, http.StatusServiceUnavailable)
	after := cb.Stats()
	if after.Failures != before.Failures || after.Requests != before.Requests {
		t.Fatalf("post-shutdown WS rejection mutated breaker: before=%+v after=%+v", before, after)
	}
}

func TestProxyCaseInsensitiveHostRoutingAndAudience(t *testing.T) {
	upAdmin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "admin-origin")
	}))
	defer upAdmin.Close()

	cfg := mockConfig()
	cfg.Modes.Enforce = false
	cfg.Proxy.Origin = ""
	cfg.Proxy.Routes = []config.ProxyRoute{
		{Host: "admin.example.com", Path: "^/app", Origin: upAdmin.URL, Audience: "admin-aud"},
	}

	h, err := NewHandler(cfg, authz.NewHandler(cfg, mockKeyring(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Shutdown(context.Background())

	req := httptest.NewRequest(http.MethodGet, "/app/dashboard", nil)
	req.Host = "ADMIN.EXAMPLE.COM"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != "admin-origin" {
		t.Fatalf("case-insensitive host route = %d %q, want 200 admin-origin", w.Code, w.Body.String())
	}
	if got := cfg.RouteAudience("ADMIN.EXAMPLE.COM", "/app/dashboard"); got != "admin-aud" {
		t.Fatalf("RouteAudience = %q, want admin-aud", got)
	}
}
