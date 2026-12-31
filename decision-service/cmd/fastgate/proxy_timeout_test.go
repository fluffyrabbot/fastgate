package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fastgate/decision-service/internal/authz"
	"fastgate/decision-service/internal/proxy"
)

func TestPublicServerProxyWriteDeadline(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hang" {
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
			return
		}
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, "delayed response")
	}))
	defer origin.Close()

	cfg, kr, _ := testMainConfig(t)
	cfg.Modes.Enforce = false
	cfg.Server.WriteTimeoutMs = 50
	cfg.Proxy.TimeoutMs = 500
	cfg.Proxy.MaxBodySizeMB = 1
	cfg.Proxy.Origin = origin.URL
	az := authz.NewHandler(cfg, kr)
	ph, err := proxy.NewHandler(cfg, az)
	if err != nil {
		t.Fatal(err)
	}
	defer ph.Shutdown(context.Background())

	public := buildPublicHandler(publicHandlerOpts{cfg: cfg, authzHandler: az, proxyHandler: ph})
	server := httptest.NewUnstartedServer(public)
	server.Config = newHTTPServer(cfg.Server.Listen, public, cfg.Server)
	if server.Config.WriteTimeout != 50*time.Millisecond {
		t.Fatalf("local write timeout = %v, want 50ms", server.Config.WriteTimeout)
	}
	server.Start()
	defer server.Close()
	client := server.Client()
	client.Timeout = 2 * time.Second

	for _, tc := range []struct {
		path     string
		status   int
		body     string
		failures int
	}{
		{"/delayed", http.StatusOK, "delayed response", 0},
		{"/hang", http.StatusGatewayTimeout, "gateway timeout\n", 1},
	} {
		t.Run(strings.TrimPrefix(tc.path, "/"), func(t *testing.T) {
			// A completed upload must still charge an origin timeout to the breaker.
			resp, err := client.Post(server.URL+tc.path, "text/plain", strings.NewReader("sent"))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != tc.status || string(body) != tc.body {
				t.Fatalf("response = %d %q, %v; want %d %q", resp.StatusCode, body, err, tc.status, tc.body)
			}
			if got := ph.GetCircuitBreakers()[origin.URL].Stats().Failures; got != tc.failures {
				t.Fatalf("origin failures = %d, want %d", got, tc.failures)
			}
		})
	}
}
