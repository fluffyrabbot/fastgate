package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestNGINXGatewaySecurityContracts(t *testing.T) {
	nginxPath := filepath.Join("..", "..", "..", "edge-gateway", "nginx.conf")
	raw, err := os.ReadFile(nginxPath)
	if err != nil {
		t.Fatalf("read nginx.conf: %v", err)
	}
	conf := string(raw)

	// FG-01: Strict CSP on /__uam/ challenge assets.
	if !strings.Contains(conf, `add_header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'" always;`) {
		t.Fatalf("FG-01: nginx.conf missing strict CSP on /__uam/")
	}

	// FG-02: Never publicly proxy /v1/; explicitly 404 /v1/authz and proxy only /v1/challenge/.
	if regexp.MustCompile(`(?m)^\s*location\s+/v1/\s*\{`).MatchString(conf) {
		t.Fatalf("FG-02: nginx.conf must not expose broad location /v1/")
	}
	for _, want := range []string{
		"location = /v1/authz {",
		"location ^~ /v1/authz/ {",
		"location ^~ /v1/challenge/ {",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("FG-02: nginx.conf missing %q", want)
		}
	}

	// FG-06: Auth subrequest forwards both raw $request_uri and decoded $uri.
	if !strings.Contains(conf, "proxy_set_header X-Original-Path   $uri;") ||
		!strings.Contains(conf, "proxy_set_header X-Original-URI    $request_uri;") {
		t.Fatalf("FG-06: nginx.conf must forward both X-Original-Path ($uri) and X-Original-URI ($request_uri)")
	}

	// FG-07: No unanchored static regex; strictly bounded locations + GET/HEAD gating with recursive_error_pages.
	if strings.Contains(conf, `location ~* ^/(assets|static|_next|favicon\.ico|robots\.txt)`) {
		t.Fatalf("FG-07: nginx.conf still contains unanchored static bypass regex")
	}
	for _, want := range []string{
		"location = /favicon.ico {",
		"location = /robots.txt {",
		"location ^~ /assets/ {",
		"location ^~ /static/ {",
		"location ^~ /_next/static/ {",
		"location @gated_origin {",
		"recursive_error_pages on;",
		"if ($request_method !~ ^(GET|HEAD)$) { return 418; }",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("FG-07: nginx.conf missing %q", want)
		}
	}

	// FG-11: Per-IP WebSocket connection concurrency enforced in NGINX.
	for _, want := range []string{
		"limit_conn_zone $binary_remote_addr zone=fastgate_ws_ip:10m;",
		"limit_conn fastgate_ws_ip ",
		"proxy_set_header Connection $connection_upgrade;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("FG-11: nginx.conf missing %q", want)
		}
	}

	// FG-27: Clearance cookie stripped before forwarding to origin_upstream.
	for _, want := range []string{
		"map $http_cookie $fg_cookie_strip1",
		"map $fg_cookie_strip1 $origin_cookie",
		"proxy_set_header Cookie $origin_cookie;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("FG-27: nginx.conf missing %q", want)
		}
	}
}
