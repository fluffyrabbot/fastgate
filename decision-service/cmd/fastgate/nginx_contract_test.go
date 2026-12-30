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

	// FG-06: Auth subrequest forwards raw $request_uri only and clears X-Original-Path
	// (subrequest $uri resolves to /__fastgate_auth and decoded $uri is CRLF-injectable).
	if !regexp.MustCompile(`(?m)^\s*proxy_set_header\s+X-Original-Path\s+"";`).MatchString(conf) ||
		!regexp.MustCompile(`(?m)^\s*proxy_set_header\s+X-Original-URI\s+\$request_uri;`).MatchString(conf) {
		t.Fatalf("FG-06: authz must receive raw $request_uri only, with X-Original-Path cleared")
	}
	if regexp.MustCompile(`(?m)^\s*proxy_set_header\s.*\$(uri|document_uri)\b`).MatchString(conf) {
		t.Fatalf("FG-06: decoded $uri in proxy_set_header is subrequest-local and CRLF-injectable")
	}

	// Ensure Set-Cookie propagation is unconditional (if ($fastgate_set_cookie) runs before auth_request).
	if strings.Contains(conf, "if ($fastgate_set_cookie)") {
		t.Fatalf("nginx.conf must not guard Set-Cookie with rewrite-phase if ($fastgate_set_cookie)")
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
		"map $request_uri $fg_static_raw_ok",
		"if ($fg_static_raw_ok = 0) { return 418; }",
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
		"map $fg_cookie_strip1 $fg_cookie_strip2",
		"map $fg_cookie_strip2 $origin_cookie",
		"proxy_set_header Cookie $origin_cookie;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("FG-27: nginx.conf missing %q", want)
		}
	}
}

func evalNginxMap(t *testing.T, conf, src, dst, in string) string {
	t.Helper()
	block := regexp.MustCompile(`(?s)map \$` + src + ` \$` + dst + ` \{(.*?)\n  \}`).FindStringSubmatch(conf)
	if block == nil {
		t.Fatalf("missing map $%s $%s", src, dst)
	}
	rule := regexp.MustCompile(`(?m)^\s*"~(.*)"\s+(?:"([^"]*)"|(\$\d));`)
	for _, m := range rule.FindAllStringSubmatch(block[1], -1) {
		re := regexp.MustCompile(m[1])
		if idx := re.FindStringSubmatchIndex(in); idx != nil {
			return string(re.ExpandString(nil, m[2]+m[3], in, idx))
		}
	}
	return in
}

func TestNGINXClearanceStrippingAndStaticRawGuard(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "edge-gateway", "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	conf := string(raw)
	for in, want := range map[string]string{
		"Clearance=a":                                           "",
		"session=app123; Clearance=a; theme=dark":               "session=app123; theme=dark",
		"Clearance=a; Clearance=b; session=app123":              "session=app123",
		"Clearance=a; Clearance=b; Clearance=c; session=app123": "",
		"Clearance =a; session=app123":                          "",
		"XClearance=a; clearance=b":                             "XClearance=a; clearance=b",
	} {
		v := evalNginxMap(t, conf, "http_cookie", "fg_cookie_strip1", in)
		v = evalNginxMap(t, conf, "fg_cookie_strip1", "fg_cookie_strip2", v)
		if got := evalNginxMap(t, conf, "fg_cookie_strip2", "origin_cookie", v); got != want {
			t.Errorf("cookie %q => %q, want %q", in, got, want)
		}
	}
}
