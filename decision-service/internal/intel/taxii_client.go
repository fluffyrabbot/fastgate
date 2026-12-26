package intel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// TAXIIClient is a client for fetching indicators from TAXII servers
type TAXIIClient struct {
	BaseURL    string
	Username   string
	Password   string
	HTTPClient *http.Client
}

// NewTAXIIClient creates a new TAXII client with redirects disabled.
func NewTAXIIClient(baseURL, username, password string) *TAXIIClient {
	return NewTAXIIClientWithDialGuard(baseURL, username, password, false)
}

// NewTAXIIClientWithDialGuard creates a new TAXII client with redirects disabled
// and optional dial-time blocking of loopback, private, link-local, unspecified,
// multicast, and CGNAT IP addresses.
func NewTAXIIClientWithDialGuard(baseURL, username, password string, blockPrivateIPs bool) *TAXIIClient {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
	}
	if blockPrivateIPs {
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("TAXII dial guard invalid address %q: %w", addr, err)
			}
			var addrs []netip.Addr
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
				addrs = []netip.Addr{ip}
			} else {
				resolved, resolveErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if resolveErr != nil {
					return nil, resolveErr
				}
				addrs = resolved
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("TAXII dial guard resolved no addresses for %q", host)
			}
			for _, ip := range addrs {
				if isDisallowedTAXIIAddr(ip) {
					return nil, fmt.Errorf("TAXII dial blocked disallowed IP %s", ip.Unmap().String())
				}
			}
			var lastErr error
			for _, ip := range addrs {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		}
	}

	return &TAXIIClient{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		Username: username,
		Password: password,
		HTTPClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return errors.New("TAXII redirects are disabled")
			},
		},
	}
}

func isDisallowedTAXIIAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr)
}

// FetchIndicators fetches indicators from a TAXII collection
func (c *TAXIIClient) FetchIndicators(ctx context.Context, collectionID string, addedAfter time.Time) ([]byte, error) {
	// Escape collection ID to prevent path traversal
	escapedID := url.PathEscape(collectionID)
	baseURL := strings.TrimRight(c.BaseURL, "/")
	reqURL := fmt.Sprintf("%s/taxii2/collections/%s/objects/", baseURL, escapedID)

	req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil)
	if err != nil {
		return nil, err
	}

	// Add authentication
	if c.Username != "" {
		req.SetBasicAuth(c.Username, c.Password)
	}

	// Add filters
	q := req.URL.Query()
	if !addedAfter.IsZero() {
		q.Set("added_after", addedAfter.UTC().Format(time.RFC3339Nano))
	}
	req.URL.RawQuery = q.Encode()

	// Set headers
	req.Header.Set("Accept", "application/taxii+json;version=2.1")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("TAXII server returned %d", resp.StatusCode)
	}

	// Limit response size to prevent memory exhaustion (50MB max)
	const maxTAXIIResponseSize = 50 * 1024 * 1024
	limitedReader := io.LimitReader(resp.Body, maxTAXIIResponseSize)
	return io.ReadAll(limitedReader)
}

// Collection represents a TAXII collection
type Collection struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	CanRead     bool   `json:"can_read"`
	CanWrite    bool   `json:"can_write"`
}
