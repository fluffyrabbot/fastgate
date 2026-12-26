package intel

import (
	"net/netip"
	"strings"
	"time"
)

// IndicatorType represents the type of threat indicator
type IndicatorType string

const (
	IndicatorIPv4      IndicatorType = "ipv4-addr"
	IndicatorIPv6      IndicatorType = "ipv6-addr"
	IndicatorUserAgent IndicatorType = "user-agent"
	IndicatorPattern   IndicatorType = "pattern"
)

// Indicator represents a threat intelligence indicator
type Indicator struct {
	ID          string        `json:"id"`
	Type        IndicatorType `json:"type"`
	Value       string        `json:"value"`
	Confidence  int           `json:"confidence"` // 0-100
	ValidFrom   time.Time     `json:"valid_from"`
	ValidUntil  time.Time     `json:"valid_until"`
	Revoked     bool          `json:"revoked,omitempty"`
	Modified    time.Time     `json:"modified,omitempty"`
	Labels      []string      `json:"labels"`
	Source      string        `json:"source"`
	Description string        `json:"description"`
}

// IsExpired checks if the indicator has expired
func (i *Indicator) IsExpired() bool {
	return !time.Now().Before(i.ValidUntil)
}

// IsActive checks if the indicator is currently active at now.
func (i *Indicator) IsActive(now time.Time) bool {
	return !i.Revoked && (i.ValidFrom.IsZero() || !now.Before(i.ValidFrom)) && now.Before(i.ValidUntil)
}

// ClassifyIP parses, unmaps, and canonicalizes an IPv4 or IPv6 address string.
func ClassifyIP(raw string) (IndicatorType, string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return "", "", false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return IndicatorIPv4, addr.String(), true
	}
	if addr.Is6() {
		return IndicatorIPv6, addr.String(), true
	}
	return "", "", false
}
