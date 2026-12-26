package intel

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// STIXParser parses STIX bundles into indicators
type STIXParser struct {
	ipv4Pattern *regexp.Regexp
	ipv6Pattern *regexp.Regexp
}

// NewSTIXParser creates a new STIX parser
func NewSTIXParser() *STIXParser {
	return &STIXParser{
		ipv4Pattern: regexp.MustCompile(`^\s*\[ipv4-addr:value\s*=\s*'([^']+)'\]\s*$`),
		ipv6Pattern: regexp.MustCompile(`^\s*\[ipv6-addr:value\s*=\s*'([^']+)'\]\s*$`),
	}
}

// SimpleSTIXIndicator represents a simplified STIX indicator for parsing
type SimpleSTIXIndicator struct {
	Type        string    `json:"type"`
	ID          string    `json:"id"`
	Pattern     string    `json:"pattern"`
	ValidFrom   time.Time `json:"valid_from"`
	ValidUntil  time.Time `json:"valid_until,omitempty"`
	Revoked     bool      `json:"revoked,omitempty"`
	Modified    time.Time `json:"modified,omitempty"`
	Confidence  *int      `json:"confidence,omitempty"`
	Labels      []string  `json:"labels,omitempty"`
	Description string    `json:"description,omitempty"`
}

// SimpleSTIXBundle represents a simplified STIX bundle
type SimpleSTIXBundle struct {
	Type    string                `json:"type"`
	ID      string                `json:"id"`
	Objects []SimpleSTIXIndicator `json:"objects"`
}

// ParseBundle parses a STIX bundle and returns indicators tagged with "external".
func (p *STIXParser) ParseBundle(data []byte) ([]*Indicator, error) {
	return p.ParseBundleForSource(data, "external")
}

// ParseBundleForSource parses a STIX bundle and tags each indicator with source.
func (p *STIXParser) ParseBundleForSource(data []byte, source string) ([]*Indicator, error) {
	var bundle SimpleSTIXBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("unmarshal bundle: %w", err)
	}
	if bundle.Type != "" && bundle.Type != "bundle" {
		return nil, fmt.Errorf("unexpected bundle type: %q", bundle.Type)
	}

	source = strings.TrimSpace(source)
	if source == "" {
		source = "external"
	}

	indicators := make([]*Indicator, 0, len(bundle.Objects))

	for _, obj := range bundle.Objects {
		if obj.Type != "indicator" {
			continue
		}

		ind := p.convertIndicator(&obj, source)
		if ind != nil {
			indicators = append(indicators, ind)
		}
	}

	return indicators, nil
}

// convertIndicator converts a STIX indicator to our internal format
func (p *STIXParser) convertIndicator(stixInd *SimpleSTIXIndicator, source string) *Indicator {
	// Parse strictly anchored single-equality IP pattern: "[ipv4-addr:value = '192.0.2.1']"
	typ, value, err := p.parseSTIXPattern(stixInd.Pattern)
	if err != nil {
		return nil
	}

	validFrom := stixInd.ValidFrom
	validUntil := stixInd.ValidUntil
	if validUntil.IsZero() && !validFrom.IsZero() {
		validUntil = validFrom.Add(24 * time.Hour) // Default 24h TTL
	}

	confidence := 50 // Default medium confidence when omitted
	if stixInd.Confidence != nil {
		if *stixInd.Confidence < 0 || *stixInd.Confidence > 100 {
			return nil
		}
		confidence = *stixInd.Confidence
	}

	description := stixInd.Description
	if description == "" {
		description = "Threat indicator"
	}

	return &Indicator{
		ID:          stixInd.ID,
		Type:        typ,
		Value:       value,
		Confidence:  confidence,
		ValidFrom:   validFrom,
		ValidUntil:  validUntil,
		Revoked:     stixInd.Revoked,
		Modified:    stixInd.Modified,
		Labels:      slices.Clone(stixInd.Labels),
		Description: description,
		Source:      source,
	}
}

// parseSTIXPattern parses a strictly anchored single-equality IPv4/IPv6 STIX pattern.
func (p *STIXParser) parseSTIXPattern(pattern string) (IndicatorType, string, error) {
	if matches := p.ipv4Pattern.FindStringSubmatch(pattern); len(matches) == 2 {
		addr, err := netip.ParseAddr(matches[1])
		if err != nil || !addr.Is4() || addr.Zone() != "" {
			return "", "", fmt.Errorf("invalid ipv4-addr value: %q", matches[1])
		}
		return IndicatorIPv4, addr.String(), nil
	}

	if matches := p.ipv6Pattern.FindStringSubmatch(pattern); len(matches) == 2 {
		addr, err := netip.ParseAddr(matches[1])
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return "", "", fmt.Errorf("invalid ipv6-addr value: %q", matches[1])
		}
		return IndicatorIPv6, addr.String(), nil
	}

	return "", "", fmt.Errorf("unsupported pattern: %s", pattern)
}

// toSimpleSTIXIndicator converts our internal indicator to STIX format
func toSimpleSTIXIndicator(ind *Indicator) SimpleSTIXIndicator {
	// Escape single quotes and brackets in value to prevent STIX pattern injection
	escapedValue := strings.ReplaceAll(ind.Value, "'", "\\'")
	escapedValue = strings.ReplaceAll(escapedValue, "]", "\\]")
	pattern := fmt.Sprintf("[%s:value = '%s']", ind.Type, escapedValue)
	conf := ind.Confidence

	return SimpleSTIXIndicator{
		Type:        "indicator",
		ID:          ind.ID,
		Pattern:     pattern,
		ValidFrom:   ind.ValidFrom,
		ValidUntil:  ind.ValidUntil,
		Revoked:     ind.Revoked,
		Modified:    ind.Modified,
		Labels:      slices.Clone(ind.Labels),
		Confidence:  &conf,
		Description: ind.Description,
	}
}
