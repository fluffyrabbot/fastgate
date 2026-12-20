// Package policy drop-in adapter for fastgate/decision-service/internal/policy.
//
// Place this file alongside the generated policy.go emitted by colablab
// 04-sparse-decision-tree. Both files share `package policy` and have zero
// external dependencies beyond the Go standard library.
//
// Safety invariants preserved outside the decision tree in
// decision-service/internal/authz/handler.go:
//   - Observe mode (!h.Cfg.Modes.Enforce) short-circuits before scoring.
//   - Clearance cookie validation (h.Keyring.Verify(rawTok, 2*time.Minute)) runs
//     before policy evaluation.
//   - WebSocket concurrency caps (h.tryAcquireWS) MUST still be enforced on WS
//     upgrades even when a valid clearance cookie or DecisionAllow is returned.
//   - DecisionBlock still triggers auto-publish to IntelStore / TAXIIServer.
package policy

import "strings"

// LooksHeadless mirrors fastgate decision-service/internal/authz/handler.go:looksHeadless.
// Expects a lowercased User-Agent string.
func LooksHeadless(uaLower string) bool {
	switch {
	case strings.Contains(uaLower, "curl"),
		strings.Contains(uaLower, "python-requests"),
		strings.Contains(uaLower, "go-http-client"),
		strings.Contains(uaLower, "wget"),
		strings.Contains(uaLower, "java"):
		return true
	default:
		return false
	}
}

// IsMutatingMethod mirrors the switch in decision-service/internal/authz/handler.go.
func IsMutatingMethod(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

// ExtractFeatures maps fastgate's in-request authz signals directly into RequestFeatures
// with zero heap allocations.
func ExtractFeatures(
	method string,
	pathBaseRisk int,
	intelConfidence int,
	wsUpgrade bool,
	hadInvalidToken bool,
	ua string,
	hasLang bool,
	ipRPS float64,
	ipRPSThreshold int,
	tokRPS float64,
	tokRPSThreshold int,
	underAttack bool,
) RequestFeatures {
	uaMissing := ua == ""
	uaHeadless := !uaMissing && LooksHeadless(strings.ToLower(ua))

	var ipOver float64
	if ipRPSThreshold > 0 && ipRPS > float64(ipRPSThreshold) {
		ipOver = ipRPS - float64(ipRPSThreshold)
	}

	var tokOver float64
	if hadInvalidToken && tokRPSThreshold > 0 && tokRPS > float64(tokRPSThreshold) {
		tokOver = tokRPS - float64(tokRPSThreshold)
	}

	var baseRisk float64
	if pathBaseRisk > 0 {
		baseRisk = float64(pathBaseRisk)
	}

	var conf float64
	if intelConfidence > 0 {
		conf = float64(intelConfidence)
	}

	return RequestFeatures{
		IntelConfidence:  conf,
		PathBaseRisk:     baseRisk,
		MutatingMethod:   IsMutatingMethod(method),
		WSUpgrade:        wsUpgrade,
		UAMissing:        uaMissing,
		UAHeadless:       uaHeadless,
		ALMissing:        !hasLang,
		ClearanceInvalid: hadInvalidToken,
		IPRPSOver:        ipOver,
		TokRPSOver:       tokOver,
		UnderAttack:      underAttack,
	}
}

// CompareWithLegacy evaluates fastgate's legacy additive threshold rule alongside
// the compiled decision tree for zero-risk shadow-mode rollout and Prometheus logging.
func CompareWithLegacy(d Decision, legacyScore int, challengeThreshold int, blockThreshold int) (match bool, legacy Decision) {
	switch {
	case legacyScore >= blockThreshold:
		legacy = DecisionBlock
	case legacyScore >= challengeThreshold:
		legacy = DecisionChallenge
	default:
		legacy = DecisionAllow
	}
	return d == legacy, legacy
}
