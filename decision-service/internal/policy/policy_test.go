package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/rand"
	"strings"
	"testing"
)

func TestEmbeddedProvenanceAndHygiene(t *testing.T) {
	if err := VerifyEmbedded(); err != nil {
		t.Fatalf("VerifyEmbedded: %v", err)
	}
	prov, err := DefaultProvenance()
	if err != nil {
		t.Fatalf("DefaultProvenance: %v", err)
	}
	dt, err := DefaultDecisionTree()
	if err != nil {
		t.Fatalf("DefaultDecisionTree: %v", err)
	}
	if prov.RunID != "colablab_sparse-decis_20261220_094111_f0c750" {
		t.Fatalf("unexpected run_id: %s", prov.RunID)
	}
	if prov.Engine != "torch:Tesla T4" || dt.Engine != "torch:Tesla T4" {
		t.Fatalf("unexpected engine: prov=%s dt=%s", prov.Engine, dt.Engine)
	}
	if dt.ActualDepth != 4 || dt.LeafCount != 9 {
		t.Fatalf("unexpected tree shape: depth=%d leaves=%d", dt.ActualDepth, dt.LeafCount)
	}
	if dt.ValAccuracy != 0.9062 || dt.ValMacroF1 != 0.8952 || dt.ValBlockRecall != 0.9398 {
		t.Fatalf("unexpected metrics: acc=%v f1=%v recall=%v", dt.ValAccuracy, dt.ValMacroF1, dt.ValBlockRecall)
	}

	policySum := sha256.Sum256(embeddedPolicyGo)
	if got := hex.EncodeToString(policySum[:]); got != "73f58e023dc0bb7cc960a306d4363a8264d9bb3b12cbf9f67da4a2d8f711804e" {
		t.Fatalf("policy.go SHA-256 mismatch: %s", got)
	}
	treeSum := sha256.Sum256(embeddedDecisionTreeJSON)
	if got := hex.EncodeToString(treeSum[:]); got != "bc9506753c47128b8d1a79bac346fdfa7eafb2e48b574257fc5aaaf5dac8c9ae" {
		t.Fatalf("decision_tree.json SHA-256 mismatch: %s", got)
	}

	forbidden := []string{
		"/" + "Users/",
		"@" + "gmail.com",
		"@" + "memorysynchub.com",
		"ktw" + "3000",
	}
	for name, raw := range map[string]string{
		"policy.go":          string(embeddedPolicyGo),
		"decision_tree.json": string(embeddedDecisionTreeJSON),
		"PROVENANCE.json":    string(embeddedProvenanceJSON),
	} {
		for _, tok := range forbidden {
			if strings.Contains(raw, tok) {
				t.Fatalf("%s contains forbidden token", name)
			}
		}
	}
}

func TestFailClosedVerification(t *testing.T) {
	tamperedPolicy := append([]byte(nil), embeddedPolicyGo...)
	tamperedPolicy[0] = 'X'
	if _, _, err := VerifyArtifacts(tamperedPolicy, embeddedDecisionTreeJSON, embeddedProvenanceJSON); err == nil {
		t.Fatal("expected policy.go SHA-256 mismatch error")
	}

	tamperedTree := append([]byte(nil), embeddedDecisionTreeJSON...)
	tamperedTree[len(tamperedTree)-2] = 'X'
	if _, _, err := VerifyArtifacts(embeddedPolicyGo, tamperedTree, embeddedProvenanceJSON); err == nil {
		t.Fatal("expected decision_tree.json SHA-256 mismatch error")
	}

	var p map[string]any
	if err := json.Unmarshal(embeddedProvenanceJSON, &p); err != nil {
		t.Fatalf("unmarshal provenance: %v", err)
	}
	p["smoke_passed"] = false
	badSmoke, _ := json.Marshal(p)
	if _, _, err := VerifyArtifacts(embeddedPolicyGo, embeddedDecisionTreeJSON, badSmoke); err == nil {
		t.Fatal("expected smoke_passed=false error")
	}

	p["smoke_passed"] = true
	p["engine"] = "cpu"
	badEngine, _ := json.Marshal(p)
	if _, _, err := VerifyArtifacts(embeddedPolicyGo, embeddedDecisionTreeJSON, badEngine); err == nil {
		t.Fatal("expected engine mismatch error")
	}

	if _, err := LoadDecisionTree([]byte(`{"schema_version":"wrong"}`)); err == nil {
		t.Fatal("expected schema_version error")
	}

	badNode := &TreeNode{Feature: "nonexistent_signal", Threshold: 0.5}
	if _, err := badNode.Evaluate(RequestFeatures{}); err == nil {
		t.Fatal("expected error for unknown feature")
	}
}

func TestTreeEquivalenceAcrossBoundaries(t *testing.T) {
	dt, err := DefaultDecisionTree()
	if err != nil {
		t.Fatalf("DefaultDecisionTree: %v", err)
	}

	around := func(vals ...float64) []float64 {
		out := []float64{0}
		for _, v := range vals {
			out = append(out, v-1e-6, v-1e-9, v, v+1e-9, v+1e-6)
		}
		out = append(out, math.NaN())
		return out
	}

	pathVals := around(27.5)
	intelVals := around(18.32, 75.54)
	ipVals := around(11.435, 22.411)
	tokVals := around(11.007)

	checked := 0
	for _, clrInvalid := range []bool{false, true} {
		for _, pathRisk := range pathVals {
			for _, intelConf := range intelVals {
				for _, ipOver := range ipVals {
					for _, tokOver := range tokVals {
						f := RequestFeatures{
							IntelConfidence:  intelConf,
							PathBaseRisk:     pathRisk,
							ClearanceInvalid: clrInvalid,
							IPRPSOver:        ipOver,
							TokRPSOver:       tokOver,
						}
						gotGo := Evaluate(f)
						gotJSON, err := dt.Tree.Evaluate(f)
						if err != nil {
							t.Fatalf("TreeNode.Evaluate failed for %+v: %v", f, err)
						}
						if gotGo != gotJSON {
							t.Fatalf("mismatch at %+v: policy.go=%s tree.json=%s", f, gotGo, gotJSON)
						}
						checked++
					}
				}
			}
		}
	}

	rng := rand.New(rand.NewSource(2026))
	for i := 0; i < 10_000; i++ {
		f := RequestFeatures{
			IntelConfidence:  rng.Float64() * 100,
			PathBaseRisk:     rng.Float64() * 60,
			MutatingMethod:   rng.Intn(2) == 1,
			WSUpgrade:        rng.Intn(2) == 1,
			UAMissing:        rng.Intn(2) == 1,
			UAHeadless:       rng.Intn(2) == 1,
			ALMissing:        rng.Intn(2) == 1,
			ClearanceInvalid: rng.Intn(2) == 1,
			IPRPSOver:        rng.Float64() * 80,
			TokRPSOver:       rng.Float64() * 80,
			UnderAttack:      rng.Intn(2) == 1,
		}
		gotGo := Evaluate(f)
		gotJSON, err := dt.Tree.Evaluate(f)
		if err != nil {
			t.Fatalf("TreeNode.Evaluate random[%d]: %v", i, err)
		}
		if gotGo != gotJSON {
			t.Fatalf("random[%d] mismatch at %+v: policy.go=%s tree.json=%s", i, f, gotGo, gotJSON)
		}
		checked++
	}
	t.Logf("verified %d exact policy.go vs decision_tree.json evaluations (incl. NaN & threshold epsilons)", checked)
}

func TestEvaluateWithClearanceAndAdapterHelpers(t *testing.T) {
	if DecisionAllow.String() != "allow" || DecisionAllow.HTTPStatus() != 204 {
		t.Fatalf("unexpected allow: %s %d", DecisionAllow, DecisionAllow.HTTPStatus())
	}
	if DecisionChallenge.String() != "challenge" || DecisionChallenge.HTTPStatus() != 401 {
		t.Fatalf("unexpected challenge: %s %d", DecisionChallenge, DecisionChallenge.HTTPStatus())
	}
	if DecisionBlock.String() != "block" || DecisionBlock.HTTPStatus() != 403 {
		t.Fatalf("unexpected block: %s %d", DecisionBlock, DecisionBlock.HTTPStatus())
	}
	if Decision(99).String() != "unknown" || Decision(99).HTTPStatus() != 403 {
		t.Fatalf("unexpected unknown decision behavior")
	}

	blockFeatures := ExtractFeatures("POST", 60, 95, false, true, "curl/8.0", false, 50, 10, 40, 10, true)
	if !blockFeatures.MutatingMethod || !blockFeatures.UAHeadless || !blockFeatures.ALMissing || !blockFeatures.ClearanceInvalid || !blockFeatures.UnderAttack {
		t.Fatalf("unexpected extracted features: %+v", blockFeatures)
	}
	if blockFeatures.IPRPSOver != 40 || blockFeatures.TokRPSOver != 30 {
		t.Fatalf("unexpected RPS overage: %+v", blockFeatures)
	}
	if got := Evaluate(blockFeatures); got != DecisionBlock {
		t.Fatalf("expected block, got %s", got)
	}
	if got := EvaluateWithClearance(true, blockFeatures); got != DecisionAllow {
		t.Fatalf("expected valid non-WS clearance to allow, got %s", got)
	}

	wsBlock := blockFeatures
	wsBlock.WSUpgrade = true
	if got := EvaluateWithClearance(true, wsBlock); got != DecisionBlock {
		t.Fatalf("expected WS upgrade to evaluate tree even with clearance flag, got %s", got)
	}

	validTokIgnored := ExtractFeatures("GET", -5, -1, false, false, "", true, 5, 0, 99, 10, false)
	if validTokIgnored.PathBaseRisk != 0 || validTokIgnored.IntelConfidence != 0 || validTokIgnored.IPRPSOver != 0 || validTokIgnored.TokRPSOver != 0 || !validTokIgnored.UAMissing || validTokIgnored.UAHeadless {
		t.Fatalf("unexpected clamped features: %+v", validTokIgnored)
	}
	if got := Evaluate(validTokIgnored); got != DecisionAllow {
		t.Fatalf("expected allow for clean features, got %s", got)
	}

	for _, ua := range []string{"curl/8.5", "python-requests/2.32", "go-http-client/1.1", "wget/1.24", "java/21"} {
		if !LooksHeadless(ua) {
			t.Fatalf("expected headless match for %q", ua)
		}
	}
	if LooksHeadless("mozilla/5.0") {
		t.Fatal("unexpected headless match for browser UA")
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if !IsMutatingMethod(m) {
			t.Fatalf("expected mutating method %s", m)
		}
	}
	if IsMutatingMethod("GET") || IsMutatingMethod("HEAD") {
		t.Fatal("unexpected mutating match for safe method")
	}

	match, legacy := CompareWithLegacy(DecisionAllow, 40, 55, 75)
	if !match || legacy != DecisionAllow {
		t.Fatalf("expected allow match: match=%v legacy=%s", match, legacy)
	}
	match, legacy = CompareWithLegacy(DecisionAllow, 60, 55, 75)
	if match || legacy != DecisionChallenge {
		t.Fatalf("expected challenge mismatch: match=%v legacy=%s", match, legacy)
	}
	match, legacy = CompareWithLegacy(DecisionBlock, 75, 55, 75)
	if !match || legacy != DecisionBlock {
		t.Fatalf("expected block match: match=%v legacy=%s", match, legacy)
	}
}

var benchDecision Decision
var benchScore int

func BenchmarkEvaluate(b *testing.B) {
	f := RequestFeatures{
		IntelConfidence:  12.5,
		PathBaseRisk:     10,
		MutatingMethod:   true,
		ClearanceInvalid: false,
		IPRPSOver:        5.2,
	}
	var d Decision
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d = Evaluate(f)
	}
	benchDecision = d
}

func BenchmarkLegacyScoreWithReasons(b *testing.B) {
	f := RequestFeatures{
		IntelConfidence:  12.5,
		PathBaseRisk:     10,
		MutatingMethod:   true,
		ClearanceInvalid: false,
		IPRPSOver:        5.2,
	}
	var s int
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		score := 0
		reasons := make([]string, 0, 8)
		if f.IntelConfidence > 0 {
			score += int(f.IntelConfidence / 2)
			reasons = append(reasons, "threat_intel_ip")
		}
		if f.PathBaseRisk > 0 {
			score += int(f.PathBaseRisk)
			reasons = append(reasons, "path_base")
		}
		if f.MutatingMethod {
			score += 15
			reasons = append(reasons, "mutating_method")
		}
		if f.IPRPSOver > 0 {
			score += int(2 * f.IPRPSOver)
			reasons = append(reasons, "ip_rps")
		}
		s = score + len(reasons)
	}
	benchScore = s
}
