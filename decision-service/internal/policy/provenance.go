package policy

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

//go:embed policy.go
var embeddedPolicyGo []byte

//go:embed decision_tree.json
var embeddedDecisionTreeJSON []byte

//go:embed PROVENANCE.json
var embeddedProvenanceJSON []byte

// ProvenanceFileEntry records the expected byte length and SHA-256 digest of a vendored file.
type ProvenanceFileEntry struct {
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// HardwareInfo records the Colab accelerator metadata from the promoted run.
type HardwareInfo struct {
	AcceleratorKind string  `json:"accelerator_kind"`
	DeviceName      string  `json:"device_name"`
	DeviceCount     int     `json:"device_count"`
	CPUCount        int     `json:"cpu_count"`
	VRAMTotalGB     float64 `json:"vram_total_gb"`
}

// PolicyMetrics mirrors the promoted summary metrics recorded in PROVENANCE.json.
type PolicyMetrics struct {
	ActualDepth    int     `json:"actual_depth"`
	Engine         string  `json:"engine"`
	LeafCount      int     `json:"leaf_count"`
	ParetoPoints   int     `json:"pareto_points"`
	TargetRuntime  string  `json:"target_runtime"`
	TrainAccuracy  float64 `json:"train_accuracy"`
	ValAccuracy    float64 `json:"val_accuracy"`
	ValBlockRecall float64 `json:"val_block_recall"`
	ValMacroF1     float64 `json:"val_macro_f1"`
}

// Provenance records the verified Colab run metadata for the vendored sparse decision tree.
type Provenance struct {
	SchemaVersion        int                            `json:"schema_version"`
	SourceRepo           string                         `json:"source_repo"`
	Recipe               string                         `json:"recipe"`
	RunID                string                         `json:"run_id"`
	JobName              string                         `json:"job_name"`
	InputBundleSHA256    string                         `json:"input_bundle_sha256"`
	RequestedAccelerator string                         `json:"requested_accelerator"`
	Hardware             HardwareInfo                   `json:"hardware"`
	Engine               string                         `json:"engine"`
	Metrics              PolicyMetrics                  `json:"metrics"`
	SmokePassed          bool                           `json:"smoke_passed"`
	ElapsedSeconds       float64                        `json:"elapsed_seconds"`
	Files                map[string]ProvenanceFileEntry `json:"files"`
}

// TreeNode represents a node in the exported decision_tree.json tree structure.
type TreeNode struct {
	Leaf      bool      `json:"leaf"`
	Feature   string    `json:"feature,omitempty"`
	Threshold float64   `json:"threshold,omitempty"`
	Left      *TreeNode `json:"left,omitempty"`
	Right     *TreeNode `json:"right,omitempty"`
	Pred      *uint8    `json:"pred,omitempty"`
	Support   int       `json:"support,omitempty"`
}

// DecisionTreeArtifact mirrors the subset of decision_tree.json validated at load time.
type DecisionTreeArtifact struct {
	SchemaVersion  string            `json:"schema_version"`
	TargetRepo     string            `json:"target_repo"`
	TargetRuntime  string            `json:"target_runtime"`
	Engine         string            `json:"engine"`
	Actions        map[string]string `json:"actions"`
	Features       []string          `json:"features"`
	ActualDepth    int               `json:"actual_depth"`
	LeafCount      int               `json:"leaf_count"`
	TrainAccuracy  float64           `json:"train_accuracy"`
	ValAccuracy    float64           `json:"val_accuracy"`
	ValBlockRecall float64           `json:"val_block_recall"`
	ValMacroF1     float64           `json:"val_macro_f1"`
	Tree           *TreeNode         `json:"tree"`
}

type verifiedBundle struct {
	tree       *DecisionTreeArtifact
	provenance *Provenance
}

var loadDefaultBundle = sync.OnceValues(func() (verifiedBundle, error) {
	tree, prov, err := VerifyArtifacts(embeddedPolicyGo, embeddedDecisionTreeJSON, embeddedProvenanceJSON)
	if err != nil {
		return verifiedBundle{}, err
	}
	return verifiedBundle{tree: tree, provenance: prov}, nil
})

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func checkFileDigest(name string, data []byte, files map[string]ProvenanceFileEntry) error {
	entry, ok := files[name]
	if !ok {
		return fmt.Errorf("policy provenance missing %s entry", name)
	}
	if entry.Bytes <= 0 || !isSHA256Hex(entry.SHA256) {
		return fmt.Errorf("policy provenance invalid %s metadata", name)
	}
	if len(data) != entry.Bytes {
		return fmt.Errorf("%s byte count mismatch: expected %d, got %d", name, entry.Bytes, len(data))
	}
	sum := sha256.Sum256(data)
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA != entry.SHA256 {
		return fmt.Errorf("%s SHA-256 mismatch: expected %s, got %s", name, entry.SHA256, gotSHA)
	}
	return nil
}

// LoadProvenance parses and fail-closed validates a PROVENANCE.json payload.
func LoadProvenance(data []byte) (*Provenance, error) {
	var p Provenance
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	if p.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported policy provenance schema_version: %d", p.SchemaVersion)
	}
	if p.RunID == "" {
		return nil, errors.New("policy provenance missing run_id")
	}
	if !isSHA256Hex(p.InputBundleSHA256) {
		return nil, errors.New("policy provenance invalid input_bundle_sha256")
	}
	if p.Engine == "" {
		return nil, errors.New("policy provenance missing engine")
	}
	if !p.SmokePassed {
		return nil, errors.New("policy provenance smoke_passed must be true")
	}
	for _, name := range []string{"policy.go", "decision_tree.json"} {
		entry, ok := p.Files[name]
		if !ok {
			return nil, fmt.Errorf("policy provenance missing %s entry", name)
		}
		if entry.Bytes <= 0 || !isSHA256Hex(entry.SHA256) {
			return nil, fmt.Errorf("policy provenance invalid %s metadata", name)
		}
	}
	return &p, nil
}

// LoadDecisionTree parses and fail-closed validates a decision_tree.json payload.
func LoadDecisionTree(data []byte) (*DecisionTreeArtifact, error) {
	var dt DecisionTreeArtifact
	if err := json.Unmarshal(data, &dt); err != nil {
		return nil, err
	}
	if dt.SchemaVersion != "fastgate-l7-v1" {
		return nil, fmt.Errorf("unsupported decision_tree schema_version: %q", dt.SchemaVersion)
	}
	if dt.TargetRepo != "fastgate" {
		return nil, fmt.Errorf("unexpected target_repo: %q", dt.TargetRepo)
	}
	if dt.Engine == "" {
		return nil, errors.New("decision_tree missing engine")
	}
	if dt.LeafCount <= 0 || dt.ActualDepth < 0 {
		return nil, errors.New("decision_tree invalid leaf_count or actual_depth")
	}
	if dt.Tree == nil {
		return nil, errors.New("decision_tree missing root tree node")
	}
	return &dt, nil
}

// VerifyArtifacts validates byte counts, SHA-256 digests, and cross-file metadata
// consistency for policy.go, decision_tree.json, and PROVENANCE.json.
func VerifyArtifacts(policyGo, treeJSON, provenanceJSON []byte) (*DecisionTreeArtifact, *Provenance, error) {
	p, err := LoadProvenance(provenanceJSON)
	if err != nil {
		return nil, nil, err
	}
	if err := checkFileDigest("policy.go", policyGo, p.Files); err != nil {
		return nil, nil, err
	}
	if err := checkFileDigest("decision_tree.json", treeJSON, p.Files); err != nil {
		return nil, nil, err
	}
	dt, err := LoadDecisionTree(treeJSON)
	if err != nil {
		return nil, nil, err
	}
	if dt.Engine != p.Engine {
		return nil, nil, fmt.Errorf("provenance engine mismatch: tree has %s, provenance has %s", dt.Engine, p.Engine)
	}
	if dt.LeafCount != p.Metrics.LeafCount {
		return nil, nil, fmt.Errorf("provenance leaf_count mismatch: tree has %d, provenance has %d", dt.LeafCount, p.Metrics.LeafCount)
	}
	if dt.ActualDepth != p.Metrics.ActualDepth {
		return nil, nil, fmt.Errorf("provenance actual_depth mismatch: tree has %d, provenance has %d", dt.ActualDepth, p.Metrics.ActualDepth)
	}
	return dt, p, nil
}

// DefaultProvenance returns the validated provenance metadata for the embedded policy artifacts.
func DefaultProvenance() (*Provenance, error) {
	b, err := loadDefaultBundle()
	if err != nil {
		return nil, err
	}
	return b.provenance, nil
}

// DefaultDecisionTree returns the SHA-256-verified embedded decision_tree.json artifact.
func DefaultDecisionTree() (*DecisionTreeArtifact, error) {
	b, err := loadDefaultBundle()
	if err != nil {
		return nil, err
	}
	return b.tree, nil
}

// VerifyEmbedded verifies the embedded policy.go and decision_tree.json against PROVENANCE.json.
func VerifyEmbedded() error {
	_, err := loadDefaultBundle()
	return err
}

func featureValue(f RequestFeatures, name string) (float64, error) {
	switch name {
	case "intel_confidence":
		return f.IntelConfidence, nil
	case "path_base_risk":
		return f.PathBaseRisk, nil
	case "mutating_method":
		if f.MutatingMethod {
			return 1, nil
		}
		return 0, nil
	case "ws_upgrade":
		if f.WSUpgrade {
			return 1, nil
		}
		return 0, nil
	case "ua_missing":
		if f.UAMissing {
			return 1, nil
		}
		return 0, nil
	case "ua_headless":
		if f.UAHeadless {
			return 1, nil
		}
		return 0, nil
	case "al_missing":
		if f.ALMissing {
			return 1, nil
		}
		return 0, nil
	case "clearance_invalid":
		if f.ClearanceInvalid {
			return 1, nil
		}
		return 0, nil
	case "ip_rps_over":
		return f.IPRPSOver, nil
	case "tok_rps_over":
		return f.TokRPSOver, nil
	case "under_attack":
		if f.UnderAttack {
			return 1, nil
		}
		return 0, nil
	default:
		return 0, fmt.Errorf("unknown decision tree feature: %q", name)
	}
}

// Evaluate interprets a parsed TreeNode directly from decision_tree.json.
func (n *TreeNode) Evaluate(f RequestFeatures) (Decision, error) {
	if n == nil {
		return DecisionBlock, errors.New("nil tree node")
	}
	if n.Leaf {
		if n.Pred == nil {
			return DecisionBlock, errors.New("leaf node missing pred")
		}
		d := Decision(*n.Pred)
		if d > DecisionBlock {
			return DecisionBlock, fmt.Errorf("invalid leaf prediction: %d", *n.Pred)
		}
		return d, nil
	}
	v, err := featureValue(f, n.Feature)
	if err != nil {
		return DecisionBlock, err
	}
	if v <= n.Threshold {
		return n.Left.Evaluate(f)
	}
	return n.Right.Evaluate(f)
}
