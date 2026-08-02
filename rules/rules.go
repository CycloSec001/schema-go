// Package rules exposes the immutable validation constraint manifest.
package rules

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/CycloSec001/schema-go/v2/schema"
)

//go:embed validation_rules.cyschema.yaml
var source []byte

type Limits struct {
	NestingDepth    int `json:"nesting_depth"`
	EventBytes      int `json:"event_bytes"`
	BatchEvents     int `json:"batch_events"`
	BatchBytes      int `json:"batch_bytes"`
	AgentLabels     int `json:"agent_labels"`
	LabelKeyBytes   int `json:"label_key_bytes"`
	LabelValueBytes int `json:"label_value_bytes"`
}

type Timestamp struct {
	MaxPrecision       string `json:"max_precision"`
	FutureErrorSeconds int64  `json:"future_error_seconds"`
	LateWarningSeconds int64  `json:"late_warning_seconds"`
}

func (t Timestamp) FutureError() time.Duration {
	return time.Duration(t.FutureErrorSeconds) * time.Second
}
func (t Timestamp) LateWarning() time.Duration {
	return time.Duration(t.LateWarningSeconds) * time.Second
}

type Extensions struct {
	RequiredNamespacePrefix string `json:"required_namespace_prefix"`
	MaxNamespaces           int    `json:"max_namespaces"`
	MaxTotalBytes           int    `json:"max_total_bytes"`
}

type RiskBoundaries struct {
	LowMaxExclusive      float64 `json:"low_max_exclusive"`
	MediumMaxExclusive   float64 `json:"medium_max_exclusive"`
	HighMaxExclusive     float64 `json:"high_max_exclusive"`
	CriticalMaxInclusive float64 `json:"critical_max_inclusive"`
}

type NumericRange struct {
	Min float64 `json:"min"`
	Max float64 `json:"max"`
}

type FindingIdentity struct {
	ArtifactType  string                 `json:"artifact_type"`
	SchemaVersion schema.SemanticVersion `json:"schema_version"`
	Owner         string                 `json:"owner"`
	Producer      string                 `json:"producer"`
	Consumer      string                 `json:"consumer"`
}

type FindingLimits struct {
	MaxBytes           int `json:"max_bytes"`
	ExplanationBytes   int `json:"explanation_bytes"`
	TimelineItems      int `json:"timeline_items"`
	TagItems           int `json:"tag_items"`
	MITREItems         int `json:"mitre_items"`
	ModelVersions      int `json:"model_versions"`
	BaselineDimensions int `json:"baseline_dimensions"`
	IOCDetails         int `json:"ioc_details"`
	Recommendations    int `json:"recommendations"`
}

type FindingRanges struct {
	Score      NumericRange `json:"score"`
	Confidence NumericRange `json:"confidence"`
	Drift      NumericRange `json:"drift"`
	Trust      NumericRange `json:"trust"`
}

type FindingSeverityCutoffs struct {
	Medium   float64 `json:"medium"`
	High     float64 `json:"high"`
	Critical float64 `json:"critical"`
}

type FindingIntegrity struct {
	TenantEventRefMatch               bool `json:"tenant_event_ref_match"`
	CanonicalHashRequired             bool `json:"canonical_hash_required"`
	CanonicalHashMatch                bool `json:"canonical_hash_match"`
	SchemaFingerprintRequired         bool `json:"schema_fingerprint_required"`
	OwnershipRequired                 bool `json:"ownership_required"`
	OwnershipPolicyMatch              bool `json:"ownership_policy_match"`
	AttestationRequired               bool `json:"attestation_required"`
	AttestationHashMatch              bool `json:"attestation_hash_match"`
	AttestationSchemaFingerprintMatch bool `json:"attestation_schema_fingerprint_match"`
	ProducerRequired                  bool `json:"producer_required"`
	ProducerHeaderMatch               bool `json:"producer_header_match"`
	ConsumerRequired                  bool `json:"consumer_required"`
	ConsumerAuthorized                bool `json:"consumer_authorized"`
}

type FindingRules struct {
	Identity        FindingIdentity        `json:"identity"`
	Limits          FindingLimits          `json:"limits"`
	Ranges          FindingRanges          `json:"ranges"`
	SeverityCutoffs FindingSeverityCutoffs `json:"severity_cutoffs"`
	Integrity       FindingIntegrity       `json:"integrity"`
}

type Manifest struct {
	Version        schema.SemanticVersion `json:"version"`
	IssueLimit     int                    `json:"issue_limit"`
	Limits         Limits                 `json:"limits"`
	Timestamp      Timestamp              `json:"timestamp"`
	Extensions     Extensions             `json:"extensions"`
	RiskBoundaries RiskBoundaries         `json:"risk_boundaries"`
	Finding        FindingRules           `json:"finding"`
}

var (
	once    sync.Once
	value   Manifest
	loadErr error
)

func Current() (Manifest, error) {
	once.Do(func() {
		if err := json.Unmarshal(source, &value); err != nil {
			loadErr = fmt.Errorf("decode validation rules: %w", err)
			return
		}
		if value.Version != schema.ContractVersion || value.IssueLimit <= 0 || value.Limits.NestingDepth <= 0 {
			loadErr = fmt.Errorf("validation rule manifest is incomplete or has the wrong version")
			return
		}
		if err := validateFinding(value.Finding); err != nil {
			loadErr = err
		}
	})
	return value, loadErr
}

func Source() []byte { return append([]byte(nil), source...) }

// Digest returns the stable SHA-256 identity of the embedded validation rules.
func Digest() schema.SHA256Digest {
	digest := sha256.Sum256(source)
	return schema.SHA256Digest(hex.EncodeToString(digest[:]))
}

func validateFinding(finding FindingRules) error {
	if finding.Identity.ArtifactType != "detection_finding" ||
		finding.Identity.SchemaVersion != schema.SemanticVersion("1.0.0") ||
		finding.Identity.Owner != "ade" ||
		finding.Identity.Producer != "ade-engine" ||
		finding.Identity.Consumer != "cde-engine" {
		return fmt.Errorf("detection finding identity rules are incomplete or inconsistent")
	}
	if finding.Limits.MaxBytes <= 0 || finding.Limits.ExplanationBytes <= 0 ||
		finding.Limits.TimelineItems <= 0 || finding.Limits.TagItems <= 0 ||
		finding.Limits.MITREItems <= 0 || finding.Limits.ModelVersions <= 0 ||
		finding.Limits.BaselineDimensions <= 0 || finding.Limits.IOCDetails <= 0 ||
		finding.Limits.Recommendations <= 0 {
		return fmt.Errorf("detection finding limits are incomplete")
	}
	if finding.Ranges.Score.Min != 0 || finding.Ranges.Score.Max != 100 ||
		finding.Ranges.Confidence.Min != 0 || finding.Ranges.Confidence.Max != 1 ||
		finding.Ranges.Drift.Min != 0 || finding.Ranges.Drift.Max != 1 ||
		finding.Ranges.Trust.Min != 0 || finding.Ranges.Trust.Max != 100 {
		return fmt.Errorf("detection finding numeric ranges are incomplete or inconsistent")
	}
	if finding.SeverityCutoffs.Medium <= finding.Ranges.Score.Min ||
		finding.SeverityCutoffs.Medium >= finding.SeverityCutoffs.High ||
		finding.SeverityCutoffs.High >= finding.SeverityCutoffs.Critical ||
		finding.SeverityCutoffs.Critical >= finding.Ranges.Score.Max {
		return fmt.Errorf("detection finding severity cutoffs are incomplete or inconsistent")
	}
	if !finding.Integrity.TenantEventRefMatch || !finding.Integrity.CanonicalHashRequired ||
		!finding.Integrity.CanonicalHashMatch || !finding.Integrity.SchemaFingerprintRequired ||
		!finding.Integrity.OwnershipRequired || !finding.Integrity.OwnershipPolicyMatch ||
		!finding.Integrity.AttestationRequired || !finding.Integrity.AttestationHashMatch ||
		!finding.Integrity.AttestationSchemaFingerprintMatch || !finding.Integrity.ProducerRequired ||
		!finding.Integrity.ProducerHeaderMatch || !finding.Integrity.ConsumerRequired ||
		!finding.Integrity.ConsumerAuthorized {
		return fmt.Errorf("detection finding integrity rules are incomplete")
	}
	return nil
}
