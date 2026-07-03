// Package rules exposes the immutable validation constraint manifest.
package rules

import (
	_ "embed"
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

type Manifest struct {
	Version        schema.SemanticVersion `json:"version"`
	IssueLimit     int                    `json:"issue_limit"`
	Limits         Limits                 `json:"limits"`
	Timestamp      Timestamp              `json:"timestamp"`
	Extensions     Extensions             `json:"extensions"`
	RiskBoundaries RiskBoundaries         `json:"risk_boundaries"`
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
		}
	})
	return value, loadErr
}

func Source() []byte { return append([]byte(nil), source...) }
