package validation

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/CycloSec001/schema-go/v2/schema"
)

// ValidateDetectionFindingV1 validates the generated derived-artifact model.
// Findings intentionally use their own contract and never embed UnifiedEventV2.
func ValidateDetectionFindingV1(value schema.DetectionFindingV1) error {
	if value.ArtifactType != "detection_finding" || value.SchemaVersion != schema.DetectionFindingV1Version {
		return fmt.Errorf("finding identity is invalid")
	}
	if value.TenantID == "" || value.TenantID != value.EventRef.TenantID || value.EventRef.EventID == "" {
		return fmt.Errorf("finding event reference is incomplete or cross-tenant")
	}
	if value.AnomalyScore < 0 || value.AnomalyScore > 100 || value.Confidence < 0 || value.Confidence > 1 {
		return fmt.Errorf("finding score or confidence is out of range")
	}
	if value.DriftScore < 0 || value.DriftScore > 1 || value.TrustScore < 0 || value.TrustScore > 100 {
		return fmt.Errorf("finding drift or trust score is out of range")
	}
	if expectedFindingSeverity(value.AnomalyScore) != value.Severity {
		return fmt.Errorf("finding severity does not match score")
	}
	if strings.TrimSpace(value.Explanation) == "" || len(value.Explanation) > 4096 {
		return fmt.Errorf("finding explanation is empty or too large")
	}
	if len(value.ContributingDimensions) != len(value.DimensionScores) {
		return fmt.Errorf("finding dimension scores are incomplete")
	}
	for _, name := range value.ContributingDimensions {
		if _, exists := value.DimensionScores[name]; !exists {
			return fmt.Errorf("finding dimension %q has no score", name)
		}
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(encoded) > 65536 {
		return fmt.Errorf("finding exceeds 65536 bytes")
	}
	return nil
}

func ValidateDeadLetterRecordV1(value schema.DeadLetterRecordV1) error {
	if value.ArtifactType != "dead_letter" || value.SchemaVersion != schema.DeadLetterRecordV1Version {
		return fmt.Errorf("dead-letter identity is invalid")
	}
	if value.DeadLetterID == "" || value.Source.Topic == "" || value.Source.ConsumerGroup == "" {
		return fmt.Errorf("dead-letter source coordinates are incomplete")
	}
	if value.AttemptCount < 1 || len(value.PayloadDigest) != 64 || string(value.PayloadDigest) != strings.ToLower(string(value.PayloadDigest)) {
		return fmt.Errorf("dead-letter attempt or digest is invalid")
	}
	return nil
}

func expectedFindingSeverity(score float64) schema.FindingSeverity {
	switch {
	case score >= 75:
		return schema.FindingSeverityCritical
	case score >= 55:
		return schema.FindingSeverityHigh
	case score >= 30:
		return schema.FindingSeverityMedium
	default:
		return schema.FindingSeverityLow
	}
}
