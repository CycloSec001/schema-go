package validation

import (
	"fmt"
	"strings"

	"github.com/CycloSec001/schema-go/v2/schema"
)

// ValidateDetectionFindingV1 validates the generated derived-artifact model.
// Findings intentionally use their own contract and never embed UnifiedEventV2.
func ValidateDetectionFindingV1(value schema.DetectionFindingV1) error {
	return schema.ValidateDetectionFindingV1Contract(value)
}

func ValidateIncidentV1(value schema.IncidentV1) error {
	return schema.ValidateIncidentV1Contract(value)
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
