package validation

import (
	"encoding/hex"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/CycloSec001/schema-go/v2/rules"
	"github.com/CycloSec001/schema-go/v2/schema"
)

var (
	semverPattern  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	uuidPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	mitreTactic    = regexp.MustCompile(`^TA[0-9]{4}$`)
	mitreTechnique = regexp.MustCompile(`^T[0-9]{4}(?:\.[0-9]{3})?$`)
)

func validateUUID(path string, value schema.UUID, requireV7, allowLegacy bool) []issue {
	raw := string(value)
	if !uuidPattern.MatchString(raw) || raw == "00000000-0000-0000-0000-000000000000" {
		return []issue{problem(CodeUUIDInvalid, schema.ValidationLayerSchema, path, "must be a canonical lowercase RFC 4122 UUID", "uuid.canonical")}
	}
	compact := strings.ReplaceAll(raw, "-", "")
	if _, err := hex.DecodeString(compact); err != nil {
		return []issue{problem(CodeUUIDInvalid, schema.ValidationLayerSchema, path, "must be a canonical lowercase RFC 4122 UUID", "uuid.canonical")}
	}
	version := raw[14]
	if requireV7 && version != '7' {
		if allowLegacy {
			return []issue{warning(CodeUUIDLegacyVersion, schema.ValidationLayerBusiness, path, "legacy UUID version accepted by migration policy", "uuid.version")}
		}
		return []issue{problem(CodeUUIDVersionInvalid, schema.ValidationLayerBusiness, path, "new identifiers must use UUID version 7", "uuid.version")}
	}
	return nil
}

func validateTimestamp(path string, value time.Time) []issue {
	if value.IsZero() {
		return []issue{problem(CodeTimestampInvalid, schema.ValidationLayerSchema, path, "must be a valid UTC instant", "timestamp.syntax")}
	}
	_, offset := value.Zone()
	if offset != 0 || value.Nanosecond()%1000 != 0 {
		return []issue{problem(CodeTimestampInvalid, schema.ValidationLayerSchema, path, "must be UTC with microsecond maximum precision", "timestamp.canonical")}
	}
	return nil
}

func validateOccurrence(event schema.UnifiedEventV2, ctx Context, profile schema.ValidationProfile, config rules.Manifest) []issue {
	issues := validateTimestamp("event.occurred_at", event.Event.OccurredAt)
	if len(issues) != 0 || ctx.ClockInstant.IsZero() {
		return issues
	}
	if event.Event.OccurredAt.After(ctx.ClockInstant.Add(config.Timestamp.FutureError())) {
		issues = append(issues, problem(CodeTimestampFuture, schema.ValidationLayerBusiness, "event.occurred_at", "occurrence time exceeds the hard future-skew threshold", "timestamp.future"))
	} else if event.Event.OccurredAt.After(ctx.ClockInstant) {
		issues = append(issues, warning(CodeClockSkew, schema.ValidationLayerBusiness, "event.occurred_at", "occurrence time is ahead within accepted tolerance", "timestamp.clock_skew"))
	}
	if event.Event.OccurredAt.Before(ctx.ClockInstant.Add(-config.Timestamp.LateWarning())) {
		code := CodeTimestampLate
		if profile == schema.ValidationProfileIngressV2 {
			code = CodeIngressLateEvent
		}
		issues = append(issues, warning(code, schema.ValidationLayerBusiness, "event.occurred_at", "event exceeds the lateness warning threshold", "timestamp.late"))
	}
	if event.Event.ObservedAt != nil {
		issues = append(issues, validateTimestamp("event.observed_at", *event.Event.ObservedAt)...)
		if event.Event.ObservedAt.Before(event.Event.OccurredAt) {
			issues = append(issues, problem(CodeChronologyInvalid, schema.ValidationLayerBusiness, "event.observed_at", "observation cannot precede occurrence", "timestamp.chronology"))
		}
	}
	if event.Transport.ReceivedAt != nil {
		issues = append(issues, validateTimestamp("transport.received_at", *event.Transport.ReceivedAt)...)
		if event.Event.ObservedAt != nil && event.Transport.ReceivedAt.Before(*event.Event.ObservedAt) {
			issues = append(issues, problem(CodeChronologyInvalid, schema.ValidationLayerBusiness, "transport.received_at", "receipt cannot precede observation", "timestamp.chronology"))
		}
	}
	return issues
}

func validateSemanticVersion(path string, version schema.SemanticVersion) []issue {
	if !semverPattern.MatchString(string(version)) {
		return []issue{problem(CodeSchemaVersionInvalid, schema.ValidationLayerSchema, path, "must be a semantic MAJOR.MINOR.PATCH version", "schema.semver")}
	}
	return nil
}

func validateIP(path string, value *schema.IPAddress) []issue {
	if value == nil {
		return nil
	}
	if parsed := net.ParseIP(string(*value)); parsed == nil || parsed.String() != strings.ToLower(string(*value)) {
		return []issue{problem(CodeRangeInvalid, schema.ValidationLayerBusiness, path, "must be a canonical IP address", "network.ip")}
	}
	return nil
}

func validateMAC(path string, value *schema.MACAddress) []issue {
	if value == nil {
		return nil
	}
	parsed, err := net.ParseMAC(string(*value))
	if err != nil || parsed.String() != strings.ToLower(string(*value)) {
		return []issue{problem(CodeRangeInvalid, schema.ValidationLayerBusiness, path, "must be a canonical MAC address", "network.mac")}
	}
	return nil
}

func validatePort(path string, value *int) []issue {
	if value != nil && (*value < 0 || *value > 65535) {
		return []issue{problem(CodeRangeInvalid, schema.ValidationLayerBusiness, path, "must be in range 0..65535", "network.port")}
	}
	return nil
}

func validateSafeString(path, value string) []issue {
	if !utf8.ValidString(value) {
		return []issue{problem(CodeRangeInvalid, schema.ValidationLayerBusiness, path, "must contain valid UTF-8", "string.utf8")}
	}
	for _, char := range value {
		if char < 0x20 && char != '\t' && char != '\n' && char != '\r' {
			return []issue{problem(CodeRangeInvalid, schema.ValidationLayerBusiness, path, "contains a prohibited control character", "string.control")}
		}
	}
	return nil
}
