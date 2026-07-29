package validation

import (
	"fmt"
	"strings"

	"github.com/CycloSec001/schema-go/v2/rules"
	"github.com/CycloSec001/schema-go/v2/schema"
)

func validateSchemaIdentity(event schema.UnifiedEventV2, ctx Context) []issue {
	issues := validateSemanticVersion("pipeline.contract.version", event.Pipeline.Contract.Version)
	if event.Pipeline.Contract.Name != schema.ContractName {
		issues = append(issues, problem(CodeSchemaVersionMismatch, schema.ValidationLayerSchema, "pipeline.contract.name", "must identify UnifiedEvent", "schema.contract_name"))
	}
	if event.Pipeline.Contract.Version != schema.ContractVersion {
		issues = append(issues, problem(CodeSchemaVersionUnsupported, schema.ValidationLayerSchema, "pipeline.contract.version", "contract version is not supported by this package", "schema.version_supported"))
	}
	if ctx.Schema.ContractVersion != "" && ctx.Schema.ContractVersion != event.Pipeline.Contract.Version {
		issues = append(issues, problem(CodeSchemaVersionMismatch, schema.ValidationLayerSchema, "pipeline.contract.version", "value version does not match resolved schema", "schema.version_match"))
	}
	if ctx.Schema.IDLFingerprint != "" && ctx.Schema.IDLFingerprint != schema.IDLFingerprint {
		issues = append(issues, problem(CodeSchemaFingerprintMismatch, schema.ValidationLayerSchema, "validation.schema.fingerprint", "resolved schema fingerprint does not match package metadata", "schema.fingerprint"))
	}
	return issues
}

func validateTaxonomies(event schema.UnifiedEventV2, provider TaxonomyProvider, version schema.SemanticVersion, profile schema.ValidationProfile) []issue {
	var issues []issue
	check := func(path, typeName, value string, code schema.IssueCode) {
		if value != "" && !provider.Contains(typeName, value, version) {
			issues = append(issues, problem(code, schema.ValidationLayerBusiness, path, fmt.Sprintf("value is not registered in %s", typeName), "taxonomy."+typeName))
		}
	}
	check("event.kind", "EventKind", string(event.Event.Kind), CodeTaxonomyInvalid)
	if event.Event.Domain != nil {
		check("event.domain", "EventDomain", string(*event.Event.Domain), CodeDomainInvalid)
	}
	if event.Event.Category != nil {
		check("event.category", "EventCategory", string(*event.Event.Category), CodeTaxonomyInvalid)
		if profile == schema.ValidationProfileParsedV2 && *event.Event.Category == schema.EventCategoryUnknown {
			issues = append(issues, warning("parse.unknown_category", schema.ValidationLayerBusiness, "event.category", "parser resolved category to unknown", "parse.category"))
		}
	}
	if event.Event.Action != nil {
		check("event.action", "EventAction", string(*event.Event.Action), CodeTaxonomyInvalid)
		if profile == schema.ValidationProfileParsedV2 && *event.Event.Action == schema.EventActionUnknown {
			issues = append(issues, warning("parse.unknown_action", schema.ValidationLayerBusiness, "event.action", "parser resolved action to unknown", "parse.action"))
		}
	}
	if event.Event.Outcome != nil {
		check("event.outcome", "EventOutcome", string(*event.Event.Outcome), CodeTaxonomyInvalid)
		if profile == schema.ValidationProfileParsedV2 && *event.Event.Outcome == schema.EventOutcomeUnknown {
			issues = append(issues, warning("parse.unknown_outcome", schema.ValidationLayerBusiness, "event.outcome", "parser resolved outcome to unknown", "parse.outcome"))
		}
	}
	if event.Event.Severity != nil {
		check("event.severity", "SourceSeverity", string(*event.Event.Severity), CodeSeverityInvalid)
	}
	if event.Event.File != nil && event.Event.File.Action != nil {
		check("event.file.action", "FileAction", string(*event.Event.File.Action), CodeTaxonomyInvalid)
	}
	if event.Event.Authentication != nil && event.Event.Authentication.Method != nil {
		check("event.authentication.method", "AuthenticationProtocol", string(*event.Event.Authentication.Method), CodeTaxonomyInvalid)
	}
	if event.Event.Network != nil {
		if event.Event.Network.TransportProtocol != nil {
			check("event.network.transport_protocol", "TransportProtocol", string(*event.Event.Network.TransportProtocol), CodeProtocolInvalid)
			if *event.Event.Network.TransportProtocol == schema.TransportProtocolOther && len(event.Event.Extensions) == 0 {
				issues = append(issues, problem(CodeProtocolInvalid, schema.ValidationLayerBusiness, "event.network.transport_protocol", "other requires preserving the original protocol in a registered extension", "protocol.original"))
			}
		}
		if event.Event.Network.ApplicationProtocol != nil {
			check("event.network.application_protocol", "ApplicationProtocol", string(*event.Event.Network.ApplicationProtocol), CodeProtocolInvalid)
			if *event.Event.Network.ApplicationProtocol == schema.ApplicationProtocolOther && len(event.Event.Extensions) == 0 {
				issues = append(issues, problem(CodeProtocolInvalid, schema.ValidationLayerBusiness, "event.network.application_protocol", "other requires preserving the original protocol in a registered extension", "protocol.original"))
			}
		}
		if event.Event.Network.Direction != nil {
			check("event.network.direction", "NetworkDirection", string(*event.Event.Network.Direction), CodeTaxonomyInvalid)
		}
	}
	check("pipeline.stage", "PipelineStage", string(event.Pipeline.Stage), CodeTaxonomyInvalid)
	for index, record := range event.Pipeline.Processing {
		check(fmt.Sprintf("pipeline.processing[%d].stage", index), "PipelineStage", string(record.Stage), CodeTaxonomyInvalid)
		check(fmt.Sprintf("pipeline.processing[%d].status", index), "ProcessingStatus", string(record.Status), CodeTaxonomyInvalid)
	}
	return issues
}

func validateRanges(event schema.UnifiedEventV2) []issue {
	var issues []issue
	issues = append(issues, validateIP("event.observer.ip", observerIP(event))...)
	if event.Event.Observer != nil {
		issues = append(issues, validateMAC("event.observer.mac", event.Event.Observer.MAC)...)
	}
	if event.Event.Network != nil {
		if event.Event.Network.Source != nil {
			issues = append(issues, validateIP("event.network.source.ip", event.Event.Network.Source.IP)...)
			issues = append(issues, validatePort("event.network.source.port", event.Event.Network.Source.Port)...)
		}
		if event.Event.Network.Destination != nil {
			issues = append(issues, validateIP("event.network.destination.ip", event.Event.Network.Destination.IP)...)
			issues = append(issues, validatePort("event.network.destination.port", event.Event.Network.Destination.Port)...)
		}
		if event.Event.Network.BytesSent != nil && *event.Event.Network.BytesSent < 0 {
			issues = append(issues, problem(CodeRangeInvalid, schema.ValidationLayerBusiness, "event.network.bytes_sent", "must be nonnegative", "numeric.nonnegative"))
		}
		if event.Event.Network.BytesReceived != nil && *event.Event.Network.BytesReceived < 0 {
			issues = append(issues, problem(CodeRangeInvalid, schema.ValidationLayerBusiness, "event.network.bytes_received", "must be nonnegative", "numeric.nonnegative"))
		}
	}
	if event.Event.Memory != nil && event.Event.Memory.SizeBytes != nil && *event.Event.Memory.SizeBytes < 0 {
		issues = append(issues, problem(CodeRangeInvalid, schema.ValidationLayerBusiness, "event.memory.size_bytes", "must be nonnegative", "numeric.nonnegative"))
	}
	if event.Event.File != nil && event.Event.File.SizeBytes != nil && *event.Event.File.SizeBytes < 0 {
		issues = append(issues, problem(CodeRangeInvalid, schema.ValidationLayerBusiness, "event.file.size_bytes", "must be nonnegative", "numeric.nonnegative"))
	}
	if event.Event.Process != nil && event.Event.Process.Resource != nil {
		resource := event.Event.Process.Resource
		if resource.CPUPercent != nil && (*resource.CPUPercent < 0 || *resource.CPUPercent > 100) {
			issues = append(issues, problem(CodeRangeInvalid, schema.ValidationLayerBusiness, "event.process.resource.cpu_percent", "must be in 0..100", "numeric.percent"))
		}
		if resource.MemoryBytes != nil && *resource.MemoryBytes < 0 {
			issues = append(issues, problem(CodeRangeInvalid, schema.ValidationLayerBusiness, "event.process.resource.memory_bytes", "must be nonnegative", "numeric.nonnegative"))
		}
	}
	return issues
}

func validateAtomicObjects(event schema.UnifiedEventV2) []issue {
	var issues []issue
	if event.Event.Process != nil && event.Event.Process.Hash != nil {
		if event.Event.Process.Hash.Algorithm == nil || event.Event.Process.Hash.Value == nil || strings.TrimSpace(valueOrEmpty(event.Event.Process.Hash.Algorithm)) == "" || strings.TrimSpace(valueOrEmpty(event.Event.Process.Hash.Value)) == "" {
			issues = append(issues, problem(CodeAtomicObjectIncomplete, schema.ValidationLayerBusiness, "event.process.hash", "hash algorithm and value must be supplied together", "atomic.hash"))
		}
	}
	seenHashes := map[string]struct{}{}
	if event.Event.File != nil {
		for index, hash := range event.Event.File.Hashes {
			path := fmt.Sprintf("event.file.hashes[%d]", index)
			if strings.TrimSpace(hash.Algorithm) == "" || strings.TrimSpace(hash.Value) == "" {
				issues = append(issues, problem(CodeAtomicObjectIncomplete, schema.ValidationLayerBusiness, path, "hash algorithm and value are required", "atomic.hash"))
			}
			key := hash.Algorithm + "\x00" + hash.Value
			if _, exists := seenHashes[key]; exists {
				issues = append(issues, problem(CodeArrayDuplicate, schema.ValidationLayerBusiness, path, "duplicate hash algorithm/value pair", "array.unique_hash"))
			}
			seenHashes[key] = struct{}{}
		}
	}
	return issues
}

func validateBusiness(event schema.UnifiedEventV2, ctx Context, profile schema.ValidationProfile, config rules.Manifest, taxonomy TaxonomyProvider) []issue {
	issues := validateOccurrence(event, ctx, profile, config)
	issues = append(issues, validateTaxonomies(event, taxonomy, effectiveTaxonomyVersion(ctx), profile)...)
	issues = append(issues, validateRanges(event)...)
	issues = append(issues, validateAtomicObjects(event)...)
	issues = append(issues, validateSafeString("event.original.payload", event.Event.Original.Payload)...)
	return issues
}

func observerIP(event schema.UnifiedEventV2) *schema.IPAddress {
	if event.Event.Observer == nil {
		return nil
	}
	return event.Event.Observer.IP
}

func valueOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func effectiveTaxonomyVersion(ctx Context) schema.SemanticVersion {
	if ctx.TaxonomyVersion == "" {
		return schema.TaxonomyVersion
	}
	return ctx.TaxonomyVersion
}
