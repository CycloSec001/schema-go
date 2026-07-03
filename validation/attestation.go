package validation

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/CycloSec001/schema-go/v2/schema"
)

func (engine *Engine) VerifyAttestation(_ context.Context, event schema.UnifiedEventV2, ctx Context) schema.ValidationResult {
	descriptor, err := engine.profiles.Resolve(event.Validation.Profile)
	if err != nil {
		return engine.internalResult(ctx, event.Validation.Profile, CodeProfileInvalid, "validation profile is unsupported")
	}
	ctx = normalizeContext(ctx, descriptor)
	var issues []issue
	issues = append(issues, validateMetadataSnapshot(event.Validation)...)
	if len(ctx.Trust.Profiles) > 0 {
		if _, trusted := ctx.Trust.Profiles[event.Validation.Profile]; !trusted {
			issues = append(issues, problem(CodeProfileInvalid, schema.ValidationLayerSecurity, "validation.profile", "validation profile is not trusted at this boundary", "attestation.profile"))
		}
	}
	if !trustedValidator(event.Validation.Validator, ctx.Trust) {
		issues = append(issues, problem(CodeValidationMetadataInvalid, schema.ValidationLayerSecurity, "validation.validator", "validator identity is not trusted", "attestation.validator"))
	}
	if ctx.Trust.RuleManifest != "" && ctx.Trust.RuleManifest != engine.ruleDigest {
		issues = append(issues, problem(CodeValidationMetadataInvalid, schema.ValidationLayerSecurity, "validation.validator", "rule manifest is not trusted", "attestation.rules"))
	}
	if len(ctx.Trust.SchemaFingerprints) > 0 {
		if _, trusted := ctx.Trust.SchemaFingerprints[event.Validation.Schema.Fingerprint]; !trusted {
			issues = append(issues, problem(CodeSchemaFingerprintMismatch, schema.ValidationLayerSchema, "validation.schema.fingerprint", "schema fingerprint is not trusted", "attestation.schema"))
		}
	}
	hash, hashErr := engine.hasher.Hash(event)
	if hashErr != nil || hash != event.Validation.CanonicalHash {
		value := problem(CodeHashMismatch, schema.ValidationLayerSecurity, "validation.canonical_hash", "canonical hash does not match event content", "attestation.hash")
		value.disposition = schema.DispositionSecurityQuarantine
		issues = append(issues, value)
	}
	issues = append(issues, validateTenant(event, ctx)...)
	issues = append(issues, engine.validateOutput(event, ctx, event.Validation.Profile)...)
	layers := make([]schema.LayerOutcome, 0, len(layerOrder))
	for _, layer := range layerOrder {
		var layerIssues []issue
		for _, value := range issues {
			if value.layer == layer {
				layerIssues = append(layerIssues, value)
			}
		}
		if layer == schema.ValidationLayerSchema || layer == schema.ValidationLayerSecurity || layer == schema.ValidationLayerOutput {
			layers = append(layers, layerOutcome(layer, layerIssues, engine.ruleDigest))
		} else {
			layers = append(layers, schema.LayerOutcome{Layer: layer, Status: schema.LayerStatusSkipped, RuleManifestDigest: engine.ruleDigest})
		}
	}
	return engine.buildResult(ctx, event.Validation.Profile, layers, issues, hash)
}

func validateMetadataSnapshot(metadata schema.ValidationMetadata) []issue {
	var issues []issue
	if metadata.Status != schema.ValidationStatusValid && metadata.Status != schema.ValidationStatusValidWithWarnings {
		issues = append(issues, problem(CodeValidationMetadataInvalid, schema.ValidationLayerSchema, "validation.status", "canonical attestation must be valid or valid_with_warnings", "metadata.status"))
	}
	if !schema.IsKnownValue("ValidationProfile", string(metadata.Profile)) {
		issues = append(issues, problem(CodeProfileInvalid, schema.ValidationLayerSchema, "validation.profile", "unknown validation profile", "metadata.profile"))
	}
	issues = append(issues, validateTimestamp("validation.validated_at", metadata.ValidatedAt)...)
	if metadata.Validator.Name == "" || metadata.Validator.Version == "" {
		issues = append(issues, problem(CodeValidationMetadataInvalid, schema.ValidationLayerSchema, "validation.validator", "validator name and version are required", "metadata.validator"))
	}
	if metadata.Schema.Name != schema.ContractName || metadata.Schema.Version != schema.ContractVersion || metadata.Schema.Fingerprint == "" {
		issues = append(issues, problem(CodeValidationMetadataInvalid, schema.ValidationLayerSchema, "validation.schema", "schema metadata is incomplete or inconsistent", "metadata.schema"))
	}
	warningCodes := make([]string, 0)
	hasError := false
	for index, value := range metadata.Issues {
		if value.Code == "" || value.Path == "" || !schema.IsKnownValue("ValidationIssueSeverity", string(value.Severity)) {
			issues = append(issues, problem(CodeValidationMetadataInvalid, schema.ValidationLayerSchema, fmt.Sprintf("validation.issues[%d]", index), "issue record is incomplete", "metadata.issue"))
		}
		if value.Severity == schema.ValidationIssueSeverityWarning {
			warningCodes = append(warningCodes, string(value.Code))
		} else if value.Severity == schema.ValidationIssueSeverityError {
			hasError = true
		}
	}
	sort.Strings(warningCodes)
	warningCodes = uniqueStrings(warningCodes)
	actualWarnings := make([]string, len(metadata.Warnings))
	for index, value := range metadata.Warnings {
		actualWarnings[index] = string(value)
	}
	if !sort.StringsAreSorted(actualWarnings) || strings.Join(actualWarnings, "\x00") != strings.Join(warningCodes, "\x00") {
		issues = append(issues, problem(CodeValidationMetadataInvalid, schema.ValidationLayerSchema, "validation.warnings", "warnings must equal sorted unique warning issue codes", "metadata.warnings"))
	}
	if hasError || (metadata.Status == schema.ValidationStatusValid && len(warningCodes) > 0) || (metadata.Status == schema.ValidationStatusValidWithWarnings && len(warningCodes) == 0) {
		issues = append(issues, problem(CodeValidationMetadataInvalid, schema.ValidationLayerSchema, "validation.status", "status does not agree with issue severities", "metadata.aggregate"))
	}
	if len(metadata.CanonicalHash) != 64 || string(metadata.CanonicalHash) != strings.ToLower(string(metadata.CanonicalHash)) {
		issues = append(issues, problem(CodeValidationMetadataInvalid, schema.ValidationLayerSchema, "validation.canonical_hash", "canonical hash must be lowercase SHA-256 hex", "metadata.hash"))
	}
	return issues
}

func trustedValidator(value schema.ValidatorMetadata, trust TrustPolicy) bool {
	if len(trust.Validators) == 0 {
		return value.Name == ValidatorName && value.Version == ValidatorVersion
	}
	_, trusted := trust.Validators[value.Name+"@"+value.Version]
	return trusted
}

func (engine *Engine) ProjectMetadata(result schema.ValidationResult) (schema.ValidationMetadata, error) {
	if result.Status == schema.ValidationResultStatusDependencyUnavailable || result.CanonicalHash == nil {
		return schema.ValidationMetadata{}, fmt.Errorf("validation result cannot be projected without a canonical hash")
	}
	status := schema.ValidationStatusValid
	if result.Status == schema.ValidationResultStatusInvalid {
		status = schema.ValidationStatusInvalid
	} else if result.Status == schema.ValidationResultStatusValidWithWarnings {
		status = schema.ValidationStatusValidWithWarnings
	}
	issues := make([]schema.ValidationIssue, 0, len(result.Errors)+len(result.Warnings))
	for _, value := range result.Errors {
		message := value.Message
		issues = append(issues, schema.ValidationIssue{Code: value.Code, Path: value.Path, Severity: schema.ValidationIssueSeverityError, Message: &message})
	}
	for _, value := range result.Warnings {
		message := value.Message
		issues = append(issues, schema.ValidationIssue{Code: value.Code, Path: value.Path, Severity: schema.ValidationIssueSeverityWarning, Message: &message})
	}
	sort.SliceStable(issues, func(i, j int) bool {
		if issues[i].Path != issues[j].Path {
			return issues[i].Path < issues[j].Path
		}
		if issues[i].Code != issues[j].Code {
			return issues[i].Code < issues[j].Code
		}
		return issues[i].Severity < issues[j].Severity
	})
	warnings := make([]string, 0, len(result.Warnings))
	for _, value := range result.Warnings {
		warnings = append(warnings, string(value.Code))
	}
	sort.Strings(warnings)
	warnings = uniqueStrings(warnings)
	warningCodes := make([]schema.IssueCode, len(warnings))
	for index, value := range warnings {
		warningCodes[index] = schema.IssueCode(value)
	}
	normalizations := make([]schema.NormalizationRecord, len(result.Normalizations))
	for index, value := range result.Normalizations {
		normalizations[index] = schema.NormalizationRecord{Path: value.Path, Rule: value.Rule}
	}
	return schema.ValidationMetadata{
		Status: status, Profile: result.Profile, ValidatedAt: result.ValidatedAt,
		Validator: result.Validator, Schema: result.Schema, Issues: issues,
		Warnings: warningCodes, Normalizations: normalizations, CanonicalHash: *result.CanonicalHash,
	}, nil
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func DescribeIssue(code schema.IssueCode) string {
	if message, exists := issueDescriptions[code]; exists {
		return message
	}
	return "validation issue"
}

var issueDescriptions = map[schema.IssueCode]string{
	CodeRequiredMissing:   "required field is absent",
	CodeUnknownField:      "field is not defined by the contract",
	CodeUUIDInvalid:       "identifier is not a canonical UUID",
	CodeTimestampInvalid:  "timestamp is not a canonical UTC instant",
	CodeTaxonomyInvalid:   "value is not registered in the pinned taxonomy",
	CodeTenantMismatch:    "tenant facts do not agree",
	CodeOwnerViolation:    "producer is not authorized to write the field",
	CodeImmutableModified: "immutable field changed",
	CodeHashMismatch:      "canonical hash does not match",
}
