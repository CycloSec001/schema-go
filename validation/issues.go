package validation

import "github.com/CycloSec001/schema-go/v2/schema"

const (
	CodeInternalProfileUnknown          schema.IssueCode = "internal.profile_unknown"
	CodeInternalFailure                 schema.IssueCode = "internal.validation_failure"
	CodeDependencyUnavailable           schema.IssueCode = "dependency.unavailable"
	CodeIssueLimitReached               schema.IssueCode = "validation.issue_limit_reached"
	CodeRequiredMissing                 schema.IssueCode = "schema.required_missing"
	CodeNullForbidden                   schema.IssueCode = "schema.null_forbidden"
	CodeUnknownField                    schema.IssueCode = "schema.unknown_field"
	CodeNestedDepthExceeded             schema.IssueCode = "schema.nested_depth_exceeded"
	CodeArrayLimitExceeded              schema.IssueCode = "schema.array_limit_exceeded"
	CodeArrayDuplicate                  schema.IssueCode = "business.array_duplicate"
	CodeArrayEmpty                      schema.IssueCode = "business.array_empty"
	CodeBatchCountMismatch              schema.IssueCode = "batch.count_mismatch"
	CodeBatchEmpty                      schema.IssueCode = "batch.empty"
	CodeBatchLimitExceeded              schema.IssueCode = "batch.limit_exceeded"
	CodeBatchSignatureMissing           schema.IssueCode = "batch.signature_missing"
	CodeBatchSignatureInvalid           schema.IssueCode = "batch.signature_invalid"
	CodeBatchTenantMismatch             schema.IssueCode = "batch.tenant_mismatch"
	CodeBatchAgentMismatch              schema.IssueCode = "batch.agent_mismatch"
	CodeBatchVersionUnsupported         schema.IssueCode = "batch.version_unsupported"
	CodeAtomicObjectIncomplete          schema.IssueCode = "business.atomic_object_incomplete"
	CodeUUIDInvalid                     schema.IssueCode = "schema.uuid_invalid"
	CodeUUIDVersionInvalid              schema.IssueCode = "business.uuid_version_invalid"
	CodeUUIDLegacyVersion               schema.IssueCode = "business.uuid_legacy_version"
	CodeTimestampInvalid                schema.IssueCode = "schema.timestamp_invalid"
	CodeTimestampFuture                 schema.IssueCode = "business.timestamp_future"
	CodeChronologyInvalid               schema.IssueCode = "business.chronology_invalid"
	CodeTimestampLate                   schema.IssueCode = "source.timestamp_late"
	CodeClockSkew                       schema.IssueCode = "source.clock_skew"
	CodeIngressLateEvent                schema.IssueCode = "ingress.late_event"
	CodeSeverityInvalid                 schema.IssueCode = "business.severity_invalid"
	CodeTaxonomyInvalid                 schema.IssueCode = "business.taxonomy_invalid"
	CodeDomainInvalid                   schema.IssueCode = "business.domain_invalid"
	CodeProtocolInvalid                 schema.IssueCode = "business.protocol_invalid"
	CodeRangeInvalid                    schema.IssueCode = "business.range_invalid"
	CodeSchemaVersionInvalid            schema.IssueCode = "schema.version_invalid"
	CodeSchemaVersionUnsupported        schema.IssueCode = "schema.version_unsupported"
	CodeSchemaVersionMismatch           schema.IssueCode = "schema.version_mismatch"
	CodeSchemaFingerprintMismatch       schema.IssueCode = "schema.fingerprint_mismatch"
	CodeProfileInvalid                  schema.IssueCode = "business.profile_invalid"
	CodeStageInvalid                    schema.IssueCode = "business.stage_invalid"
	CodeTenantMismatch                  schema.IssueCode = "security.tenant_mismatch"
	CodeOwnerViolation                  schema.IssueCode = "security.owner_violation"
	CodeImmutableModified               schema.IssueCode = "security.immutable_modified"
	CodePreviousSnapshotMissing         schema.IssueCode = "security.previous_snapshot_missing"
	CodeExtensionForbidden              schema.IssueCode = "security.extension_forbidden"
	CodeExtensionQuotaExceeded          schema.IssueCode = "schema.extension_quota_exceeded"
	CodeEnrichmentRangeInvalid          schema.IssueCode = "enrichment.range_invalid"
	CodeEnrichmentProvenanceMissing     schema.IssueCode = "enrichment.provenance_missing"
	CodeEnrichmentPlaceholderForbidden  schema.IssueCode = "enrichment.placeholder_forbidden"
	CodeMITREFrameworkInvalid           schema.IssueCode = "enrichment.mitre_framework_invalid"
	CodeMITREIDInvalid                  schema.IssueCode = "enrichment.mitre_id_invalid"
	CodeMITREMatrixInvalid              schema.IssueCode = "enrichment.mitre_matrix_invalid"
	CodeMITREConfidenceInvalid          schema.IssueCode = "enrichment.mitre_confidence_invalid"
	CodeRiskLevelInvalid                schema.IssueCode = "enrichment.risk_level_invalid"
	CodeRiskLevelScoreMismatch          schema.IssueCode = "enrichment.risk_level_score_mismatch"
	CodeValidationMetadataInvalid       schema.IssueCode = "output.validation_invalid"
	CodeHashMismatch                    schema.IssueCode = "security.hash_mismatch"
	CodeOutputKeyMismatch               schema.IssueCode = "output.key_mismatch"
	CodeOutputHeaderMismatch            schema.IssueCode = "output.header_mismatch"
	CodeOutputDomainTopicMismatch       schema.IssueCode = "output.domain_topic_mismatch"
	CodeOutputSizeExceeded              schema.IssueCode = "output.size_exceeded"
	CodeTransportTooLarge               schema.IssueCode = "transport.too_large"
	CodeTransportUnsupportedContentType schema.IssueCode = "transport.unsupported_content_type"
	CodeAuthenticationMissing           schema.IssueCode = "auth.missing"
	CodeAuthenticationTenantUnbound     schema.IssueCode = "auth.tenant_unbound"
	CodeAuthenticationAgentMismatch     schema.IssueCode = "auth.agent_mismatch"
)

type issue struct {
	code        schema.IssueCode
	layer       schema.ValidationLayer
	path        string
	message     string
	warning     bool
	errorType   schema.ValidationErrorType
	scope       schema.ValidationScope
	retry       schema.Retryability
	disposition schema.Disposition
	ruleID      string
	index       int
}

func problem(code schema.IssueCode, layer schema.ValidationLayer, path, message, rule string) issue {
	return issue{code: code, layer: layer, path: path, message: message, errorType: errorTypeForLayer(layer), scope: schema.ValidationScopeField, retry: schema.RetryabilityNever, disposition: schema.DispositionReject, ruleID: rule}
}

func warning(code schema.IssueCode, layer schema.ValidationLayer, path, message, rule string) issue {
	value := problem(code, layer, path, message, rule)
	value.warning = true
	return value
}

func errorTypeForLayer(layer schema.ValidationLayer) schema.ValidationErrorType {
	switch layer {
	case schema.ValidationLayerTransport:
		return schema.ValidationErrorTypeTransport
	case schema.ValidationLayerAuthentication:
		return schema.ValidationErrorTypeAuthentication
	case schema.ValidationLayerBatch:
		return schema.ValidationErrorTypeBatch
	case schema.ValidationLayerSchema:
		return schema.ValidationErrorTypeSchema
	case schema.ValidationLayerBusiness:
		return schema.ValidationErrorTypeBusiness
	case schema.ValidationLayerSecurity:
		return schema.ValidationErrorTypeSecurity
	case schema.ValidationLayerEnrichment:
		return schema.ValidationErrorTypeEnrichment
	case schema.ValidationLayerOutput:
		return schema.ValidationErrorTypeOutput
	default:
		return schema.ValidationErrorTypeInternal
	}
}
