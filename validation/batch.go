package validation

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/CycloSec001/schema-go/v2/profiles"
	"github.com/CycloSec001/schema-go/v2/schema"
)

func (engine *Engine) ValidateBatch(_ context.Context, batch schema.IngestBatchV2, ctx Context) schema.ValidationResult {
	ctx = normalizeContext(ctx, mustProfile(engine.profiles, schema.ValidationProfileAgentV2))
	var issues []issue
	if batch.SchemaVersion != schema.ContractVersion {
		issues = append(issues, batchProblem(CodeBatchVersionUnsupported, "schema_version", "batch schema version is unsupported", "batch.version"))
	}
	for _, value := range validateSemanticVersion("schema_version", batch.SchemaVersion) {
		value.layer = schema.ValidationLayerBatch
		value.errorType = schema.ValidationErrorTypeBatch
		issues = append(issues, value)
	}
	for _, value := range validateUUID("batch_id", batch.BatchID, true, false) {
		value.layer = schema.ValidationLayerBatch
		value.errorType = schema.ValidationErrorTypeBatch
		issues = append(issues, value)
	}
	for _, value := range validateTimestamp("sent_at", batch.SentAt) {
		value.layer = schema.ValidationLayerBatch
		value.errorType = schema.ValidationErrorTypeBatch
		issues = append(issues, value)
	}
	if strings.TrimSpace(string(batch.Tenant.ID)) == "" || strings.TrimSpace(batch.Agent.ID) == "" || strings.TrimSpace(batch.Agent.Version) == "" {
		issues = append(issues, batchProblem(CodeRequiredMissing, "$", "tenant.id, agent.id, and agent.version are required", "batch.required"))
	}
	if len(batch.Events) == 0 {
		issues = append(issues, batchProblem(CodeBatchEmpty, "events", "batch events must be nonempty", "batch.nonempty"))
	}
	if len(batch.Events) > engine.rules.Limits.BatchEvents {
		issues = append(issues, batchProblem(CodeBatchLimitExceeded, "events", "batch exceeds the event-count limit", "batch.event_limit"))
	}
	if batch.EventCount != len(batch.Events) {
		issues = append(issues, batchProblem(CodeBatchCountMismatch, "event_count", "event_count must equal events length", "batch.count"))
	}
	if ctx.Transport.BodyBytes > engine.rules.Limits.BatchBytes {
		issues = append(issues, batchProblem(CodeBatchLimitExceeded, "$", "batch exceeds the uncompressed byte limit", "batch.byte_limit"))
	}
	if len(batch.Agent.Labels) > engine.rules.Limits.AgentLabels {
		issues = append(issues, batchProblem(CodeBatchLimitExceeded, "agent.labels", "agent labels exceed the entry limit", "batch.labels"))
	}
	for key, value := range batch.Agent.Labels {
		if len([]byte(key)) > engine.rules.Limits.LabelKeyBytes || len([]byte(value)) > engine.rules.Limits.LabelValueBytes {
			issues = append(issues, batchProblem(CodeBatchLimitExceeded, "agent.labels", "agent label exceeds key/value byte limit", "batch.label_size"))
			break
		}
	}
	if ctx.Transport.SignatureRequired && batch.Signature == nil {
		issues = append(issues, batchProblem(CodeBatchSignatureMissing, "signature", "signature is required for this transport policy", "batch.signature_required"))
	}
	if batch.Signature != nil {
		if batch.Signature.Algorithm != schema.SignatureAlgorithmHMACSHA256 || strings.TrimSpace(batch.Signature.KeyID) == "" || strings.TrimSpace(string(batch.Signature.Value)) == "" {
			issues = append(issues, batchProblem(CodeBatchSignatureInvalid, "signature", "signature metadata is invalid", "batch.signature_metadata"))
		}
		if ctx.Transport.SignatureVerified != nil && !*ctx.Transport.SignatureVerified {
			issues = append(issues, batchProblem(CodeBatchSignatureInvalid, "signature", "signature verification failed", "batch.signature_verify"))
		}
	}
	if ctx.Auth.Established && ctx.Auth.TenantID != "" && ctx.Auth.TenantID != batch.Tenant.ID {
		value := batchProblem(CodeBatchTenantMismatch, "tenant.id", "batch tenant does not match authenticated tenant", "batch.tenant")
		value.disposition = schema.DispositionSecurityQuarantine
		issues = append(issues, value)
	}
	if ctx.Auth.AgentID != "" && ctx.Auth.AgentID != batch.Agent.ID {
		issues = append(issues, batchProblem(CodeBatchAgentMismatch, "agent.id", "batch agent does not match authenticated agent", "batch.agent"))
	}
	for index, event := range batch.Events {
		if event.Validation.Profile != schema.ValidationProfileAgentV2 || event.Validation.Status == schema.ValidationStatusInvalid || event.Validation.CanonicalHash == "" {
			issues = append(issues, batchProblem(CodeValidationMetadataInvalid, fmt.Sprintf("events[%d].validation", index), "candidate lacks a publishable agent-v2 validation snapshot", "batch.candidate_attestation"))
		}
		data, _ := json.Marshal(event)
		if len(data) > engine.rules.Limits.EventBytes {
			issues = append(issues, batchProblem(CodeBatchLimitExceeded, fmt.Sprintf("events[%d]", index), "candidate exceeds the event byte limit", "batch.event_bytes"))
		}
	}
	sortIssues(issues)
	layers := make([]schema.LayerOutcome, 0, len(layerOrder))
	for _, layer := range layerOrder {
		if layer == schema.ValidationLayerBatch {
			layers = append(layers, layerOutcome(layer, issues, engine.ruleDigest))
		} else {
			layers = append(layers, schema.LayerOutcome{Layer: layer, Status: schema.LayerStatusSkipped, RuleManifestDigest: engine.ruleDigest})
		}
	}
	result := engine.buildResult(ctx, schema.ValidationProfileAgentV2, layers, issues, "")
	result.Schema.Name = "IngestBatch"
	return result
}

func batchProblem(code schema.IssueCode, path, message, rule string) issue {
	value := problem(code, schema.ValidationLayerBatch, path, message, rule)
	value.errorType = schema.ValidationErrorTypeBatch
	value.scope = schema.ValidationScopeBatch
	return value
}

func mustProfile(registry ProfileRegistry, id schema.ValidationProfile) profiles.Descriptor {
	value, err := registry.Resolve(id)
	if err != nil {
		panic(err)
	}
	return value
}
