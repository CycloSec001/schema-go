package validation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	ownershipsource "github.com/CycloSec001/schema-go/v2/ownership"
	"github.com/CycloSec001/schema-go/v2/profiles"
	"github.com/CycloSec001/schema-go/v2/rules"
	"github.com/CycloSec001/schema-go/v2/schema"
)

var layerOrder = [...]schema.ValidationLayer{
	schema.ValidationLayerTransport,
	schema.ValidationLayerAuthentication,
	schema.ValidationLayerBatch,
	schema.ValidationLayerSchema,
	schema.ValidationLayerBusiness,
	schema.ValidationLayerSecurity,
	schema.ValidationLayerEnrichment,
	schema.ValidationLayerOutput,
}

type Engine struct {
	profiles   ProfileRegistry
	taxonomy   TaxonomyProvider
	hasher     CanonicalHasher
	metrics    Metrics
	tracer     Tracer
	rules      rules.Manifest
	ownership  ownershipsource.Manifest
	ruleDigest schema.SHA256Digest
}

func NewEngine(options ...Option) *Engine {
	ruleManifest, err := rules.Current()
	if err != nil {
		panic(err)
	}
	ownershipManifest, err := ownershipsource.Current()
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(append(append(profiles.Source(), rules.Source()...), ownershipsource.Source()...))
	engine := &Engine{
		profiles: profileRegistry{}, taxonomy: generatedTaxonomy{}, hasher: CanonicalJSONHasher{},
		metrics: noopMetrics{}, tracer: noopTracer{}, rules: ruleManifest, ownership: ownershipManifest,
		ruleDigest: schema.SHA256Digest(hex.EncodeToString(digest[:])),
	}
	for _, option := range options {
		option(engine)
	}
	return engine
}

func (engine *Engine) Validate(ctx context.Context, event schema.UnifiedEventV2, validationContext Context, profileID schema.ValidationProfile) schema.ValidationResult {
	started := time.Now()
	descriptor, err := engine.profiles.Resolve(profileID)
	if err != nil {
		return engine.internalResult(validationContext, profileID, CodeInternalProfileUnknown, err.Error())
	}
	validationContext = normalizeContext(validationContext, descriptor)
	if validationContext.UnavailableDependency != "" {
		return engine.dependencyResult(validationContext, profileID)
	}
	ctx, span := engine.tracer.Start(ctx, traceAttributes(event, validationContext, profileID))
	_ = ctx
	allIssues := make([]issue, 0)
	layers := make([]schema.LayerOutcome, 0, len(layerOrder))
	for _, layer := range layerOrder {
		if !layerEnabled(descriptor, layer) {
			layers = append(layers, schema.LayerOutcome{Layer: layer, Status: schema.LayerStatusSkipped, RuleManifestDigest: engine.ruleDigest})
			continue
		}
		layerIssues := engine.runLayer(layer, event, validationContext, descriptor)
		for index := range layerIssues {
			layerIssues[index].index = len(allIssues) + index
		}
		allIssues = append(allIssues, layerIssues...)
		outcome := layerOutcome(layer, layerIssues, engine.ruleDigest)
		layers = append(layers, outcome)
		engine.metrics.ObserveLayer(LayerMetric{Profile: profileID, Layer: layer, Status: outcome.Status})
	}
	hash, hashErr := engine.hasher.Hash(event)
	if hashErr != nil {
		value := problem(CodeInternalFailure, schema.ValidationLayerOutput, "validation.canonical_hash", "canonical hash calculation failed", "canonical.hash")
		value.errorType = schema.ValidationErrorTypeInternal
		value.retry = schema.RetryabilitySafeReplay
		value.disposition = schema.DispositionOperationalQuarantine
		allIssues = append(allIssues, value)
	}
	result := engine.buildResult(validationContext, profileID, layers, allIssues, hash)
	elapsed := time.Since(started)
	for _, value := range result.Errors {
		engine.metrics.ObserveIssue(IssueMetric{Profile: profileID, Layer: value.Layer, Code: value.Code, Severity: schema.ValidationIssueSeverityError})
		span.AddIssue(value.Layer, value.Code, schema.ValidationIssueSeverityError)
	}
	for _, value := range result.Warnings {
		engine.metrics.ObserveIssue(IssueMetric{Profile: profileID, Layer: value.Layer, Code: value.Code, Severity: schema.ValidationIssueSeverityWarning})
		span.AddIssue(value.Layer, value.Code, schema.ValidationIssueSeverityWarning)
	}
	engine.metrics.ObserveRun(RunMetric{Boundary: result.Boundary, Profile: profileID, Status: result.Status, ValidatorVersion: ValidatorVersion, Duration: elapsed})
	span.End(result.Status)
	return result
}

func (engine *Engine) ValidateJSON(ctx context.Context, data []byte, validationContext Context, profile schema.ValidationProfile) (schema.UnifiedEventV2, schema.ValidationResult) {
	validationContext.RawDocument = append([]byte(nil), data...)
	codec := schema.JSONSerializer[schema.UnifiedEventV2]{}
	event, err := codec.Unmarshal(data)
	if err != nil {
		descriptor, profileErr := engine.profiles.Resolve(profile)
		rawIssues := inspectRawDocument(data, engine.rules.Limits.NestingDepth)
		if profileErr == nil && len(rawIssues) > 0 {
			validationContext = normalizeContext(validationContext, descriptor)
			layers := make([]schema.LayerOutcome, 0, len(layerOrder))
			for _, layer := range layerOrder {
				if layer == schema.ValidationLayerSchema {
					layers = append(layers, layerOutcome(layer, rawIssues, engine.ruleDigest))
				} else {
					layers = append(layers, schema.LayerOutcome{Layer: layer, Status: schema.LayerStatusSkipped, RuleManifestDigest: engine.ruleDigest})
				}
			}
			return event, engine.buildResult(validationContext, profile, layers, rawIssues, "")
		}
		result := engine.internalResult(validationContext, profile, CodeUnknownField, "document does not match the strict UnifiedEventV2 JSON binding")
		result.Errors[0].ErrorType = schema.ValidationErrorTypeSchema
		result.Errors[0].Layer = schema.ValidationLayerSchema
		result.Errors[0].Retryability = schema.RetryabilityNever
		result.Errors[0].Disposition = schema.DispositionReject
		return event, result
	}
	return event, engine.Validate(ctx, event, validationContext, profile)
}

func (engine *Engine) ValidateLayer(_ context.Context, layer schema.ValidationLayer, event schema.UnifiedEventV2, validationContext Context, profileID schema.ValidationProfile) schema.LayerOutcome {
	descriptor, err := engine.profiles.Resolve(profileID)
	if err != nil || !layerEnabled(descriptor, layer) {
		return schema.LayerOutcome{Layer: layer, Status: schema.LayerStatusSkipped, RuleManifestDigest: engine.ruleDigest}
	}
	validationContext = normalizeContext(validationContext, descriptor)
	return layerOutcome(layer, engine.runLayer(layer, event, validationContext, descriptor), engine.ruleDigest)
}

func (engine *Engine) runLayer(layer schema.ValidationLayer, event schema.UnifiedEventV2, ctx Context, descriptor profiles.Descriptor) []issue {
	switch layer {
	case schema.ValidationLayerTransport:
		return engine.validateTransport(ctx)
	case schema.ValidationLayerAuthentication:
		return validateAuthentication(event, ctx)
	case schema.ValidationLayerBatch:
		return nil
	case schema.ValidationLayerSchema:
		document := eventDocument(event)
		issues := validateRequired(document, descriptor)
		issues = append(issues, inspectRawDocument(ctx.RawDocument, engine.rules.Limits.NestingDepth)...)
		issues = append(issues, validateUUID("event.id", event.Event.ID, true, ctx.AllowLegacyEventID)...)
		if event.Transport.IngestionID != nil {
			issues = append(issues, validateUUID("transport.ingestion_id", *event.Transport.IngestionID, false, false)...)
		}
		issues = append(issues, validateSchemaIdentity(event, ctx)...)
		issues = append(issues, validateCollections(event, engine.rules)...)
		issues = append(issues, validateExtensions(event, engine.rules)...)
		return issues
	case schema.ValidationLayerBusiness:
		return append(validateBusiness(event, ctx, descriptor.ID, engine.rules, engine.taxonomy), profileWarnings(event, descriptor.ID)...)
	case schema.ValidationLayerSecurity:
		return validateSecurity(event, ctx, descriptor, engine.ownership)
	case schema.ValidationLayerEnrichment:
		return validateEnrichment(event, engine.rules, engine.taxonomy, effectiveTaxonomyVersion(ctx))
	case schema.ValidationLayerOutput:
		return engine.validateOutput(event, ctx, descriptor.ID)
	default:
		return nil
	}
}

func (engine *Engine) validateTransport(ctx Context) []issue {
	var issues []issue
	if ctx.Transport.BodyBytes > engine.rules.Limits.EventBytes {
		issues = append(issues, problem(CodeTransportTooLarge, schema.ValidationLayerTransport, "$", "event exceeds the one-event byte limit", "transport.event_size"))
	}
	if ctx.Transport.ContentType != "" && ctx.Transport.ContentType != "application/json" && ctx.Transport.ContentType != "application/avro" {
		issues = append(issues, problem(CodeTransportUnsupportedContentType, schema.ValidationLayerTransport, "content-type", "content type has no declared decoder", "transport.content_type"))
	}
	return issues
}

func validateAuthentication(event schema.UnifiedEventV2, ctx Context) []issue {
	if !ctx.Auth.Established {
		value := problem(CodeAuthenticationMissing, schema.ValidationLayerAuthentication, "$", "authenticated context is required", "auth.required")
		value.scope = schema.ValidationScopeRequest
		return []issue{value}
	}
	var issues []issue
	if ctx.Auth.TenantID == "" {
		issues = append(issues, problem(CodeAuthenticationTenantUnbound, schema.ValidationLayerAuthentication, "transport.tenant_id", "authenticated principal is not bound to a tenant", "auth.tenant"))
	}
	if event.Transport.Agent != nil && event.Transport.Agent.ID != nil && ctx.Auth.AgentID != "" && *event.Transport.Agent.ID != ctx.Auth.AgentID {
		issues = append(issues, problem(CodeAuthenticationAgentMismatch, schema.ValidationLayerAuthentication, "transport.agent.id", "agent does not match authenticated identity", "auth.agent"))
	}
	return issues
}

func (engine *Engine) validateOutput(event schema.UnifiedEventV2, ctx Context, profile schema.ValidationProfile) []issue {
	var issues []issue
	if ctx.Destination.RequiredProfile != "" && ctx.Destination.RequiredProfile != profile {
		issues = append(issues, problem(CodeProfileInvalid, schema.ValidationLayerOutput, "validation.profile", "profile is not permitted for destination", "output.profile"))
	}
	if ctx.Destination.MaxBytes > 0 {
		data, _ := json.Marshal(event)
		if len(data) > ctx.Destination.MaxBytes {
			issues = append(issues, problem(CodeOutputSizeExceeded, schema.ValidationLayerOutput, "$", "encoded event exceeds destination size", "output.size"))
		}
	}
	if event.Transport.TenantID != nil && ctx.Transport.KafkaKey != "" {
		expected := string(*event.Transport.TenantID) + ":" + string(event.Event.ID)
		if ctx.Transport.KafkaKey != expected {
			issues = append(issues, problem(CodeOutputKeyMismatch, schema.ValidationLayerOutput, "kafka.key", "Kafka key does not match tenant and event ID", "output.kafka_key"))
		}
	}
	if len(ctx.Transport.Headers) > 0 {
		issues = append(issues, validateKafkaHeaders(event, ctx)...)
	}
	if ctx.Destination.Topic != "" && event.Event.Domain != nil && strings.Contains(ctx.Destination.Topic, ".raw.v2.") && !strings.HasSuffix(ctx.Destination.Topic, "."+string(*event.Event.Domain)) {
		issues = append(issues, problem(CodeOutputDomainTopicMismatch, schema.ValidationLayerOutput, "event.domain", "event domain does not match raw topic suffix", "output.domain_topic"))
	}
	return issues
}

func validateKafkaHeaders(event schema.UnifiedEventV2, ctx Context) []issue {
	var issues []issue
	want := schema.CanonicalKafkaHeaderNames()
	if len(ctx.Transport.Headers) != len(want) {
		issues = append(issues, problem(CodeOutputHeaderMismatch, schema.ValidationLayerOutput, "kafka.headers", "canonical event requires exactly six headers", "output.header_count"))
	}
	for _, name := range want {
		if _, exists := ctx.Transport.Headers[name]; !exists {
			issues = append(issues, problem(CodeOutputHeaderMismatch, schema.ValidationLayerOutput, "kafka.headers."+string(name), "required Kafka header is absent", "output.header_required"))
		}
	}
	for name := range ctx.Transport.Headers {
		known := false
		for _, allowed := range want {
			known = known || name == allowed
		}
		if !known {
			issues = append(issues, problem(CodeOutputHeaderMismatch, schema.ValidationLayerOutput, "kafka.headers."+string(name), "application header is not in the frozen allow-list", "output.header_forbidden"))
		}
	}
	compareHeader := func(name schema.KafkaHeaderName, expected string) {
		if actual, exists := ctx.Transport.Headers[name]; exists && actual != expected {
			issues = append(issues, problem(CodeOutputHeaderMismatch, schema.ValidationLayerOutput, "kafka.headers."+string(name), "Kafka header does not match canonical value", "output.header_value"))
		}
	}
	compareHeader(schema.KafkaHeaderSchemaVersion, string(event.Pipeline.Contract.Version))
	compareHeader(schema.KafkaHeaderTraceID, string(event.Pipeline.TraceID))
	if event.Transport.TenantID != nil {
		compareHeader(schema.KafkaHeaderTenantID, string(*event.Transport.TenantID))
	}
	if len(event.Pipeline.Processing) > 0 {
		compareHeader(schema.KafkaHeaderProducer, event.Pipeline.Processing[len(event.Pipeline.Processing)-1].Service.Name)
	}
	if ctx.Schema.SchemaID != 0 {
		compareHeader(schema.KafkaHeaderSchemaID, strconv.FormatInt(ctx.Schema.SchemaID, 10))
	}
	return issues
}

func profileWarnings(event schema.UnifiedEventV2, profile schema.ValidationProfile) []issue {
	var issues []issue
	switch profile {
	case schema.ValidationProfileAgentV2:
		if event.Event.Original.Truncated {
			issues = append(issues, warning("source.raw_truncated", schema.ValidationLayerBusiness, "event.original.truncated", "original evidence was intentionally truncated", "source.truncated"))
		}
		if event.Event.Domain == nil || event.Event.Type == nil {
			issues = append(issues, warning("source.taxonomy_unresolved", schema.ValidationLayerBusiness, "event.domain", "domain or type awaits ingress adapter resolution", "source.taxonomy"))
		}
		if event.Event.Observer == nil || event.Event.Observer.ID == nil || event.Event.Observer.Hostname == nil {
			issues = append(issues, warning("source.observer_incomplete", schema.ValidationLayerBusiness, "event.observer", "observer identity is incomplete", "source.observer"))
		}
	case schema.ValidationProfileIngressV2:
		if event.Event.Original.Truncated {
			issues = append(issues, warning("ingress.raw_truncated", schema.ValidationLayerBusiness, "event.original.truncated", "explicitly truncated evidence was accepted", "ingress.truncated"))
		}
		if event.Event.SourceID == nil {
			issues = append(issues, warning("ingress.source_id_missing", schema.ValidationLayerBusiness, "event.source_id", "vendor-native source ID is absent", "ingress.source_id"))
		}
	case schema.ValidationProfileParsedV2:
		if event.Event.Process != nil && event.Event.Process.Parent == nil {
			issues = append(issues, warning("parse.parent_process_missing", schema.ValidationLayerBusiness, "event.process.parent", "process has no parent context", "parse.parent"))
		}
		if event.Event.Observer == nil || event.Event.Observer.OS == nil {
			issues = append(issues, warning("parse.os_missing", schema.ValidationLayerBusiness, "event.observer.os", "observer OS is absent", "parse.os"))
		}
	case schema.ValidationProfileEnrichedV2:
		for _, run := range event.Enrichment.Runs {
			if run.Status == schema.EnrichmentRunStatusPartial {
				issues = append(issues, warning("enrichment.partial", schema.ValidationLayerEnrichment, "enrichment.runs", "an enrichment completed partially", "enrichment.partial"))
			}
			if run.Status == schema.EnrichmentRunStatusFailed {
				issues = append(issues, warning("enrichment.failed_noncritical", schema.ValidationLayerEnrichment, "enrichment.runs", "a noncritical enrichment failed", "enrichment.failed"))
			}
		}
	}
	return issues
}

func (engine *Engine) buildResult(ctx Context, profile schema.ValidationProfile, layers []schema.LayerOutcome, issues []issue, hash schema.SHA256Digest) schema.ValidationResult {
	sortIssues(issues)
	limitReached := len(issues) > engine.rules.IssueLimit
	if limitReached {
		marker := warning(CodeIssueLimitReached, schema.ValidationLayerOutput, "$", "validation issue limit was reached", "validation.issue_limit")
		if engine.rules.IssueLimit == 1 {
			issues = []issue{marker}
		} else {
			issues = append(issues[:engine.rules.IssueLimit-1], marker)
		}
	}
	errors := make([]schema.ValidationError, 0)
	warnings := make([]schema.ValidationWarning, 0)
	for _, value := range issues {
		if value.warning {
			warnings = append(warnings, schema.ValidationWarning{Code: value.code, Layer: value.layer, Profile: profile, Path: value.path, Message: value.message, Scope: value.scope, RuleID: value.ruleID, RuleVersion: ValidatorVersion, Continuation: schema.ContinuationContinue})
		} else {
			errors = append(errors, schema.ValidationError{Code: value.code, ErrorType: value.errorType, Layer: value.layer, Profile: profile, Path: value.path, Message: value.message, Scope: value.scope, Retryability: value.retry, Disposition: value.disposition, RuleID: value.ruleID, RuleVersion: ValidatorVersion})
		}
	}
	status := schema.ValidationResultStatusValid
	if len(errors) > 0 {
		status = schema.ValidationResultStatusInvalid
	} else if len(warnings) > 0 {
		status = schema.ValidationResultStatusValidWithWarnings
	}
	result := schema.ValidationResult{
		Status: status, Profile: profile, Boundary: ctx.Boundary,
		Validator:    schema.ValidatorMetadata{Name: ValidatorName, Version: ValidatorVersion},
		RuleManifest: schema.RuleManifestMetadata{Digest: engine.ruleDigest},
		Schema:       schema.SchemaMetadata{Name: schema.ContractName, Version: schema.ContractVersion, Fingerprint: schema.IDLFingerprint},
		Taxonomy:     schema.TaxonomyMetadata{Version: effectiveTaxonomyVersion(ctx)},
		StartedAt:    ctx.ClockInstant, ValidatedAt: ctx.ClockInstant, Layers: layers,
		Errors: errors, Warnings: warnings, Normalizations: []schema.ValidationNormalizationRecord{}, IssueLimitReached: limitReached,
	}
	if hash != "" {
		result.CanonicalHash = &hash
	}
	return result
}

func (engine *Engine) internalResult(ctx Context, profile schema.ValidationProfile, code schema.IssueCode, message string) schema.ValidationResult {
	if ctx.ClockInstant.IsZero() {
		ctx.ClockInstant = time.Unix(0, 0).UTC()
	}
	value := problem(code, schema.ValidationLayerSchema, "$", message, "internal")
	value.errorType = schema.ValidationErrorTypeInternal
	value.retry = schema.RetryabilitySafeReplay
	value.disposition = schema.DispositionOperationalQuarantine
	return engine.buildResult(ctx, profile, nil, []issue{value}, "")
}

func (engine *Engine) dependencyResult(ctx Context, profile schema.ValidationProfile) schema.ValidationResult {
	value := problem(CodeDependencyUnavailable, schema.ValidationLayerSchema, "$", "required validation dependency is unavailable", "dependency.required")
	value.errorType = schema.ValidationErrorTypeDependency
	value.retry = schema.RetryabilityTransient
	value.disposition = schema.DispositionOperationalQuarantine
	result := engine.buildResult(ctx, profile, nil, []issue{value}, "")
	result.Status = schema.ValidationResultStatusDependencyUnavailable
	return result
}

func layerOutcome(layer schema.ValidationLayer, issues []issue, digest schema.SHA256Digest) schema.LayerOutcome {
	result := schema.LayerOutcome{Layer: layer, Status: schema.LayerStatusPassed, RulesEvaluated: 1, RuleManifestDigest: digest}
	for _, value := range issues {
		if value.warning {
			result.WarningCount++
		} else {
			result.ErrorCount++
		}
	}
	if result.ErrorCount > 0 {
		result.Status = schema.LayerStatusFailed
	} else if result.WarningCount > 0 {
		result.Status = schema.LayerStatusPassedWithWarnings
	}
	return result
}

func layerEnabled(profile profiles.Descriptor, layer schema.ValidationLayer) bool {
	for _, enabled := range profile.EnabledLayers {
		if enabled == layer {
			return true
		}
	}
	return false
}

func normalizeContext(ctx Context, profile profiles.Descriptor) Context {
	if ctx.ClockInstant.IsZero() {
		ctx.ClockInstant = time.Unix(0, 0).UTC()
	} else {
		ctx.ClockInstant = ctx.ClockInstant.UTC()
	}
	if ctx.Boundary == "" {
		ctx.Boundary = profile.Boundary
	}
	if ctx.TaxonomyVersion == "" {
		ctx.TaxonomyVersion = schema.TaxonomyVersion
	}
	return ctx
}

func traceAttributes(event schema.UnifiedEventV2, ctx Context, profile schema.ValidationProfile) TraceAttributes {
	return TraceAttributes{Boundary: ctx.Boundary, Profile: profile, ValidatorVersion: ValidatorVersion, SchemaName: event.Pipeline.Contract.Name, SchemaVersion: event.Pipeline.Contract.Version, SchemaFingerprint: ctx.Schema.IDLFingerprint}
}

func sortIssues(issues []issue) {
	ordinal := map[schema.ValidationLayer]int{}
	for index, layer := range layerOrder {
		ordinal[layer] = index
	}
	sort.SliceStable(issues, func(i, j int) bool {
		if ordinal[issues[i].layer] != ordinal[issues[j].layer] {
			return ordinal[issues[i].layer] < ordinal[issues[j].layer]
		}
		if issues[i].path != issues[j].path {
			return issues[i].path < issues[j].path
		}
		if issues[i].code != issues[j].code {
			return issues[i].code < issues[j].code
		}
		return issues[i].index < issues[j].index
	})
}

var _ Validator = (*Engine)(nil)
var _ = fmt.Sprintf
