package validation

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CycloSec001/schema-go/v2/schema"
)

func pointer[T any](value T) *T { return &value }

var fixtureTime = time.Date(2026, 6, 21, 9, 0, 0, 123000000, time.UTC)

func agentEvent() schema.UnifiedEventV2 {
	return schema.UnifiedEventV2{
		Transport: schema.TransportMetadata{
			Source: &schema.TransportSource{Kind: pointer(schema.TransportSourceKindSIEMAgent), Name: pointer("siem-agent")},
			Agent:  &schema.TransportAgent{ID: pointer("agent-1"), Version: pointer("1.0.0")},
		},
		Event: schema.BusinessEvent{
			ID: schema.UUID("018f5e5c-1f5f-7000-8000-000000000001"), Kind: schema.EventKindLog, OccurredAt: fixtureTime,
			Domain: pointer(schema.EventDomainEndpoint), Type: pointer("linux.auditd"), SourceID: pointer("source-1"),
			Original: schema.OriginalEvidence{ContentType: schema.MediaType("text/plain"), Encoding: schema.OriginalEncodingUTF8, Payload: "execve", Truncated: false},
			Observer: &schema.Observer{ID: pointer("device-1"), Hostname: pointer("host-1"), OS: pointer("linux")},
		},
		Pipeline: schema.PipelineMetadata{
			Contract: schema.ContractMetadata{Name: schema.ContractName, Version: schema.ContractVersion}, Stage: schema.PipelineStageAgent,
			TraceID:    schema.TraceID("0123456789abcdef0123456789abcdef"),
			Processing: []schema.ProcessingRecord{{Stage: schema.PipelineStageAgent, Service: schema.ServiceMetadata{Name: "siem-agent", Version: "1.0.0"}, ProcessedAt: fixtureTime, Status: schema.ProcessingStatusSuccess}},
		},
		Enrichment: schema.EnrichmentMetadata{},
		Validation: schema.ValidationMetadata{},
	}
}

func ingressEvent() schema.UnifiedEventV2 {
	event := agentEvent()
	tenant := schema.TenantID("tenant-1")
	event.Transport.TenantID = &tenant
	event.Transport.IngestionID = pointer(schema.UUID("018f5e5c-1f5f-7000-8000-000000000002"))
	event.Transport.ReceivedAt = pointer(fixtureTime.Add(time.Second))
	event.Transport.Ingress = &schema.IngressMetadata{PeerIP: pointer(schema.IPAddress("192.0.2.1")), Protocol: pointer(schema.IngressProtocolHTTPS)}
	event.Transport.Auth = &schema.AuthMetadata{Method: pointer(schema.AuthenticationMethodAPIKey), PrincipalID: pointer("principal-1"), KeyID: pointer("key-1")}
	event.Pipeline.Stage = schema.PipelineStageIngested
	event.Pipeline.RootEventID = pointer(event.Event.ID)
	event.Pipeline.Processing = append(event.Pipeline.Processing, schema.ProcessingRecord{Stage: schema.PipelineStageIngested, Service: schema.ServiceMetadata{Name: "ingestion-api", Version: "2.0.0"}, ProcessedAt: fixtureTime.Add(time.Second), Status: schema.ProcessingStatusSuccess})
	return event
}

func parsedEvent() (schema.UnifiedEventV2, schema.UnifiedEventV2) {
	previous := ingressEvent()
	event := previous
	event.Event.Category = pointer(schema.EventCategoryProcess)
	event.Event.Action = pointer(schema.EventActionExecute)
	event.Event.Outcome = pointer(schema.EventOutcomeSuccess)
	event.Event.Process = &schema.Process{PID: pointer(int64(42)), Name: pointer("sh")}
	event.Pipeline.Stage = schema.PipelineStageParsed
	event.Pipeline.Processing = append(append([]schema.ProcessingRecord(nil), previous.Pipeline.Processing...), schema.ProcessingRecord{Stage: schema.PipelineStageParsed, Service: schema.ServiceMetadata{Name: "parsing-engine", Version: "2.0.0"}, ProcessedAt: fixtureTime.Add(2 * time.Second), Status: schema.ProcessingStatusSuccess})
	return previous, event
}

func enrichedEvent() (schema.UnifiedEventV2, schema.UnifiedEventV2) {
	_, previous := parsedEvent()
	event := previous
	event.Pipeline.Stage = schema.PipelineStageEnriched
	event.Pipeline.Processing = append(append([]schema.ProcessingRecord(nil), previous.Pipeline.Processing...), schema.ProcessingRecord{Stage: schema.PipelineStageEnriched, Service: schema.ServiceMetadata{Name: "enrichment-orchestrator", Version: "2.0.0"}, ProcessedAt: fixtureTime.Add(3 * time.Second), Status: schema.ProcessingStatusSuccess})
	event.Enrichment.Geo = []schema.GeoEnrichment{{EntityRef: "event.network.source.ip", IP: schema.IPAddress("192.0.2.2"), Country: pointer("IN"), Confidence: pointer(0.9)}}
	event.Enrichment.Runs = []schema.EnrichmentRun{{ID: schema.UUID("018f5e5c-1f5f-7000-8000-000000000003"), Type: schema.EnrichmentRunTypeGeo, Provider: "geo-fixture", Version: "1.0.0", EnrichedAt: fixtureTime.Add(3 * time.Second), Status: schema.EnrichmentRunStatusSuccess}}
	return previous, event
}

func contextFor(boundary schema.ValidationBoundary) Context {
	return NewContext(boundary, fixtureTime.Add(10*time.Second))
}

func TestFourProfilesAndMetadataProjection(t *testing.T) {
	engine := NewEngine()
	agent := agentEvent()
	agentResult := engine.Validate(context.Background(), agent, contextFor(schema.ValidationBoundaryAgent), schema.ValidationProfileAgentV2)
	assertStatus(t, agentResult, schema.ValidationResultStatusValid)
	metadata, err := engine.ProjectMetadata(agentResult)
	if err != nil {
		t.Fatal(err)
	}
	agent.Validation = metadata
	attestation := engine.VerifyAttestation(context.Background(), agent, contextFor(schema.ValidationBoundaryConsumerAttestation))
	assertStatus(t, attestation, schema.ValidationResultStatusValid)

	ingress := ingressEvent()
	ingressContext := contextFor(schema.ValidationBoundaryIngress)
	ingressContext.Auth = AuthContext{Established: true, TenantID: schema.TenantID("tenant-1"), PrincipalID: "principal-1", Method: schema.AuthenticationMethodAPIKey, AgentID: "agent-1"}
	ingressContext.Producer = schema.ServiceMetadata{Name: "ingestion-api", Version: "2.0.0"}
	ingressResult := engine.Validate(context.Background(), ingress, ingressContext, schema.ValidationProfileIngressV2)
	assertStatus(t, ingressResult, schema.ValidationResultStatusValid)

	previousParsed, parsed := parsedEvent()
	parsedContext := contextFor(schema.ValidationBoundaryParserOutput)
	parsedContext.Previous = &previousParsed
	parsedContext.Producer = schema.ServiceMetadata{Name: "parsing-engine", Version: "2.0.0"}
	parsedResult := engine.Validate(context.Background(), parsed, parsedContext, schema.ValidationProfileParsedV2)
	assertStatus(t, parsedResult, schema.ValidationResultStatusValidWithWarnings)
	if !hasWarning(parsedResult, "parse.parent_process_missing") {
		t.Fatalf("missing parsed warning: %+v", parsedResult.Warnings)
	}

	previousEnriched, enriched := enrichedEvent()
	enrichedContext := contextFor(schema.ValidationBoundaryEnricherOutput)
	enrichedContext.Previous = &previousEnriched
	enrichedContext.Producer = schema.ServiceMetadata{Name: "enrichment-orchestrator", Version: "2.0.0"}
	enrichedResult := engine.Validate(context.Background(), enriched, enrichedContext, schema.ValidationProfileEnrichedV2)
	assertStatus(t, enrichedResult, schema.ValidationResultStatusValid)
}

func TestScalarTaxonomyAndConstraintValidators(t *testing.T) {
	engine := NewEngine()
	tests := []struct {
		name string
		edit func(*schema.UnifiedEventV2)
		code schema.IssueCode
	}{
		{"uuid", func(event *schema.UnifiedEventV2) { event.Event.ID = "NOT-A-UUID" }, CodeUUIDInvalid},
		{"uuid version", func(event *schema.UnifiedEventV2) { event.Event.ID = "018f5e5c-1f5f-4000-8000-000000000001" }, CodeUUIDVersionInvalid},
		{"timestamp precision", func(event *schema.UnifiedEventV2) { event.Event.OccurredAt = fixtureTime.Add(time.Nanosecond) }, CodeTimestampInvalid},
		{"future timestamp", func(event *schema.UnifiedEventV2) { event.Event.OccurredAt = fixtureTime.Add(time.Hour) }, CodeTimestampFuture},
		{"severity", func(event *schema.UnifiedEventV2) { event.Event.Severity = pointer(schema.SourceSeverity("severe")) }, CodeSeverityInvalid},
		{"taxonomy", func(event *schema.UnifiedEventV2) { event.Event.Kind = schema.EventKind("incident") }, CodeTaxonomyInvalid},
		{"port", func(event *schema.UnifiedEventV2) {
			event.Event.Network = &schema.Network{Source: &schema.NetworkEndpoint{Port: pointer(70000)}}
		}, CodeRangeInvalid},
		{"atomic hash", func(event *schema.UnifiedEventV2) {
			event.Event.Process = &schema.Process{Hash: &schema.Hash{Algorithm: pointer("sha256")}}
		}, CodeAtomicObjectIncomplete},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := agentEvent()
			test.edit(&event)
			result := engine.Validate(context.Background(), event, contextFor(schema.ValidationBoundaryAgent), schema.ValidationProfileAgentV2)
			if !hasError(result, test.code) {
				t.Fatalf("expected %s: %+v", test.code, result.Errors)
			}
		})
	}
}

func TestUnknownFieldsDepthAndArrays(t *testing.T) {
	engine := NewEngine()
	event := agentEvent()
	data, _ := json.Marshal(event)
	data = bytes.Replace(data, []byte(`"event":{`), []byte(`"event":{"legacy_alias":true,`), 1)
	_, result := engine.ValidateJSON(context.Background(), data, contextFor(schema.ValidationBoundaryAgent), schema.ValidationProfileAgentV2)
	if !hasErrorAt(result, CodeUnknownField, "event.legacy_alias") {
		t.Fatalf("unknown field path missing: %+v", result.Errors)
	}

	event = agentEvent()
	event.Event.File = &schema.File{Hashes: []schema.FileHash{{Algorithm: "sha256", Value: "a"}, {Algorithm: "sha256", Value: "a"}}}
	result = engine.Validate(context.Background(), event, contextFor(schema.ValidationBoundaryAgent), schema.ValidationProfileAgentV2)
	if !hasError(result, CodeArrayDuplicate) {
		t.Fatalf("expected duplicate array error: %+v", result.Errors)
	}
}

func TestOwnershipAndTenantFailuresFailClosed(t *testing.T) {
	engine := NewEngine()
	previous, current := parsedEvent()
	current.Event.ID = schema.UUID("018f5e5c-1f5f-7000-8000-000000000099")
	ctx := contextFor(schema.ValidationBoundaryParserOutput)
	ctx.Previous = &previous
	result := engine.Validate(context.Background(), current, ctx, schema.ValidationProfileParsedV2)
	if !hasError(result, CodeImmutableModified) {
		t.Fatalf("expected immutable error: %+v", result.Errors)
	}

	ingress := ingressEvent()
	ingressContext := contextFor(schema.ValidationBoundaryIngress)
	ingressContext.Auth = AuthContext{Established: true, TenantID: schema.TenantID("tenant-2")}
	result = engine.Validate(context.Background(), ingress, ingressContext, schema.ValidationProfileIngressV2)
	if !hasError(result, CodeTenantMismatch) || dispositionFor(result, CodeTenantMismatch) != schema.DispositionSecurityQuarantine {
		t.Fatalf("tenant mismatch did not fail closed: %+v", result.Errors)
	}
}

func TestEnrichmentProvenanceRangesAndPlaceholders(t *testing.T) {
	engine := NewEngine()
	previous, event := enrichedEvent()
	event.Enrichment.Runs = nil
	event.Enrichment.Geo[0].Confidence = pointer(1.2)
	event.Enrichment.Geo[0].Country = pointer("Unknown")
	ctx := contextFor(schema.ValidationBoundaryEnricherOutput)
	ctx.Previous = &previous
	result := engine.Validate(context.Background(), event, ctx, schema.ValidationProfileEnrichedV2)
	for _, code := range []schema.IssueCode{CodeEnrichmentProvenanceMissing, CodeEnrichmentRangeInvalid, CodeEnrichmentPlaceholderForbidden} {
		if !hasError(result, code) {
			t.Fatalf("expected %s: %+v", code, result.Errors)
		}
	}
}

func TestBatchValidation(t *testing.T) {
	engine := NewEngine()
	event := agentEvent()
	result := engine.Validate(context.Background(), event, contextFor(schema.ValidationBoundaryAgent), schema.ValidationProfileAgentV2)
	metadata, _ := engine.ProjectMetadata(result)
	event.Validation = metadata
	batch := schema.IngestBatchV2{
		SchemaVersion: schema.ContractVersion, BatchID: schema.UUID("018f5e5c-1f5f-7000-8000-000000000010"),
		Tenant: schema.TenantClaim{ID: schema.TenantID("tenant-1")}, Agent: schema.AgentClaim{ID: "agent-1", Version: "1.0.0"},
		SentAt: fixtureTime, EventCount: 1, Events: []schema.UnifiedEventV2{event},
	}
	ctx := contextFor(schema.ValidationBoundaryIngress)
	ctx.Transport.SignatureRequired = true
	batchResult := engine.ValidateBatch(context.Background(), batch, ctx)
	if !hasError(batchResult, CodeBatchSignatureMissing) {
		t.Fatalf("expected missing signature: %+v", batchResult.Errors)
	}
	verified := true
	ctx.Transport.SignatureVerified = &verified
	batch.Signature = &schema.BatchSignature{Algorithm: schema.SignatureAlgorithmHMACSHA256, KeyID: "key-1", Value: schema.Base64URL("YWJj")}
	batchResult = engine.ValidateBatch(context.Background(), batch, ctx)
	assertStatus(t, batchResult, schema.ValidationResultStatusValid)
}

func TestMetadataInvariantAndAttestationTamper(t *testing.T) {
	engine := NewEngine()
	event := agentEvent()
	result := engine.Validate(context.Background(), event, contextFor(schema.ValidationBoundaryAgent), schema.ValidationProfileAgentV2)
	metadata, _ := engine.ProjectMetadata(result)
	event.Validation = metadata
	event.Validation.Status = schema.ValidationStatusValidWithWarnings
	attestation := engine.VerifyAttestation(context.Background(), event, contextFor(schema.ValidationBoundaryConsumerAttestation))
	if !hasError(attestation, CodeValidationMetadataInvalid) {
		t.Fatalf("expected metadata invariant failure: %+v", attestation.Errors)
	}
	event.Validation = metadata
	event.Event.Message = pointer("tampered")
	attestation = engine.VerifyAttestation(context.Background(), event, contextFor(schema.ValidationBoundaryConsumerAttestation))
	if !hasError(attestation, CodeHashMismatch) {
		t.Fatalf("expected hash mismatch: %+v", attestation.Errors)
	}
}

func TestDeterminismNoMutationMetricsAndSummary(t *testing.T) {
	metrics := NewMemoryMetrics()
	tracer := &recordingTracer{}
	engine := NewEngine(WithMetrics(metrics), WithTracer(tracer))
	event := agentEvent()
	before, _ := json.Marshal(event)
	first := engine.Validate(context.Background(), event, contextFor(schema.ValidationBoundaryAgent), schema.ValidationProfileAgentV2)
	second := engine.Validate(context.Background(), event, contextFor(schema.ValidationBoundaryAgent), schema.ValidationProfileAgentV2)
	firstJSON, _ := json.Marshal(first)
	secondJSON, _ := json.Marshal(second)
	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatalf("results are not deterministic\n%s\n%s", firstJSON, secondJSON)
	}
	after, _ := json.Marshal(event)
	if !bytes.Equal(before, after) {
		t.Fatal("validation mutated input")
	}
	snapshot := metrics.Snapshot()
	if len(snapshot.Runs) != 1 || tracer.started != 2 || tracer.ended != 2 {
		t.Fatalf("observability mismatch: %+v tracer=%+v", snapshot, tracer)
	}
	summary := Summary(first)
	if summary.Status != first.Status || summary.ErrorCount != len(first.Errors) {
		t.Fatalf("summary mismatch: %+v", summary)
	}
}

func TestDependencyUnavailable(t *testing.T) {
	ctx := contextFor(schema.ValidationBoundaryIngress)
	ctx.UnavailableDependency = "schema-registry"
	result := NewEngine().Validate(context.Background(), ingressEvent(), ctx, schema.ValidationProfileIngressV2)
	if result.Status != schema.ValidationResultStatusDependencyUnavailable || result.Errors[0].Retryability != schema.RetryabilityTransient {
		t.Fatalf("unexpected dependency result: %+v", result)
	}
}

type recordingTracer struct{ started, ended, issues int }
type recordingSpan struct{ owner *recordingTracer }

func (tracer *recordingTracer) Start(ctx context.Context, _ TraceAttributes) (context.Context, TraceSpan) {
	tracer.started++
	return ctx, recordingSpan{owner: tracer}
}
func (span recordingSpan) AddIssue(schema.ValidationLayer, schema.IssueCode, schema.ValidationIssueSeverity) {
	span.owner.issues++
}
func (span recordingSpan) End(schema.ValidationResultStatus) { span.owner.ended++ }

func assertStatus(t *testing.T, result schema.ValidationResult, want schema.ValidationResultStatus) {
	t.Helper()
	if result.Status != want {
		t.Fatalf("status=%s want=%s errors=%+v warnings=%+v", result.Status, want, result.Errors, result.Warnings)
	}
}

func hasError(result schema.ValidationResult, code schema.IssueCode) bool {
	for _, value := range result.Errors {
		if value.Code == code {
			return true
		}
	}
	return false
}

func hasErrorAt(result schema.ValidationResult, code schema.IssueCode, path string) bool {
	for _, value := range result.Errors {
		if value.Code == code && value.Path == path {
			return true
		}
	}
	return false
}

func hasWarning(result schema.ValidationResult, code schema.IssueCode) bool {
	for _, value := range result.Warnings {
		if value.Code == code {
			return true
		}
	}
	return false
}

func dispositionFor(result schema.ValidationResult, code schema.IssueCode) schema.Disposition {
	for _, value := range result.Errors {
		if value.Code == code {
			return value.Disposition
		}
	}
	return ""
}

var _ = reflect.DeepEqual
var _ = strings.Contains
