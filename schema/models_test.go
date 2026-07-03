package schema

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func ptr[T any](value T) *T { return &value }

func completeEvent() UnifiedEventV2 {
	now := time.Date(2026, 6, 21, 8, 30, 0, 123000000, time.UTC)
	return UnifiedEventV2{
		Transport: TransportMetadata{
			TenantID: ptr(TenantID("tenant-1")), IngestionID: ptr(UUID("018f5e5c-1f5f-7000-8000-000000000001")), ReceivedAt: &now,
			Source:  &TransportSource{Kind: ptr(TransportSourceKindSIEMAgent), Name: ptr("siem-agent")},
			Agent:   &TransportAgent{ID: ptr("agent-1"), Version: ptr("1.2.3"), Labels: map[string]string{"ring": "stable"}},
			Batch:   &EventBatch{ID: ptr(UUID("018f5e5c-1f5f-7000-8000-000000000002")), Index: ptr(0), Count: ptr(1), SentAt: &now},
			Ingress: &IngressMetadata{PeerIP: ptr(IPAddress("192.0.2.1")), Protocol: ptr(IngressProtocolHTTPS)},
			Auth:    &AuthMetadata{Method: ptr(AuthenticationMethodAPIKey), PrincipalID: ptr("principal-1"), KeyID: ptr("key-1")},
		},
		Event: BusinessEvent{
			ID: UUID("018f5e5c-1f5f-7000-8000-000000000003"), Kind: EventKindLog, OccurredAt: now,
			Domain: ptr(EventDomainEndpoint), Type: ptr("linux.auditd"), Category: ptr(EventCategoryProcess),
			Action: ptr(EventActionExecute), Outcome: ptr(EventOutcomeSuccess), Severity: ptr(SourceSeverityNotice),
			Original:   OriginalEvidence{ContentType: MediaType("text/plain"), Encoding: OriginalEncodingUTF8, Payload: "execve", Truncated: false},
			Actor:      &Actor{ID: ptr("user-1"), Type: ptr(EntityTypeUser), Privilege: ptr(PrivilegeStandard)},
			Target:     &Target{ID: ptr("process-42"), Type: ptr(EntityTypeProcess)},
			Observer:   &Observer{ID: ptr("device-1"), Hostname: ptr("host-1")},
			Process:    &Process{PID: ptr(int64(42)), Name: ptr("sh"), Hash: &Hash{Algorithm: ptr("sha256"), Value: ptr(strings.Repeat("a", 64))}},
			Network:    &Network{Source: &NetworkEndpoint{IP: ptr(IPAddress("192.0.2.2")), Port: ptr(443)}, TransportProtocol: ptr(TransportProtocolTCP)},
			Extensions: map[string]json.RawMessage{"cyclosec.audit": json.RawMessage(`{"record_type":"EXECVE"}`)},
		},
		Pipeline: PipelineMetadata{
			Contract: ContractMetadata{Name: ContractName, Version: ContractVersion}, Stage: PipelineStageIngested,
			TraceID: TraceID("0123456789abcdef0123456789abcdef"), RootEventID: ptr(UUID("018f5e5c-1f5f-7000-8000-000000000003")),
			Processing: []ProcessingRecord{{Stage: PipelineStageIngested, Service: ServiceMetadata{Name: "ingestion-api", Version: "2.0.0"}, ProcessedAt: now, Status: ProcessingStatusSuccess}},
		},
		Enrichment: EnrichmentMetadata{},
		Validation: ValidationMetadata{
			Status: ValidationStatusValid, Profile: ValidationProfileIngressV2, ValidatedAt: now,
			Validator: ValidatorMetadata{Name: "fixture", Version: "2.0.0"},
			Schema:    SchemaMetadata{Name: ContractName, Version: ContractVersion, Fingerprint: IDLFingerprint},
			Issues:    []ValidationIssue{}, Warnings: []IssueCode{}, Normalizations: []NormalizationRecord{}, CanonicalHash: SHA256Digest(strings.Repeat("b", 64)),
		},
	}
}

func TestUnifiedEventV2StrictJSONRoundTrip(t *testing.T) {
	codec := JSONSerializer[UnifiedEventV2]{}
	want := completeEvent()
	data, err := codec.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{`"transport"`, `"event"`, `"pipeline"`, `"enrichment"`, `"validation"`} {
		if !bytes.Contains(data, []byte(root)) {
			t.Fatalf("missing required root %s: %s", root, data)
		}
	}
	got, err := codec.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch\nwant: %#v\n got: %#v", want, got)
	}
}

func TestOptionalFieldsAreAbsentRatherThanZeroValues(t *testing.T) {
	event := completeEvent()
	event.Event.Process = nil
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"process":`)) {
		t.Fatalf("optional process was serialized: %s", data)
	}
}

func TestStrictJSONRejectsUnknownAndMultipleValues(t *testing.T) {
	codec := JSONSerializer[UnifiedEventV2]{}
	data, _ := codec.Marshal(completeEvent())
	data = bytes.Replace(data, []byte(`"event":{`), []byte(`"event":{"legacy_alias":true,`), 1)
	if _, err := codec.Unmarshal(data); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("expected unknown-field error, got %v", err)
	}
	valid, _ := codec.Marshal(completeEvent())
	if _, err := codec.Unmarshal(append(valid, valid...)); err == nil || !strings.Contains(err.Error(), "multiple values") {
		t.Fatalf("expected multiple-value error, got %v", err)
	}
}

func TestIngestBatchAndAcknowledgementRoundTrip(t *testing.T) {
	now := time.Date(2026, 6, 21, 8, 30, 0, 0, time.UTC)
	batch := IngestBatchV2{
		SchemaVersion: ContractVersion, BatchID: UUID("018f5e5c-1f5f-7000-8000-000000000004"),
		Tenant: TenantClaim{ID: TenantID("tenant-1")}, Agent: AgentClaim{ID: "agent-1", Version: "1.2.3"},
		Signature: &BatchSignature{Algorithm: SignatureAlgorithmHMACSHA256, KeyID: "key-1", Value: Base64URL("YWJj")},
		SentAt:    now, EventCount: 1, Events: []UnifiedEventV2{completeEvent()},
	}
	data, err := (JSONSerializer[IngestBatchV2]{}).Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	got, err := (JSONSerializer[IngestBatchV2]{}).Unmarshal(data)
	if err != nil || !reflect.DeepEqual(got, batch) {
		t.Fatalf("batch round trip: %v, equal=%v", err, reflect.DeepEqual(got, batch))
	}
	ack := IngestAcknowledgementV2{BatchID: batch.BatchID, Status: BatchAcknowledgementStatusAccepted, AcceptedCount: 1, Results: []EventResult{{EventID: string(batch.Events[0].Event.ID), Status: EventResultStatusAccepted}}}
	ackData, _ := (JSONSerializer[IngestAcknowledgementV2]{}).Marshal(ack)
	if _, err := (JSONSerializer[IngestAcknowledgementV2]{}).Unmarshal(ackData); err != nil {
		t.Fatal(err)
	}
}

func TestAllGeneratedModelTypesAreJSONSerializable(t *testing.T) {
	models := []any{
		UnifiedEventV2{}, TransportMetadata{}, TransportSource{}, TransportAgent{}, EventBatch{}, IngressMetadata{}, AuthMetadata{},
		BusinessEvent{}, OriginalEvidence{}, EventLog{}, EventSource{}, Actor{}, Target{}, Observer{}, Process{}, ParentProcess{}, Hash{}, File{}, FileHash{},
		Network{}, NetworkEndpoint{}, Cloud{}, CloudResource{}, Registry{}, Memory{}, Device{}, PipelineMetadata{}, ContractMetadata{}, ProcessingRecord{},
		ServiceMetadata{}, DroppedField{}, EnrichmentMetadata{}, GeoEnrichment{}, NetworkEnrichment{}, FileEnrichment{}, AssetEnrichment{}, ThreatEnrichment{},
		MITREMapping{}, MITREItem{}, ThreatIndicator{}, BehaviorEnrichment{}, RiskEnrichment{}, RiskFactor{}, EnrichmentRun{}, ValidationMetadata{}, ValidatorMetadata{},
		SchemaMetadata{}, ValidationIssue{}, NormalizationRecord{}, IngestBatchV2{}, TenantClaim{}, AgentClaim{}, BatchSignature{}, IngestAcknowledgementV2{}, EventResult{},
		ValidationError{}, ValidationWarning{}, ValidationResult{}, RuleManifestMetadata{}, TaxonomyMetadata{}, LayerOutcome{}, ValidationNormalizationRecord{}, ArtifactMetadata{}, ValidationSummary{}, RegistrySchema{},
	}
	for _, model := range models {
		t.Run(reflect.TypeOf(model).Name(), func(t *testing.T) {
			data, err := json.Marshal(model)
			if err != nil {
				t.Fatal(err)
			}
			out := reflect.New(reflect.TypeOf(model)).Interface()
			if err := json.Unmarshal(data, out); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidationRuntimeMetadataShapes(t *testing.T) {
	now := time.Date(2026, 6, 21, 8, 30, 0, 0, time.UTC)
	result := ValidationResult{
		Status: ValidationResultStatusInvalid, Profile: ValidationProfileIngressV2, Boundary: ValidationBoundaryIngress,
		Validator: ValidatorMetadata{Name: "fixture", Version: "2.0.0"}, RuleManifest: RuleManifestMetadata{Digest: SHA256Digest("rules")},
		Schema: SchemaMetadata{Name: ContractName, Version: ContractVersion, Fingerprint: IDLFingerprint}, Taxonomy: TaxonomyMetadata{Version: TaxonomyVersion},
		StartedAt: now, ValidatedAt: now, Layers: []LayerOutcome{},
		Errors:   []ValidationError{{Code: IssueCode("schema.required_missing"), ErrorType: ValidationErrorTypeSchema, Layer: ValidationLayerSchema, Profile: ValidationProfileIngressV2, Path: "event.id", Message: "required field is absent", Scope: ValidationScopeField, Retryability: RetryabilityNever, Disposition: DispositionReject, RuleID: "required", RuleVersion: "2.0.0"}},
		Warnings: []ValidationWarning{}, Normalizations: []ValidationNormalizationRecord{}, IssueLimitReached: false,
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("raw payload")) || !bytes.Contains(data, []byte(`"error_type":"schema_error"`)) {
		t.Fatalf("unexpected validation result JSON: %s", data)
	}
}

type fakeResolver struct{ descriptor RegistrySchema }

func (f fakeResolver) ResolveByID(context.Context, string, int64) (RegistrySchema, error) {
	return f.descriptor, nil
}

func (f fakeResolver) ResolveByFingerprint(context.Context, string, SerializationFormat, SHA256Digest) (RegistrySchema, error) {
	return f.descriptor, nil
}

func TestRegistryAndVersionMetadata(t *testing.T) {
	var resolver SchemaResolver = fakeResolver{descriptor: RegistrySchema{Subject: UnifiedEventV2Subject, ContractVersion: ContractVersion}}
	resolved, err := resolver.ResolveByID(context.Background(), UnifiedEventV2Subject, 42)
	if err != nil || resolved.Subject != UnifiedEventV2Subject {
		t.Fatalf("resolver: %+v, %v", resolved, err)
	}
	metadata := CurrentArtifactMetadata()
	if metadata.ContractVersion != ContractVersion || metadata.TaxonomyVersion != TaxonomyVersion || len(metadata.IDLFingerprint) != 64 {
		t.Fatalf("metadata mismatch: %+v", metadata)
	}
	if IngestBatchV2Subject != "cyclosec.ingest-batch-v2" {
		t.Fatalf("unexpected batch subject: %s", IngestBatchV2Subject)
	}
}

func TestFrozenKafkaHeaders(t *testing.T) {
	want := [6]KafkaHeaderName{KafkaHeaderContentType, KafkaHeaderSchemaID, KafkaHeaderSchemaVersion, KafkaHeaderTraceID, KafkaHeaderTenantID, KafkaHeaderProducer}
	if got := CanonicalKafkaHeaderNames(); got != want {
		t.Fatalf("header allow-list mismatch: %v", got)
	}
}
