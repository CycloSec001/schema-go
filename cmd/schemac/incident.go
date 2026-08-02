package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/format"
	"sort"
	"strconv"
	"strings"
)

type incidentGenerationPolicy struct {
	RulesVersion           string
	OwnershipVersion       string
	ProfileContractVersion string
	ProfileStage           string
	ProfileBoundary        string
	Owner                  string
	Producers              []string
	Consumers              []string
	PrimaryConsumer        string
	ArtifactType           string
	SchemaVersion          string
	MaxBytes               int
	TimelineItems          int
	FindingRefs            int
	EntitySummaries        int
	HostSummaries          int
	UserSummaries          int
	NetworkSummaries       int
	MITREItems             int
	Recommendations        int
	AttackChainSteps       int
	EvidenceRefs           int
	EventRefs              int
	Confidence             findingNumberRange
	RiskScore              findingNumberRange
	SeverityMedium         float64
	SeverityHigh           float64
	SeverityCritical       float64
	ProfileDigest          string
	RuleDigest             string
	OwnershipDigest        string
	EventContractVersion   string
	FindingContractVersion string
	BundleVersion          string
	TaxonomyVersion        string
	GeneratorVersion       string
}

func loadIncidentGenerationPolicy(spec idl, governance governanceSources) (incidentGenerationPolicy, error) {
	artifact := mustArtifact(spec, "incident_v1")
	finding := mustArtifact(spec, "detection_finding_v1")
	var rules struct {
		Version   string `json:"version"`
		Timestamp struct {
			MaxPrecision string `json:"max_precision"`
		} `json:"timestamp"`
		Incident struct {
			Identity struct {
				ArtifactType  string `json:"artifact_type"`
				SchemaVersion string `json:"schema_version"`
				Owner         string `json:"owner"`
				Producer      string `json:"producer"`
				Consumer      string `json:"consumer"`
			} `json:"identity"`
			Limits struct {
				MaxBytes         int `json:"max_bytes"`
				TimelineItems    int `json:"timeline_items"`
				FindingRefs      int `json:"finding_refs"`
				EntitySummaries  int `json:"entity_summaries"`
				HostSummaries    int `json:"host_summaries"`
				UserSummaries    int `json:"user_summaries"`
				NetworkSummaries int `json:"network_summaries"`
				MITREItems       int `json:"mitre_items"`
				Recommendations  int `json:"recommendations"`
				AttackChainSteps int `json:"attack_chain_steps"`
				EvidenceRefs     int `json:"evidence_refs"`
				EventRefs        int `json:"event_refs"`
			} `json:"limits"`
			Ranges struct {
				Confidence findingNumberRange `json:"confidence"`
				RiskScore  findingNumberRange `json:"risk_score"`
			} `json:"ranges"`
			Severity struct {
				Medium   float64 `json:"medium"`
				High     float64 `json:"high"`
				Critical float64 `json:"critical"`
			} `json:"severity_cutoffs"`
		} `json:"incident"`
	}
	if err := json.Unmarshal(governance.Rules, &rules); err != nil {
		return incidentGenerationPolicy{}, fmt.Errorf("decode incident rules: %w", err)
	}
	var profiles struct {
		ContractVersion string `json:"contract_version"`
		Profiles        []struct {
			ID              string `json:"id"`
			ContractName    string `json:"contract_name"`
			ContractVersion string `json:"contract_version"`
			Stage           string `json:"stage"`
			Boundary        string `json:"boundary"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal(governance.Profiles, &profiles); err != nil {
		return incidentGenerationPolicy{}, fmt.Errorf("decode incident profiles: %w", err)
	}
	var profile *struct {
		ID              string `json:"id"`
		ContractName    string `json:"contract_name"`
		ContractVersion string `json:"contract_version"`
		Stage           string `json:"stage"`
		Boundary        string `json:"boundary"`
	}
	for index := range profiles.Profiles {
		if profiles.Profiles[index].ID == artifact.ValidationProfile {
			profile = &profiles.Profiles[index]
			break
		}
	}
	var ownership struct {
		Version  string `json:"version"`
		Policies []struct {
			ContractName    string   `json:"contract_name"`
			ContractVersion string   `json:"contract_version"`
			Owner           string   `json:"owner"`
			Producers       []string `json:"authorized_producers"`
			Consumers       []string `json:"authorized_consumers"`
			Immutable       bool     `json:"immutable_after_publication"`
		} `json:"contract_policies"`
	}
	if err := json.Unmarshal(governance.Ownership, &ownership); err != nil {
		return incidentGenerationPolicy{}, fmt.Errorf("decode incident ownership: %w", err)
	}
	var policy *struct {
		ContractName    string   `json:"contract_name"`
		ContractVersion string   `json:"contract_version"`
		Owner           string   `json:"owner"`
		Producers       []string `json:"authorized_producers"`
		Consumers       []string `json:"authorized_consumers"`
		Immutable       bool     `json:"immutable_after_publication"`
	}
	for index := range ownership.Policies {
		if ownership.Policies[index].ContractName == artifact.ContractName && ownership.Policies[index].ContractVersion == artifact.ContractVersion {
			policy = &ownership.Policies[index]
			break
		}
	}
	if profile == nil || policy == nil {
		return incidentGenerationPolicy{}, fmt.Errorf("incident profile or ownership policy is missing")
	}
	if rules.Timestamp.MaxPrecision != "microsecond" || rules.Incident.Identity.ArtifactType != artifact.ArtifactType || rules.Incident.Identity.SchemaVersion != artifact.ContractVersion || rules.Incident.Identity.Owner != policy.Owner || len(policy.Producers) != 1 || rules.Incident.Identity.Producer != policy.Producers[0] || !containsString(policy.Consumers, rules.Incident.Identity.Consumer) || !policy.Immutable || profile.ContractName != artifact.ContractName || profile.ContractVersion != artifact.ContractVersion || profile.Stage != "correlated" || profile.Boundary != "correlation_output" {
		return incidentGenerationPolicy{}, fmt.Errorf("incident governance sources are inconsistent")
	}
	limits := rules.Incident.Limits
	if rules.Version == "" || ownership.Version == "" || limits.MaxBytes <= 0 || limits.TimelineItems <= 0 || limits.FindingRefs <= 0 || limits.EntitySummaries <= 0 || limits.HostSummaries <= 0 || limits.UserSummaries <= 0 || limits.NetworkSummaries <= 0 || limits.MITREItems <= 0 || limits.Recommendations <= 0 || limits.AttackChainSteps <= 0 || limits.EvidenceRefs <= 0 || limits.EventRefs <= 0 {
		return incidentGenerationPolicy{}, fmt.Errorf("incident governance limits are incomplete")
	}
	profileDigest := sha256.Sum256(governance.Profiles)
	ruleDigest := sha256.Sum256(governance.Rules)
	ownershipDigest := sha256.Sum256(governance.Ownership)
	return incidentGenerationPolicy{
		RulesVersion: rules.Version, OwnershipVersion: ownership.Version,
		ProfileContractVersion: profiles.ContractVersion, ProfileStage: profile.Stage, ProfileBoundary: profile.Boundary,
		Owner: policy.Owner, Producers: append([]string(nil), policy.Producers...), Consumers: append([]string(nil), policy.Consumers...),
		PrimaryConsumer: rules.Incident.Identity.Consumer,
		ArtifactType:    rules.Incident.Identity.ArtifactType, SchemaVersion: rules.Incident.Identity.SchemaVersion,
		MaxBytes: limits.MaxBytes, TimelineItems: limits.TimelineItems, FindingRefs: limits.FindingRefs,
		EntitySummaries: limits.EntitySummaries, HostSummaries: limits.HostSummaries, UserSummaries: limits.UserSummaries,
		NetworkSummaries: limits.NetworkSummaries, MITREItems: limits.MITREItems, Recommendations: limits.Recommendations,
		AttackChainSteps: limits.AttackChainSteps, EvidenceRefs: limits.EvidenceRefs, EventRefs: limits.EventRefs,
		Confidence: rules.Incident.Ranges.Confidence, RiskScore: rules.Incident.Ranges.RiskScore,
		SeverityMedium: rules.Incident.Severity.Medium, SeverityHigh: rules.Incident.Severity.High, SeverityCritical: rules.Incident.Severity.Critical,
		ProfileDigest: hex.EncodeToString(profileDigest[:]), RuleDigest: hex.EncodeToString(ruleDigest[:]), OwnershipDigest: hex.EncodeToString(ownershipDigest[:]),
		EventContractVersion: spec.Version, FindingContractVersion: finding.ContractVersion,
		BundleVersion: spec.BundleVersion, TaxonomyVersion: spec.TaxonomyVersion, GeneratorVersion: spec.GeneratorVersion,
	}, nil
}

func buildIncidentFixture(spec idl, source []byte, governance governanceSources, policy incidentGenerationPolicy, schemaDocument []byte) (map[string]any, []byte, string, error) {
	artifact := mustArtifact(spec, "incident_v1")
	finding := mustArtifact(spec, "detection_finding_v1")
	idlDigest := sha256.Sum256(source)
	schemaDigest := sha256.Sum256(schemaDocument)
	ruleDigest := sha256.Sum256(governance.Rules)
	ownershipDigest := sha256.Sum256(governance.Ownership)
	incident := map[string]any{
		"artifact_type":  policy.ArtifactType,
		"schema_version": policy.SchemaVersion,
		"incident_id":    "018f5e5c-1f5f-7000-8000-000000000006",
		"tenant_id":      "tenant-conformance",
		"severity":       "high",
		"priority":       "p2",
		"confidence":     0.82,
		"status":         "investigating",
		"risk_score":     72,
		"created_at":     "2026-01-01T00:00:03Z",
		"updated_at":     "2026-01-01T00:00:04Z",
		"timeline": []any{
			map[string]any{"at": "2026-01-01T00:00:03Z", "kind": "incident_created", "summary": "Incident opened from correlated findings.", "finding_refs": []any{"018f5e5c-1f5f-7000-8000-000000000004"}, "entity_refs": []any{"user-conformance", "endpoint-conformance"}},
			map[string]any{"at": "2026-01-01T00:00:04Z", "kind": "triage", "summary": "Incident routed to platform consumers.", "finding_refs": []any{"018f5e5c-1f5f-7000-8000-000000000004"}, "entity_refs": []any{"endpoint-conformance"}},
		},
		"finding_refs": []any{map[string]any{
			"finding_id": "018f5e5c-1f5f-7000-8000-000000000004", "tenant_id": "tenant-conformance", "detected_at": "2026-01-01T00:00:02.12Z",
			"severity": "high", "confidence": 0.8, "rule_name": "Unseen process chain", "schema": map[string]any{"name": finding.ContractName, "version": finding.ContractVersion},
		}},
		"entities": []any{map[string]any{"id": "user-conformance", "type": "user", "name": "conformance-user", "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:04Z", "finding_count": 1}},
		"hosts":    []any{map[string]any{"hostname": "host-conformance", "os": "windows", "ip": "192.0.2.10", "finding_count": 1, "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:04Z"}},
		"users":    []any{map[string]any{"user_id": "user-conformance", "user_name": "conformance-user", "domain": "example", "privilege": "standard", "finding_count": 1, "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:04Z"}},
		"networks": []any{map[string]any{"source_ip": "192.0.2.10", "destination_ip": "203.0.113.10", "destination_port": 443, "protocol": "tcp", "direction": "outbound", "bytes_sent": 100, "bytes_received": 42}},
		"mitre": []any{map[string]any{
			"framework": "MITRE_ATTACK", "framework_version": "15.1", "matrix": "enterprise",
			"tactic":     map[string]any{"id": "TA0002", "name": "Execution"},
			"technique":  map[string]any{"id": "T1059", "name": "Command and Scripting Interpreter"},
			"confidence": 0.8,
		}},
		"correlation_rule": map[string]any{"id": "CDE-CORRELATION-001", "name": "Single finding incident alignment", "version": "1.0.0", "type": "reference_correlation", "tags": []any{"incident", "phase-3"}},
		"recommendations":  []any{map[string]any{"id": "review-incident", "action": "Review the referenced finding and affected entities.", "priority": 40, "category": "investigation"}},
		"attack_chain":     []any{map[string]any{"order": 1, "tactic_id": "TA0002", "tactic_name": "Execution", "technique_id": "T1059", "technique_name": "Command and Scripting Interpreter", "finding_refs": []any{"018f5e5c-1f5f-7000-8000-000000000004"}, "confidence": 0.8}},
		"evidence_refs":    []any{map[string]any{"type": "finding", "id": "018f5e5c-1f5f-7000-8000-000000000004", "description": "DetectionFindingV1 reference", "captured_at": "2026-01-01T00:00:02.12Z"}},
		"event_refs": []any{map[string]any{
			"tenant_id": "tenant-conformance", "event_id": "018f5e5c-1f5f-7000-8000-000000000002",
			"trace_id": "018f5e5c-1f5f-7000-8000-000000000003", "root_event_id": "018f5e5c-1f5f-7000-8000-000000000002",
			"occurred_at": "2026-01-01T00:00:00Z", "schema": map[string]any{"name": "UnifiedEvent", "version": spec.Version},
		}},
		"trace": map[string]any{"trace_id": "018f5e5c-1f5f-7000-8000-000000000003", "span_id": "incident-correlation-span", "parent_span_id": "ade-detection-span"},
		"versions": map[string]any{
			"artifact": map[string]any{
				"contract_name": artifact.ContractName, "contract_version": artifact.ContractVersion,
				"bundle_version": spec.BundleVersion, "taxonomy_version": spec.TaxonomyVersion,
				"generator_version": spec.GeneratorVersion, "idl_fingerprint": hex.EncodeToString(idlDigest[:]),
			},
			"correlation_version": "1.0.0", "validation_rules_version": policy.RulesVersion,
		},
		"ownership": map[string]any{
			"owner": policy.Owner, "policy_version": policy.OwnershipVersion, "authorized_producer": policy.Producers[0], "immutable": true,
		},
		"producer": map[string]any{
			"service": map[string]any{"name": policy.Producers[0], "version": "1.0.0"}, "produced_at": "2026-01-01T00:00:04Z", "profile": artifact.ValidationProfile,
		},
		"consumer": map[string]any{
			"allowed_services": stringSliceAny(policy.Consumers), "required_contract_version": artifact.ContractVersion,
		},
	}
	canonical, err := canonicalFixtureBytes(incident, artifact.CanonicalExcludedFields)
	if err != nil {
		return nil, nil, "", err
	}
	canonicalDigest := sha256.Sum256(canonical)
	canonicalHash := hex.EncodeToString(canonicalDigest[:])
	incident["validation"] = map[string]any{
		"status": "valid", "profile": artifact.ValidationProfile, "validated_at": "2026-01-01T00:00:04Z",
		"validator": map[string]any{"name": policy.Producers[0], "version": "1.0.0"},
		"schema":    map[string]any{"name": artifact.ContractName, "version": artifact.ContractVersion, "fingerprint": hex.EncodeToString(schemaDigest[:])},
		"issues":    []any{}, "warnings": []any{}, "normalizations": []any{}, "canonical_hash": canonicalHash,
	}
	incident["attestation"] = map[string]any{
		"profile": artifact.ValidationProfile, "attested_at": "2026-01-01T00:00:04Z",
		"attestor":       map[string]any{"name": policy.Producers[0], "version": "1.0.0"},
		"canonical_hash": canonicalHash, "schema_fingerprint": hex.EncodeToString(schemaDigest[:]),
		"rule_manifest_digest": hex.EncodeToString(ruleDigest[:]), "ownership_manifest_digest": hex.EncodeToString(ownershipDigest[:]),
	}
	return incident, canonical, canonicalHash, nil
}

func renderGoIncidentSupport(spec idl, source []byte, governance governanceSources, policy incidentGenerationPolicy, schemas map[string][]byte) ([]byte, error) {
	artifact := mustArtifact(spec, "incident_v1")
	schemaDigest := sha256.Sum256(schemas[artifact.Name])
	idlDigest := sha256.Sum256(source)
	ruleDigest := sha256.Sum256(governance.Rules)
	ownershipDigest := sha256.Sum256(governance.Ownership)
	profileDigest := sha256.Sum256(governance.Profiles)
	replacer := strings.NewReplacer(incidentTemplateReplacements(spec, artifact, policy, schemaDigest, idlDigest, ruleDigest, ownershipDigest, profileDigest)...)
	return format.Source([]byte(replacer.Replace(goIncidentSupportTemplate)))
}

func renderPythonIncidentSupport(spec idl, source []byte, governance governanceSources, policy incidentGenerationPolicy, schemas map[string][]byte) ([]byte, error) {
	artifact := mustArtifact(spec, "incident_v1")
	schemaDigest := sha256.Sum256(schemas[artifact.Name])
	idlDigest := sha256.Sum256(source)
	ruleDigest := sha256.Sum256(governance.Rules)
	ownershipDigest := sha256.Sum256(governance.Ownership)
	profileDigest := sha256.Sum256(governance.Profiles)
	replacer := strings.NewReplacer(incidentTemplateReplacements(spec, artifact, policy, schemaDigest, idlDigest, ruleDigest, ownershipDigest, profileDigest)...)
	return []byte(replacer.Replace(pythonIncidentSupportTemplate)), nil
}

func incidentTemplateReplacements(spec idl, artifact artifactRoot, policy incidentGenerationPolicy, schemaDigest, idlDigest, ruleDigest, ownershipDigest, profileDigest [32]byte) []string {
	return []string{
		"__TOPIC__", artifact.Topic,
		"__ARTIFACT_TYPE__", artifact.ArtifactType,
		"__CONTRACT_VERSION__", artifact.ContractVersion,
		"__PROFILE__", artifact.ValidationProfile,
		"__SUBJECT__", artifact.Subject,
		"__CONTRACT_NAME__", artifact.ContractName,
		"__SCHEMA_FINGERPRINT__", hex.EncodeToString(schemaDigest[:]),
		"__IDL_FINGERPRINT__", hex.EncodeToString(idlDigest[:]),
		"__RULE_MANIFEST_DIGEST__", hex.EncodeToString(ruleDigest[:]),
		"__OWNERSHIP_MANIFEST_DIGEST__", hex.EncodeToString(ownershipDigest[:]),
		"__PROFILE_MANIFEST_DIGEST__", hex.EncodeToString(profileDigest[:]),
		"__EVENT_CONTRACT_VERSION__", spec.Version,
		"__FINDING_CONTRACT_VERSION__", policy.FindingContractVersion,
		"__BUNDLE_VERSION__", spec.BundleVersion,
		"__TAXONOMY_VERSION__", spec.TaxonomyVersion,
		"__GENERATOR_VERSION__", spec.GeneratorVersion,
		"__RULES_VERSION__", policy.RulesVersion,
		"__OWNERSHIP_VERSION__", policy.OwnershipVersion,
		"__OWNER__", policy.Owner,
		"__PRODUCER__", policy.Producers[0],
		"__PRIMARY_CONSUMER__", policy.PrimaryConsumer,
		"__CONSUMERS_GO__", goStringSliceLiteral(policy.Consumers),
		"__CONSUMERS_PY__", pyStringTupleLiteral(policy.Consumers),
		"__APPROVAL_REFERENCE__", artifact.ApprovalReference,
		"__BUILD_PROVENANCE__", artifact.BuildProvenance,
		"__READER_RANGE__", artifact.ReaderVersionRange,
		"__WRITER_RANGE__", artifact.WriterVersionRange,
		"__OWNERSHIP_POLICY__", artifact.OwnershipPolicy,
		"__RULE_SET__", artifact.RuleSet,
		"__MAX_BYTES__", strconv.Itoa(policy.MaxBytes),
		"__TIMELINE_ITEMS__", strconv.Itoa(policy.TimelineItems),
		"__FINDING_REFS__", strconv.Itoa(policy.FindingRefs),
		"__ENTITY_SUMMARIES__", strconv.Itoa(policy.EntitySummaries),
		"__HOST_SUMMARIES__", strconv.Itoa(policy.HostSummaries),
		"__USER_SUMMARIES__", strconv.Itoa(policy.UserSummaries),
		"__NETWORK_SUMMARIES__", strconv.Itoa(policy.NetworkSummaries),
		"__MITRE_ITEMS__", strconv.Itoa(policy.MITREItems),
		"__RECOMMENDATIONS__", strconv.Itoa(policy.Recommendations),
		"__ATTACK_CHAIN_STEPS__", strconv.Itoa(policy.AttackChainSteps),
		"__EVIDENCE_REFS__", strconv.Itoa(policy.EvidenceRefs),
		"__EVENT_REFS__", strconv.Itoa(policy.EventRefs),
		"__CONFIDENCE_MIN__", formatPolicyNumber(policy.Confidence.Min),
		"__CONFIDENCE_MAX__", formatPolicyNumber(policy.Confidence.Max),
		"__RISK_MIN__", formatPolicyNumber(policy.RiskScore.Min),
		"__RISK_MAX__", formatPolicyNumber(policy.RiskScore.Max),
		"__SEVERITY_MEDIUM__", formatPolicyNumber(policy.SeverityMedium),
		"__SEVERITY_HIGH__", formatPolicyNumber(policy.SeverityHigh),
		"__SEVERITY_CRITICAL__", formatPolicyNumber(policy.SeverityCritical),
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func stringSliceAny(values []string) []any {
	result := make([]any, len(values))
	for index, value := range values {
		result[index] = value
	}
	return result
}

func goStringSliceLiteral(values []string) string {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = strconv.Quote(value)
	}
	return "[]string{" + strings.Join(quoted, ", ") + "}"
}

func pyStringTupleLiteral(values []string) string {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = strconv.Quote(value)
	}
	if len(quoted) == 1 {
		return "(" + quoted[0] + ",)"
	}
	return "(" + strings.Join(quoted, ", ") + ")"
}

func sortedArtifactNames(spec idl) []string {
	names := make([]string, len(spec.Artifacts))
	for index, artifact := range spec.Artifacts {
		names[index] = artifact.Name
	}
	sort.Strings(names)
	return names
}
