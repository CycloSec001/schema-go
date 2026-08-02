package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/format"
	"math"
	"sort"
	"strconv"
	"strings"
)

type findingNumberRange struct {
	Min float64 `json:"min"`
	Max float64 `json:"max"`
}

type findingGenerationPolicy struct {
	RulesVersion           string
	OwnershipVersion       string
	ProfileContractVersion string
	ProfileStage           string
	ProfileBoundary        string
	Owner                  string
	Producers              []string
	Consumers              []string
	ArtifactType           string
	SchemaVersion          string
	MaxBytes               int
	ExplanationBytes       int
	TimelineItems          int
	TagItems               int
	MITREItems             int
	ModelVersions          int
	BaselineDimensions     int
	IOCDetails             int
	Recommendations        int
	Score                  findingNumberRange
	Confidence             findingNumberRange
	Drift                  findingNumberRange
	Trust                  findingNumberRange
	SeverityMedium         float64
	SeverityHigh           float64
	SeverityCritical       float64
	RiskLowMax             float64
	RiskMediumMax          float64
	RiskHighMax            float64
	ProfileDigest          string
	RuleDigest             string
	OwnershipDigest        string
	EventContractVersion   string
	BundleVersion          string
	TaxonomyVersion        string
	GeneratorVersion       string
}

func loadFindingGenerationPolicy(spec idl, governance governanceSources) (findingGenerationPolicy, error) {
	artifact := mustArtifact(spec, "detection_finding_v1")
	var rules struct {
		Version   string `json:"version"`
		Timestamp struct {
			MaxPrecision string `json:"max_precision"`
		} `json:"timestamp"`
		RiskBoundaries struct {
			Low    float64 `json:"low_max_exclusive"`
			Medium float64 `json:"medium_max_exclusive"`
			High   float64 `json:"high_max_exclusive"`
		} `json:"risk_boundaries"`
		Finding struct {
			Identity struct {
				ArtifactType  string `json:"artifact_type"`
				SchemaVersion string `json:"schema_version"`
				Owner         string `json:"owner"`
				Producer      string `json:"producer"`
				Consumer      string `json:"consumer"`
			} `json:"identity"`
			Limits struct {
				MaxBytes           int `json:"max_bytes"`
				ExplanationBytes   int `json:"explanation_bytes"`
				TimelineItems      int `json:"timeline_items"`
				TagItems           int `json:"tag_items"`
				MITREItems         int `json:"mitre_items"`
				ModelVersions      int `json:"model_versions"`
				BaselineDimensions int `json:"baseline_dimensions"`
				IOCDetails         int `json:"ioc_details"`
				Recommendations    int `json:"recommendations"`
			} `json:"limits"`
			Ranges struct {
				Score      findingNumberRange `json:"score"`
				Confidence findingNumberRange `json:"confidence"`
				Drift      findingNumberRange `json:"drift"`
				Trust      findingNumberRange `json:"trust"`
			} `json:"ranges"`
			Severity struct {
				Medium   float64 `json:"medium"`
				High     float64 `json:"high"`
				Critical float64 `json:"critical"`
			} `json:"severity_cutoffs"`
		} `json:"finding"`
	}
	if err := json.Unmarshal(governance.Rules, &rules); err != nil {
		return findingGenerationPolicy{}, fmt.Errorf("decode finding rules: %w", err)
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
		return findingGenerationPolicy{}, fmt.Errorf("decode finding profiles: %w", err)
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
		return findingGenerationPolicy{}, fmt.Errorf("decode finding ownership: %w", err)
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
		return findingGenerationPolicy{}, fmt.Errorf("finding profile or ownership policy is missing")
	}
	if rules.Timestamp.MaxPrecision != "microsecond" || rules.Finding.Identity.ArtifactType != artifact.ArtifactType || rules.Finding.Identity.SchemaVersion != artifact.ContractVersion || rules.Finding.Identity.Owner != policy.Owner || len(policy.Producers) != 1 || rules.Finding.Identity.Producer != policy.Producers[0] || len(policy.Consumers) != 1 || rules.Finding.Identity.Consumer != policy.Consumers[0] || !policy.Immutable || profile.ContractName != artifact.ContractName || profile.ContractVersion != artifact.ContractVersion || profile.Stage != "detected" || profile.Boundary != "detection_output" {
		return findingGenerationPolicy{}, fmt.Errorf("finding governance sources are inconsistent")
	}
	limits := rules.Finding.Limits
	if rules.Version == "" || ownership.Version == "" || limits.MaxBytes <= 0 || limits.ExplanationBytes <= 0 || limits.TimelineItems <= 0 || limits.TagItems <= 0 || limits.MITREItems <= 0 || limits.ModelVersions <= 0 || limits.BaselineDimensions <= 0 || limits.IOCDetails <= 0 || limits.Recommendations <= 0 {
		return findingGenerationPolicy{}, fmt.Errorf("finding governance limits are incomplete")
	}
	profileDigest := sha256.Sum256(governance.Profiles)
	ruleDigest := sha256.Sum256(governance.Rules)
	ownershipDigest := sha256.Sum256(governance.Ownership)
	return findingGenerationPolicy{
		RulesVersion: rules.Version, OwnershipVersion: ownership.Version,
		ProfileContractVersion: profiles.ContractVersion, ProfileStage: profile.Stage, ProfileBoundary: profile.Boundary,
		Owner: policy.Owner, Producers: append([]string(nil), policy.Producers...), Consumers: append([]string(nil), policy.Consumers...),
		ArtifactType: rules.Finding.Identity.ArtifactType, SchemaVersion: rules.Finding.Identity.SchemaVersion,
		MaxBytes: limits.MaxBytes, ExplanationBytes: limits.ExplanationBytes, TimelineItems: limits.TimelineItems,
		TagItems: limits.TagItems, MITREItems: limits.MITREItems, ModelVersions: limits.ModelVersions,
		BaselineDimensions: limits.BaselineDimensions, IOCDetails: limits.IOCDetails, Recommendations: limits.Recommendations,
		Score: rules.Finding.Ranges.Score, Confidence: rules.Finding.Ranges.Confidence, Drift: rules.Finding.Ranges.Drift, Trust: rules.Finding.Ranges.Trust,
		SeverityMedium: rules.Finding.Severity.Medium, SeverityHigh: rules.Finding.Severity.High, SeverityCritical: rules.Finding.Severity.Critical,
		RiskLowMax: rules.RiskBoundaries.Low, RiskMediumMax: rules.RiskBoundaries.Medium, RiskHighMax: rules.RiskBoundaries.High,
		ProfileDigest: hex.EncodeToString(profileDigest[:]), RuleDigest: hex.EncodeToString(ruleDigest[:]), OwnershipDigest: hex.EncodeToString(ownershipDigest[:]),
		EventContractVersion: spec.Version, BundleVersion: spec.BundleVersion, TaxonomyVersion: spec.TaxonomyVersion, GeneratorVersion: spec.GeneratorVersion,
	}, nil
}

func buildDetectionFindingFixture(spec idl, source []byte, governance governanceSources, policy findingGenerationPolicy, schemaDocument []byte) (map[string]any, []byte, string, error) {
	artifact := mustArtifact(spec, "detection_finding_v1")
	idlDigest := sha256.Sum256(source)
	schemaDigest := sha256.Sum256(schemaDocument)
	ruleDigest := sha256.Sum256(governance.Rules)
	ownershipDigest := sha256.Sum256(governance.Ownership)
	finding := map[string]any{
		"artifact_type":  policy.ArtifactType,
		"schema_version": policy.SchemaVersion,
		"finding_id":     "018f5e5c-1f5f-7000-8000-000000000004",
		"tenant_id":      "tenant-conformance",
		"event_ref": map[string]any{
			"tenant_id":     "tenant-conformance",
			"event_id":      "018f5e5c-1f5f-7000-8000-000000000002",
			"trace_id":      "018f5e5c-1f5f-7000-8000-000000000003",
			"root_event_id": "018f5e5c-1f5f-7000-8000-000000000002",
			"occurred_at":   "2026-01-01T00:00:00Z",
			"schema":        map[string]any{"name": "UnifiedEvent", "version": spec.Version},
		},
		"event_type": "process_execution",
		"entities": map[string]any{
			"user_id":             "user-conformance",
			"endpoint_id":         "endpoint-conformance",
			"hostname":            "host-conformance",
			"process_name":        "conformance.exe",
			"destination_ip":      "203.0.113.10",
			"destination_port":    443,
			"source_ip":           "192.0.2.10",
			"session_id":          "session-conformance",
			"process_id":          "process-conformance",
			"parent_process_id":   "parent-process-conformance",
			"parent_process_name": "parent.exe",
		},
		"detected_at":             "2026-01-01T00:00:02.12Z",
		"anomaly_score":           65,
		"confidence":              0.8,
		"severity":                "high",
		"explanation":             "A previously unseen process chain exceeded its bounded baseline (Δ).",
		"contributing_dimensions": []any{"process.process_chain"},
		"dimension_scores":        map[string]any{"process.process_chain": 5},
		"ioc": map[string]any{
			"matched": true,
			"details": []any{map[string]any{"type": "ipv4", "value": "203.0.113.10", "source": "cyclosec-threat-intel", "confidence": 0.9}},
		},
		"drift_score": 0.2,
		"trust_score": 85,
		"baseline_snapshot": map[string]any{
			"captured_at":  "2026-01-01T00:00:01Z",
			"window_start": "2025-12-02T00:00:00Z",
			"window_end":   "2026-01-01T00:00:00Z",
			"dimensions": []any{map[string]any{
				"name": "process.process_chain", "baseline_value": 0, "observed_value": 1, "deviation": 5, "sample_count": 9007199254740993,
			}},
		},
		"score_breakdown": map[string]any{"weighted_deviation": 5, "ioc_signal": 0.9, "epsilon": 1e-7, "negative_zero": math.Copysign(0, -1)},
		"detector":        map[string]any{"name": "cyclosec-ade", "service_version": "1.0.0", "model_version": "ade-statistical-v1"},
		"risk": map[string]any{
			"score": 65, "level": "medium", "factors": []any{map[string]any{"name": "process_chain", "contribution": 5}},
		},
		"timeline": []any{
			map[string]any{"at": "2026-01-01T00:00:00Z", "kind": "source_event", "summary": "Referenced event occurred.", "entity_refs": []any{"process-conformance"}},
			map[string]any{"at": "2026-01-01T00:00:02.12Z", "kind": "detection", "summary": "ADE produced the finding.", "entity_refs": []any{"process-conformance", "user-conformance"}},
		},
		"rule": map[string]any{
			"id": "ADE-PROCESS-CHAIN-001", "name": "Unseen process chain", "version": "1.0.0", "type": "behavioral",
			"tags": []any{"ade", "process"},
			"mitre": []any{map[string]any{
				"framework": "MITRE_ATTACK", "framework_version": "15.1", "matrix": "enterprise",
				"tactic":     map[string]any{"id": "TA0002", "name": "Execution"},
				"technique":  map[string]any{"id": "T1059", "name": "Command and Scripting Interpreter"},
				"confidence": 0.8,
			}},
		},
		"model_versions": []any{
			map[string]any{"name": "ade-statistical", "version": "1.0.0"},
			map[string]any{"name": "baseline", "version": "2026.01"},
		},
		"recommendations": []any{map[string]any{"id": "review-process-chain", "action": "Review the referenced process chain.", "priority": 50}},
		"trace": map[string]any{
			"trace_id": "018f5e5c-1f5f-7000-8000-000000000003", "root_event_id": "018f5e5c-1f5f-7000-8000-000000000002",
			"span_id": "ade-detection-span", "parent_span_id": "ade-input-span",
		},
		"versions": map[string]any{
			"artifact": map[string]any{
				"contract_name": artifact.ContractName, "contract_version": artifact.ContractVersion,
				"bundle_version": spec.BundleVersion, "taxonomy_version": spec.TaxonomyVersion,
				"generator_version": spec.GeneratorVersion, "idl_fingerprint": hex.EncodeToString(idlDigest[:]),
			},
			"detection_version": "1.0.0", "validation_rules_version": policy.RulesVersion,
		},
		"ownership": map[string]any{
			"owner": policy.Owner, "policy_version": policy.OwnershipVersion, "authorized_producer": policy.Producers[0], "immutable": true,
		},
		"producer": map[string]any{
			"service": map[string]any{"name": policy.Producers[0], "version": "1.0.0"}, "produced_at": "2026-01-01T00:00:02.12Z", "profile": artifact.ValidationProfile,
		},
		"consumer": map[string]any{
			"allowed_services": []any{policy.Consumers[0]}, "required_contract_version": artifact.ContractVersion,
		},
	}
	canonical, err := canonicalFixtureBytes(finding, artifact.CanonicalExcludedFields)
	if err != nil {
		return nil, nil, "", err
	}
	canonicalDigest := sha256.Sum256(canonical)
	canonicalHash := hex.EncodeToString(canonicalDigest[:])
	finding["validation"] = map[string]any{
		"status": "valid", "profile": artifact.ValidationProfile, "validated_at": "2026-01-01T00:00:02.12Z",
		"validator": map[string]any{"name": policy.Producers[0], "version": "1.0.0"},
		"schema":    map[string]any{"name": artifact.ContractName, "version": artifact.ContractVersion, "fingerprint": hex.EncodeToString(schemaDigest[:])},
		"issues":    []any{}, "warnings": []any{}, "normalizations": []any{}, "canonical_hash": canonicalHash,
	}
	finding["attestation"] = map[string]any{
		"profile": artifact.ValidationProfile, "attested_at": "2026-01-01T00:00:02.12Z",
		"attestor":       map[string]any{"name": policy.Producers[0], "version": "1.0.0"},
		"canonical_hash": canonicalHash, "schema_fingerprint": hex.EncodeToString(schemaDigest[:]),
		"rule_manifest_digest": hex.EncodeToString(ruleDigest[:]), "ownership_manifest_digest": hex.EncodeToString(ownershipDigest[:]),
	}
	return finding, canonical, canonicalHash, nil
}

func canonicalFixtureBytes(value map[string]any, excluded []string) ([]byte, error) {
	covered := make(map[string]any, len(value))
	for key, item := range value {
		covered[key] = item
	}
	for _, field := range excluded {
		delete(covered, field)
	}
	var encoded bytes.Buffer
	if err := writeCanonicalValue(&encoded, covered); err != nil {
		return nil, err
	}
	return encoded.Bytes(), nil
}

// writeCanonicalValue implements the generated cross-language canonical JSON
// renderer: sorted UTF-8 keys, minimal JSON strings, finite fixed-form numbers,
// and negative zero normalized to zero.
func writeCanonicalValue(destination *bytes.Buffer, value any) error {
	switch typed := value.(type) {
	case nil:
		destination.WriteString("null")
	case bool:
		destination.WriteString(strconv.FormatBool(typed))
	case string:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return err
		}
		encoded = bytes.ReplaceAll(encoded, []byte(`\u003c`), []byte("<"))
		encoded = bytes.ReplaceAll(encoded, []byte(`\u003e`), []byte(">"))
		encoded = bytes.ReplaceAll(encoded, []byte(`\u0026`), []byte("&"))
		destination.Write(encoded)
	case float64:
		if typed == 0 {
			destination.WriteByte('0')
			return nil
		}
		if typed != typed || typed > 1.7976931348623157e308 || typed < -1.7976931348623157e308 {
			return fmt.Errorf("canonical number is not finite")
		}
		destination.WriteString(strconv.FormatFloat(typed, 'f', -1, 64))
	case int:
		destination.WriteString(strconv.Itoa(typed))
	case int64:
		destination.WriteString(strconv.FormatInt(typed, 10))
	case json.Number:
		if strings.ContainsAny(string(typed), ".eE") {
			numeric, err := strconv.ParseFloat(string(typed), 64)
			if err != nil {
				return err
			}
			if numeric == 0 {
				destination.WriteByte('0')
			} else {
				destination.WriteString(strconv.FormatFloat(numeric, 'f', -1, 64))
			}
		} else {
			destination.WriteString(string(typed))
		}
	case []any:
		destination.WriteByte('[')
		for index, item := range typed {
			if index > 0 {
				destination.WriteByte(',')
			}
			if err := writeCanonicalValue(destination, item); err != nil {
				return err
			}
		}
		destination.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		destination.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				destination.WriteByte(',')
			}
			if err := writeCanonicalValue(destination, key); err != nil {
				return err
			}
			destination.WriteByte(':')
			if err := writeCanonicalValue(destination, typed[key]); err != nil {
				return err
			}
		}
		destination.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical value %T", value)
	}
	return nil
}

func renderCompatibilityMetadata(spec idl, source []byte, artifactName string) ([]byte, error) {
	artifact := mustArtifact(spec, artifactName)
	digest := sha256.Sum256(source)
	status := "initial_release"
	from := "unreleased " + artifact.Root + " scaffold"
	strategy := "complete-in-place"
	if artifactName == "incident_v1" {
		from = "platform alignment scaffold"
		strategy = "prepare-platform-contract"
	}
	document := map[string]any{
		"artifact":                      artifact.Name,
		"contract_name":                 artifact.ContractName,
		"contract_version":              artifact.ContractVersion,
		"compatibility":                 "BACKWARD_TRANSITIVE",
		"status":                        status,
		"requires_unpublished_baseline": artifact.RequiresUnpublishedSubject,
		"scaffold_compatible":           false,
		"reader_version_range":          artifact.ReaderVersionRange,
		"writer_version_range":          artifact.WriterVersionRange,
		"canonical_excluded_fields":     artifact.CanonicalExcludedFields,
		"idl_fingerprint":               hex.EncodeToString(digest[:]),
		"migration": map[string]any{
			"from":                            from,
			"to":                              artifact.ContractVersion,
			"strategy":                        strategy,
			"breaking_for_released_contracts": false,
			"requires_unpublished_baseline":   artifact.RequiresUnpublishedSubject,
			"scaffold_compatible":             false,
		},
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func renderCompatibilityDescriptorIndex(spec idl, source []byte, descriptors map[string][]byte) ([]byte, error) {
	digest := sha256.Sum256(source)
	names := make([]string, 0, len(descriptors))
	for name := range descriptors {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := make([]map[string]any, 0, len(names))
	for _, name := range names {
		artifact := mustArtifact(spec, name)
		contentDigest := sha256.Sum256(descriptors[name])
		entries = append(entries, map[string]any{
			"artifact":      name,
			"contract":      artifact.ContractName,
			"version":       artifact.ContractVersion,
			"subject":       artifact.Subject,
			"path":          "generated/compatibility/" + name + ".json",
			"sha256":        hex.EncodeToString(contentDigest[:]),
			"compatibility": "BACKWARD_TRANSITIVE",
		})
	}
	document := map[string]any{
		"bundle_version":  spec.BundleVersion,
		"idl_fingerprint": hex.EncodeToString(digest[:]),
		"descriptors":     entries,
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func renderDerivedArtifactDocs(spec idl, source []byte, artifactName string) ([]byte, error) {
	artifact := mustArtifact(spec, artifactName)
	types := map[string]typeDef{}
	for _, typ := range spec.Types {
		types[typ.Name] = typ
	}
	reachable := reachableTypes(artifact.Root, types)
	names := make([]string, 0, len(reachable))
	for name := range reachable {
		names = append(names, name)
	}
	sort.Strings(names)
	digest := sha256.Sum256(source)
	var b strings.Builder
	b.WriteString("<!-- Code generated by schemac; DO NOT EDIT. -->\n")
	fmt.Fprintf(&b, "# %s generated contract\n\n", artifact.Root)
	fmt.Fprintf(&b, "- Contract: `%s` `%s`\n", artifact.ContractName, artifact.ContractVersion)
	fmt.Fprintf(&b, "- Registry subject: `%s`\n", artifact.Subject)
	fmt.Fprintf(&b, "- Kafka topic: `%s`\n", artifact.Topic)
	fmt.Fprintf(&b, "- Kafka key fields: `%s`\n", strings.Join(artifact.KeyFields, ":"))
	fmt.Fprintf(&b, "- Validation profile: `%s`\n", artifact.ValidationProfile)
	fmt.Fprintf(&b, "- Canonical exclusions: `%s`\n", strings.Join(artifact.CanonicalExcludedFields, "`, `"))
	fmt.Fprintf(&b, "- IDL fingerprint: `%s`\n\n", hex.EncodeToString(digest[:]))
	b.WriteString("Canonical JSON covers every root field except the complete validation and attestation objects. The canonical SHA-256 is carried by both objects. The generated validators enforce identity, reference consistency, bounded scores and collections, temporal ordering, ownership, version, schema fingerprint, producer/consumer, and attestation invariants.\n\n")
	b.WriteString("## Generated types\n\n")
	for _, name := range names {
		fmt.Fprintf(&b, "### `%s`\n\n", name)
		b.WriteString("| JSON field | Semantic type | Required |\n|---|---|---|\n")
		for _, field := range types[name].Fields {
			optional, _ := field[3].(bool)
			required := "yes"
			if optional {
				required = "no"
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", field[2].(string), field[1].(string), required)
		}
		b.WriteString("\n")
	}
	return []byte(b.String()), nil
}

func renderGoDetectionFindingSupport(spec idl, source []byte, governance governanceSources, policy findingGenerationPolicy, schemas map[string][]byte) ([]byte, error) {
	artifact := mustArtifact(spec, "detection_finding_v1")
	schemaDigest := sha256.Sum256(schemas[artifact.Name])
	idlDigest := sha256.Sum256(source)
	ruleDigest := sha256.Sum256(governance.Rules)
	ownershipDigest := sha256.Sum256(governance.Ownership)
	profileDigest := sha256.Sum256(governance.Profiles)
	template := goDetectionFindingSupportTemplate
	replacer := strings.NewReplacer(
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
		"__BUNDLE_VERSION__", spec.BundleVersion,
		"__TAXONOMY_VERSION__", spec.TaxonomyVersion,
		"__GENERATOR_VERSION__", spec.GeneratorVersion,
		"__RULES_VERSION__", policy.RulesVersion,
		"__OWNERSHIP_VERSION__", policy.OwnershipVersion,
		"__OWNER__", policy.Owner,
		"__PRODUCER__", policy.Producers[0],
		"__CONSUMER__", policy.Consumers[0],
		"__APPROVAL_REFERENCE__", artifact.ApprovalReference,
		"__BUILD_PROVENANCE__", artifact.BuildProvenance,
		"__READER_RANGE__", artifact.ReaderVersionRange,
		"__WRITER_RANGE__", artifact.WriterVersionRange,
		"__OWNERSHIP_POLICY__", artifact.OwnershipPolicy,
		"__RULE_SET__", artifact.RuleSet,
		"__MAX_BYTES__", strconv.Itoa(policy.MaxBytes),
		"__EXPLANATION_BYTES__", strconv.Itoa(policy.ExplanationBytes),
		"__TIMELINE_ITEMS__", strconv.Itoa(policy.TimelineItems),
		"__TAG_ITEMS__", strconv.Itoa(policy.TagItems),
		"__MITRE_ITEMS__", strconv.Itoa(policy.MITREItems),
		"__MODEL_VERSIONS__", strconv.Itoa(policy.ModelVersions),
		"__BASELINE_DIMENSIONS__", strconv.Itoa(policy.BaselineDimensions),
		"__IOC_DETAILS__", strconv.Itoa(policy.IOCDetails),
		"__RECOMMENDATIONS__", strconv.Itoa(policy.Recommendations),
		"__SCORE_MIN__", formatPolicyNumber(policy.Score.Min),
		"__SCORE_MAX__", formatPolicyNumber(policy.Score.Max),
		"__CONFIDENCE_MIN__", formatPolicyNumber(policy.Confidence.Min),
		"__CONFIDENCE_MAX__", formatPolicyNumber(policy.Confidence.Max),
		"__DRIFT_MIN__", formatPolicyNumber(policy.Drift.Min),
		"__DRIFT_MAX__", formatPolicyNumber(policy.Drift.Max),
		"__TRUST_MIN__", formatPolicyNumber(policy.Trust.Min),
		"__TRUST_MAX__", formatPolicyNumber(policy.Trust.Max),
		"__SEVERITY_MEDIUM__", formatPolicyNumber(policy.SeverityMedium),
		"__SEVERITY_HIGH__", formatPolicyNumber(policy.SeverityHigh),
		"__SEVERITY_CRITICAL__", formatPolicyNumber(policy.SeverityCritical),
		"__RISK_LOW_MAX__", formatPolicyNumber(policy.RiskLowMax),
		"__RISK_MEDIUM_MAX__", formatPolicyNumber(policy.RiskMediumMax),
		"__RISK_HIGH_MAX__", formatPolicyNumber(policy.RiskHighMax),
	)
	return format.Source([]byte(replacer.Replace(template)))
}

func renderPythonDetectionFindingSupport(spec idl, source []byte, governance governanceSources, policy findingGenerationPolicy, schemas map[string][]byte) ([]byte, error) {
	artifact := mustArtifact(spec, "detection_finding_v1")
	schemaDigest := sha256.Sum256(schemas[artifact.Name])
	idlDigest := sha256.Sum256(source)
	ruleDigest := sha256.Sum256(governance.Rules)
	ownershipDigest := sha256.Sum256(governance.Ownership)
	profileDigest := sha256.Sum256(governance.Profiles)
	replacer := strings.NewReplacer(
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
		"__BUNDLE_VERSION__", spec.BundleVersion,
		"__TAXONOMY_VERSION__", spec.TaxonomyVersion,
		"__GENERATOR_VERSION__", spec.GeneratorVersion,
		"__RULES_VERSION__", policy.RulesVersion,
		"__OWNERSHIP_VERSION__", policy.OwnershipVersion,
		"__OWNER__", policy.Owner,
		"__PRODUCER__", policy.Producers[0],
		"__CONSUMER__", policy.Consumers[0],
		"__APPROVAL_REFERENCE__", artifact.ApprovalReference,
		"__BUILD_PROVENANCE__", artifact.BuildProvenance,
		"__READER_RANGE__", artifact.ReaderVersionRange,
		"__WRITER_RANGE__", artifact.WriterVersionRange,
		"__OWNERSHIP_POLICY__", artifact.OwnershipPolicy,
		"__RULE_SET__", artifact.RuleSet,
		"__MAX_BYTES__", strconv.Itoa(policy.MaxBytes),
		"__EXPLANATION_BYTES__", strconv.Itoa(policy.ExplanationBytes),
		"__TIMELINE_ITEMS__", strconv.Itoa(policy.TimelineItems),
		"__TAG_ITEMS__", strconv.Itoa(policy.TagItems),
		"__MITRE_ITEMS__", strconv.Itoa(policy.MITREItems),
		"__MODEL_VERSIONS__", strconv.Itoa(policy.ModelVersions),
		"__BASELINE_DIMENSIONS__", strconv.Itoa(policy.BaselineDimensions),
		"__IOC_DETAILS__", strconv.Itoa(policy.IOCDetails),
		"__RECOMMENDATIONS__", strconv.Itoa(policy.Recommendations),
		"__SCORE_MIN__", formatPolicyNumber(policy.Score.Min),
		"__SCORE_MAX__", formatPolicyNumber(policy.Score.Max),
		"__CONFIDENCE_MIN__", formatPolicyNumber(policy.Confidence.Min),
		"__CONFIDENCE_MAX__", formatPolicyNumber(policy.Confidence.Max),
		"__DRIFT_MIN__", formatPolicyNumber(policy.Drift.Min),
		"__DRIFT_MAX__", formatPolicyNumber(policy.Drift.Max),
		"__TRUST_MIN__", formatPolicyNumber(policy.Trust.Min),
		"__TRUST_MAX__", formatPolicyNumber(policy.Trust.Max),
		"__SEVERITY_MEDIUM__", formatPolicyNumber(policy.SeverityMedium),
		"__SEVERITY_HIGH__", formatPolicyNumber(policy.SeverityHigh),
		"__SEVERITY_CRITICAL__", formatPolicyNumber(policy.SeverityCritical),
		"__RISK_LOW_MAX__", formatPolicyNumber(policy.RiskLowMax),
		"__RISK_MEDIUM_MAX__", formatPolicyNumber(policy.RiskMediumMax),
		"__RISK_HIGH_MAX__", formatPolicyNumber(policy.RiskHighMax),
	)
	return []byte(replacer.Replace(pythonDetectionFindingSupportTemplate)), nil
}

func formatPolicyNumber(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}
