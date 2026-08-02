package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/format"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func renderAdditionalArtifacts(spec idl, source []byte, governance governanceSources) (map[string][]byte, error) {
	findingPolicy, err := loadFindingGenerationPolicy(spec, governance)
	if err != nil {
		return nil, err
	}
	incidentPolicy, err := loadIncidentGenerationPolicy(spec, governance)
	if err != nil {
		return nil, err
	}
	jsonSchemas, err := renderJSONSchemas(spec, source, findingPolicy, incidentPolicy)
	if err != nil {
		return nil, err
	}
	python, err := renderPython(spec, source, jsonSchemas)
	if err != nil {
		return nil, err
	}
	openapi, err := renderOpenAPI(spec, jsonSchemas)
	if err != nil {
		return nil, err
	}
	avroSchemas, err := renderAvroSchemas(spec, source, findingPolicy, incidentPolicy)
	if err != nil {
		return nil, err
	}
	registryDescriptors, err := renderRegistryDescriptors(spec, source, governance, jsonSchemas, avroSchemas)
	if err != nil {
		return nil, err
	}
	fixtures, err := renderConformanceFixtures(spec, source, governance, findingPolicy, incidentPolicy, jsonSchemas)
	if err != nil {
		return nil, err
	}
	goRegistry, err := renderGoRegistry(spec)
	if err != nil {
		return nil, err
	}
	platformArtifacts, err := renderPlatformAlignmentArtifacts(spec, source)
	if err != nil {
		return nil, err
	}
	result := map[string][]byte{
		"python/cyclosec_schema/models.py":                                    python,
		"schema/registry.go":                                                  goRegistry,
		"generated/openapi/components.json":                                   openapi,
		"generated/registry/registry-descriptors.json":                        registryDescriptors,
		"python/cyclosec_schema/artifacts/openapi/components.json":            openapi,
		"python/cyclosec_schema/artifacts/registry/registry-descriptors.json": registryDescriptors,
	}
	goFindingSupport, err := renderGoDetectionFindingSupport(spec, source, governance, findingPolicy, jsonSchemas)
	if err != nil {
		return nil, err
	}
	pythonFindingSupport, err := renderPythonDetectionFindingSupport(spec, source, governance, findingPolicy, jsonSchemas)
	if err != nil {
		return nil, err
	}
	goIncidentSupport, err := renderGoIncidentSupport(spec, source, governance, incidentPolicy, jsonSchemas)
	if err != nil {
		return nil, err
	}
	pythonIncidentSupport, err := renderPythonIncidentSupport(spec, source, governance, incidentPolicy, jsonSchemas)
	if err != nil {
		return nil, err
	}
	compatibilityDescriptors := map[string][]byte{}
	for _, artifactName := range []string{"detection_finding_v1", "incident_v1"} {
		compatibility, err := renderCompatibilityMetadata(spec, source, artifactName)
		if err != nil {
			return nil, err
		}
		compatibilityDescriptors[artifactName] = compatibility
	}
	compatibilityIndex, err := renderCompatibilityDescriptorIndex(spec, source, compatibilityDescriptors)
	if err != nil {
		return nil, err
	}
	findingDocs, err := renderDerivedArtifactDocs(spec, source, "detection_finding_v1")
	if err != nil {
		return nil, err
	}
	incidentDocs, err := renderDerivedArtifactDocs(spec, source, "incident_v1")
	if err != nil {
		return nil, err
	}
	result["schema/detection_finding_v1_support.gen.go"] = goFindingSupport
	result["schema/incident_v1_support.gen.go"] = goIncidentSupport
	result["python/cyclosec_schema/_detection_finding_v1_generated.py"] = pythonFindingSupport
	result["python/cyclosec_schema/_incident_v1_generated.py"] = pythonIncidentSupport
	for name, content := range compatibilityDescriptors {
		result["generated/compatibility/"+name+".json"] = content
		result["python/cyclosec_schema/artifacts/compatibility/"+name+".json"] = content
	}
	result["generated/compatibility/compatibility-descriptors.json"] = compatibilityIndex
	result["python/cyclosec_schema/artifacts/compatibility/compatibility-descriptors.json"] = compatibilityIndex
	result["generated/docs/detection_finding_v1.md"] = findingDocs
	result["generated/docs/incident_v1.md"] = incidentDocs
	result["python/cyclosec_schema/artifacts/docs/detection_finding_v1.md"] = findingDocs
	result["python/cyclosec_schema/artifacts/docs/incident_v1.md"] = incidentDocs
	for path, content := range platformArtifacts {
		result["generated/platform/"+path] = content
		result["python/cyclosec_schema/artifacts/platform/"+path] = content
	}
	for name, content := range jsonSchemas {
		result["generated/json-schema/"+name+".schema.json"] = content
		result["python/cyclosec_schema/artifacts/json-schema/"+name+".schema.json"] = content
	}
	for name, content := range avroSchemas {
		result["generated/avro/"+name+".avsc"] = content
		result["python/cyclosec_schema/artifacts/avro/"+name+".avsc"] = content
	}
	for name, content := range fixtures {
		result["generated/conformance/"+name+".json"] = content
		result["python/cyclosec_schema/artifacts/conformance/"+name+".json"] = content
	}
	return result, nil
}

func renderPython(spec idl, source []byte, jsonSchemas map[string][]byte) ([]byte, error) {
	digest := sha256.Sum256(source)
	closed := map[string]valueDef{}
	open := map[string]valueDef{}
	for _, definition := range spec.Values {
		if definition.Closed {
			closed[definition.Name] = definition
		} else {
			open[definition.Name] = definition
		}
	}
	scalars := map[string]bool{}
	for _, scalar := range spec.Scalars {
		scalars[scalar.Name] = true
	}
	var b strings.Builder
	b.WriteString("# Code generated by schemac from semantic/cyclosec_v2.cyschema.yaml; DO NOT EDIT.\n")
	fmt.Fprintf(&b, "# Semantic IDL SHA-256: %s\n\n", hex.EncodeToString(digest[:]))
	b.WriteString("from __future__ import annotations\n\n")
	b.WriteString("from datetime import datetime, timedelta\n")
	b.WriteString("from typing import Any, ClassVar, Literal\n\n")
	b.WriteString("from pydantic import BaseModel, ConfigDict, Field\n\n")
	fmt.Fprintf(&b, "CONTRACT_VERSION = %q\n", spec.Version)
	fmt.Fprintf(&b, "BUNDLE_VERSION = %q\n", spec.BundleVersion)
	fmt.Fprintf(&b, "TAXONOMY_VERSION = %q\n", spec.TaxonomyVersion)
	fmt.Fprintf(&b, "GENERATOR_VERSION = %q\n", spec.GeneratorVersion)
	fmt.Fprintf(&b, "IDL_FINGERPRINT = %q\n", hex.EncodeToString(digest[:]))
	b.WriteString("JSON_ARTIFACT_FINGERPRINTS = {\n")
	names := make([]string, 0, len(jsonSchemas))
	for name := range jsonSchemas {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		artifactDigest := sha256.Sum256(jsonSchemas[name])
		fmt.Fprintf(&b, "    %q: %q,\n", name, hex.EncodeToString(artifactDigest[:]))
	}
	b.WriteString("}\n")
	b.WriteString("UNIFIED_EVENT_JSON_FINGERPRINT = JSON_ARTIFACT_FINGERPRINTS[\"unified_event_v2\"]\n")
	finding := mustArtifact(spec, "detection_finding_v1")
	incident := mustArtifact(spec, "incident_v1")
	deadLetter := mustArtifact(spec, "dead_letter_record_v1")
	fmt.Fprintf(&b, "FINDING_SCHEMA_VERSION = %q\n", finding.ContractVersion)
	fmt.Fprintf(&b, "INCIDENT_SCHEMA_VERSION = %q\n", incident.ContractVersion)
	fmt.Fprintf(&b, "DEAD_LETTER_SCHEMA_VERSION = %q\n\n", deadLetter.ContractVersion)
	b.WriteString("class ContractModel(BaseModel):\n")
	b.WriteString("    model_config: ClassVar[ConfigDict] = ConfigDict(extra=\"forbid\", strict=True, frozen=True, populate_by_name=True)\n\n\n")
	for _, typ := range spec.Types {
		fmt.Fprintf(&b, "class %s(ContractModel):\n", typ.Name)
		if len(typ.Fields) == 0 {
			b.WriteString("    pass\n\n\n")
			continue
		}
		for _, raw := range typ.Fields {
			semanticType := raw[1].(string)
			jsonName := raw[2].(string)
			pythonName := pythonIdentifier(jsonName)
			optional, _ := raw[3].(bool)
			annotation := pythonType(semanticType, scalars, closed, open)
			alias := ""
			if pythonName != jsonName {
				alias = fmt.Sprintf("Field(alias=%q", jsonName)
			}
			if optional {
				annotation += " | None"
				if alias != "" {
					fmt.Fprintf(&b, "    %s: %s = %s, default=None)\n", pythonName, annotation, alias)
				} else {
					fmt.Fprintf(&b, "    %s: %s = None\n", pythonName, annotation)
				}
			} else {
				if alias != "" {
					fmt.Fprintf(&b, "    %s: %s = %s)\n", pythonName, annotation, alias)
				} else {
					fmt.Fprintf(&b, "    %s: %s\n", pythonName, annotation)
				}
			}
		}
		b.WriteString("\n\n")
	}
	b.WriteString("for _model in [\n")
	for _, typ := range spec.Types {
		fmt.Fprintf(&b, "    %s,\n", typ.Name)
	}
	b.WriteString("]:\n    _model.model_rebuild()\n")
	return []byte(b.String()), nil
}

func pythonIdentifier(value string) string {
	if value == "schema" {
		return "schema_"
	}
	switch value {
	case "and", "as", "assert", "async", "await", "break", "class", "continue", "def", "del", "elif", "else", "except", "False", "finally", "for", "from", "global", "if", "import", "in", "is", "lambda", "None", "nonlocal", "not", "or", "pass", "raise", "return", "True", "try", "while", "with", "yield":
		return value + "_"
	default:
		return value
	}
}

func pythonType(semantic string, scalars map[string]bool, closed, open map[string]valueDef) string {
	if strings.HasSuffix(semantic, "[]") {
		return "list[" + pythonType(strings.TrimSuffix(semantic, "[]"), scalars, closed, open) + "]"
	}
	if strings.HasSuffix(semantic, "?") {
		return pythonType(strings.TrimSuffix(semantic, "?"), scalars, closed, open) + " | None"
	}
	if definition, exists := closed[semantic]; exists {
		values := make([]string, len(definition.Values))
		for index, item := range definition.Values {
			values[index] = fmt.Sprintf("%q", item[1])
		}
		return "Literal[" + strings.Join(values, ", ") + "]"
	}
	if _, exists := open[semantic]; exists || scalars[semantic] {
		return "str"
	}
	switch semantic {
	case "string":
		return "str"
	case "bool":
		return "bool"
	case "int", "int64":
		return "int"
	case "float64":
		return "float"
	case "time":
		return "datetime"
	case "duration":
		return "timedelta"
	case "map_string":
		return "dict[str, str]"
	case "map_float":
		return "dict[str, float]"
	case "map_any":
		return "dict[str, Any]"
	default:
		return semantic
	}
}

func renderJSONSchemas(spec idl, source []byte, findingPolicy findingGenerationPolicy, incidentPolicy incidentGenerationPolicy) (map[string][]byte, error) {
	types := map[string]typeDef{}
	values := map[string]valueDef{}
	scalars := map[string]bool{}
	for _, typ := range spec.Types {
		types[typ.Name] = typ
	}
	for _, definition := range spec.Values {
		values[definition.Name] = definition
	}
	for _, scalar := range spec.Scalars {
		scalars[scalar.Name] = true
	}
	digest := sha256.Sum256(source)
	result := map[string][]byte{}
	for fileName, metadata := range artifactRoots(spec) {
		root := metadata.Root
		defs := map[string]any{}
		reachable := reachableTypes(root, types)
		names := make([]string, 0, len(reachable))
		for name := range reachable {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			definition := jsonObjectSchema(types[name], types, values, scalars, isDerivedArtifact(fileName))
			if fileName == "detection_finding_v1" {
				decorateDetectionFindingDefinition(name, definition, metadata, findingPolicy)
			} else if fileName == "incident_v1" {
				decorateIncidentDefinition(name, definition, metadata, incidentPolicy)
			}
			defs[name] = definition
		}
		document := map[string]any{
			"$schema":                         "https://json-schema.org/draft/2020-12/schema",
			"$id":                             "https://schemas.cyclosec.internal/" + fileName + ".schema.json",
			"title":                           root,
			"$ref":                            "#/$defs/" + root,
			"$defs":                           defs,
			"x-cyclosec-idl-fingerprint":      hex.EncodeToString(digest[:]),
			"x-cyclosec-contract-name":        metadata.ContractName,
			"x-cyclosec-contract-version":     metadata.ContractVersion,
			"x-cyclosec-registry-subject":     metadata.Subject,
			"x-cyclosec-content-type":         "application/json",
			"x-cyclosec-approval-reference":   metadata.ApprovalReference,
			"x-cyclosec-build-provenance":     metadata.BuildProvenance,
			"x-cyclosec-reader-version-range": metadata.ReaderVersionRange,
			"x-cyclosec-writer-version-range": metadata.WriterVersionRange,
			"x-cyclosec-ownership-policy":     metadata.OwnershipPolicy,
			"x-cyclosec-rule-set":             metadata.RuleSet,
		}
		if metadata.ValidationProfile != "" {
			document["x-cyclosec-validation-profile"] = metadata.ValidationProfile
		}
		if metadata.Topic != "" {
			document["x-cyclosec-kafka-topic"] = metadata.Topic
			document["x-cyclosec-kafka-key-fields"] = metadata.KeyFields
		}
		if len(metadata.CanonicalExcludedFields) > 0 {
			document["x-cyclosec-canonical-excluded-fields"] = metadata.CanonicalExcludedFields
		}
		if fileName == "detection_finding_v1" {
			document["x-cyclosec-artifact-type"] = metadata.ArtifactType
			document["x-cyclosec-bundle-version"] = spec.BundleVersion
			document["x-cyclosec-taxonomy-version"] = spec.TaxonomyVersion
			document["x-cyclosec-generator-version"] = spec.GeneratorVersion
			document["x-cyclosec-compatibility"] = "BACKWARD_TRANSITIVE"
			document["x-cyclosec-validation-profile-digest"] = findingPolicy.ProfileDigest
			document["x-cyclosec-ownership-manifest-digest"] = findingPolicy.OwnershipDigest
			document["x-cyclosec-ownership-digest-source"] = "runtime:ownership/ownership.cyschema.yaml"
			document["x-cyclosec-rule-manifest-digest"] = findingPolicy.RuleDigest
			document["x-cyclosec-rule-digest-source"] = "runtime:rules/validation_rules.cyschema.yaml"
			document["x-cyclosec-release-requires-unpublished-subject"] = metadata.RequiresUnpublishedSubject
		} else if fileName == "incident_v1" {
			document["x-cyclosec-artifact-type"] = metadata.ArtifactType
			document["x-cyclosec-bundle-version"] = spec.BundleVersion
			document["x-cyclosec-taxonomy-version"] = spec.TaxonomyVersion
			document["x-cyclosec-generator-version"] = spec.GeneratorVersion
			document["x-cyclosec-compatibility"] = "BACKWARD_TRANSITIVE"
			document["x-cyclosec-validation-profile-digest"] = incidentPolicy.ProfileDigest
			document["x-cyclosec-ownership-manifest-digest"] = incidentPolicy.OwnershipDigest
			document["x-cyclosec-ownership-digest-source"] = "runtime:ownership/ownership.cyschema.yaml"
			document["x-cyclosec-rule-manifest-digest"] = incidentPolicy.RuleDigest
			document["x-cyclosec-rule-digest-source"] = "runtime:rules/validation_rules.cyschema.yaml"
			document["x-cyclosec-release-requires-unpublished-subject"] = metadata.RequiresUnpublishedSubject
		}
		encoded, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			return nil, err
		}
		result[fileName] = append(encoded, '\n')
	}
	return result, nil
}

func reachableTypes(root string, types map[string]typeDef) map[string]bool {
	reachable := map[string]bool{}
	var visit func(string)
	visit = func(name string) {
		name = strings.TrimSuffix(strings.TrimSuffix(name, "[]"), "?")
		if reachable[name] {
			return
		}
		typ, exists := types[name]
		if !exists {
			return
		}
		reachable[name] = true
		for _, raw := range typ.Fields {
			visit(raw[1].(string))
		}
	}
	visit(root)
	return reachable
}

func isDerivedArtifact(fileName string) bool {
	return fileName == "detection_finding_v1" || fileName == "incident_v1"
}

func decorateDetectionFindingDefinition(name string, definition map[string]any, metadata artifactRoot, policy findingGenerationPolicy) {
	properties := definition["properties"].(map[string]any)
	set := func(field string, values map[string]any) {
		property, exists := properties[field].(map[string]any)
		if !exists {
			return
		}
		for key, value := range values {
			property[key] = value
		}
	}
	switch name {
	case metadata.Root:
		set("artifact_type", map[string]any{"const": metadata.ArtifactType})
		set("schema_version", map[string]any{"const": metadata.ContractVersion})
		set("finding_id", map[string]any{"format": "uuid"})
		set("tenant_id", map[string]any{"minLength": 1, "maxLength": 256})
		set("event_type", map[string]any{"minLength": 1, "maxLength": 256})
		set("detected_at", map[string]any{"pattern": "Z$"})
		set("anomaly_score", map[string]any{"minimum": policy.Score.Min, "maximum": policy.Score.Max})
		set("confidence", map[string]any{"minimum": policy.Confidence.Min, "maximum": policy.Confidence.Max})
		set("explanation", map[string]any{"minLength": 1, "maxLength": policy.ExplanationBytes, "x-cyclosec-max-utf8-bytes": policy.ExplanationBytes})
		set("contributing_dimensions", map[string]any{"minItems": 1, "maxItems": policy.BaselineDimensions, "uniqueItems": true})
		set("drift_score", map[string]any{"minimum": policy.Drift.Min, "maximum": policy.Drift.Max})
		set("trust_score", map[string]any{"minimum": policy.Trust.Min, "maximum": policy.Trust.Max})
		set("timeline", map[string]any{"minItems": 1, "maxItems": policy.TimelineItems})
		set("model_versions", map[string]any{"minItems": 1, "maxItems": policy.ModelVersions})
		set("recommendations", map[string]any{"maxItems": policy.Recommendations})
	case "EventReference":
		set("tenant_id", map[string]any{"minLength": 1, "maxLength": 256})
		set("event_id", map[string]any{"format": "uuid"})
		set("trace_id", map[string]any{"minLength": 1, "maxLength": 256})
		set("root_event_id", map[string]any{"format": "uuid"})
		set("occurred_at", map[string]any{"pattern": "Z$"})
	case "FindingRisk":
		set("score", map[string]any{"minimum": policy.Score.Min, "maximum": policy.Score.Max})
	case "FindingBaselineSnapshot":
		set("captured_at", map[string]any{"pattern": "Z$"})
		set("window_start", map[string]any{"pattern": "Z$"})
		set("window_end", map[string]any{"pattern": "Z$"})
		set("dimensions", map[string]any{"minItems": 1, "maxItems": policy.BaselineDimensions})
	case "FindingBaselineDimension":
		set("name", map[string]any{"minLength": 1, "maxLength": 256})
		set("sample_count", map[string]any{"minimum": 0})
	case "FindingRuleMetadata":
		set("id", map[string]any{"minLength": 1, "maxLength": 256})
		set("name", map[string]any{"minLength": 1, "maxLength": 256})
		set("type", map[string]any{"minLength": 1, "maxLength": 128})
		set("tags", map[string]any{"maxItems": policy.TagItems, "uniqueItems": true})
		set("mitre", map[string]any{"maxItems": policy.MITREItems})
		set("version", map[string]any{"pattern": `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`})
	case "IOCResult":
		set("details", map[string]any{"maxItems": policy.IOCDetails})
	case "IOCDetail":
		set("confidence", map[string]any{"minimum": policy.Confidence.Min, "maximum": policy.Confidence.Max})
	case "FindingRecommendation":
		set("id", map[string]any{"minLength": 1, "maxLength": 128})
		set("action", map[string]any{"minLength": 1, "maxLength": 2048})
		set("priority", map[string]any{"minimum": 0, "maximum": 100})
	case "FindingConsumerMetadata":
		set("allowed_services", map[string]any{"minItems": 1, "maxItems": 1, "uniqueItems": true, "items": map[string]any{"const": policy.Consumers[0]}})
		set("required_contract_version", map[string]any{"const": metadata.ContractVersion})
	case "FindingTimelineEntry":
		set("at", map[string]any{"pattern": "Z$"})
	case "FindingOwnershipMetadata":
		set("owner", map[string]any{"const": policy.Owner})
		set("policy_version", map[string]any{"const": policy.OwnershipVersion})
		set("authorized_producer", map[string]any{"const": policy.Producers[0]})
		set("immutable", map[string]any{"const": true})
	case "FindingProducerMetadata":
		set("produced_at", map[string]any{"pattern": "Z$"})
		set("profile", map[string]any{"const": metadata.ValidationProfile})
	case "FindingAttestationMetadata":
		set("profile", map[string]any{"const": metadata.ValidationProfile})
		set("attested_at", map[string]any{"pattern": "Z$"})
		for _, field := range []string{"canonical_hash", "schema_fingerprint", "rule_manifest_digest", "ownership_manifest_digest"} {
			set(field, map[string]any{"pattern": "^[0-9a-f]{64}$"})
		}
	case "ValidationMetadata":
		set("profile", map[string]any{"const": metadata.ValidationProfile})
		set("validated_at", map[string]any{"pattern": "Z$"})
		set("canonical_hash", map[string]any{"pattern": "^[0-9a-f]{64}$"})
	case "SchemaMetadata":
		set("fingerprint", map[string]any{"pattern": "^[0-9a-f]{64}$"})
	case "ArtifactMetadata":
		set("contract_name", map[string]any{"const": metadata.ContractName})
		set("contract_version", map[string]any{"const": metadata.ContractVersion})
		set("bundle_version", map[string]any{"const": policy.BundleVersion})
		set("taxonomy_version", map[string]any{"const": policy.TaxonomyVersion})
		set("generator_version", map[string]any{"const": policy.GeneratorVersion})
		set("idl_fingerprint", map[string]any{"pattern": "^[0-9a-f]{64}$"})
	case "FindingVersionMetadata":
		set("validation_rules_version", map[string]any{"const": policy.RulesVersion})
	case "ContractMetadata":
		set("name", map[string]any{"const": "UnifiedEvent"})
		set("version", map[string]any{"const": policy.EventContractVersion})
	case "ServiceMetadata":
		set("name", map[string]any{"const": policy.Producers[0]})
	case "ValidatorMetadata":
		set("name", map[string]any{"const": policy.Producers[0]})
	case "MITREMapping":
		set("framework", map[string]any{"const": "MITRE_ATTACK"})
		set("framework_version", map[string]any{"minLength": 1, "maxLength": 32})
		set("matrix", map[string]any{"enum": []string{"enterprise", "mobile", "ics"}})
		set("confidence", map[string]any{"minimum": policy.Confidence.Min, "maximum": policy.Confidence.Max})
	case "MITREItem":
		set("id", map[string]any{"pattern": `^(TA[0-9]{4}|T[0-9]{4}(?:\.[0-9]{3})?)$`})
		set("name", map[string]any{"minLength": 1, "maxLength": 256})
	}
}

func decorateIncidentDefinition(name string, definition map[string]any, metadata artifactRoot, policy incidentGenerationPolicy) {
	properties := definition["properties"].(map[string]any)
	set := func(field string, values map[string]any) {
		property, exists := properties[field].(map[string]any)
		if !exists {
			return
		}
		for key, value := range values {
			property[key] = value
		}
	}
	switch name {
	case metadata.Root:
		set("artifact_type", map[string]any{"const": metadata.ArtifactType})
		set("schema_version", map[string]any{"const": metadata.ContractVersion})
		set("incident_id", map[string]any{"format": "uuid"})
		set("tenant_id", map[string]any{"minLength": 1, "maxLength": 256})
		set("confidence", map[string]any{"minimum": policy.Confidence.Min, "maximum": policy.Confidence.Max})
		set("risk_score", map[string]any{"minimum": policy.RiskScore.Min, "maximum": policy.RiskScore.Max})
		set("created_at", map[string]any{"pattern": "Z$"})
		set("updated_at", map[string]any{"pattern": "Z$"})
		set("timeline", map[string]any{"minItems": 1, "maxItems": policy.TimelineItems})
		set("finding_refs", map[string]any{"minItems": 1, "maxItems": policy.FindingRefs})
		set("entities", map[string]any{"maxItems": policy.EntitySummaries})
		set("hosts", map[string]any{"maxItems": policy.HostSummaries})
		set("users", map[string]any{"maxItems": policy.UserSummaries})
		set("networks", map[string]any{"maxItems": policy.NetworkSummaries})
		set("mitre", map[string]any{"maxItems": policy.MITREItems})
		set("recommendations", map[string]any{"maxItems": policy.Recommendations})
		set("attack_chain", map[string]any{"maxItems": policy.AttackChainSteps})
		set("evidence_refs", map[string]any{"maxItems": policy.EvidenceRefs})
		set("event_refs", map[string]any{"minItems": 1, "maxItems": policy.EventRefs})
	case "FindingReference":
		set("finding_id", map[string]any{"format": "uuid"})
		set("tenant_id", map[string]any{"minLength": 1, "maxLength": 256})
		set("detected_at", map[string]any{"pattern": "Z$"})
		set("confidence", map[string]any{"minimum": policy.Confidence.Min, "maximum": policy.Confidence.Max})
	case "EventReference":
		set("tenant_id", map[string]any{"minLength": 1, "maxLength": 256})
		set("event_id", map[string]any{"format": "uuid"})
		set("trace_id", map[string]any{"minLength": 1, "maxLength": 256})
		set("root_event_id", map[string]any{"format": "uuid"})
		set("occurred_at", map[string]any{"pattern": "Z$"})
	case "IncidentTimelineEntry":
		set("at", map[string]any{"pattern": "Z$"})
	case "IncidentEntitySummary":
		set("id", map[string]any{"minLength": 1, "maxLength": 256})
		set("first_seen", map[string]any{"pattern": "Z$"})
		set("last_seen", map[string]any{"pattern": "Z$"})
		set("finding_count", map[string]any{"minimum": 1})
	case "IncidentHostSummary":
		set("hostname", map[string]any{"minLength": 1, "maxLength": 256})
		set("finding_count", map[string]any{"minimum": 1})
		set("first_seen", map[string]any{"pattern": "Z$"})
		set("last_seen", map[string]any{"pattern": "Z$"})
	case "IncidentUserSummary":
		set("user_id", map[string]any{"minLength": 1, "maxLength": 256})
		set("finding_count", map[string]any{"minimum": 1})
		set("first_seen", map[string]any{"pattern": "Z$"})
		set("last_seen", map[string]any{"pattern": "Z$"})
	case "IncidentNetworkSummary":
		set("destination_port", map[string]any{"minimum": 0, "maximum": 65535})
	case "IncidentCorrelationRule":
		set("id", map[string]any{"minLength": 1, "maxLength": 256})
		set("name", map[string]any{"minLength": 1, "maxLength": 256})
		set("version", map[string]any{"pattern": `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`})
		set("tags", map[string]any{"maxItems": 64, "uniqueItems": true})
	case "IncidentRecommendation":
		set("id", map[string]any{"minLength": 1, "maxLength": 128})
		set("action", map[string]any{"minLength": 1, "maxLength": 2048})
		set("priority", map[string]any{"minimum": 0, "maximum": 100})
	case "AttackChainStep":
		set("order", map[string]any{"minimum": 1})
		set("finding_refs", map[string]any{"minItems": 1, "maxItems": policy.FindingRefs, "uniqueItems": true})
		set("confidence", map[string]any{"minimum": policy.Confidence.Min, "maximum": policy.Confidence.Max})
	case "EvidenceReference":
		set("id", map[string]any{"minLength": 1, "maxLength": 256})
		set("captured_at", map[string]any{"pattern": "Z$"})
	case "IncidentConsumerMetadata":
		set("allowed_services", map[string]any{"minItems": 1, "maxItems": len(policy.Consumers), "uniqueItems": true})
		set("required_contract_version", map[string]any{"const": metadata.ContractVersion})
	case "IncidentOwnershipMetadata":
		set("owner", map[string]any{"const": policy.Owner})
		set("policy_version", map[string]any{"const": policy.OwnershipVersion})
		set("authorized_producer", map[string]any{"const": policy.Producers[0]})
		set("immutable", map[string]any{"const": true})
	case "IncidentProducerMetadata":
		set("produced_at", map[string]any{"pattern": "Z$"})
		set("profile", map[string]any{"const": metadata.ValidationProfile})
	case "IncidentAttestationMetadata":
		set("profile", map[string]any{"const": metadata.ValidationProfile})
		set("attested_at", map[string]any{"pattern": "Z$"})
		for _, field := range []string{"canonical_hash", "schema_fingerprint", "rule_manifest_digest", "ownership_manifest_digest"} {
			set(field, map[string]any{"pattern": "^[0-9a-f]{64}$"})
		}
	case "ValidationMetadata":
		set("profile", map[string]any{"const": metadata.ValidationProfile})
		set("validated_at", map[string]any{"pattern": "Z$"})
		set("canonical_hash", map[string]any{"pattern": "^[0-9a-f]{64}$"})
	case "SchemaMetadata":
		set("fingerprint", map[string]any{"pattern": "^[0-9a-f]{64}$"})
	case "ArtifactMetadata":
		set("contract_name", map[string]any{"const": metadata.ContractName})
		set("contract_version", map[string]any{"const": metadata.ContractVersion})
		set("bundle_version", map[string]any{"const": policy.BundleVersion})
		set("taxonomy_version", map[string]any{"const": policy.TaxonomyVersion})
		set("generator_version", map[string]any{"const": policy.GeneratorVersion})
		set("idl_fingerprint", map[string]any{"pattern": "^[0-9a-f]{64}$"})
	case "IncidentVersionMetadata":
		set("validation_rules_version", map[string]any{"const": policy.RulesVersion})
	case "ContractMetadata":
		set("version", map[string]any{"pattern": `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`})
	case "ValidatorMetadata":
		set("name", map[string]any{"const": policy.Producers[0]})
	case "MITREMapping":
		set("framework", map[string]any{"const": "MITRE_ATTACK"})
		set("framework_version", map[string]any{"minLength": 1, "maxLength": 32})
		set("matrix", map[string]any{"enum": []string{"enterprise", "mobile", "ics"}})
		set("confidence", map[string]any{"minimum": policy.Confidence.Min, "maximum": policy.Confidence.Max})
	case "MITREItem":
		set("id", map[string]any{"pattern": `^(TA[0-9]{4}|T[0-9]{4}(?:\.[0-9]{3})?)$`})
		set("name", map[string]any{"minLength": 1, "maxLength": 256})
	}
}

func jsonObjectSchema(typ typeDef, types map[string]typeDef, values map[string]valueDef, scalars map[string]bool, nullableOptionals bool) map[string]any {
	properties := map[string]any{}
	required := make([]string, 0)
	for _, raw := range typ.Fields {
		semantic := raw[1].(string)
		name := raw[2].(string)
		optional, _ := raw[3].(bool)
		property := jsonTypeSchema(semantic, types, values, scalars)
		if optional && nullableOptionals {
			property = map[string]any{"anyOf": []any{property, map[string]any{"type": "null"}}}
		}
		properties[name] = property
		if !optional {
			required = append(required, name)
		}
	}
	result := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		result["required"] = required
	}
	return result
}

func jsonTypeSchema(semantic string, types map[string]typeDef, values map[string]valueDef, scalars map[string]bool) any {
	if strings.HasSuffix(semantic, "[]") {
		return map[string]any{"type": "array", "items": jsonTypeSchema(strings.TrimSuffix(semantic, "[]"), types, values, scalars)}
	}
	if _, exists := types[semantic]; exists {
		return map[string]any{"$ref": "#/$defs/" + semantic}
	}
	if definition, exists := values[semantic]; exists {
		result := map[string]any{"type": "string"}
		if definition.Closed {
			enums := make([]string, len(definition.Values))
			for index, item := range definition.Values {
				enums[index] = item[1]
			}
			result["enum"] = enums
		}
		return result
	}
	if scalars[semantic] || semantic == "string" {
		return map[string]any{"type": "string"}
	}
	switch semantic {
	case "bool":
		return map[string]any{"type": "boolean"}
	case "int", "int64":
		return map[string]any{"type": "integer"}
	case "float64":
		return map[string]any{"type": "number"}
	case "time":
		return map[string]any{"type": "string", "format": "date-time"}
	case "duration":
		return map[string]any{"type": "string", "format": "duration"}
	case "map_string":
		return map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}}
	case "map_float":
		return map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "number"}}
	case "map_any":
		return map[string]any{"type": "object"}
	default:
		return map[string]any{}
	}
}

type artifactRoot struct {
	artifactDef
}

func artifactRoots(spec idl) map[string]artifactRoot {
	result := make(map[string]artifactRoot, len(spec.Artifacts))
	for _, artifact := range spec.Artifacts {
		result[artifact.Name] = artifactRoot{artifactDef: artifact}
	}
	return result
}

func mustArtifact(spec idl, name string) artifactRoot {
	artifact, exists := artifactRoots(spec)[name]
	if !exists {
		panic("semantic IDL is missing artifact " + name)
	}
	return artifact
}

type avroRenderer struct {
	types   map[string]typeDef
	values  map[string]valueDef
	scalars map[string]bool
	defined map[string]bool
	derived bool
}

func renderAvroSchemas(spec idl, source []byte, findingPolicy findingGenerationPolicy, incidentPolicy incidentGenerationPolicy) (map[string][]byte, error) {
	types := map[string]typeDef{}
	values := map[string]valueDef{}
	scalars := map[string]bool{}
	for _, typ := range spec.Types {
		types[typ.Name] = typ
	}
	for _, definition := range spec.Values {
		values[definition.Name] = definition
	}
	for _, scalar := range spec.Scalars {
		scalars[scalar.Name] = true
	}
	result := map[string][]byte{}
	idlDigest := sha256.Sum256(source)
	for fileName, metadata := range artifactRoots(spec) {
		renderer := avroRenderer{types: types, values: values, scalars: scalars, defined: map[string]bool{}, derived: isDerivedArtifact(fileName)}
		document := renderer.renderType(metadata.Root)
		if fileName == "detection_finding_v1" {
			root := document.(map[string]any)
			root["x-cyclosec-contract-name"] = metadata.ContractName
			root["x-cyclosec-contract-version"] = metadata.ContractVersion
			root["x-cyclosec-bundle-version"] = spec.BundleVersion
			root["x-cyclosec-taxonomy-version"] = spec.TaxonomyVersion
			root["x-cyclosec-generator-version"] = spec.GeneratorVersion
			root["x-cyclosec-idl-fingerprint"] = hex.EncodeToString(idlDigest[:])
			root["x-cyclosec-validation-profile"] = metadata.ValidationProfile
			root["x-cyclosec-validation-profile-digest"] = findingPolicy.ProfileDigest
			root["x-cyclosec-ownership-policy"] = metadata.OwnershipPolicy
			root["x-cyclosec-ownership-manifest-digest"] = findingPolicy.OwnershipDigest
			root["x-cyclosec-rule-set"] = metadata.RuleSet
			root["x-cyclosec-rule-manifest-digest"] = findingPolicy.RuleDigest
			root["x-cyclosec-registry-subject"] = metadata.Subject
			root["x-cyclosec-kafka-topic"] = metadata.Topic
			root["x-cyclosec-kafka-key-fields"] = metadata.KeyFields
			root["x-cyclosec-canonical-excluded-fields"] = metadata.CanonicalExcludedFields
		} else if fileName == "incident_v1" {
			root := document.(map[string]any)
			root["x-cyclosec-contract-name"] = metadata.ContractName
			root["x-cyclosec-contract-version"] = metadata.ContractVersion
			root["x-cyclosec-bundle-version"] = spec.BundleVersion
			root["x-cyclosec-taxonomy-version"] = spec.TaxonomyVersion
			root["x-cyclosec-generator-version"] = spec.GeneratorVersion
			root["x-cyclosec-idl-fingerprint"] = hex.EncodeToString(idlDigest[:])
			root["x-cyclosec-validation-profile"] = metadata.ValidationProfile
			root["x-cyclosec-validation-profile-digest"] = incidentPolicy.ProfileDigest
			root["x-cyclosec-ownership-policy"] = metadata.OwnershipPolicy
			root["x-cyclosec-ownership-manifest-digest"] = incidentPolicy.OwnershipDigest
			root["x-cyclosec-rule-set"] = metadata.RuleSet
			root["x-cyclosec-rule-manifest-digest"] = incidentPolicy.RuleDigest
			root["x-cyclosec-registry-subject"] = metadata.Subject
			root["x-cyclosec-kafka-topic"] = metadata.Topic
			root["x-cyclosec-kafka-key-fields"] = metadata.KeyFields
			root["x-cyclosec-canonical-excluded-fields"] = metadata.CanonicalExcludedFields
		}
		encoded, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			return nil, err
		}
		result[fileName] = append(encoded, '\n')
	}
	return result, nil
}

func (renderer *avroRenderer) renderType(semantic string) any {
	if strings.HasSuffix(semantic, "[]") {
		return map[string]any{"type": "array", "items": renderer.renderType(strings.TrimSuffix(semantic, "[]"))}
	}
	if strings.HasSuffix(semantic, "?") {
		return []any{"null", renderer.renderType(strings.TrimSuffix(semantic, "?"))}
	}
	if typ, exists := renderer.types[semantic]; exists {
		if renderer.defined[semantic] {
			return semantic
		}
		renderer.defined[semantic] = true
		fields := make([]map[string]any, 0, len(typ.Fields))
		for _, raw := range typ.Fields {
			fieldType := raw[1].(string)
			name := raw[2].(string)
			optional, _ := raw[3].(bool)
			nullable := optional || strings.HasSuffix(fieldType, "?")
			fieldType = strings.TrimSuffix(fieldType, "?")
			rendered := renderer.renderType(fieldType)
			field := map[string]any{"name": name, "type": rendered}
			if nullable {
				field["type"] = []any{"null", rendered}
				field["default"] = nil
			}
			fields = append(fields, field)
		}
		return map[string]any{
			"type": "record", "name": semantic, "namespace": "io.cyclosec.contracts", "fields": fields,
		}
	}
	if definition, exists := renderer.values[semantic]; exists {
		if !definition.Closed {
			return "string"
		}
		symbols := make([]string, len(definition.Values))
		validSymbols := true
		for index, item := range definition.Values {
			symbols[index] = item[1]
			validSymbols = validSymbols && regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(symbols[index])
		}
		if !validSymbols {
			return map[string]any{"type": "string", "x-cyclosec-allowed-values": symbols}
		}
		if renderer.defined[semantic] {
			return semantic
		}
		renderer.defined[semantic] = true
		return map[string]any{
			"type": "enum", "name": semantic, "namespace": "io.cyclosec.contracts", "symbols": symbols,
		}
	}
	if renderer.derived && semantic == "UUID" {
		return map[string]any{"type": "string", "logicalType": "uuid"}
	}
	if renderer.scalars[semantic] || semantic == "string" {
		return "string"
	}
	switch semantic {
	case "bool":
		return "boolean"
	case "int", "int64":
		return "long"
	case "float64":
		return "double"
	case "time":
		if renderer.derived {
			return map[string]any{"type": "long", "logicalType": "timestamp-micros"}
		}
		return map[string]any{"type": "string", "logicalType": "iso-8601-timestamp"}
	case "duration":
		return map[string]any{"type": "string", "logicalType": "iso-8601-duration"}
	case "map_string":
		return map[string]any{"type": "map", "values": "string"}
	case "map_float":
		return map[string]any{"type": "map", "values": "double"}
	case "map_any":
		return map[string]any{"type": "string", "logicalType": "json"}
	default:
		return "string"
	}
}

func renderRegistryDescriptors(
	spec idl,
	source []byte,
	governance governanceSources,
	jsonSchemas map[string][]byte,
	avroSchemas map[string][]byte,
) ([]byte, error) {
	idlDigest := sha256.Sum256(source)
	profileDigest := sha256.Sum256(governance.Profiles)
	ruleDigest := sha256.Sum256(governance.Rules)
	ownershipDigest := sha256.Sum256(governance.Ownership)
	registrations := make([]map[string]any, 0, len(jsonSchemas)+len(avroSchemas))
	names := make([]string, 0, len(jsonSchemas))
	for name := range jsonSchemas {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		metadata := artifactRoots(spec)[name]
		for _, artifact := range []struct {
			format      string
			contentType string
			path        string
			content     []byte
		}{
			{format: "JSON", contentType: "application/json", path: "generated/json-schema/" + name + ".schema.json", content: jsonSchemas[name]},
			{format: "AVRO", contentType: "application/avro", path: "generated/avro/" + name + ".avsc", content: avroSchemas[name]},
		} {
			artifactDigest := sha256.Sum256(artifact.content)
			properties := map[string]string{
				"artifact.fingerprint":      hex.EncodeToString(artifactDigest[:]),
				"artifact.type":             metadata.ArtifactType,
				"approval.reference":        metadata.ApprovalReference,
				"build.provenance":          metadata.BuildProvenance,
				"bundle.version":            spec.BundleVersion,
				"canonical.excluded.fields": strings.Join(metadata.CanonicalExcludedFields, ","),
				"compatibility":             "BACKWARD_TRANSITIVE",
				"content-type":              artifact.contentType,
				"contract.name":             metadata.ContractName,
				"contract.version":          metadata.ContractVersion,
				"generator.version":         spec.GeneratorVersion,
				"idl.fingerprint":           hex.EncodeToString(idlDigest[:]),
				"kafka.key.fields":          strings.Join(metadata.KeyFields, ","),
				"kafka.topic":               metadata.Topic,
				"ownership.digest.source":   "runtime:ownership/ownership.cyschema.yaml",
				"ownership.manifest.digest": hex.EncodeToString(ownershipDigest[:]),
				"ownership.policy":          metadata.OwnershipPolicy,
				"reader.version.range":      metadata.ReaderVersionRange,
				"rules.digest.source":       "runtime:rules/validation_rules.cyschema.yaml",
				"rules.manifest.digest":     hex.EncodeToString(ruleDigest[:]),
				"ruleset.name":              metadata.RuleSet,
				"subject":                   metadata.Subject,
				"taxonomy.version":          spec.TaxonomyVersion,
				"validation.profile":        metadata.ValidationProfile,
				"validation.profile.digest": hex.EncodeToString(profileDigest[:]),
				"writer.version.range":      metadata.WriterVersionRange,
			}
			if metadata.RequiresUnpublishedSubject {
				properties["release.requires_unpublished_subject"] = strconv.FormatBool(metadata.RequiresUnpublishedSubject)
			}
			registrations = append(registrations, map[string]any{
				"subject":              metadata.Subject,
				"contract_name":        metadata.ContractName,
				"contract_version":     metadata.ContractVersion,
				"format":               artifact.format,
				"content_type":         artifact.contentType,
				"artifact_path":        artifact.path,
				"artifact_fingerprint": hex.EncodeToString(artifactDigest[:]),
				"compatibility":        "BACKWARD_TRANSITIVE",
				"metadata":             properties,
			})
		}
	}
	document := map[string]any{
		"bundle_version":    spec.BundleVersion,
		"generator_version": spec.GeneratorVersion,
		"idl_fingerprint":   hex.EncodeToString(idlDigest[:]),
		"registrations":     registrations,
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func renderConformanceFixtures(spec idl, source []byte, governance governanceSources, findingPolicy findingGenerationPolicy, incidentPolicy incidentGenerationPolicy, jsonSchemas map[string][]byte) (map[string][]byte, error) {
	digest := sha256.Sum256(source)
	idlFingerprint := hex.EncodeToString(digest[:])
	artifactDigest := sha256.Sum256(jsonSchemas["unified_event_v2"])
	fingerprint := hex.EncodeToString(artifactDigest[:])
	event := map[string]any{
		"transport": map[string]any{
			"tenant_id": "tenant-conformance", "ingestion_id": "018f5e5c-1f5f-7000-8000-000000000001",
		},
		"event": map[string]any{
			"id": "018f5e5c-1f5f-7000-8000-000000000002", "kind": "event", "occurred_at": "2026-01-01T00:00:00Z",
			"domain": "endpoint", "type": "process_execution", "category": "process", "action": "start", "outcome": "success",
			"original":       map[string]any{"content_type": "application/json", "encoding": "utf-8", "payload": "e30=", "truncated": false},
			"actor":          map[string]any{"id": "user-conformance", "name": "conformance-user"},
			"observer":       map[string]any{"id": "endpoint-conformance", "hostname": "host-conformance"},
			"authentication": map[string]any{"logon_type": "interactive", "method": "password", "mfa_used": true},
			"process": map[string]any{
				"name": "conformance.exe", "resource": map[string]any{"cpu_percent": 5.5, "memory_bytes": 4096},
			},
			"file": map[string]any{"path": "/tmp/conformance", "size_bytes": 128},
			"network": map[string]any{
				"destination": map[string]any{"ip": "203.0.113.10", "port": 443}, "bytes_sent": 100,
				"dns": map[string]any{"question_name": "example.test"}, "http": map[string]any{"host": "example.test"},
			},
		},
		"pipeline": map[string]any{
			"contract": map[string]any{"name": "UnifiedEvent", "version": spec.Version}, "stage": "parsed",
			"trace_id": "018f5e5c-1f5f-7000-8000-000000000003", "root_event_id": "018f5e5c-1f5f-7000-8000-000000000002",
			"processing": []any{map[string]any{
				"stage": "parsed", "service": map[string]any{"name": "cyclosec-parsing-engine-v2", "version": spec.Version},
				"processed_at": "2026-01-01T00:00:01Z", "status": "success",
			}},
		},
		"enrichment": map[string]any{},
	}
	covered, err := json.Marshal(map[string]any{
		"transport": event["transport"], "event": event["event"], "pipeline": event["pipeline"], "enrichment": event["enrichment"],
	})
	if err != nil {
		return nil, err
	}
	event["validation"] = map[string]any{
		"status": "valid", "profile": "parsed-v2", "validated_at": "2026-01-01T00:00:01Z",
		"validator": map[string]any{"name": "cyclosec-parsing-engine-v2", "version": spec.Version},
		"schema":    map[string]any{"name": "UnifiedEvent", "version": spec.Version, "fingerprint": fingerprint},
		"issues":    []any{}, "warnings": []any{}, "normalizations": []any{},
		"canonical_hash": fmt.Sprintf("%x", sha256.Sum256(covered)),
	}
	finding, findingCanonical, findingHash, err := buildDetectionFindingFixture(spec, source, governance, findingPolicy, jsonSchemas["detection_finding_v1"])
	if err != nil {
		return nil, err
	}
	incident, incidentCanonical, incidentHash, err := buildIncidentFixture(spec, source, governance, incidentPolicy, jsonSchemas["incident_v1"])
	if err != nil {
		return nil, err
	}
	incidentTenantMismatch := cloneMap(incident)
	incidentTenantMismatch["tenant_id"] = "tenant-other"
	findingTenantMismatch := cloneMap(finding)
	findingTenantMismatch["tenant_id"] = "tenant-other"
	deadLetter := map[string]any{
		"artifact_type": "dead_letter", "schema_version": "1.0.0", "dead_letter_id": "018f5e5c-1f5f-7000-8000-000000000005",
		"failed_at": "2026-01-01T00:00:02Z", "service": map[string]any{"name": "ade-engine", "version": "1.0.0"},
		"boundary": "ade_input_consumer", "failed_layer": "schema", "retryability": "never", "disposition": "dlq",
		"attempt_count": 1, "replay_eligible": false,
		"source":         map[string]any{"topic": "cyclosec.events.parsed.v2", "partition": 0, "offset": 1, "consumer_group": "cyclosec-ade-v1"},
		"schema":         map[string]any{"schema_id": "1", "version": spec.Version, "fingerprint": fingerprint},
		"validation":     []any{map[string]any{"code": "schema.invalid", "path": "$.event", "severity": "error"}},
		"payload_digest": strings.Repeat("0", 64), "tenant_id": "tenant-conformance",
	}
	unknown := cloneMap(event)
	unknown["unexpected_root"] = true
	fixtureValues := map[string]any{
		"unified_event_v2_1_valid":                     event,
		"unified_event_v2_1_unknown_field_invalid":     unknown,
		"detection_finding_v1_valid":                   finding,
		"detection_finding_v1_tenant_mismatch_invalid": findingTenantMismatch,
		"detection_finding_v1_canonical": map[string]any{
			"canonical_sha256": findingHash,
			"canonical_utf8":   string(findingCanonical),
			"excluded_fields":  mustArtifact(spec, "detection_finding_v1").CanonicalExcludedFields,
		},
		"incident_v1_valid":                   incident,
		"incident_v1_tenant_mismatch_invalid": incidentTenantMismatch,
		"incident_v1_canonical": map[string]any{
			"canonical_sha256": incidentHash,
			"canonical_utf8":   string(incidentCanonical),
			"excluded_fields":  mustArtifact(spec, "incident_v1").CanonicalExcludedFields,
		},
		"dead_letter_record_v1_valid": deadLetter,
	}
	result := map[string][]byte{}
	manifestItems := make([]map[string]any, 0, len(fixtureValues))
	names := make([]string, 0, len(fixtureValues))
	for name := range fixtureValues {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		encoded, err := json.MarshalIndent(fixtureValues[name], "", "  ")
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, '\n')
		result[name] = encoded
		fixtureDigest := sha256.Sum256(encoded)
		expected := "valid"
		if strings.Contains(name, "invalid") {
			expected = "invalid"
		} else if strings.HasSuffix(name, "_canonical") {
			expected = "metadata"
		}
		manifestItems = append(manifestItems, map[string]any{
			"name": name, "path": "generated/conformance/" + name + ".json",
			"expected": expected,
			"sha256":   hex.EncodeToString(fixtureDigest[:]),
		})
	}
	manifest, err := json.MarshalIndent(map[string]any{
		"bundle_version": spec.BundleVersion, "idl_fingerprint": idlFingerprint, "fixtures": manifestItems,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	result["manifest"] = append(manifest, '\n')
	return result, nil
}

func cloneMap(value map[string]any) map[string]any {
	encoded, _ := json.Marshal(value)
	var clone map[string]any
	_ = json.Unmarshal(encoded, &clone)
	return clone
}

func renderOpenAPI(spec idl, schemas map[string][]byte) ([]byte, error) {
	components := map[string]any{}
	for _, artifact := range spec.Artifacts {
		name := artifact.Name
		var schema map[string]any
		if err := json.Unmarshal(schemas[name], &schema); err != nil {
			return nil, err
		}
		title := schema["title"].(string)
		rewriteOpenAPIReferences(schema, "#/components/schemas/"+escapeJSONPointer(title))
		components[title] = schema
	}
	document := map[string]any{
		"openapi":    "3.1.0",
		"info":       map[string]any{"title": "CycloSec Contract Components", "version": spec.BundleVersion},
		"paths":      map[string]any{},
		"components": map[string]any{"schemas": components},
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func rewriteOpenAPIReferences(value any, componentPrefix string) {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			if key == "$ref" {
				if reference, ok := item.(string); ok && strings.HasPrefix(reference, "#/$defs/") {
					typed[key] = componentPrefix + "/$defs/" + strings.TrimPrefix(reference, "#/$defs/")
				}
				continue
			}
			rewriteOpenAPIReferences(item, componentPrefix)
		}
	case []any:
		for _, item := range typed {
			rewriteOpenAPIReferences(item, componentPrefix)
		}
	}
}

func escapeJSONPointer(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "~", "~0"), "/", "~1")
}

func renderGoRegistry(spec idl) ([]byte, error) {
	var b strings.Builder
	b.WriteString("// Code generated by schemac from semantic/cyclosec_v2.cyschema.yaml; DO NOT EDIT.\n\n")
	b.WriteString("package schema\n\n")
	b.WriteString("import \"context\"\n\n")
	b.WriteString("const (\n")
	for _, name := range sortedArtifactNames(spec) {
		artifact := mustArtifact(spec, name)
		fmt.Fprintf(&b, "\t%sSubject = %q\n", artifact.Root, artifact.Subject)
		fmt.Fprintf(&b, "\t%sVersion SemanticVersion = %q\n", artifact.Root, artifact.ContractVersion)
	}
	b.WriteString(")\n\n")
	b.WriteString(`// RegistrySchema describes an approved immutable physical schema. SchemaID is
// environment-specific and is never used as the semantic contract version.
type RegistrySchema struct {
	SchemaID                   int64               ` + "`json:\"schema_id\"`" + `
	Subject                    string              ` + "`json:\"subject\"`" + `
	Format                     SerializationFormat ` + "`json:\"format\"`" + `
	ContentType                MediaType           ` + "`json:\"content_type\"`" + `
	ContractName               string              ` + "`json:\"contract_name\"`" + `
	ContractVersion            SemanticVersion     ` + "`json:\"contract_version\"`" + `
	BundleVersion              SemanticVersion     ` + "`json:\"bundle_version\"`" + `
	ArtifactType               string              ` + "`json:\"artifact_type,omitempty\"`" + `
	IDLFingerprint             SHA256Digest        ` + "`json:\"idl_fingerprint\"`" + `
	ArtifactFingerprint        SHA256Digest        ` + "`json:\"artifact_fingerprint\"`" + `
	GeneratorVersion           SemanticVersion     ` + "`json:\"generator_version\"`" + `
	TaxonomyVersion            SemanticVersion     ` + "`json:\"taxonomy_version\"`" + `
	Compatibility              CompatibilityMode   ` + "`json:\"compatibility\"`" + `
	ApprovalReference          string              ` + "`json:\"approval_reference\"`" + `
	BuildProvenance            string              ` + "`json:\"build_provenance\"`" + `
	ReaderVersionRange         string              ` + "`json:\"reader_version_range\"`" + `
	WriterVersionRange         string              ` + "`json:\"writer_version_range\"`" + `
	ValidationProfile          ValidationProfile   ` + "`json:\"validation_profile,omitempty\"`" + `
	ValidationProfileDigest    SHA256Digest        ` + "`json:\"validation_profile_digest,omitempty\"`" + `
	OwnershipPolicy            string              ` + "`json:\"ownership_policy,omitempty\"`" + `
	OwnershipManifestDigest    SHA256Digest        ` + "`json:\"ownership_manifest_digest,omitempty\"`" + `
	OwnershipDigestSource      string              ` + "`json:\"ownership_digest_source,omitempty\"`" + `
	RuleSet                    string              ` + "`json:\"rule_set,omitempty\"`" + `
	RuleManifestDigest         SHA256Digest        ` + "`json:\"rule_manifest_digest,omitempty\"`" + `
	RuleDigestSource           string              ` + "`json:\"rule_digest_source,omitempty\"`" + `
	Topic                      string              ` + "`json:\"topic,omitempty\"`" + `
	KeyFields                  []string            ` + "`json:\"key_fields,omitempty\"`" + `
	CanonicalExcludedFields    []string            ` + "`json:\"canonical_excluded_fields,omitempty\"`" + `
	RequiresUnpublishedSubject bool                ` + "`json:\"requires_unpublished_subject,omitempty\"`" + `
}

// SchemaResolver is the runtime-facing, read-only Schema Registry boundary.
// Registration is intentionally absent because publication is a release task.
type SchemaResolver interface {
	ResolveByID(context.Context, string, int64) (RegistrySchema, error)
	ResolveByFingerprint(context.Context, string, SerializationFormat, SHA256Digest) (RegistrySchema, error)
}

// CurrentArtifactMetadata returns portable build identity, never a Registry ID.
func CurrentArtifactMetadata() ArtifactMetadata {
	return ArtifactMetadata{
		ContractName: ContractName, ContractVersion: ContractVersion,
		BundleVersion: BundleVersion, TaxonomyVersion: TaxonomyVersion,
		GeneratorVersion: GeneratorVersion, IDLFingerprint: IDLFingerprint,
	}
}
`)
	return format.Source([]byte(b.String()))
}

func renderPlatformAlignmentArtifacts(spec idl, source []byte) (map[string][]byte, error) {
	idlDigest := sha256.Sum256(source)
	finding := mustArtifact(spec, "detection_finding_v1")
	incident := mustArtifact(spec, "incident_v1")
	componentContracts := []map[string]any{
		{
			"component": "ade-engine",
			"role":      "producer",
			"produces":  []string{finding.Topic},
			"consumes":  []string{"cyclosec.events.parsed.v2"},
			"contracts": []string{finding.ContractName + "V1"},
		},
		{
			"component": "ai-engine",
			"role":      "consumer",
			"consumes":  []string{incident.Topic},
			"contracts": []string{incident.ContractName + "V1"},
		},
		{
			"component": "decision-engine",
			"role":      "consumer",
			"consumes":  []string{incident.Topic},
			"contracts": []string{incident.ContractName + "V1"},
		},
		{
			"component": "storage-consumer",
			"role":      "consumer",
			"consumes":  []string{incident.Topic},
			"stores":    []string{incident.ContractName + "V1"},
			"contracts": []string{incident.ContractName + "V1"},
		},
		{
			"component": "schema-registry",
			"role":      "registry",
			"registers": []string{finding.Subject, incident.Subject},
		},
	}
	topicContracts := []map[string]any{
		platformTopicContract(spec, finding, "ade-engine", []string{"cde-engine"}),
		platformTopicContract(spec, incident, "cde-engine", []string{"ai-engine", "decision-engine", "storage-consumer"}),
	}
	alignment := map[string]any{
		"phase":               "phase_3_platform_alignment",
		"cde_implemented":     false,
		"architecture_change": false,
		"bundle_version":      spec.BundleVersion,
		"idl_fingerprint":     hex.EncodeToString(idlDigest[:]),
		"topics":              topicContracts,
		"components":          componentContracts,
		"configuration": map[string]any{
			"required_runtime_env": []string{
				"CYCLOSEC_SCHEMA_REGISTRY_URL",
				"CYCLOSEC_KAFKA_BOOTSTRAP_SERVERS",
				"CYCLOSEC_INCIDENT_TOPIC",
				"CYCLOSEC_DETECTION_FINDING_TOPIC",
			},
			"topic_env_defaults": map[string]string{
				"CYCLOSEC_DETECTION_FINDING_TOPIC": finding.Topic,
				"CYCLOSEC_INCIDENT_TOPIC":          incident.Topic,
			},
		},
		"health_checks": []map[string]any{
			{"component": "ai-engine", "checks": []string{"schema_registry_read", "incident_topic_readiness"}},
			{"component": "decision-engine", "checks": []string{"schema_registry_read", "incident_topic_readiness"}},
			{"component": "storage-consumer", "checks": []string{"schema_registry_read", "incident_topic_readiness", "incident_store_write_path"}},
		},
		"observability": map[string]any{
			"metrics": []string{
				"cyclosec_schema_records_consumed_total{contract=\"Incident\",version=\"1.0.0\"}",
				"cyclosec_schema_validation_failures_total{contract=\"Incident\",version=\"1.0.0\"}",
				"cyclosec_kafka_consumer_lag{topic=\"cyclosec.incidents.v1\"}",
			},
			"tracing": []string{
				"kafka.headers.trace-id",
				"incident.trace.trace_id",
				"incident.event_refs.trace_id",
			},
			"logs": []string{
				"contract_name",
				"contract_version",
				"schema_fingerprint",
				"kafka_topic",
				"tenant_id",
				"trace_id",
			},
		},
		"rollback": map[string]any{
			"disable_consumers": []string{"ai-engine", "decision-engine", "storage-consumer"},
			"preserve_topics":   []string{finding.Topic, incident.Topic},
			"preserve_subjects": []string{finding.Subject, incident.Subject},
			"schema_action":     "do_not_delete_registered_subjects; revert consumer topic configuration only",
		},
	}
	alignmentJSON, err := json.MarshalIndent(alignment, "", "  ")
	if err != nil {
		return nil, err
	}
	topics := map[string]any{
		"bundle_version":  spec.BundleVersion,
		"idl_fingerprint": hex.EncodeToString(idlDigest[:]),
		"topics":          topicContracts,
	}
	topicsJSON, err := json.MarshalIndent(topics, "", "  ")
	if err != nil {
		return nil, err
	}
	compose := renderPlatformCompose(spec, finding, incident, hex.EncodeToString(idlDigest[:]))
	return map[string][]byte{
		"platform-alignment.json":             append(alignmentJSON, '\n'),
		"kafka-topic-contracts.json":          append(topicsJSON, '\n'),
		"docker-compose.schema-alignment.yml": []byte(compose),
	}, nil
}

func platformTopicContract(spec idl, artifact artifactRoot, producer string, consumers []string) map[string]any {
	return map[string]any{
		"name":                      artifact.Topic,
		"registry_subject":          artifact.Subject,
		"contract_name":             artifact.ContractName,
		"contract_version":          artifact.ContractVersion,
		"artifact_type":             artifact.ArtifactType,
		"producer":                  producer,
		"consumers":                 consumers,
		"key_fields":                artifact.KeyFields,
		"headers":                   []string{"content-type", "schema-id", "schema-version", "trace-id", "tenant-id", "producer"},
		"serialization":             []string{"JSON", "AVRO"},
		"compatibility":             "BACKWARD_TRANSITIVE",
		"validation_profile":        artifact.ValidationProfile,
		"canonical_excluded_fields": artifact.CanonicalExcludedFields,
		"bundle_version":            spec.BundleVersion,
		"generated_artifacts": map[string]string{
			"json_schema": "generated/json-schema/" + artifact.Name + ".schema.json",
			"avro":        "generated/avro/" + artifact.Name + ".avsc",
			"docs":        "generated/docs/" + artifact.Name + ".md",
		},
	}
}

func renderPlatformCompose(spec idl, finding, incident artifactRoot, idlFingerprint string) string {
	var b strings.Builder
	b.WriteString("# Code generated by schemac from semantic/cyclosec_v2.cyschema.yaml; DO NOT EDIT.\n")
	b.WriteString("name: cyclosec-schema-platform-alignment\n")
	fmt.Fprintf(&b, "x-cyclosec-schema-bundle-version: %q\n", spec.BundleVersion)
	fmt.Fprintf(&b, "x-cyclosec-schema-idl-fingerprint: %q\n", idlFingerprint)
	b.WriteString("x-cyclosec-topic-contracts:\n")
	for _, artifact := range []artifactRoot{finding, incident} {
		fmt.Fprintf(&b, "  %s:\n", artifact.Name)
		fmt.Fprintf(&b, "    topic: %q\n", artifact.Topic)
		fmt.Fprintf(&b, "    registry_subject: %q\n", artifact.Subject)
		fmt.Fprintf(&b, "    contract: %q\n", artifact.ContractName+"@"+artifact.ContractVersion)
		fmt.Fprintf(&b, "    key_fields: [%s]\n", quoteInlineList(artifact.KeyFields))
		fmt.Fprintf(&b, "    validation_profile: %q\n", artifact.ValidationProfile)
	}
	b.WriteString("x-cyclosec-service-alignment:\n")
	b.WriteString("  ai-engine:\n")
	fmt.Fprintf(&b, "    consumes: [%q]\n", incident.Topic)
	b.WriteString("  decision-engine:\n")
	fmt.Fprintf(&b, "    consumes: [%q]\n", incident.Topic)
	b.WriteString("  storage-consumer:\n")
	fmt.Fprintf(&b, "    consumes: [%q]\n", incident.Topic)
	b.WriteString("    stores: [\"IncidentV1\"]\n")
	b.WriteString("services: {}\n")
	return b.String()
}

func quoteInlineList(values []string) string {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = strconv.Quote(value)
	}
	return strings.Join(quoted, ", ")
}
