package validation

import (
	"fmt"
	"strings"

	"github.com/CycloSec001/schema-go/v2/rules"
	"github.com/CycloSec001/schema-go/v2/schema"
)

func validateEnrichment(event schema.UnifiedEventV2, config rules.Manifest, taxonomy TaxonomyProvider, version schema.SemanticVersion) []issue {
	var issues []issue
	present := enrichmentTypes(event.Enrichment)
	runs := map[schema.EnrichmentRunType]bool{}
	for index, run := range event.Enrichment.Runs {
		path := fmt.Sprintf("enrichment.runs[%d]", index)
		issues = append(issues, validateUUID(path+".id", run.ID, false, false)...)
		if !taxonomy.Contains("EnrichmentRunType", string(run.Type), version) {
			issues = append(issues, problem(CodeTaxonomyInvalid, schema.ValidationLayerEnrichment, path+".type", "unregistered enrichment run type", "enrichment.run_type"))
		}
		if !taxonomy.Contains("EnrichmentRunStatus", string(run.Status), version) {
			issues = append(issues, problem(CodeTaxonomyInvalid, schema.ValidationLayerEnrichment, path+".status", "unregistered enrichment run status", "enrichment.run_status"))
		}
		issues = append(issues, validateTimestamp(path+".enriched_at", run.EnrichedAt)...)
		if strings.TrimSpace(run.Provider) == "" || strings.TrimSpace(run.Version) == "" {
			issues = append(issues, problem(CodeRequiredMissing, schema.ValidationLayerEnrichment, path, "run provider and version are required", "enrichment.run_identity"))
		}
		if run.Status == schema.EnrichmentRunStatusSuccess || run.Status == schema.EnrichmentRunStatusPartial {
			runs[run.Type] = true
		}
	}
	for enrichmentType := range present {
		if !runs[enrichmentType] {
			issues = append(issues, problem(CodeEnrichmentProvenanceMissing, schema.ValidationLayerEnrichment, enrichmentPath(enrichmentType), "enrichment result has no matching successful or partial run", "enrichment.provenance"))
		}
	}
	for index, geo := range event.Enrichment.Geo {
		base := fmt.Sprintf("enrichment.geo[%d]", index)
		issues = append(issues, validateIP(base+".ip", &geo.IP)...)
		if strings.TrimSpace(geo.EntityRef) == "" || !strings.HasPrefix(geo.EntityRef, "event.") {
			issues = append(issues, problem(CodeEnrichmentRangeInvalid, schema.ValidationLayerEnrichment, base+".entity_ref", "must reference a canonical event path", "enrichment.geo_ref"))
		}
		if geo.Confidence != nil && (*geo.Confidence < 0 || *geo.Confidence > 1) {
			issues = append(issues, problem(CodeEnrichmentRangeInvalid, schema.ValidationLayerEnrichment, base+".confidence", "confidence must be in range 0..1", "enrichment.confidence"))
		}
		if geo.Latitude != nil && (*geo.Latitude < -90 || *geo.Latitude > 90) {
			issues = append(issues, problem(CodeEnrichmentRangeInvalid, schema.ValidationLayerEnrichment, base+".latitude", "latitude must be in range -90..90", "enrichment.latitude"))
		}
		if geo.Longitude != nil && (*geo.Longitude < -180 || *geo.Longitude > 180) {
			issues = append(issues, problem(CodeEnrichmentRangeInvalid, schema.ValidationLayerEnrichment, base+".longitude", "longitude must be in range -180..180", "enrichment.longitude"))
		}
		for path, value := range map[string]*string{"country": geo.Country, "region": geo.Region, "city": geo.City} {
			if value != nil && strings.EqualFold(strings.TrimSpace(*value), "unknown") {
				issues = append(issues, problem(CodeEnrichmentPlaceholderForbidden, schema.ValidationLayerEnrichment, base+"."+path, "placeholder facts must be absent rather than Unknown", "enrichment.no_placeholder"))
			}
		}
	}
	issues = append(issues, validateThreat(event.Enrichment.Threat, taxonomy, version)...)
	issues = append(issues, validateRisk(event.Enrichment.Risk, config, taxonomy, version)...)
	return issues
}

func validateThreat(threat *schema.ThreatEnrichment, taxonomy TaxonomyProvider, version schema.SemanticVersion) []issue {
	if threat == nil {
		return nil
	}
	var issues []issue
	for index, mapping := range threat.MITRE {
		base := fmt.Sprintf("enrichment.threat.mitre[%d]", index)
		if mapping.Framework != "MITRE_ATTACK" || strings.TrimSpace(mapping.FrameworkVersion) == "" {
			issues = append(issues, problem(CodeMITREFrameworkInvalid, schema.ValidationLayerEnrichment, base+".framework", "framework must be MITRE_ATTACK with an explicit version", "mitre.framework"))
		}
		if mapping.Matrix != nil && !taxonomy.Contains("MITREMatrix", string(*mapping.Matrix), version) {
			issues = append(issues, problem(CodeMITREMatrixInvalid, schema.ValidationLayerEnrichment, base+".matrix", "unregistered MITRE matrix", "mitre.matrix"))
		}
		if !mitreTactic.MatchString(mapping.Tactic.ID) {
			issues = append(issues, problem(CodeMITREIDInvalid, schema.ValidationLayerEnrichment, base+".tactic.id", "invalid ATT&CK tactic ID", "mitre.tactic_id"))
		}
		if !mitreTechnique.MatchString(mapping.Technique.ID) {
			issues = append(issues, problem(CodeMITREIDInvalid, schema.ValidationLayerEnrichment, base+".technique.id", "invalid ATT&CK technique ID", "mitre.technique_id"))
		}
		if mapping.Confidence != nil && (*mapping.Confidence < 0 || *mapping.Confidence > 1) {
			issues = append(issues, problem(CodeMITREConfidenceInvalid, schema.ValidationLayerEnrichment, base+".confidence", "confidence must be in range 0..1", "mitre.confidence"))
		}
	}
	for index, indicator := range threat.Indicators {
		if !taxonomy.Contains("IndicatorType", string(indicator.Type), version) {
			issues = append(issues, problem(CodeTaxonomyInvalid, schema.ValidationLayerEnrichment, fmt.Sprintf("enrichment.threat.indicators[%d].type", index), "unregistered indicator type", "indicator.type"))
		}
		if indicator.Confidence != nil && (*indicator.Confidence < 0 || *indicator.Confidence > 1) {
			issues = append(issues, problem(CodeEnrichmentRangeInvalid, schema.ValidationLayerEnrichment, fmt.Sprintf("enrichment.threat.indicators[%d].confidence", index), "confidence must be in range 0..1", "indicator.confidence"))
		}
	}
	return issues
}

func validateRisk(risk *schema.RiskEnrichment, config rules.Manifest, taxonomy TaxonomyProvider, version schema.SemanticVersion) []issue {
	if risk == nil {
		return nil
	}
	var issues []issue
	if risk.Score != nil && (*risk.Score < 0 || *risk.Score > config.RiskBoundaries.CriticalMaxInclusive) {
		issues = append(issues, problem(CodeEnrichmentRangeInvalid, schema.ValidationLayerEnrichment, "enrichment.risk.score", "risk score must be in range 0..100", "risk.score"))
	}
	if risk.Level != nil && !taxonomy.Contains("RiskLevel", string(*risk.Level), version) {
		issues = append(issues, problem(CodeRiskLevelInvalid, schema.ValidationLayerEnrichment, "enrichment.risk.level", "unregistered risk level", "risk.level"))
	}
	if risk.Score != nil && risk.Level != nil && expectedRiskLevel(*risk.Score, config) != *risk.Level {
		issues = append(issues, problem(CodeRiskLevelScoreMismatch, schema.ValidationLayerEnrichment, "enrichment.risk.level", "risk level does not match score interval", "risk.level_score"))
	}
	return issues
}

func expectedRiskLevel(score float64, config rules.Manifest) schema.RiskLevel {
	switch {
	case score < config.RiskBoundaries.LowMaxExclusive:
		return schema.RiskLevelLow
	case score < config.RiskBoundaries.MediumMaxExclusive:
		return schema.RiskLevelMedium
	case score < config.RiskBoundaries.HighMaxExclusive:
		return schema.RiskLevelHigh
	default:
		return schema.RiskLevelCritical
	}
}

func enrichmentTypes(value schema.EnrichmentMetadata) map[schema.EnrichmentRunType]bool {
	result := map[schema.EnrichmentRunType]bool{}
	if len(value.Geo) > 0 {
		result[schema.EnrichmentRunTypeGeo] = true
	}
	if value.Network != nil {
		result[schema.EnrichmentRunTypeNetwork] = true
	}
	if value.File != nil {
		result[schema.EnrichmentRunTypeFile] = true
	}
	if value.Asset != nil {
		result[schema.EnrichmentRunTypeAsset] = true
	}
	if value.Threat != nil {
		result[schema.EnrichmentRunTypeThreat] = true
	}
	if value.Behavior != nil {
		result[schema.EnrichmentRunTypeBehavior] = true
	}
	if value.Risk != nil {
		result[schema.EnrichmentRunTypeRisk] = true
	}
	return result
}

func enrichmentPath(value schema.EnrichmentRunType) string { return "enrichment." + string(value) }
