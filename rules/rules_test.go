package rules

import "testing"

func TestFrozenLimits(t *testing.T) {
	rules, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	if rules.IssueLimit != 100 || rules.Limits.NestingDepth != 32 || rules.Limits.BatchEvents != 500 || rules.Limits.BatchBytes != 20*1024*1024 {
		t.Fatalf("unexpected limits: %+v", rules)
	}
	if rules.RiskBoundaries.LowMaxExclusive != 40 || rules.RiskBoundaries.MediumMaxExclusive != 70 || rules.RiskBoundaries.HighMaxExclusive != 90 || rules.RiskBoundaries.CriticalMaxInclusive != 100 {
		t.Fatalf("unexpected risk boundaries: %+v", rules.RiskBoundaries)
	}
	if len(Digest()) != 64 {
		t.Fatalf("validation rule digest is not SHA-256: %q", Digest())
	}
}

func TestDetectionFindingRules(t *testing.T) {
	manifest, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	finding := manifest.Finding
	if finding.Identity.ArtifactType != "detection_finding" || finding.Identity.SchemaVersion != "1.0.0" || finding.Identity.Owner != "ade" || finding.Identity.Producer != "ade-engine" || finding.Identity.Consumer != "cde-engine" {
		t.Fatalf("unexpected finding identity rules: %+v", finding.Identity)
	}
	if finding.Limits.MaxBytes != 65536 || finding.Limits.ExplanationBytes != 4096 ||
		finding.Limits.TimelineItems != 128 || finding.Limits.TagItems != 64 || finding.Limits.MITREItems != 64 ||
		finding.Limits.ModelVersions != 32 || finding.Limits.BaselineDimensions != 128 ||
		finding.Limits.IOCDetails != 128 || finding.Limits.Recommendations != 32 {
		t.Fatalf("unexpected finding limits: %+v", finding.Limits)
	}
	if finding.Ranges.Score != (NumericRange{Min: 0, Max: 100}) ||
		finding.Ranges.Confidence != (NumericRange{Min: 0, Max: 1}) ||
		finding.Ranges.Drift != (NumericRange{Min: 0, Max: 1}) ||
		finding.Ranges.Trust != (NumericRange{Min: 0, Max: 100}) {
		t.Fatalf("unexpected finding ranges: %+v", finding.Ranges)
	}
	if finding.SeverityCutoffs != (FindingSeverityCutoffs{Medium: 30, High: 55, Critical: 75}) {
		t.Fatalf("unexpected severity cutoffs: %+v", finding.SeverityCutoffs)
	}
	if !finding.Integrity.TenantEventRefMatch || !finding.Integrity.CanonicalHashRequired ||
		!finding.Integrity.CanonicalHashMatch || !finding.Integrity.SchemaFingerprintRequired ||
		!finding.Integrity.OwnershipRequired || !finding.Integrity.OwnershipPolicyMatch ||
		!finding.Integrity.AttestationRequired || !finding.Integrity.AttestationHashMatch ||
		!finding.Integrity.AttestationSchemaFingerprintMatch || !finding.Integrity.ProducerRequired ||
		!finding.Integrity.ProducerHeaderMatch || !finding.Integrity.ConsumerRequired ||
		!finding.Integrity.ConsumerAuthorized {
		t.Fatalf("incomplete finding integrity rules: %+v", finding.Integrity)
	}
}
