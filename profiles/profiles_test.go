package profiles

import (
	"testing"

	"github.com/CycloSec001/schema-go/v2/schema"
)

func TestFrozenProfiles(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 6 {
		t.Fatalf("profile count=%d", len(all))
	}
	want := []schema.ValidationProfile{
		schema.ValidationProfileAgentV2,
		schema.ValidationProfileIngressV2,
		schema.ValidationProfileParsedV2,
		schema.ValidationProfileEnrichedV2,
		schema.ValidationProfile("finding-v1"),
		schema.ValidationProfile("incident-v1"),
	}
	for _, id := range want {
		profile, err := Resolve(id)
		if err != nil || profile.ContractName == "" || profile.ContractVersion == "" || len(profile.RequiredPaths) == 0 || len(profile.EnabledLayers) == 0 {
			t.Fatalf("profile %s: %+v, %v", id, profile, err)
		}
	}
}

func TestFindingProfile(t *testing.T) {
	profile, err := Resolve(schema.ValidationProfile("finding-v1"))
	if err != nil {
		t.Fatal(err)
	}
	if profile.ContractName != "DetectionFinding" || profile.ContractVersion != "1.0.0" {
		t.Fatalf("unexpected finding contract: %+v", profile)
	}
	if profile.Stage != schema.PipelineStage("detected") || profile.Boundary != schema.ValidationBoundary("detection_output") {
		t.Fatalf("unexpected finding boundary: %+v", profile)
	}
	for _, path := range []string{
		"finding_id", "event_ref.event_id", "anomaly_score", "risk", "timeline", "rule",
		"validation", "validation.canonical_hash", "validation.schema.fingerprint", "ownership",
		"attestation", "attestation.canonical_hash", "attestation.schema_fingerprint", "producer", "consumer",
	} {
		if !contains(profile.RequiredPaths, path) {
			t.Errorf("finding required path %q is missing", path)
		}
	}
	if len(Digest()) != 64 {
		t.Fatalf("profile manifest digest is not SHA-256: %q", Digest())
	}
}

func TestIncidentProfile(t *testing.T) {
	profile, err := Resolve(schema.ValidationProfile("incident-v1"))
	if err != nil {
		t.Fatal(err)
	}
	if profile.ContractName != "Incident" || profile.ContractVersion != "1.0.0" {
		t.Fatalf("unexpected incident contract: %+v", profile)
	}
	if profile.Stage != schema.PipelineStage("correlated") || profile.Boundary != schema.ValidationBoundary("correlation_output") {
		t.Fatalf("unexpected incident boundary: %+v", profile)
	}
	for _, path := range []string{
		"incident_id", "tenant_id", "finding_refs", "event_refs", "trace",
		"validation", "validation.canonical_hash", "validation.schema.fingerprint", "ownership",
		"attestation", "attestation.canonical_hash", "attestation.schema_fingerprint", "producer", "consumer",
	} {
		if !contains(profile.RequiredPaths, path) {
			t.Errorf("incident required path %q is missing", path)
		}
	}
	if !contains(profile.ForbiddenPaths, "findings") || !contains(profile.ForbiddenPaths, "embedded_finding") {
		t.Fatalf("incident forbidden embedding paths are missing: %+v", profile.ForbiddenPaths)
	}
}

func TestResolveReturnsCopies(t *testing.T) {
	first, _ := Resolve(schema.ValidationProfileAgentV2)
	first.RequiredPaths[0] = "mutated"
	second, _ := Resolve(schema.ValidationProfileAgentV2)
	if second.RequiredPaths[0] == "mutated" {
		t.Fatal("profile registry exposed mutable source state")
	}
}

func TestAllReturnsCopies(t *testing.T) {
	first, err := All()
	if err != nil {
		t.Fatal(err)
	}
	first[0].RequiredPaths[0] = "mutated"
	second, err := All()
	if err != nil {
		t.Fatal(err)
	}
	if second[0].RequiredPaths[0] == "mutated" {
		t.Fatal("profile list exposed mutable source state")
	}
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
