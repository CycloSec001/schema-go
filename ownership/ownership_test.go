package ownership

import (
	"testing"

	"github.com/CycloSec001/schema-go/v2/schema"
)

func TestOwnershipManifestLoads(t *testing.T) {
	manifest, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.ImmutablePrefixes) == 0 || len(manifest.SingleWritePrefixes) == 0 || len(manifest.AppendOnlyPrefixes) == 0 {
		t.Fatalf("incomplete ownership manifest: %+v", manifest)
	}
	if len(manifest.ContractPolicies) != 2 {
		t.Fatalf("contract policy count=%d", len(manifest.ContractPolicies))
	}
	if len(Digest()) != 64 {
		t.Fatalf("ownership manifest digest is not SHA-256: %q", Digest())
	}
}

func TestDetectionFindingOwnershipPolicy(t *testing.T) {
	policy, err := ResolveContract("DetectionFinding", schema.SemanticVersion("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if policy.Owner != "ade" || !policy.ImmutableAfterPublication {
		t.Fatalf("unexpected finding ownership policy: %+v", policy)
	}
	if len(policy.AuthorizedProducers) != 1 || policy.AuthorizedProducers[0] != "ade-engine" {
		t.Fatalf("unexpected finding producers: %v", policy.AuthorizedProducers)
	}
	if len(policy.AuthorizedConsumers) != 1 || policy.AuthorizedConsumers[0] != "cde-engine" {
		t.Fatalf("unexpected finding consumers: %v", policy.AuthorizedConsumers)
	}

	allowedOwners := map[string]bool{
		"schema_toolchain": true,
		"ade":              true,
		"validator":        true,
		"governance":       true,
	}
	for _, prefix := range policy.ImmutablePrefixes {
		owner := policy.FieldOwners[prefix]
		if !allowedOwners[owner] {
			t.Errorf("immutable prefix %q has unexpected owner %q", prefix, owner)
		}
	}
	for path, expected := range map[string]string{
		"artifact_type": "schema_toolchain",
		"finding_id":    "ade",
		"validation":    "validator",
		"ownership":     "governance",
	} {
		if policy.FieldOwners[path] != expected {
			t.Errorf("field owner %q=%q, want %q", path, policy.FieldOwners[path], expected)
		}
	}
}

func TestIncidentOwnershipPolicy(t *testing.T) {
	policy, err := ResolveContract("Incident", schema.SemanticVersion("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if policy.Owner != "cde" || !policy.ImmutableAfterPublication {
		t.Fatalf("unexpected incident ownership policy: %+v", policy)
	}
	if len(policy.AuthorizedProducers) != 1 || policy.AuthorizedProducers[0] != "cde-engine" {
		t.Fatalf("unexpected incident producers: %v", policy.AuthorizedProducers)
	}
	wantConsumers := []string{"ai-engine", "decision-engine", "storage-consumer"}
	if len(policy.AuthorizedConsumers) != len(wantConsumers) {
		t.Fatalf("unexpected incident consumers: %v", policy.AuthorizedConsumers)
	}
	for index, want := range wantConsumers {
		if policy.AuthorizedConsumers[index] != want {
			t.Fatalf("incident consumer[%d]=%q, want %q", index, policy.AuthorizedConsumers[index], want)
		}
	}
	for path, expected := range map[string]string{
		"artifact_type": "schema_toolchain",
		"incident_id":   "cde",
		"validation":    "validator",
		"ownership":     "governance",
		"consumer":      "governance",
	} {
		if policy.FieldOwners[path] != expected {
			t.Errorf("field owner %q=%q, want %q", path, policy.FieldOwners[path], expected)
		}
	}
}

func TestDetectionFindingOwnershipPolicyReturnsCopies(t *testing.T) {
	first, err := ResolveContract("DetectionFinding", schema.SemanticVersion("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	first.AuthorizedProducers[0] = "mutated"
	first.ImmutablePrefixes[0] = "mutated"
	first.FieldOwners["artifact_type"] = "mutated"

	second, err := ResolveContract("DetectionFinding", schema.SemanticVersion("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if second.AuthorizedProducers[0] == "mutated" || second.ImmutablePrefixes[0] == "mutated" || second.FieldOwners["artifact_type"] == "mutated" {
		t.Fatal("contract policy registry exposed mutable source state")
	}
}
