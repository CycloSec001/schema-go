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
	if len(all) != 4 {
		t.Fatalf("profile count=%d", len(all))
	}
	want := []schema.ValidationProfile{schema.ValidationProfileAgentV2, schema.ValidationProfileIngressV2, schema.ValidationProfileParsedV2, schema.ValidationProfileEnrichedV2}
	for _, id := range want {
		profile, err := Resolve(id)
		if err != nil || len(profile.RequiredPaths) == 0 || len(profile.EnabledLayers) == 0 {
			t.Fatalf("profile %s: %+v, %v", id, profile, err)
		}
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
