package ownership

import "testing"

func TestOwnershipManifestLoads(t *testing.T) {
	manifest, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.ImmutablePrefixes) == 0 || len(manifest.SingleWritePrefixes) == 0 || len(manifest.AppendOnlyPrefixes) == 0 {
		t.Fatalf("incomplete ownership manifest: %+v", manifest)
	}
}
