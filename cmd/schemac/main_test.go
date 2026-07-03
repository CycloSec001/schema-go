package main

import (
	"strings"
	"testing"
)

func testIDL() idl {
	return idl{
		Contract: "CycloSecV2", Version: "2.0.0", BundleVersion: "2.0.0", TaxonomyVersion: "2.0.0", GeneratorVersion: "0.1.0", Package: "schema",
		Scalars: []scalarDef{{Name: "SemanticVersion", Base: "string"}, {Name: "SHA256Digest", Base: "string"}},
		Values:  []valueDef{{Name: "Status", Closed: true, Values: []value{{"StatusValid", "valid"}}}},
		Types:   []typeDef{{Name: "Record", Fields: []field{{"Required", "string", "required", false}, {"Optional", "string", "optional", true}, {"Items", "string[]", "items", true}}}},
	}
}

func TestValidateRejectsDuplicateSerializedValue(t *testing.T) {
	spec := testIDL()
	spec.Values[0].Values = append(spec.Values[0].Values, value{"StatusAlsoValid", "valid"})
	if err := validate(spec); err == nil {
		t.Fatal("expected duplicate governed value error")
	}
}

func TestValidateRejectsUnknownSemanticType(t *testing.T) {
	spec := testIDL()
	spec.Types[0].Fields[0][1] = "MissingType"
	if err := validate(spec); err == nil || !strings.Contains(err.Error(), "unknown semantic type") {
		t.Fatalf("expected unknown semantic type error, got %v", err)
	}
}

func TestRenderPreservesOptionalAbsence(t *testing.T) {
	generated, err := render(testIDL(), []byte("source"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(generated)
	if !strings.Contains(text, "Optional *string") || !strings.Contains(text, "`json:\"optional,omitempty\"`") {
		t.Fatalf("optional scalar is not represented by a pointer:\n%s", text)
	}
	if !strings.Contains(text, "Items") || !strings.Contains(text, "[]string `json:\"items,omitempty\"`") {
		t.Fatalf("optional collection should remain a nil-able slice:\n%s", text)
	}
}

func TestRenderIsDeterministic(t *testing.T) {
	first, err := render(testIDL(), []byte("source"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := render(testIDL(), []byte("source"))
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("identical input generated different output")
	}
}
