package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"strings"
)

type field [4]interface{}

type typeDef struct {
	Name   string  `json:"name"`
	Fields []field `json:"fields"`
}

type value [2]string

type valueDef struct {
	Name   string  `json:"name"`
	Closed bool    `json:"closed"`
	Values []value `json:"values"`
}

type scalarDef struct {
	Name string `json:"name"`
	Base string `json:"base"`
}

type artifactDef struct {
	Name                       string   `json:"name"`
	Root                       string   `json:"root"`
	ContractName               string   `json:"contract_name"`
	ContractVersion            string   `json:"contract_version"`
	Subject                    string   `json:"subject"`
	Topic                      string   `json:"topic"`
	KeyFields                  []string `json:"key_fields"`
	ArtifactType               string   `json:"artifact_type"`
	ValidationProfile          string   `json:"validation_profile"`
	CanonicalExcludedFields    []string `json:"canonical_excluded_fields"`
	ApprovalReference          string   `json:"approval_reference"`
	BuildProvenance            string   `json:"build_provenance"`
	ReaderVersionRange         string   `json:"reader_version_range"`
	WriterVersionRange         string   `json:"writer_version_range"`
	OwnershipPolicy            string   `json:"ownership_policy"`
	RuleSet                    string   `json:"rule_set"`
	RequiresUnpublishedSubject bool     `json:"requires_unpublished_subject"`
}

type idl struct {
	Contract         string        `json:"contract"`
	Version          string        `json:"version"`
	BundleVersion    string        `json:"bundle_version"`
	TaxonomyVersion  string        `json:"taxonomy_version"`
	GeneratorVersion string        `json:"generator_version"`
	Package          string        `json:"package"`
	Artifacts        []artifactDef `json:"artifacts"`
	NormativeSources []string      `json:"normative_sources"`
	Scalars          []scalarDef   `json:"scalars"`
	Types            []typeDef     `json:"types"`
	Values           []valueDef    `json:"values"`
}

type governanceSources struct {
	Profiles  []byte
	Rules     []byte
	Ownership []byte
}

func main() {
	check := flag.Bool("check", false, "fail when generated output is stale")
	flag.Parse()
	root, err := findRoot()
	must(err)
	sourcePath := filepath.Join(root, "semantic", "cyclosec_v2.cyschema.yaml")
	source, err := os.ReadFile(sourcePath)
	must(err)
	var spec idl
	must(json.Unmarshal(source, &spec))
	must(validate(spec))
	governance := governanceSources{}
	governance.Profiles, err = os.ReadFile(filepath.Join(root, "profiles", "profiles.cyschema.yaml"))
	must(err)
	governance.Rules, err = os.ReadFile(filepath.Join(root, "rules", "validation_rules.cyschema.yaml"))
	must(err)
	governance.Ownership, err = os.ReadFile(filepath.Join(root, "ownership", "ownership.cyschema.yaml"))
	must(err)
	generated, err := render(spec, source)
	must(err)
	outputs, err := renderAdditionalArtifacts(spec, source, governance)
	must(err)
	outputs[filepath.Join("schema", "model.gen.go")] = generated
	if *check {
		for relativePath, expected := range outputs {
			current, err := os.ReadFile(filepath.Join(root, relativePath))
			must(err)
			if !bytes.Equal(current, expected) {
				panic("generated schema is stale at " + relativePath + "; run go generate ./...")
			}
		}
		return
	}
	for relativePath, content := range outputs {
		outPath := filepath.Join(root, relativePath)
		must(os.MkdirAll(filepath.Dir(outPath), 0o755))
		must(os.WriteFile(outPath, content, 0o644))
	}
}

func findRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "semantic", "cyclosec_v2.cyschema.yaml")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("schema root not found")
		}
		dir = parent
	}
}

func validate(spec idl) error {
	if spec.Contract == "" || spec.Version == "" || spec.BundleVersion == "" || spec.TaxonomyVersion == "" || spec.GeneratorVersion == "" || spec.Package == "" || len(spec.Artifacts) == 0 || len(spec.Types) == 0 {
		return fmt.Errorf("incomplete semantic IDL")
	}
	seen := map[string]bool{}
	for _, scalar := range spec.Scalars {
		if scalar.Name == "" || scalar.Base != "string" || seen[scalar.Name] {
			return fmt.Errorf("invalid or duplicate semantic scalar %q", scalar.Name)
		}
		seen[scalar.Name] = true
	}
	for _, typ := range spec.Types {
		if typ.Name == "" || seen[typ.Name] {
			return fmt.Errorf("invalid or duplicate type %q", typ.Name)
		}
		seen[typ.Name] = true
		fields := map[string]bool{}
		for _, raw := range typ.Fields {
			name, _ := raw[0].(string)
			semanticType, _ := raw[1].(string)
			jsonName, _ := raw[2].(string)
			if name == "" || semanticType == "" || jsonName == "" || fields[jsonName] {
				return fmt.Errorf("invalid field in %s", typ.Name)
			}
			fields[jsonName] = true
		}
	}
	for _, values := range spec.Values {
		if values.Name == "" || seen[values.Name] || len(values.Values) == 0 {
			return fmt.Errorf("invalid or duplicate governed value type %q", values.Name)
		}
		seen[values.Name] = true
		constants := map[string]bool{}
		serialized := map[string]bool{}
		for _, item := range values.Values {
			if item[0] == "" || item[1] == "" || constants[item[0]] || serialized[item[1]] {
				return fmt.Errorf("invalid governed value in %s", values.Name)
			}
			constants[item[0]] = true
			serialized[item[1]] = true
		}
	}
	for _, typ := range spec.Types {
		for _, raw := range typ.Fields {
			semanticType, _ := raw[1].(string)
			if !isKnownSemanticType(semanticType, seen) {
				return fmt.Errorf("unknown semantic type %q in %s", semanticType, typ.Name)
			}
		}
	}
	artifactNames := map[string]bool{}
	artifactRoots := map[string]bool{}
	artifactSubjects := map[string]bool{}
	for _, artifact := range spec.Artifacts {
		if artifact.Name == "" || artifact.Root == "" || artifact.ContractName == "" || artifact.ContractVersion == "" || artifact.Subject == "" || artifact.ApprovalReference == "" || artifact.BuildProvenance == "" || artifact.ReaderVersionRange == "" || artifact.WriterVersionRange == "" || artifact.OwnershipPolicy == "" || artifact.RuleSet == "" {
			return fmt.Errorf("incomplete artifact metadata for %q", artifact.Name)
		}
		if artifactNames[artifact.Name] || artifactRoots[artifact.Root] || artifactSubjects[artifact.Subject] {
			return fmt.Errorf("duplicate artifact identity for %q", artifact.Name)
		}
		if !seen[artifact.Root] {
			return fmt.Errorf("unknown artifact root %q", artifact.Root)
		}
		artifactNames[artifact.Name] = true
		artifactRoots[artifact.Root] = true
		artifactSubjects[artifact.Subject] = true
		for _, path := range append(append([]string{}, artifact.KeyFields...), artifact.CanonicalExcludedFields...) {
			if !artifactFieldPathExists(spec, artifact.Root, path) {
				return fmt.Errorf("unknown field path %q in artifact %s", path, artifact.Name)
			}
		}
		if artifact.Topic != "" && len(artifact.KeyFields) == 0 {
			return fmt.Errorf("Kafka artifact %s has no key fields", artifact.Name)
		}
	}
	return nil
}

func artifactFieldPathExists(spec idl, root, path string) bool {
	types := make(map[string]typeDef, len(spec.Types))
	for _, typ := range spec.Types {
		types[typ.Name] = typ
	}
	current := root
	for _, part := range strings.Split(path, ".") {
		typ, exists := types[current]
		if !exists {
			return false
		}
		found := false
		for _, raw := range typ.Fields {
			if raw[2].(string) != part {
				continue
			}
			current = strings.TrimSuffix(strings.TrimSuffix(raw[1].(string), "[]"), "?")
			found = true
			break
		}
		if !found {
			return false
		}
	}
	return true
}

func isKnownSemanticType(semantic string, definitions map[string]bool) bool {
	semantic = strings.TrimSuffix(strings.TrimSuffix(semantic, "[]"), "?")
	switch semantic {
	case "string", "bool", "int", "int64", "float64", "time", "duration", "map_string", "map_float", "map_any":
		return true
	default:
		return definitions[semantic]
	}
}

func render(spec idl, source []byte) ([]byte, error) {
	digest := sha256.Sum256(source)
	var b strings.Builder
	fmt.Fprintf(&b, "// Code generated by schemac from semantic/cyclosec_v2.cyschema.yaml; DO NOT EDIT.\n")
	fmt.Fprintf(&b, "// Semantic IDL SHA-256: %s\n\n", hex.EncodeToString(digest[:]))
	fmt.Fprintf(&b, "package %s\n\nimport (\n\t\"encoding/json\"\n\t\"time\"\n)\n\n", spec.Package)
	for _, scalar := range spec.Scalars {
		fmt.Fprintf(&b, "type %s %s\n", scalar.Name, scalar.Base)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "const (\n\tContractVersion SemanticVersion = %q\n\tContractName = \"UnifiedEvent\"\n\tBundleVersion SemanticVersion = %q\n\tTaxonomyVersion SemanticVersion = %q\n\tGeneratorVersion SemanticVersion = %q\n\tIDLFingerprint SHA256Digest = %q\n)\n\n", spec.Version, spec.BundleVersion, spec.TaxonomyVersion, spec.GeneratorVersion, hex.EncodeToString(digest[:]))
	for _, values := range spec.Values {
		fmt.Fprintf(&b, "// %s is ", values.Name)
		if values.Closed {
			b.WriteString("a closed contract value set.\n")
		} else {
			b.WriteString("an extensible governed taxonomy string.\n")
		}
		fmt.Fprintf(&b, "type %s string\n\nconst (\n", values.Name)
		for _, item := range values.Values {
			fmt.Fprintf(&b, "\t%s %s = %q\n", item[0], values.Name, item[1])
		}
		b.WriteString(")\n\n")
	}
	b.WriteString("// IsKnownValue reports whether value is known for a generated closed enum or open taxonomy.\n")
	b.WriteString("func IsKnownValue(typeName, value string) bool {\n\tswitch typeName {\n")
	for _, values := range spec.Values {
		fmt.Fprintf(&b, "\tcase %q:\n\t\tswitch value {\n\t\tcase ", values.Name)
		for i, item := range values.Values {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%q", item[1])
		}
		b.WriteString(":\n\t\t\treturn true\n\t\t}\n")
	}
	b.WriteString("\t}\n\treturn false\n}\n\n")
	b.WriteString("// KnownValues returns a copy of the generated values for typeName.\n")
	b.WriteString("func KnownValues(typeName string) []string {\n\tswitch typeName {\n")
	for _, values := range spec.Values {
		fmt.Fprintf(&b, "\tcase %q:\n\t\treturn []string{", values.Name)
		for i, item := range values.Values {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%q", item[1])
		}
		b.WriteString("}\n")
	}
	b.WriteString("\t}\n\treturn nil\n}\n\n")
	for _, typ := range spec.Types {
		fmt.Fprintf(&b, "type %s struct {\n", typ.Name)
		for _, raw := range typ.Fields {
			name := raw[0].(string)
			semanticType := raw[1].(string)
			jsonName := raw[2].(string)
			optional, _ := raw[3].(bool)
			tag := jsonName
			if optional {
				tag += ",omitempty"
			}
			fmt.Fprintf(&b, "\t%s %s `json:%q`\n", name, goType(semanticType, optional), tag)
		}
		b.WriteString("}\n\n")
	}
	return format.Source([]byte(b.String()))
}

func goType(semantic string, optional bool) string {
	if strings.HasSuffix(semantic, "[]") {
		return "[]" + goType(strings.TrimSuffix(semantic, "[]"), false)
	}
	if strings.HasSuffix(semantic, "?") {
		return "*" + goType(strings.TrimSuffix(semantic, "?"), false)
	}
	var typ string
	switch semantic {
	case "string":
		typ = "string"
	case "bool":
		typ = "bool"
	case "int":
		typ = "int"
	case "int64":
		typ = "int64"
	case "float64":
		typ = "float64"
	case "time":
		typ = "time.Time"
	case "duration":
		typ = "time.Duration"
	case "map_string":
		return "map[string]string"
	case "map_float":
		return "map[string]float64"
	case "map_any":
		return "map[string]json.RawMessage"
	default:
		typ = semantic
	}
	if optional && isPointerOptional(typ) {
		return "*" + typ
	}
	return typ
}

func isPointerOptional(typ string) bool {
	return !strings.HasPrefix(typ, "[]") && !strings.HasPrefix(typ, "map[")
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
