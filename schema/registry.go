package schema

import "context"

const (
	UnifiedEventV2Subject                     = "cyclosec.unified-event-v2"
	IngestBatchV2Subject                      = "cyclosec.ingest-batch-v2"
	DetectionFindingV1Subject                 = "cyclosec.detection-finding-v1"
	DeadLetterRecordV1Subject                 = "cyclosec.dead-letter-v1"
	DetectionFindingV1Version SemanticVersion = "1.0.0"
	DeadLetterRecordV1Version SemanticVersion = "1.0.0"
)

// RegistrySchema describes an approved immutable physical schema. SchemaID is
// environment-specific and is never used as the semantic contract version.
type RegistrySchema struct {
	SchemaID            int64               `json:"schema_id"`
	Subject             string              `json:"subject"`
	Format              SerializationFormat `json:"format"`
	ContractName        string              `json:"contract_name"`
	ContractVersion     SemanticVersion     `json:"contract_version"`
	IDLFingerprint      SHA256Digest        `json:"idl_fingerprint"`
	ArtifactFingerprint SHA256Digest        `json:"artifact_fingerprint"`
	GeneratorVersion    SemanticVersion     `json:"generator_version"`
	TaxonomyVersion     SemanticVersion     `json:"taxonomy_version"`
	Compatibility       CompatibilityMode   `json:"compatibility"`
	ApprovalReference   string              `json:"approval_reference"`
	BuildProvenance     string              `json:"build_provenance"`
	ReaderVersionRange  string              `json:"reader_version_range"`
	WriterVersionRange  string              `json:"writer_version_range"`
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
