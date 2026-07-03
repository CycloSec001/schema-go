// Package validation implements the pure, deterministic CycloSec V2 validation core.
package validation

import (
	"context"
	"time"

	"github.com/CycloSec001/schema-go/v2/profiles"
	"github.com/CycloSec001/schema-go/v2/schema"
)

const (
	ValidatorName    = "cyclosec-shared-validator"
	ValidatorVersion = "2.0.0"
)

type AuthContext struct {
	Established bool
	TenantID    schema.TenantID
	PrincipalID string
	Method      schema.AuthenticationMethod
	KeyID       string
	AgentID     string
}

type TransportContext struct {
	ContentType       schema.MediaType
	BodyBytes         int
	KafkaKey          string
	Headers           map[schema.KafkaHeaderName]string
	BatchTenant       schema.TenantID
	BatchAgent        string
	SignatureRequired bool
	SignatureVerified *bool
}

type DestinationContext struct {
	Topic           string
	RequiredProfile schema.ValidationProfile
	MaxBytes        int
}

type TrustPolicy struct {
	Validators         map[string]struct{}
	Profiles           map[schema.ValidationProfile]struct{}
	RuleManifest       schema.SHA256Digest
	SchemaFingerprints map[schema.SHA256Digest]struct{}
}

type Context struct {
	Boundary              schema.ValidationBoundary
	ClockInstant          time.Time
	Transport             TransportContext
	Auth                  AuthContext
	Schema                schema.RegistrySchema
	TaxonomyVersion       schema.SemanticVersion
	Producer              schema.ServiceMetadata
	Previous              *schema.UnifiedEventV2
	Destination           DestinationContext
	Trust                 TrustPolicy
	RawDocument           []byte
	AuthorizedPaths       map[string]struct{}
	AllowLegacyEventID    bool
	UnavailableDependency string
}

func NewContext(boundary schema.ValidationBoundary, now time.Time) Context {
	return Context{Boundary: boundary, ClockInstant: now.UTC(), TaxonomyVersion: schema.TaxonomyVersion}
}

type Validator interface {
	Validate(context.Context, schema.UnifiedEventV2, Context, schema.ValidationProfile) schema.ValidationResult
	ValidateJSON(context.Context, []byte, Context, schema.ValidationProfile) (schema.UnifiedEventV2, schema.ValidationResult)
	ValidateLayer(context.Context, schema.ValidationLayer, schema.UnifiedEventV2, Context, schema.ValidationProfile) schema.LayerOutcome
	ValidateBatch(context.Context, schema.IngestBatchV2, Context) schema.ValidationResult
	VerifyAttestation(context.Context, schema.UnifiedEventV2, Context) schema.ValidationResult
	ProjectMetadata(schema.ValidationResult) (schema.ValidationMetadata, error)
}

type ProfileRegistry interface {
	Resolve(schema.ValidationProfile) (profiles.Descriptor, error)
}

type TaxonomyProvider interface {
	Contains(typeName, value string, version schema.SemanticVersion) bool
}

type CanonicalHasher interface {
	Hash(schema.UnifiedEventV2) (schema.SHA256Digest, error)
}

type NormalizationOutcome struct {
	Event          schema.UnifiedEventV2
	Normalizations []schema.ValidationNormalizationRecord
}

// Normalizer is an integration point only. Validators never invoke it or mutate input.
type Normalizer interface {
	Normalize(schema.UnifiedEventV2, Context, schema.ValidationProfile) (NormalizationOutcome, error)
}

type profileRegistry struct{}

func (profileRegistry) Resolve(id schema.ValidationProfile) (profiles.Descriptor, error) {
	return profiles.Resolve(id)
}

type generatedTaxonomy struct{}

func (generatedTaxonomy) Contains(typeName, value string, version schema.SemanticVersion) bool {
	return version == schema.TaxonomyVersion && schema.IsKnownValue(typeName, value)
}

type Option func(*Engine)

func WithMetrics(metrics Metrics) Option { return func(engine *Engine) { engine.metrics = metrics } }
func WithTracer(tracer Tracer) Option    { return func(engine *Engine) { engine.tracer = tracer } }
func WithProfileRegistry(registry ProfileRegistry) Option {
	return func(engine *Engine) { engine.profiles = registry }
}
func WithTaxonomyProvider(provider TaxonomyProvider) Option {
	return func(engine *Engine) { engine.taxonomy = provider }
}
func WithCanonicalHasher(hasher CanonicalHasher) Option {
	return func(engine *Engine) { engine.hasher = hasher }
}
