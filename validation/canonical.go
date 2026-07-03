package validation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/CycloSec001/schema-go/v2/schema"
)

// CanonicalJSONHasher hashes the four contract sections covered by validation.
// The generated Go binding fixes field order; encoding/json sorts map keys and
// emits compact UTF-8 JSON. Validation metadata is never part of the input.
type CanonicalJSONHasher struct{}

func (CanonicalJSONHasher) CanonicalBytes(event schema.UnifiedEventV2) ([]byte, error) {
	covered := struct {
		Transport  schema.TransportMetadata  `json:"transport"`
		Event      schema.BusinessEvent      `json:"event"`
		Pipeline   schema.PipelineMetadata   `json:"pipeline"`
		Enrichment schema.EnrichmentMetadata `json:"enrichment"`
	}{Transport: event.Transport, Event: event.Event, Pipeline: event.Pipeline, Enrichment: event.Enrichment}
	data, err := json.Marshal(covered)
	if err != nil {
		return nil, fmt.Errorf("canonical JSON serialization: %w", err)
	}
	return data, nil
}

func (hasher CanonicalJSONHasher) Hash(event schema.UnifiedEventV2) (schema.SHA256Digest, error) {
	data, err := hasher.CanonicalBytes(event)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return schema.SHA256Digest(hex.EncodeToString(digest[:])), nil
}

var _ CanonicalHasher = CanonicalJSONHasher{}
var _ schema.CanonicalSerializer[schema.UnifiedEventV2] = CanonicalJSONHasher{}
