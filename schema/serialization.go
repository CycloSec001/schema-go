package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// Serializer is a physical binding for a semantic value. Implementations must
// declare one exact format and content type; callers must not probe formats.
type Serializer[T any] interface {
	Format() SerializationFormat
	ContentType() MediaType
	Marshal(T) ([]byte, error)
	Unmarshal([]byte) (T, error)
}

// CanonicalSerializer supplies frozen deterministic bytes for a semantic value.
// Implementations exist only for contracts whose canonical coverage is approved
// and covered by cross-language conformance fixtures.
type CanonicalSerializer[T any] interface {
	CanonicalBytes(T) ([]byte, error)
}

// JSONSerializer provides the ordinary strict JSON binding. It is deliberately
// not a CanonicalSerializer and must not be used for hashes or signatures.
type JSONSerializer[T any] struct{}

func (JSONSerializer[T]) Format() SerializationFormat { return SerializationFormatJSON }

func (JSONSerializer[T]) ContentType() MediaType { return MediaType("application/json") }

func (JSONSerializer[T]) Marshal(value T) ([]byte, error) { return json.Marshal(value) }

func (JSONSerializer[T]) Unmarshal(data []byte) (T, error) {
	var value T
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, fmt.Errorf("decode strict JSON: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return value, err
	}
	return value, nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("decode strict JSON: multiple values")
		}
		return fmt.Errorf("decode strict JSON: %w", err)
	}
	return nil
}
