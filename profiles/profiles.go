// Package profiles exposes the frozen generated validation profile descriptors.
package profiles

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/CycloSec001/schema-go/v2/schema"
)

//go:embed profiles.cyschema.yaml
var source []byte

type Descriptor struct {
	ID                schema.ValidationProfile  `json:"id"`
	Stage             schema.PipelineStage      `json:"stage"`
	Boundary          schema.ValidationBoundary `json:"boundary"`
	EnabledLayers     []schema.ValidationLayer  `json:"enabled_layers"`
	RequiredPaths     []string                  `json:"required_paths"`
	ForbiddenPaths    []string                  `json:"forbidden_paths"`
	ForbiddenPrefixes []string                  `json:"forbidden_prefixes"`
	WarningCodes      []schema.IssueCode        `json:"warning_codes"`
}

type manifest struct {
	ContractVersion schema.SemanticVersion `json:"contract_version"`
	Profiles        []Descriptor           `json:"profiles"`
}

var (
	loadOnce sync.Once
	loaded   manifest
	loadErr  error
)

func All() ([]Descriptor, error) {
	load()
	if loadErr != nil {
		return nil, loadErr
	}
	result := make([]Descriptor, len(loaded.Profiles))
	copy(result, loaded.Profiles)
	return result, nil
}

func Resolve(id schema.ValidationProfile) (Descriptor, error) {
	load()
	if loadErr != nil {
		return Descriptor{}, loadErr
	}
	for _, profile := range loaded.Profiles {
		if profile.ID == id {
			return clone(profile), nil
		}
	}
	return Descriptor{}, fmt.Errorf("unsupported validation profile %q", id)
}

func Source() []byte { return append([]byte(nil), source...) }

func load() {
	loadOnce.Do(func() {
		if err := json.Unmarshal(source, &loaded); err != nil {
			loadErr = fmt.Errorf("decode validation profiles: %w", err)
			return
		}
		if loaded.ContractVersion != schema.ContractVersion || len(loaded.Profiles) != 4 {
			loadErr = fmt.Errorf("validation profiles do not match contract %s", schema.ContractVersion)
		}
	})
}

func clone(value Descriptor) Descriptor {
	value.EnabledLayers = append([]schema.ValidationLayer(nil), value.EnabledLayers...)
	value.RequiredPaths = append([]string(nil), value.RequiredPaths...)
	value.ForbiddenPaths = append([]string(nil), value.ForbiddenPaths...)
	value.ForbiddenPrefixes = append([]string(nil), value.ForbiddenPrefixes...)
	value.WarningCodes = append([]schema.IssueCode(nil), value.WarningCodes...)
	return value
}
