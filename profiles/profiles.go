// Package profiles exposes the frozen generated validation profile descriptors.
package profiles

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/CycloSec001/schema-go/v2/schema"
)

//go:embed profiles.cyschema.yaml
var source []byte

type Descriptor struct {
	ID                schema.ValidationProfile  `json:"id"`
	ContractName      string                    `json:"contract_name"`
	ContractVersion   schema.SemanticVersion    `json:"contract_version"`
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
	for index, profile := range loaded.Profiles {
		result[index] = clone(profile)
	}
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

// Digest returns the stable SHA-256 identity of the embedded profile manifest.
func Digest() schema.SHA256Digest {
	digest := sha256.Sum256(source)
	return schema.SHA256Digest(hex.EncodeToString(digest[:]))
}

func load() {
	loadOnce.Do(func() {
		if err := json.Unmarshal(source, &loaded); err != nil {
			loadErr = fmt.Errorf("decode validation profiles: %w", err)
			return
		}
		if loaded.ContractVersion != schema.ContractVersion || len(loaded.Profiles) != 6 {
			loadErr = fmt.Errorf("validation profiles do not match contract %s", schema.ContractVersion)
			return
		}
		seen := make(map[schema.ValidationProfile]struct{}, len(loaded.Profiles))
		for _, profile := range loaded.Profiles {
			if profile.ID == "" || profile.ContractName == "" || profile.ContractVersion == "" || profile.Stage == "" || profile.Boundary == "" || len(profile.EnabledLayers) == 0 {
				loadErr = fmt.Errorf("validation profile %q is incomplete", profile.ID)
				return
			}
			if _, exists := seen[profile.ID]; exists {
				loadErr = fmt.Errorf("duplicate validation profile %q", profile.ID)
				return
			}
			if profile.ID == schema.ValidationProfile("finding-v1") {
				if profile.ContractName != "DetectionFinding" || profile.ContractVersion != "1.0.0" || profile.Stage != schema.PipelineStage("detected") || profile.Boundary != schema.ValidationBoundary("detection_output") {
					loadErr = fmt.Errorf("finding-v1 validation profile has inconsistent contract metadata")
					return
				}
			} else if profile.ID == schema.ValidationProfile("incident-v1") {
				if profile.ContractName != "Incident" || profile.ContractVersion != "1.0.0" || profile.Stage != schema.PipelineStage("correlated") || profile.Boundary != schema.ValidationBoundary("correlation_output") {
					loadErr = fmt.Errorf("incident-v1 validation profile has inconsistent contract metadata")
					return
				}
			} else if profile.ContractName != schema.ContractName || profile.ContractVersion != schema.ContractVersion {
				loadErr = fmt.Errorf("event validation profile %q has inconsistent contract metadata", profile.ID)
				return
			}
			seen[profile.ID] = struct{}{}
		}
		if _, exists := seen[schema.ValidationProfile("finding-v1")]; !exists {
			loadErr = fmt.Errorf("finding-v1 validation profile is missing")
			return
		}
		if _, exists := seen[schema.ValidationProfile("incident-v1")]; !exists {
			loadErr = fmt.Errorf("incident-v1 validation profile is missing")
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
