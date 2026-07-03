// Package ownership exposes the generated field mutability policy.
package ownership

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/CycloSec001/schema-go/v2/schema"
)

//go:embed ownership.cyschema.yaml
var source []byte

type Manifest struct {
	Version             schema.SemanticVersion `json:"version"`
	ImmutablePrefixes   []string               `json:"immutable_prefixes"`
	SingleWritePrefixes []string               `json:"single_write_prefixes"`
	AppendOnlyPrefixes  []string               `json:"append_only_prefixes"`
	SnapshotPrefixes    []string               `json:"snapshot_prefixes"`
}

var (
	once    sync.Once
	current Manifest
	loadErr error
)

func Current() (Manifest, error) {
	once.Do(func() {
		if err := json.Unmarshal(source, &current); err != nil {
			loadErr = fmt.Errorf("decode ownership manifest: %w", err)
			return
		}
		if current.Version != schema.ContractVersion || len(current.ImmutablePrefixes) == 0 {
			loadErr = fmt.Errorf("ownership manifest is incomplete or has the wrong version")
		}
	})
	return clone(current), loadErr
}

func Source() []byte { return append([]byte(nil), source...) }

func clone(value Manifest) Manifest {
	value.ImmutablePrefixes = append([]string(nil), value.ImmutablePrefixes...)
	value.SingleWritePrefixes = append([]string(nil), value.SingleWritePrefixes...)
	value.AppendOnlyPrefixes = append([]string(nil), value.AppendOnlyPrefixes...)
	value.SnapshotPrefixes = append([]string(nil), value.SnapshotPrefixes...)
	return value
}
