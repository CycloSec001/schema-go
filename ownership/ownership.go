// Package ownership exposes the generated field mutability policy.
package ownership

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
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
	ContractPolicies    []ContractPolicy       `json:"contract_policies"`
}

// ContractPolicy defines immutable publication ownership for a non-event
// contract without changing the frozen UnifiedEvent prefix policy above.
type ContractPolicy struct {
	ContractName              string                 `json:"contract_name"`
	ContractVersion           schema.SemanticVersion `json:"contract_version"`
	Owner                     string                 `json:"owner"`
	AuthorizedProducers       []string               `json:"authorized_producers"`
	AuthorizedConsumers       []string               `json:"authorized_consumers"`
	ImmutableAfterPublication bool                   `json:"immutable_after_publication"`
	ImmutablePrefixes         []string               `json:"immutable_prefixes"`
	FieldOwners               map[string]string      `json:"field_owners"`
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
		if current.Version != schema.ContractVersion || len(current.ImmutablePrefixes) == 0 || len(current.ContractPolicies) == 0 {
			loadErr = fmt.Errorf("ownership manifest is incomplete or has the wrong version")
			return
		}
		for _, policy := range current.ContractPolicies {
			if policy.ContractName == "" || policy.ContractVersion == "" || policy.Owner == "" || len(policy.AuthorizedProducers) == 0 || len(policy.AuthorizedConsumers) == 0 || !policy.ImmutableAfterPublication || len(policy.ImmutablePrefixes) == 0 || len(policy.FieldOwners) == 0 {
				loadErr = fmt.Errorf("ownership policy for %q is incomplete", policy.ContractName)
				return
			}
			for _, prefix := range policy.ImmutablePrefixes {
				if policy.FieldOwners[prefix] == "" {
					loadErr = fmt.Errorf("ownership policy for %q has no owner for %q", policy.ContractName, prefix)
					return
				}
			}
		}
	})
	return clone(current), loadErr
}

func Source() []byte { return append([]byte(nil), source...) }

// Digest returns the stable SHA-256 identity of the embedded ownership policy.
func Digest() schema.SHA256Digest {
	digest := sha256.Sum256(source)
	return schema.SHA256Digest(hex.EncodeToString(digest[:]))
}

// ResolveContract returns a defensive copy of one contract-scoped policy.
func ResolveContract(name string, version schema.SemanticVersion) (ContractPolicy, error) {
	manifest, err := Current()
	if err != nil {
		return ContractPolicy{}, err
	}
	for _, policy := range manifest.ContractPolicies {
		if policy.ContractName == name && policy.ContractVersion == version {
			return clonePolicy(policy), nil
		}
	}
	return ContractPolicy{}, fmt.Errorf("unsupported ownership contract %s@%s", name, version)
}

func clone(value Manifest) Manifest {
	policies := value.ContractPolicies
	value.ImmutablePrefixes = append([]string(nil), value.ImmutablePrefixes...)
	value.SingleWritePrefixes = append([]string(nil), value.SingleWritePrefixes...)
	value.AppendOnlyPrefixes = append([]string(nil), value.AppendOnlyPrefixes...)
	value.SnapshotPrefixes = append([]string(nil), value.SnapshotPrefixes...)
	value.ContractPolicies = make([]ContractPolicy, len(policies))
	for index, policy := range policies {
		value.ContractPolicies[index] = clonePolicy(policy)
	}
	return value
}

func clonePolicy(value ContractPolicy) ContractPolicy {
	fieldOwners := value.FieldOwners
	value.AuthorizedProducers = append([]string(nil), value.AuthorizedProducers...)
	value.AuthorizedConsumers = append([]string(nil), value.AuthorizedConsumers...)
	value.ImmutablePrefixes = append([]string(nil), value.ImmutablePrefixes...)
	value.FieldOwners = make(map[string]string, len(fieldOwners))
	for path, owner := range fieldOwners {
		value.FieldOwners[path] = owner
	}
	return value
}
