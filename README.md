# CycloSec Shared Schema

`cyclosec-schema` is the Go contract package for CycloSec UnifiedEventV2 and IngestBatchV2 validation. It is a contract and tooling dependency, not a long-running backend service and not a Python runtime dependency.

## Purpose

- Generate Go bindings from Semantic IDL.
- Validate schema generation determinism.
- Provide shared validation profiles and rules.
- Preserve ownership and mutability policy.
- Support CI and Docker-based contract checks.

## Authoritative Inputs

- Semantic IDL: `semantic/cyclosec_v2.cyschema.yaml`
- Profiles: `profiles/profiles.cyschema.yaml`
- Rules: `rules/validation_rules.cyschema.yaml`
- Ownership: `ownership/ownership.cyschema.yaml`
- Approved prose contracts: `../contracts/`

## Packages

- `schema`: generated models, serialization contracts, Kafka header names, and schema descriptor interfaces.
- `validation`: deterministic validation engine, attestation verification, canonical hashing, batch validation, metrics, and tracing hooks.
- `profiles`: frozen profile manifests for `agent-v2`, `ingress-v2`, `parsed-v2`, and `enriched-v2`.
- `rules`: validation limits and thresholds.
- `ownership`: ownership and mutability policy.
- `cmd/schemac`: Semantic IDL generator and checker.

## Generate And Validate

```bash
go generate ./...
go run ./cmd/schemac --check
go test ./...
```

Docker validation:

```bash
docker build -t cyclosec/schema-contract-check:local .
docker run --rm cyclosec/schema-contract-check:local
```

From the backend Compose stack:

```bash
cd ../Engines
docker compose --profile validation up schema-contract-check
```

## Contract Rules

- Do not edit generated files manually.
- Update approved contracts and Semantic IDL before changing generated bindings.
- Keep schema ID and fingerprint aligned with backend runtime variables.
- Production auto-registration is prohibited unless explicitly approved.
- Validation engine code must remain deterministic and free from network calls.

## Related Documentation

- [../ARCHITECTURE.md](../ARCHITECTURE.md)
- [../docs/developer-guides/CONTRACT_DEVELOPMENT.md](../docs/developer-guides/CONTRACT_DEVELOPMENT.md)
- [../contracts/unified_event_v2.md](../contracts/unified_event_v2.md)
- [../contracts/validation_profiles.md](../contracts/validation_profiles.md)
- [../contracts/schema_versioning.md](../contracts/schema_versioning.md)

