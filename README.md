# CycloSec Shared Schema

`cyclosec-schema` is the shared Go and Python contract package for CycloSec events, detection findings, incidents, dead-letter records, and validation. It is a contract and tooling dependency, not a long-running backend service.

## Purpose

- Generate Go and strict Pydantic bindings from Semantic IDL.
- Generate JSON Schema, Avro, OpenAPI, Registry descriptors, and conformance fixtures.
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
- `profiles`: generated validation profiles for canonical events and first-class derived artifacts, including `finding-v1` and `incident-v1`.
- `rules`: validation limits and thresholds.
- `ownership`: ownership and mutability policy.
- `cmd/schemac`: Semantic IDL generator and checker.
- `python/cyclosec_schema`: published Python runtime used by backend services.

## Generate And Validate

```bash
go run ./cmd/schemac --check
go test ./...
PYTHONPATH=python pytest -q python/tests
```

After an approved Semantic IDL change, regenerate intentionally and inspect the
complete diff:

```bash
go generate ./...
go run ./cmd/schemac --check
git diff --check
git status --short
```

The checks include Registry-descriptor fingerprints, packaged-artifact parity,
conformance fixture digests, and JSON/Avro publication dry runs. Generated files
must be committed; release CI verifies that regeneration produces no Git diff.

Docker validation:

```bash
docker build --target contract-check -t cyclosec/schema-contract-check:local .
docker run --rm cyclosec/schema-contract-check:local
```

The Dockerfile contains two distinct images used by `Engines/docker-compose.yml`:

- `contract-check`: verifies generated Go/Python contracts, tests, and JSON/Avro Registry dry-runs. It is an on-demand validation job, not a long-running backend service.
- `registry-init`: packages the generated registry artifacts and `register_schemas.py`; Engines Compose runs the published Docker Hub image once after Schema Registry is healthy to register the configured format. It is not the Schema Registry server.

The currently published Docker Hub tags are `shreesh2025/schema-contract-check:2.1.0` and `shreesh2025/schema-registry-init:2.1.0`, each also tagged `latest`. Build and publish versioned images from this directory with:

```bash
docker buildx build --platform linux/amd64 --target contract-check \
  -t shreesh2025/schema-contract-check:2.1.0 \
  -t shreesh2025/schema-contract-check:latest --push .

docker buildx build --platform linux/amd64 --target registry-init \
  -t shreesh2025/schema-registry-init:2.1.0 \
  -t shreesh2025/schema-registry-init:latest --push .
```

The GitHub release workflow currently publishes these images to GHCR. Docker Hub publishing is a separate manual release step unless the workflow is extended with protected Docker Hub credentials. Keep repository visibility and pull permissions aligned with the environments that consume these images.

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
- Stop Phase 3 promotion if the incomplete twenty-field finding scaffold was
  ever registered as `DetectionFindingV1 1.0.0`; it requires a separate
  version/subject decision rather than an in-place overwrite.

## Release Publication

The `Release contracts` workflow builds and publishes the pinned Python package,
verified generated bundle, and contract-check image. Registry publication is a
separately approved, environment-protected workflow action. Runtime services
have read-only Registry clients and cannot register schemas.

Preview and fingerprint-check the exact Registry release payload without
network access. Select the physical binding explicitly:

```bash
python scripts/register_schemas.py --format JSON --dry-run
python scripts/register_schemas.py --format AVRO --dry-run
python scripts/register_schemas.py --format JSON --subject cyclosec.detection.findings.v1 --subject cyclosec.incidents.v1 --dry-run
```

Publication accepts the same `JSON` or `AVRO` choice. Use only the physical
binding approved for the target Registry environment; do not publish both into
one subject history without an explicit compatibility decision.
Live publication requires `CYCLOSEC_SCHEMA_REGISTRY_URL`. Protected Registries
also use either `CYCLOSEC_SCHEMA_REGISTRY_TOKEN` or
`CYCLOSEC_SCHEMA_REGISTRY_BASIC_AUTH`; those credentials belong only in the
protected release environment. DetectionFindingV1 and IncidentV1 descriptors
require unpublished subjects, and the publisher checks that precondition for
all selected registrations before issuing any Registry write. The protected
Phase 3 workflow passes the exact `cyclosec.detection.findings.v1` and
`cyclosec.incidents.v1` subject filters.

## DetectionFindingV1

Phase 3 completes `DetectionFindingV1` as a generated, validated, attested
contract produced by ADE on `cyclosec.detection.findings.v1`. It references a
canonical event and never embeds telemetry. The earlier twenty-field artifact
was an untagged pre-release scaffold; all producers and consumers must regenerate
for the completed required metadata.

ADE owns deterministic `finding_id` creation. This contract validates the
identity but deliberately defines no UUID namespace or derivation algorithm;
consumers and migration tooling must not invent one.

Start with the repository-local [DetectionFindingV1 reference](docs/detection_finding_v1.md),
then review [migration](docs/detection_finding_migration.md) and
[compatibility/rollback](docs/compatibility-and-rollback.md).

## IncidentV1 And Platform Alignment

Phase 3 also generates full `IncidentV1` support for `cyclosec.incidents.v1`.
The schema package prepares the platform only: it registers the contract,
publishes generated JSON Schema, Avro, OpenAPI, Registry descriptors,
compatibility descriptors, conformance fixtures, Python/Go helpers, and
platform alignment descriptors without implementing CDE behavior or modifying
engines.

Generated platform descriptors live under `generated/platform/`:

- `platform-alignment.json`
- `kafka-topic-contracts.json`
- `docker-compose.schema-alignment.yml`

Those descriptors align AI Engine and Decision Engine as IncidentV1 consumers,
Storage as an IncidentV1 consumer/store, and Registry/Kafka/health/metrics/
tracing/configuration expectations for the existing architecture.

## Related Documentation

- [../ARCHITECTURE.md](../ARCHITECTURE.md)
- [../docs/developer-guides/CONTRACT_DEVELOPMENT.md](../docs/developer-guides/CONTRACT_DEVELOPMENT.md)
- [../contracts/unified_event_v2.md](../contracts/unified_event_v2.md)
- [../contracts/validation_profiles.md](../contracts/validation_profiles.md)
- [../contracts/schema_versioning.md](../contracts/schema_versioning.md)
- [docs/detection_finding_v1.md](docs/detection_finding_v1.md)
- [generated/docs/detection_finding_v1.md](generated/docs/detection_finding_v1.md)
- [docs/incident_v1.md](docs/incident_v1.md)
- [generated/docs/incident_v1.md](generated/docs/incident_v1.md)
- [docs/detection_finding_migration.md](docs/detection_finding_migration.md)
- [docs/compatibility-and-rollback.md](docs/compatibility-and-rollback.md)
