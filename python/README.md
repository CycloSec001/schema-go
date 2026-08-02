# CycloSec Schema Python Runtime

This distribution contains generated strict Pydantic models plus shared
canonicalization, attestation, Kafka, and Registry helpers. Service code must
not redefine these contracts.

## DetectionFindingV1

Import the generated model or strict parser from this package. Do not copy its
Pydantic shape into an engine:

```python
from cyclosec_schema import parse_detection_finding

finding = parse_detection_finding(message_value)
assert finding.artifact_type == "detection_finding"
```

ADE producers use `build_finding_record` with a Registry-resolved descriptor.
Consumers use `verify_detection_finding_attestation` before processing. Those
helpers enforce the topic, key, exact six headers, producer identity, schema
identity, and generated validation metadata. Applications must not serialize a
finding with an ordinary dictionary and must not calculate their own hash.

The completed contract requires typed risk, timeline, rule, model-version,
recommendation, trace, version, validation, ownership, attestation, producer,
and consumer metadata. It never contains a raw or canonical event.

## IncidentV1

Use `parse_incident`, `validate_incident`, `canonical_incident_hash`,
`build_incident_record`, and `verify_incident_attestation` for the generated
IncidentV1 contract on `cyclosec.incidents.v1`. The Python runtime prepares
AI Engine, Decision Engine, and Storage consumption without implementing CDE
correlation behavior.

## Packaged Artifacts

JSON Schema, Avro, OpenAPI, Registry descriptors, compatibility descriptors,
platform alignment descriptors, generated docs, and conformance fixtures are
included under `cyclosec_schema/artifacts`. Read them through the resource helper
so wheel and source installations behave identically:

```python
from cyclosec_schema import read_artifact_bytes

schema = read_artifact_bytes("json-schema", "detection_finding_v1.schema.json")
```

Schema registration is a protected release action, not a Python runtime
capability. The repository publication script verifies descriptor fingerprints
for both JSON and Avro before making a Registry request. A live
DetectionFinding and Incident releases also refuse any selected subject with
existing version history, as required by generated release metadata.

## Validation

From the repository root:

```bash
python -m pip install './python[test]'
PYTHONPATH=python pytest -q python/tests
python scripts/register_schemas.py --format JSON --dry-run
python scripts/register_schemas.py --format AVRO --dry-run
python scripts/register_schemas.py --format JSON --subject cyclosec.detection.findings.v1 --subject cyclosec.incidents.v1 --dry-run
```

See `../docs/detection_finding_v1.md`, `../docs/incident_v1.md`, and
`../docs/compatibility-and-rollback.md` for contract and release rules.
