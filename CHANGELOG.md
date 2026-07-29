# Changelog

## Unreleased

- Replaced phase-report references with current contract package documentation.
- Documented Docker contract-check workflow.

## 2.1.0

- Added optional authentication, DNS/HTTP, file-size, and process-resource fields.
- Added generated DetectionFindingV1 and DeadLetterRecordV1 models.
- Added strict generated Pydantic, JSON Schema, and OpenAPI artifacts.
- Added shared Python attestation, Kafka, Registry, and artifact validation helpers.

## 2.0.0

- Added generated `UnifiedEventV2`, `IngestBatchV2`, acknowledgement, metadata, taxonomy, and enum models.
- Added strict JSON and canonical serialization interfaces.
- Added read-only Schema Registry descriptor interfaces and frozen Kafka header names.
- Added layered validation engine for `agent-v2`, `ingress-v2`, `parsed-v2`, and `enriched-v2`.
- Added validation profile, rule, and ownership manifests.
- Added validation attestation verification, metadata projection, canonical hashing, batch validation, metrics, and tracing hooks.
