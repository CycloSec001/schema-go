# Changelog

## Unreleased

- Replaced phase-report references with current contract package documentation.
- Documented Docker contract-check workflow.
- Completed `DetectionFindingV1` as a first-class generated contract with
  generated validation, ownership, attestation, canonicalization, transport,
  Registry metadata, and cross-format artifacts.
- Added repository-local DetectionFinding contract, migration, compatibility,
  and rollback documentation for the coordinated pre-release cutover, with an
  explicit mapping to the generated compatibility record and unchanged 2.1.0
  taxonomy values.
- Added Registry artifact fingerprint verification and safe descriptor-derived
  registration ordering for JSON and Avro publication, plus an unpublished-
  subject preflight and exact subject scoping for the DetectionFinding baseline
  replacement.
- Hardened release and Docker checks to reject generated drift and run both Go
  and Python contract tests.
- Added release artifact, conformance-manifest, Registry dry-run, and packaged
  artifact integrity tests.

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
