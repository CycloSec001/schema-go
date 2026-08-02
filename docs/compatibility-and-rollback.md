# Derived Artifact Compatibility And Rollback

## Compatibility Baseline

`DetectionFindingV1` remains a separate contract from `UnifiedEventV2`. The
Phase 3 completion preserves the original field names, types, score scales,
Kafka identity, and intended Registry subject. Its twelve new root fields are
required. The earlier twenty-field repository artifact was an untagged,
incomplete `1.0.0` scaffold, so Phase 3 finalizes the pre-release contract in
place. This is a baseline replacement, not a backward-compatible reader change:
twenty-field payloads are invalid under the completed schema.

`IncidentV1` is introduced as a generated platform-alignment contract on
`cyclosec.incidents.v1`. It prepares AI Engine, Decision Engine, and Storage
consumption without implementing CDE behavior.

Before promotion, release owners must prove that no Registry environment ever
published the incomplete `DetectionFindingV1 1.0.0`. If it was published,
promotion stops. A separately approved version and subject/compatibility
decision is required outside this phase; the release tooling must not overwrite
or disguise the published history.

Compatibility has four independent gates:

1. Semantic compatibility: meaning, ownership, validation, and canonicalization
   remain correct.
2. JSON Schema conformance: completed values pass and incomplete scaffold,
   unknown-field, and missing-required-field cases fail deterministically.
3. Avro conformance: completed values preserve record, logical-type, array, map,
   and absence semantics; the incomplete scaffold is not treated as a supported
   writer version.
4. Generated API compatibility: Go and Python readers produce equivalent typed
   values, validation results, canonical bytes, and hashes.

For a clean, previously unpublished subject, the configured
`BACKWARD_TRANSITIVE` policy establishes the future compatibility floor. It does
not make the scaffold compatible and does not replace the other gates.
The generated `>=1.0.0 <2.0.0` reader/writer range describes the future family
of completed, released V1 artifacts only. It neither identifies nor approves
the unversioned scaffold snapshot.

## Local Release Checks

Run all checks from `cyclosec-schema`:

```bash
go run ./cmd/schemac --check
go test ./...
PYTHONPATH=python pytest -q python/tests
python scripts/register_schemas.py --format JSON --dry-run
python scripts/register_schemas.py --format AVRO --dry-run
python scripts/register_schemas.py --format JSON --subject cyclosec.detection.findings.v1 --subject cyclosec.incidents.v1 --dry-run
```

Each dry run verifies every selected artifact against the SHA-256 fingerprint in
the generated Registry descriptor. A missing, changed, non-UTF-8, or escaping
artifact fails before any Registry request.

DetectionFinding and Incident registration metadata carry
`release.requires_unpublished_subject=true`. During live publication, the
release script queries that subject's version history before making any Registry
mutation. Only a missing subject or an empty version list passes; existing or
malformed history fails closed.

The release workflow checks committed generation before regenerating, verifies
that regeneration leaves no Git diff, and passes the verified `generated/`
bundle to the protected Registry publication job. That Phase 3 job supplies the
exact `cyclosec.detection.findings.v1` and `cyclosec.incidents.v1` subject
filters. Other physical artifacts whose fingerprints change during deterministic
bundle regeneration are checked and packaged, but are not Registry-promoted by
the scoped workflow.

## JSON And Avro Publication

Phase 3 Registry publication selects both one physical format and the exact
derived subjects explicitly:

```bash
python scripts/register_schemas.py --format JSON --subject cyclosec.detection.findings.v1 --subject cyclosec.incidents.v1
```

Use the format approved for the target environment and subject binding. Do not
publish both formats blindly into one subject history: physical compatibility
is evaluated within the selected Registry binding. The protected workflow
offers the same `JSON` or `AVRO` choice and publishes only the verified derived
artifacts. Omitting `--subject` retains the script's manual full-bundle behavior,
but that path is outside Phase 3 and requires its own compatibility approval.

Runtime producers remain read-only Registry clients. They never auto-register
or silently fall back to a local schema.

## Rollout Order

1. Confirm that the incomplete `1.0.0` scaffold was never registered or emitted
   as an authoritative contract.
2. Regenerate and deploy completed readers and generated validators in a
   coordinated cutover; do not trial-decode twenty-field payloads as completed
   findings.
3. Verify Go/Python, JSON/Avro, canonical-hash, ownership, and attestation
   conformance.
4. Promote the approved physical schema through the protected Registry job.
5. Enable the completed ADE writer only after consumers report readiness.
6. Monitor schema, validation, attestation, DLQ, and consumer-lag failures.

No rollout changes event IDs, finding IDs, Kafka keys, or the source-event
reference.

## Rollback

Rollback is a package and traffic selection, never deletion or Registry history
rewriting.

1. Disable completed ADE writes.
2. Leave completed readers in place and restore only an application package that
   does not emit the incomplete scaffold.
3. Leave an already promoted completed Registry version immutable and keep
   writers disabled until a corrected release is approved.
4. Preserve all finding topics, Registry versions, fingerprints, and promotion
   records.
5. Quarantine incompatible values; do not coerce or strip their metadata.
6. Correct the semantic source and publish a new version according to the
   compatibility classification.
7. Replay from the original finding or canonical event reference using stable
   identities and explicit replay provenance.

Rollback cannot authorize handwritten models, legacy aliases, trial decoding,
or bypassed attestation.
