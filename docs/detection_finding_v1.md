# DetectionFindingV1 Contract

**Status:** Approved generated contract  
**Contract:** `DetectionFindingV1`  
**Registry subject:** `cyclosec.detection.findings.v1`  
**Kafka topic:** `cyclosec.detection.findings.v1`

## Authority And Scope

The frozen external contract in `../../contracts/detection_finding_v1.md`
defines the original twenty fields and their invariants. This package is restricted to
the `cyclosec-schema` repository, so that external document is not edited here.
This document is the repository-local normative source for the approved additive
completion fields below. It supplements the external contract; it does not
weaken, rename, or reinterpret any original field.

The Semantic IDL is the single machine-readable definition. JSON Schema, Avro,
Go, Python, OpenAPI, validation assets, fixtures, Registry descriptors, and
documentation must be generated from it. A service must never maintain a
parallel DetectionFinding model or validator.

The completion reuses the existing generated taxonomy without adding aliases or
values; see [detection_finding_migration.md](detection_finding_migration.md) for
the migration mapping and taxonomy rationale.

## Boundary

`DetectionFindingV1` is produced only by ADE after ADE has consumed and
validated its approved Event Pipeline V2 input. It references one canonical
event through `event_ref`; it never embeds raw, parsed, enriched, legacy, EIG,
or agent events.

```text
topic   = cyclosec.detection.findings.v1
key     = tenant_id:event_ref.event_id
value   = one DetectionFindingV1
headers = content-type, schema-id, schema-version, trace-id, tenant-id, producer
```

The six headers are exact. Their values, the Registry descriptor, and the
corresponding value metadata must agree.

`finding_id` is deterministic and ADE-owned. This contract validates it as a UUID but
does not define a UUID namespace or derivation algorithm. Producers, consumers,
and migration tooling must wait for the separately approved ADE identity policy
when an identity must be created or its inputs change; they must never derive an
independent ID from this schema.

## Preserved Fields

The original fields remain authoritative and retain their existing meanings:

- `artifact_type`, `schema_version`, `finding_id`, `tenant_id`, and `event_ref`;
- `event_type`, `entities`, and `detected_at`;
- `anomaly_score`, `confidence`, `severity`, and `explanation`;
- `contributing_dimensions`, `dimension_scores`, and `score_breakdown`;
- `baseline_snapshot`, `drift_score`, `trust_score`, and `ioc`;
- `detector`.

`entities` additionally supports bounded source-IP, session, process, and
parent-process summaries. These are correlation-safe summaries, not telemetry
payloads.

## Approved Additive Fields

All twelve additive root fields are required in the completed contract.

| Field | Semantic content | Invariant |
|---|---|---|
| `risk` | Score, governed risk level, and bounded contributing factors | Score is 0 through 100 and level follows the generated risk boundaries |
| `timeline` | Ordered entries containing time, kind, summary, and entity references | Chronological, bounded, and contains no raw event or payload |
| `rule` | Detection rule ID, name, version, type, tags, and MITRE mappings | Rule identity and version are nonempty and stable for replay |
| `model_versions` | Ordered model name/version pairs | Names are unique and versions are explicit |
| `recommendations` | Bounded recommendation ID, action, and priority records | Advisory text only; never executable content or credentials |
| `trace` | Trace ID, root event ID, and optional span lineage | Trace and root event identity equal `event_ref` values |
| `versions` | Artifact, detection, and validation-rule versions | Every version is explicit; no runtime defaulting |
| `validation` | Generated `ValidationMetadata` | Uses `finding-v1` and carries schema fingerprint and canonical hash |
| `ownership` | Owner, policy version, authorized producer, and immutability assertion | ADE is authorized and the assertion matches the generated ownership manifest |
| `attestation` | Profile, time, attestor, canonical hash, schema fingerprint, and rule/ownership manifest digests | Attestation and validation identities agree exactly |
| `producer` | Producing service identity, production time, and profile | Identifies the authorized ADE producer and matches the Kafka producer header |
| `consumer` | Allowed service identities and required contract version | Authorizes `cde-engine` and cannot relax the contract version |

The canonical hash and schema fingerprint are deliberately nested in
`validation` and `attestation`; they are not duplicated at the root.

## Typed Supporting Records

- `risk.factors` contains typed name/contribution records.
- `timeline` contains `at`, `kind`, `summary`, and `entity_refs` per entry.
- `rule.mitre` uses generated MITRE mappings and governed identifiers.
- `baseline_snapshot` contains capture/window times plus typed dimensions with
  baseline value, observed value, deviation, and sample count.
- `model_versions` contains explicit `name` and `version` pairs.
- `recommendations` contains explicit `id`, `action`, and `priority` values.

The encoded finding is limited to 65,536 bytes and explanation text to 4,096
bytes. Generated collection maxima are 128 timeline entries, 64 rule tags, 64
MITRE mappings, 32 model versions, 128 baseline dimensions, 128 IOC details,
and 32 recommendations. Complete histories, raw baselines, original evidence,
command lines, payloads, headers, credentials, tokens, and secrets are forbidden.

## Validation And Canonicalization

The generated `finding-v1` profile uses stage `detected` and boundary
`detection_output`. It validates structure, ownership, tenant identity, schema
identity, producer identity, and attestation before publication or consumption.
Validation fails closed. The contract owner is `ade`; the authorized producer is
`ade-engine` and the authorized consumer is `cde-engine`.

Required cross-field invariants include:

- `artifact_type` and contract version are exact;
- tenant, trace, and root-event identities are consistent across the value,
  event reference, metadata, key, and headers;
- anomaly score, confidence, risk, IOC confidence, drift, and trust are in their
  generated ranges;
- severity is the deterministic projection of anomaly score;
- risk level is the deterministic projection of risk score;
- dimension names, rule/model versions, timeline, baseline, and recommendations
  satisfy generated bounds and uniqueness rules;
- validation and attestation profile, canonical hash, schema fingerprint, and
  manifest digests agree;
- producer metadata identifies an authorized ADE producer and matches transport.

Severity cutoffs are `medium` at 30, `high` at 55, and `critical` at 75.
Risk uses the governed levels: `low` below 40, `medium` from 40 to below 70,
`high` from 70 to below 90, and `critical` from 90 through 100.

Canonical bytes are deterministic JSON over the semantic finding content with
`validation` and `attestation` excluded. Generated canonicalization is the only
approved hash input. Map order, locale, process, and language runtime must not
change the bytes.

## Compatibility

The twelve completion fields are structurally additive but required. The
repository's earlier twenty-field `1.0.0` artifact was an untagged, incomplete
scaffold; Phase 3 replaces that pre-release baseline in place. Twenty-field
payloads are not valid completed findings, so every producer and consumer must
regenerate and cut over coherently.

This stance is valid only while the incomplete subject was never published. If
any Registry environment already contains the scaffold as
`DetectionFindingV1 1.0.0`, promotion must stop. A separately approved contract
version and subject/compatibility decision is then required outside Phase 3.
See [compatibility-and-rollback.md](compatibility-and-rollback.md).
