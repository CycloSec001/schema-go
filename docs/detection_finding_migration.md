# DetectionFindingV1 Migration

## Scope

This guide covers migration from legacy ADE anomaly values and the incomplete
repository DetectionFinding shape to the completed generated
`DetectionFindingV1`. It does not change any engine and does not define an
alternate event pipeline.

The twelve completion fields are required. The incomplete twenty-field
`1.0.0` shape was an untagged pre-release scaffold and is not a valid completed
reader input. If that scaffold was ever published to a Registry, migration and
promotion stop pending a separately approved version/subject decision.

Migration is reference-based. It never copies a canonical event, raw telemetry,
parser fields, enrichment payloads, command lines, credentials, or complete
baseline history into a finding.

The field-level table below is the repository's active migration mapping. The
generator also emits `generated/compatibility/detection_finding_v1.json` from
the Semantic IDL to record the machine-readable source/target versions,
completion strategy, scaffold incompatibility, canonical exclusions, and
unpublished-baseline requirement. These artifacts complement the Semantic IDL;
they do not define a second contract shape.

## Taxonomy Reuse

Phase 3 needs no new taxonomy values. The completed fields reuse the existing
generated `FindingSeverity`, `RiskLevel`, `IndicatorType`, `MITREMatrix`, MITRE
mapping records, validation statuses, and profile identifiers. The taxonomy
version therefore remains `2.1.0`; changing or duplicating those values merely
to complete DetectionFinding would be a semantic break. Generated version and
Registry metadata continue to carry and fingerprint that taxonomy identity.

## Legacy ADE Anomaly Mapping

| Legacy value | DetectionFindingV1 destination | Rule |
|---|---|---|
| `source_event_id` | `event_ref.event_id` | Use only after tenant and event-reference integrity is proven |
| Embedded `event` | No destination | Remove; retain only `event_ref` and approved entity summaries |
| Tenant claim | `tenant_id`, `event_ref.tenant_id` | Both must equal authenticated tenant and Kafka header/key tenant |
| Event timestamp/trace/root identity | `event_ref` and `trace` | Preserve trusted canonical identities; never invent them |
| Anomaly score | `anomaly_score` | Preserve the 0 through 100 scale |
| Confidence | `confidence` | Preserve the 0 through 1 scale |
| Severity | `severity` | Recompute with the generated anomaly-score mapping |
| Detector rule identity | `rule` | Preserve stable ID/version and generated MITRE mappings |
| Detector/model identity | `detector`, `model_versions`, `versions` | Preserve explicit versions; no `latest` placeholder |
| Entity fields | `entities` | Copy only bounded correlation-safe summaries |
| Baseline aggregates | `baseline_snapshot` | Convert to typed bounded dimensions; discard raw history |
| IOC data | `ioc` | Normalize through generated indicator taxonomy and bounds |
| Recommended response text | `recommendations` | Convert only bounded advisory records |

Legacy aliases are not emitted. In particular, `source_event_id`, `event`,
`canonical_event`, and `suppressed` are forbidden root fields.

## Completing Existing Findings

Original fields retain their names and meanings. The following required
metadata is populated only from authoritative runtime and generated-manifest
inputs:

- `risk` from the approved deterministic risk calculation;
- `timeline` from bounded detection-stage evidence summaries;
- `rule`, `model_versions`, and `versions` from deployed rule/model/build
  identities;
- `trace` from the trusted canonical event reference and active span context;
- `ownership` from the generated ownership manifest and authorized ADE identity;
- `producer` from the authenticated ADE service identity;
- `consumer` from the released consumer compatibility policy;
- `validation` from the generated `finding-v1` profile;
- `attestation` only after canonicalization and successful validation.

Missing metadata is not fabricated. A value that cannot be completed from
trusted inputs is quarantined or retained as a legacy value; it is not published
to `cyclosec.detection.findings.v1` as a completed finding.

Canonical bytes cover every root field except the complete `validation` and
`attestation` objects. Migration therefore recomputes canonical bytes and hash
with the generated implementation, then creates a fresh attestation. It never
copies an old hash or signature.

## Identity And Deduplication

- Preserve a valid deterministic `finding_id` when its tenant, event reference,
  detector, and model-version inputs are unchanged.
- When any identity input changes, do not migrate the value until the approved
  ADE identity policy supplies its finding ID. Phase 3 defines no new ID
  algorithm or namespace.
- Preserve `tenant_id:event_ref.event_id` as the Kafka key.
- Preserve partition ordering and trace/root-event lineage.

## Deployment

1. Confirm that no Registry environment published the incomplete scaffold.
2. Deploy completed generated readers and validators.
3. Verify explicit rejection of incomplete scaffold payloads and validate
   completed golden fixtures in Go and Python.
4. Run JSON and Avro conformance checks.
5. Promote the approved Registry artifact.
6. Enable the completed ADE writer.
7. Observe validation, attestation, Registry, and DLQ failures before expanding
   rollout.

See [compatibility-and-rollback.md](compatibility-and-rollback.md) for release
gates and rollback behavior.
