# IncidentV1 Contract

**Specification status:** FROZEN  
**Contract version:** 1.0.0  
**Effective date:** 2026-08-02  
**Registry subject:** `cyclosec.incidents.v1`

## Purpose

`IncidentV1` is a derived correlation artifact. It aggregates multiple
`DetectionFindingV1` references into a unified incident record. It never
embeds, wraps, or mutates findings or events—only references.

This schema prepares the platform contract for incident production and
consumption. It does not implement CDE correlation behavior.

## Kafka Contract

```text
topic   = cyclosec.incidents.v1
key     = tenant_id:incident_id
value   = one IncidentV1
headers = content-type, schema-id, schema-version, trace-id, tenant-id, producer
```

The headers are owned by this contract. Their values must agree with the
incident and the resolved Registry descriptor.

## Root Fields

| Field | Type | Rule |
|---|---|---|
| `artifact_type` | string | Required; exactly `incident` |
| `schema_version` | semantic version | Required; initially `1.0.0` |
| `incident_id` | UUID | Required; deterministic for correlated findings |
| `tenant_id` | tenant ID | Required; equals Kafka key/header tenant |
| `severity` | incident severity | Required: `low`, `medium`, `high`, or `critical` |
| `priority` | incident priority | Required: `p1`, `p2`, `p3`, or `p4` |
| `confidence` | double 0..1 | Required correlation confidence |
| `status` | incident status | Required: `new`, `triaged`, `investigating`, `contained`, `remediated`, or `closed` |
| `risk_score` | double 0..100 | Required composite risk score |
| `created_at` | UTC instant | Required incident creation time |
| `updated_at` | UTC instant | Required last modification time |
| `timeline` | IncidentTimelineEntry[] | Required ordered timeline entries |
| `finding_refs` | FindingReference[] | Required finding references (no embedded findings) |
| `entities` | IncidentEntitySummary[] | Required entity summaries |
| `hosts` | IncidentHostSummary[] | Required host summaries |
| `users` | IncidentUserSummary[] | Required user summaries |
| `networks` | IncidentNetworkSummary[] | Required network summaries |
| `mitre` | MITREMapping[] | Required MITRE ATT&CK mappings |
| `correlation_rule` | IncidentCorrelationRule | Required correlation rule identity |
| `recommendations` | IncidentRecommendation[] | Required actionable recommendations |
| `attack_chain` | AttackChainStep[] | Required attack chain reconstruction |
| `evidence_refs` | EvidenceReference[] | Required evidence references |
| `event_refs` | EventReference[] | Required source event references |
| `trace` | IncidentTraceMetadata | Required trace metadata |
| `versions` | IncidentVersionMetadata | Required version metadata |
| `validation` | ValidationMetadata | Required generated validation |
| `ownership` | IncidentOwnershipMetadata | Required ownership assertion |
| `attestation` | IncidentAttestationMetadata | Required attestation |
| `producer` | IncidentProducerMetadata | Required producer identity |
| `consumer` | IncidentConsumerMetadata | Required consumer authorization |

## Prohibitions

- No embedded `finding`, `canonical_event`, or `event` payload.
- No `source_event_id` alias; use `event_refs[].event_id`.
- No `findings` array of full finding objects; use `finding_refs`.
- No original payload, command line, complete baseline history, or secret.

## Size And Severity

The encoded value is limited to 131072 bytes. Severity cutoffs match
DetectionFindingV1:

| Score | Severity |
|---:|---|
| 0 <= score < 30 | `low` |
| 30 <= score < 55 | `medium` |
| 55 <= score < 75 | `high` |
| 75 <= score <= 100 | `critical` |

## Ownership

- **Owner:** CDE (Correlation and Decision Engine)
- **Authorized producer:** `cde-engine`
- **Authorized consumers:** `ai-engine`, `decision-engine`, `storage-consumer`
- **Immutable after publication:** Yes
