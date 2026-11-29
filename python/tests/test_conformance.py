from __future__ import annotations

import copy
import base64
import hashlib
import hmac
import json
from pathlib import Path

import pytest

from cyclosec_schema import (
    AttestationContext,
    ContractValidationError,
    FindingAttestationContext,
    IncidentAttestationContext,
    RegistrySchemaDescriptor,
    build_finding_record,
    build_incident_record,
    canonical_incident_bytes,
    canonical_incident_hash,
    canonical_event_hash,
    canonical_json_bytes,
    canonical_signing_bytes,
    decode_headers,
    parse_detection_finding,
    parse_incident,
    parse_unified_event,
    validate_dead_letter_record,
    verify_detection_finding_attestation,
    verify_incident_attestation,
    verify_event_attestation,
)
from cyclosec_schema.models import DeadLetterRecordV1


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "generated" / "conformance"


def _load(name: str) -> bytes:
    return (FIXTURES / f"{name}.json").read_bytes()


def _metadata_list(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _generated_descriptor(contract_name: str, schema_id: str) -> RegistrySchemaDescriptor:
    registry = json.loads((ROOT / "generated" / "registry" / "registry-descriptors.json").read_text())
    item = next(
        item
        for item in registry["registrations"]
        if item["contract_name"] == contract_name and item["format"] == "JSON"
    )
    metadata = item["metadata"]
    return RegistrySchemaDescriptor(
        schema_id=schema_id,
        subject=item["subject"],
        content_type=item["content_type"],
        contract_name=item["contract_name"],
        contract_version=item["contract_version"],
        fingerprint=item["artifact_fingerprint"],
        format=item["format"],
        artifact_type=metadata.get("artifact.type", ""),
        approval_reference=metadata.get("approval.reference", ""),
        build_provenance=metadata.get("build.provenance", ""),
        bundle_version=metadata.get("bundle.version", ""),
        canonical_excluded_fields=_metadata_list(metadata.get("canonical.excluded.fields")),
        compatibility=metadata.get("compatibility", ""),
        generator_version=metadata.get("generator.version", ""),
        idl_fingerprint=metadata.get("idl.fingerprint", ""),
        kafka_key_fields=_metadata_list(metadata.get("kafka.key.fields")),
        kafka_topic=metadata.get("kafka.topic", ""),
        ownership_digest_source=metadata.get("ownership.digest.source", ""),
        ownership_manifest_digest=metadata.get("ownership.manifest.digest", ""),
        ownership_policy=metadata.get("ownership.policy", ""),
        reader_version_range=metadata.get("reader.version.range", ""),
        rules_digest_source=metadata.get("rules.digest.source", ""),
        rules_manifest_digest=metadata.get("rules.manifest.digest", ""),
        ruleset_name=metadata.get("ruleset.name", ""),
        taxonomy_version=metadata.get("taxonomy.version", ""),
        validation_profile=metadata.get("validation.profile", ""),
        validation_profile_digest=metadata.get("validation.profile.digest", ""),
        writer_version_range=metadata.get("writer.version.range", ""),
        release_requires_unpublished_subject=metadata.get("release.requires_unpublished_subject") == "true",
        metadata=metadata,
    )


def test_generated_unified_event_fixture_is_strict_and_attested() -> None:
    event = parse_unified_event(_load("unified_event_v2_1_valid"))
    descriptor = RegistrySchemaDescriptor(
        schema_id="41",
        subject="cyclosec.unified-event-v2",
        content_type="application/json",
        contract_name="UnifiedEvent",
        contract_version="2.1.0",
        fingerprint=event.validation.schema_.fingerprint,
    )
    headers = {
        "content-type": "application/json",
        "schema-id": "41",
        "schema-version": "2.1.0",
        "trace-id": event.pipeline.trace_id,
        "tenant-id": event.transport.tenant_id,
        "producer": "cyclosec-parsing-engine-v2",
    }

    assert canonical_event_hash(event) == event.validation.canonical_hash
    verify_event_attestation(
        event,
        AttestationContext(
            topic="cyclosec.events.parsed.v2",
            key=f"{event.transport.tenant_id}:{event.event.id}",
            headers=headers,
            expected_profile="parsed-v2",
            schema=descriptor,
            trusted_validators=frozenset({"cyclosec-parsing-engine-v2@2.1.0"}),
        ),
    )


def test_canonical_event_hash_normalizes_equivalent_timestamp_precision() -> None:
    document = json.loads(_load("unified_event_v2_1_valid"))
    short_fraction = copy.deepcopy(document)
    padded_fraction = copy.deepcopy(document)
    short_fraction["event"]["occurred_at"] = "2026-09-03T03:29:49.41158Z"
    padded_fraction["event"]["occurred_at"] = "2026-09-03T03:29:49.411580Z"

    assert canonical_event_hash(short_fraction) == canonical_event_hash(padded_fraction)


def test_canonical_signing_fixture_matches_go() -> None:
    fixture = json.loads((Path(__file__).parent / "fixtures" / "signing_v1.json").read_text())

    assert canonical_json_bytes(fixture["canonical_input"]).decode("utf-8") == fixture["canonical_json"]
    signing_bytes = canonical_signing_bytes(fixture["batch"])
    assert signing_bytes.decode("utf-8") == fixture["batch_signing_json"]
    signature = hmac.new(fixture["key"].encode(), signing_bytes, hashlib.sha256).digest()
    encoded = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    assert encoded == fixture["signature"]


def test_generated_unknown_field_fixture_is_rejected() -> None:
    with pytest.raises(ContractValidationError) as error:
        parse_unified_event(_load("unified_event_v2_1_unknown_field_invalid"))
    assert error.value.code == "schema.invalid"


def test_finding_fixture_round_trips_with_exact_kafka_contract() -> None:
    finding = parse_detection_finding(_load("detection_finding_v1_valid"))
    descriptor = _generated_descriptor("DetectionFinding", "42")
    record = build_finding_record(finding, descriptor=descriptor)

    verify_detection_finding_attestation(
        finding,
        FindingAttestationContext(
            topic=record.topic,
            key=record.key.decode(),
            headers=decode_headers(record.headers),
            schema=descriptor,
        ),
    )
    document = json.loads(record.value)
    assert "canonical_event" not in document
    assert "event" not in document
    assert "source_event_id" not in document


def test_incident_fixture_round_trips_with_exact_kafka_contract() -> None:
    incident = parse_incident(_load("incident_v1_valid"))
    descriptor = _generated_descriptor("Incident", "43")
    record = build_incident_record(incident, descriptor=descriptor)
    canonical = json.loads(_load("incident_v1_canonical"))

    assert canonical_incident_hash(incident) == canonical["canonical_sha256"]
    assert canonical_incident_bytes(incident).decode("utf-8") == canonical["canonical_utf8"]
    verify_incident_attestation(
        incident,
        IncidentAttestationContext(
            topic=record.topic,
            key=record.key.decode(),
            headers=decode_headers(record.headers),
            schema=descriptor,
        ),
    )
    document = json.loads(record.value)
    assert "finding" not in document
    assert "findings" not in document
    assert "event" not in document
    assert document["consumer"]["allowed_services"] == [
        "ai-engine",
        "decision-engine",
        "storage-consumer",
    ]


def test_dead_letter_fixture_is_redacted_and_valid() -> None:
    record = DeadLetterRecordV1.model_validate_json(_load("dead_letter_record_v1_valid"), strict=True)
    validate_dead_letter_record(record)
    document = record.model_dump(mode="json", by_alias=True, exclude_none=True)
    assert "payload" not in document
    assert "headers" not in document
    assert len(document["payload_digest"]) == 64


def test_finding_attestation_fails_closed_on_header_mismatch() -> None:
    finding = parse_detection_finding(_load("detection_finding_v1_valid"))
    descriptor = _generated_descriptor("DetectionFinding", "42")
    record = build_finding_record(finding, descriptor=descriptor)
    headers = decode_headers(record.headers)
    headers["tenant-id"] = "another-tenant"

    with pytest.raises(ContractValidationError) as error:
        verify_detection_finding_attestation(
            finding,
            FindingAttestationContext(
                topic=record.topic,
                key=record.key.decode(),
                headers=headers,
                schema=descriptor,
            ),
        )
    assert error.value.code == "finding.kafka_header_mismatch"


def test_incident_tenant_mismatch_fixture_is_rejected() -> None:
    with pytest.raises(ContractValidationError) as error:
        parse_incident(_load("incident_v1_tenant_mismatch_invalid"))
    assert error.value.code == "incident.tenant_mismatch"
