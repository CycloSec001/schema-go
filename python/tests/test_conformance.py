from __future__ import annotations

import json
from pathlib import Path

import pytest

from cyclosec_schema import (
    AttestationContext,
    ContractValidationError,
    FindingAttestationContext,
    RegistrySchemaDescriptor,
    build_finding_record,
    canonical_event_hash,
    decode_headers,
    parse_detection_finding,
    parse_unified_event,
    validate_dead_letter_record,
    verify_detection_finding_attestation,
    verify_event_attestation,
)
from cyclosec_schema.models import DeadLetterRecordV1


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "generated" / "conformance"


def _load(name: str) -> bytes:
    return (FIXTURES / f"{name}.json").read_bytes()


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


def test_generated_unknown_field_fixture_is_rejected() -> None:
    with pytest.raises(ContractValidationError) as error:
        parse_unified_event(_load("unified_event_v2_1_unknown_field_invalid"))
    assert error.value.code == "schema.invalid"


def test_finding_fixture_round_trips_with_exact_kafka_contract() -> None:
    finding = parse_detection_finding(_load("detection_finding_v1_valid"))
    descriptor = RegistrySchemaDescriptor(
        schema_id="42",
        subject="cyclosec.detection-finding-v1",
        content_type="application/json",
        contract_name="DetectionFinding",
        contract_version="1.0.0",
        fingerprint="f" * 64,
    )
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


def test_dead_letter_fixture_is_redacted_and_valid() -> None:
    record = DeadLetterRecordV1.model_validate_json(_load("dead_letter_record_v1_valid"), strict=True)
    validate_dead_letter_record(record)
    document = record.model_dump(mode="json", by_alias=True, exclude_none=True)
    assert "payload" not in document
    assert "headers" not in document
    assert len(document["payload_digest"]) == 64


def test_finding_attestation_fails_closed_on_header_mismatch() -> None:
    finding = parse_detection_finding(_load("detection_finding_v1_valid"))
    descriptor = RegistrySchemaDescriptor(
        schema_id="42",
        subject="cyclosec.detection-finding-v1",
        content_type="application/json",
        contract_name="DetectionFinding",
        contract_version="1.0.0",
        fingerprint="f" * 64,
    )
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
    assert error.value.code == "security.header_mismatch"
