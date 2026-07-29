from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Mapping

from cyclosec_schema.models import (
    DEAD_LETTER_SCHEMA_VERSION,
    FINDING_SCHEMA_VERSION,
    DeadLetterIssue,
    DeadLetterRecordV1,
    DeadLetterSchema,
    DeadLetterSource,
    DetectionFindingV1,
    ServiceMetadata,
)
from cyclosec_schema.registry import RegistrySchemaDescriptor
from cyclosec_schema.validation import validate_dead_letter_record, validate_detection_finding

CANONICAL_HEADER_NAMES = (
    "content-type",
    "schema-id",
    "schema-version",
    "trace-id",
    "tenant-id",
    "producer",
)
FINDING_TOPIC = "cyclosec.detection.findings.v1"
DEAD_LETTER_TOPIC = "cyclosec.dlq.ade.v1"
SECURITY_QUARANTINE_TOPIC = "cyclosec.quarantine.security.v1"
OPERATIONAL_QUARANTINE_TOPIC = "cyclosec.quarantine.operational.v1"


class KafkaContractError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class KafkaRecord:
    topic: str
    key: bytes
    value: bytes
    headers: list[tuple[str, bytes]]


def decode_headers(headers: Mapping[str, str | bytes | None] | list[tuple[str, bytes | None]] | None) -> dict[str, str | None]:
    if headers is None:
        return {}
    source = headers.items() if isinstance(headers, Mapping) else headers
    result: dict[str, str | None] = {}
    for name, value in source:
        if name in result:
            raise KafkaContractError(f"duplicate Kafka header: {name}")
        result[str(name)] = value.decode("utf-8", errors="strict") if isinstance(value, bytes) else value
    return result


def _headers(*, descriptor: RegistrySchemaDescriptor, version: str, trace_id: str, tenant_id: str, producer: str) -> list[tuple[str, bytes]]:
    return [
        ("content-type", descriptor.content_type.encode("utf-8")),
        ("schema-id", descriptor.schema_id.encode("utf-8")),
        ("schema-version", version.encode("utf-8")),
        ("trace-id", trace_id.encode("utf-8")),
        ("tenant-id", tenant_id.encode("utf-8")),
        ("producer", producer.encode("utf-8")),
    ]


def build_finding_record(
    finding: DetectionFindingV1,
    *,
    descriptor: RegistrySchemaDescriptor,
    producer: str = "ade-engine",
    topic: str = FINDING_TOPIC,
) -> KafkaRecord:
    validate_detection_finding(finding)
    if (
        descriptor.subject != "cyclosec.detection-finding-v1"
        or descriptor.contract_name != "DetectionFinding"
        or descriptor.contract_version != FINDING_SCHEMA_VERSION
        or descriptor.content_type != "application/json"
    ):
        raise KafkaContractError("Registry descriptor does not identify DetectionFindingV1")
    value = finding.model_dump_json(by_alias=True, exclude_none=True).encode("utf-8")
    return KafkaRecord(
        topic=topic,
        key=f"{finding.tenant_id}:{finding.event_ref.event_id}".encode("utf-8"),
        value=value,
        headers=_headers(
            descriptor=descriptor,
            version=FINDING_SCHEMA_VERSION,
            trace_id=finding.event_ref.trace_id,
            tenant_id=finding.tenant_id,
            producer=producer,
        ),
    )


def build_dead_letter_record(
    *,
    source_topic: str,
    source_partition: int,
    source_offset: int,
    consumer_group: str,
    payload: bytes,
    service_name: str = "ade-engine",
    service_version: str,
    boundary: str,
    failed_layer: str,
    retryability: str,
    disposition: str,
    attempt_count: int,
    replay_eligible: bool,
    issues: list[dict[str, Any]],
    schema_id: str | None = None,
    schema_version: str | None = None,
    schema_fingerprint: str | None = None,
    tenant_id: str | None = None,
    event_id: str | None = None,
    trace_id: str | None = None,
    ingestion_id: str | None = None,
) -> DeadLetterRecordV1:
    now = datetime.now(UTC)
    dead_letter_id = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"cyclosec:dead-letter:{service_name}:{source_topic}:{source_partition}:{source_offset}:{consumer_group}:{boundary}:{disposition}",
        )
    )
    record = DeadLetterRecordV1(
        artifact_type="dead_letter",
        schema_version=DEAD_LETTER_SCHEMA_VERSION,
        dead_letter_id=dead_letter_id,
        failed_at=now,
        service=ServiceMetadata(name=service_name, version=service_version),
        boundary=boundary,
        failed_layer=failed_layer,
        retryability=retryability,
        disposition=disposition,
        attempt_count=attempt_count,
        replay_eligible=replay_eligible,
        source=DeadLetterSource(
            topic=source_topic,
            partition=source_partition,
            offset=source_offset,
            consumer_group=consumer_group,
        ),
        schema=DeadLetterSchema(
            schema_id=schema_id,
            version=schema_version,
            fingerprint=schema_fingerprint,
        ),
        validation=[DeadLetterIssue.model_validate(issue, strict=True) for issue in issues],
        payload_digest=hashlib.sha256(payload).hexdigest(),
        tenant_id=tenant_id,
        event_id=event_id,
        trace_id=trace_id,
        ingestion_id=ingestion_id,
    )
    validate_dead_letter_record(record)
    return record


def dead_letter_kafka_record(
    record: DeadLetterRecordV1,
    *,
    descriptor: RegistrySchemaDescriptor,
    topic: str,
) -> KafkaRecord:
    validate_dead_letter_record(record)
    if (
        descriptor.subject != "cyclosec.dead-letter-v1"
        or descriptor.contract_name != "DeadLetterRecord"
        or descriptor.contract_version != DEAD_LETTER_SCHEMA_VERSION
        or descriptor.content_type != "application/json"
    ):
        raise KafkaContractError("Registry descriptor does not identify JSON DeadLetterRecordV1")
    value = record.model_dump_json(by_alias=True, exclude_none=True).encode("utf-8")
    return KafkaRecord(
        topic=topic,
        key=f"{record.tenant_id or 'unscoped'}:{record.dead_letter_id}".encode("utf-8"),
        value=value,
        headers=_headers(
            descriptor=descriptor,
            version=DEAD_LETTER_SCHEMA_VERSION,
            trace_id=record.trace_id or str(record.dead_letter_id),
            tenant_id=record.tenant_id or "unscoped",
            producer="ade-engine",
        ),
    )
