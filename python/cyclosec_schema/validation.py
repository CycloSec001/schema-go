from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from typing import Any, Mapping

from pydantic import ValidationError

from cyclosec_schema.models import (
    CONTRACT_VERSION,
    DEAD_LETTER_SCHEMA_VERSION,
    FINDING_SCHEMA_VERSION,
    DeadLetterRecordV1,
    DetectionFindingV1,
    UnifiedEventV2,
)
from cyclosec_schema.registry import RegistrySchemaDescriptor

CANONICAL_HEADER_NAMES = (
    "content-type",
    "schema-id",
    "schema-version",
    "trace-id",
    "tenant-id",
    "producer",
)
SUPPORTED_EVENT_VERSIONS = {"2.0.0", CONTRACT_VERSION}


class ContractValidationError(ValueError):
    def __init__(self, code: str, message: str, *, path: str = "$") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.path = path


@dataclass(frozen=True, slots=True)
class AttestationContext:
    topic: str
    key: str
    headers: Mapping[str, str | None]
    expected_profile: str
    schema: RegistrySchemaDescriptor
    trusted_validators: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class FindingAttestationContext:
    topic: str
    key: str
    headers: Mapping[str, str | None]
    schema: RegistrySchemaDescriptor
    trusted_producers: frozenset[str] = frozenset({"ade-engine"})


def _model_json_dict(model: Any) -> dict[str, Any]:
    return model.model_dump(mode="json", by_alias=True, exclude_none=True)


def canonical_event_bytes(event: UnifiedEventV2 | Mapping[str, Any]) -> bytes:
    document = _model_json_dict(event) if isinstance(event, UnifiedEventV2) else dict(event)
    covered = {name: document.get(name, {}) for name in ("transport", "event", "pipeline", "enrichment")}
    return json.dumps(covered, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def canonical_event_hash(event: UnifiedEventV2 | Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_event_bytes(event)).hexdigest()


def parse_unified_event(value: bytes | bytearray | str | Mapping[str, Any]) -> UnifiedEventV2:
    try:
        if isinstance(value, Mapping):
            return UnifiedEventV2.model_validate(dict(value), strict=True)
        if isinstance(value, str):
            value = value.encode("utf-8")
        return UnifiedEventV2.model_validate_json(bytes(value), strict=True)
    except (ValidationError, UnicodeDecodeError, ValueError) as exc:
        raise ContractValidationError("schema.invalid", "value is not strict UnifiedEventV2") from exc


def verify_event_attestation(event: UnifiedEventV2, context: AttestationContext) -> None:
    headers = dict(context.headers)
    if tuple(sorted(headers)) != tuple(sorted(CANONICAL_HEADER_NAMES)):
        raise ContractValidationError("transport.headers_invalid", "canonical event requires exactly six headers")
    expected_topics = {
        "parsed-v2": "cyclosec.events.parsed.v2",
        "enriched-v2": "cyclosec.events.enriched.v2",
    }
    expected_topic = expected_topics.get(context.expected_profile)
    if expected_topic and context.topic != expected_topic:
        raise ContractValidationError("business.topic_profile_mismatch", "input topic does not match validation profile")
    tenant_id = event.transport.tenant_id or ""
    event_id = event.event.id
    expected_key = f"{tenant_id}:{event_id}"
    if context.key != expected_key:
        raise ContractValidationError("security.key_mismatch", "Kafka key does not match event identity")
    if event.validation.profile != context.expected_profile:
        raise ContractValidationError("business.profile_invalid", "validation profile does not match input topic")
    if event.validation.status not in {"valid", "valid_with_warnings"}:
        raise ContractValidationError("validation.status_invalid", "invalid events are forbidden on canonical topics")
    if event.pipeline.contract.name != "UnifiedEvent" or event.pipeline.contract.version not in SUPPORTED_EVENT_VERSIONS:
        raise ContractValidationError("schema.version_unsupported", "UnifiedEvent version is not supported")
    if event.validation.schema_.version != event.pipeline.contract.version:
        raise ContractValidationError("schema.version_mismatch", "validation and value versions differ")
    if context.schema.contract_name != "UnifiedEvent" or context.schema.contract_version != event.pipeline.contract.version:
        raise ContractValidationError("registry.contract_mismatch", "resolved schema does not match the event")
    if context.schema.subject != "cyclosec.unified-event-v2":
        raise ContractValidationError("registry.subject_mismatch", "resolved subject is not UnifiedEventV2")
    if context.schema.fingerprint != event.validation.schema_.fingerprint:
        raise ContractValidationError("security.schema_fingerprint_mismatch", "resolved fingerprint does not match validation metadata")
    expected_headers = {
        "content-type": context.schema.content_type,
        "schema-id": context.schema.schema_id,
        "schema-version": event.pipeline.contract.version,
        "trace-id": event.pipeline.trace_id,
        "tenant-id": tenant_id,
    }
    for name, expected in expected_headers.items():
        if headers.get(name) != expected:
            raise ContractValidationError("security.header_mismatch", f"{name} header does not match the event", path=name)
    processing = event.pipeline.processing or []
    if not processing or headers.get("producer") != processing[-1].service.name:
        raise ContractValidationError("security.producer_mismatch", "producer does not match final processing entry")
    validator_identity = f"{event.validation.validator.name}@{event.validation.validator.version}"
    if context.trusted_validators and validator_identity not in context.trusted_validators:
        raise ContractValidationError("security.validator_untrusted", "validation attestation is not trusted")
    if event.validation.canonical_hash != canonical_event_hash(event):
        raise ContractValidationError("security.hash_mismatch", "canonical hash does not match event content")


def verify_detection_finding_attestation(
    finding: DetectionFindingV1,
    context: FindingAttestationContext,
) -> None:
    validate_detection_finding(finding)
    headers = dict(context.headers)
    if tuple(sorted(headers)) != tuple(sorted(CANONICAL_HEADER_NAMES)):
        raise ContractValidationError("transport.headers_invalid", "detection finding requires exactly six headers")
    if context.topic != "cyclosec.detection.findings.v1":
        raise ContractValidationError("business.topic_contract_mismatch", "finding topic does not match DetectionFindingV1")
    if context.key != f"{finding.tenant_id}:{finding.event_ref.event_id}":
        raise ContractValidationError("security.key_mismatch", "Kafka key does not match finding identity")
    descriptor = context.schema
    if (
        descriptor.subject != "cyclosec.detection-finding-v1"
        or descriptor.contract_name != "DetectionFinding"
        or descriptor.contract_version != FINDING_SCHEMA_VERSION
    ):
        raise ContractValidationError("registry.contract_mismatch", "resolved schema is not DetectionFindingV1")
    expected_headers = {
        "content-type": descriptor.content_type,
        "schema-id": descriptor.schema_id,
        "schema-version": finding.schema_version,
        "trace-id": finding.event_ref.trace_id,
        "tenant-id": finding.tenant_id,
    }
    for name, expected in expected_headers.items():
        if headers.get(name) != expected:
            raise ContractValidationError("security.header_mismatch", f"{name} header does not match the finding", path=name)
    producer = headers.get("producer") or ""
    if not producer or (context.trusted_producers and producer not in context.trusted_producers):
        raise ContractValidationError("security.producer_untrusted", "finding producer is not trusted")


def validate_detection_finding(finding: DetectionFindingV1) -> None:
    if finding.artifact_type != "detection_finding" or finding.schema_version != FINDING_SCHEMA_VERSION:
        raise ContractValidationError("finding.identity_invalid", "detection finding identity is invalid")
    if finding.tenant_id != finding.event_ref.tenant_id:
        raise ContractValidationError("finding.tenant_mismatch", "finding tenant does not match event reference")
    try:
        uuid.UUID(finding.finding_id)
    except (ValueError, AttributeError) as exc:
        raise ContractValidationError("finding.id_invalid", "finding_id must be a UUID") from exc
    if not finding.tenant_id.strip() or not finding.event_ref.event_id.strip() or not finding.event_type.strip():
        raise ContractValidationError("finding.identity_incomplete", "finding identity and event type must be nonempty")
    if finding.event_ref.schema_.name != "UnifiedEvent":
        raise ContractValidationError("finding.event_contract_invalid", "event_ref must identify UnifiedEvent")
    if not 0.0 <= finding.anomaly_score <= 100.0:
        raise ContractValidationError("finding.score_invalid", "anomaly score must be in 0..100")
    if not 0.0 <= finding.confidence <= 1.0:
        raise ContractValidationError("finding.confidence_invalid", "confidence must be in 0..1")
    if not 0.0 <= finding.drift_score <= 1.0 or not 0 <= finding.trust_score <= 100:
        raise ContractValidationError("finding.context_invalid", "drift or trust score is out of range")
    expected_severity = "low"
    if finding.anomaly_score >= 75:
        expected_severity = "critical"
    elif finding.anomaly_score >= 55:
        expected_severity = "high"
    elif finding.anomaly_score >= 30:
        expected_severity = "medium"
    if finding.severity != expected_severity:
        raise ContractValidationError("finding.severity_mismatch", "severity does not match anomaly score")
    explanation = finding.explanation.strip()
    if not explanation or len(explanation) > 4096:
        raise ContractValidationError("finding.explanation_invalid", "explanation must be specific and bounded")
    if list(finding.dimension_scores) != list(finding.contributing_dimensions):
        raise ContractValidationError("finding.dimensions_mismatch", "dimension scores must preserve contribution order")
    document = finding.model_dump(mode="json", by_alias=True, exclude_none=True)
    _reject_sensitive_keys(document)
    encoded = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > 65536:
        raise ContractValidationError("finding.too_large", "detection finding exceeds 65536 bytes")


def parse_detection_finding(value: bytes | str | Mapping[str, Any]) -> DetectionFindingV1:
    try:
        if isinstance(value, Mapping):
            finding = DetectionFindingV1.model_validate(dict(value), strict=True)
        else:
            finding = DetectionFindingV1.model_validate_json(value, strict=True)
    except ValidationError as exc:
        raise ContractValidationError("finding.schema_invalid", "value is not DetectionFindingV1") from exc
    validate_detection_finding(finding)
    return finding


def validate_dead_letter_record(record: DeadLetterRecordV1) -> None:
    if record.artifact_type != "dead_letter" or record.schema_version != DEAD_LETTER_SCHEMA_VERSION:
        raise ContractValidationError("dead_letter.identity_invalid", "dead-letter identity is invalid")
    if len(record.payload_digest) != 64 or record.payload_digest.lower() != record.payload_digest:
        raise ContractValidationError("dead_letter.digest_invalid", "payload digest must be lowercase SHA-256")
    if record.attempt_count < 1:
        raise ContractValidationError("dead_letter.attempt_invalid", "attempt count must be positive")
    document = record.model_dump(mode="json", by_alias=True, exclude_none=True)
    _reject_sensitive_keys(document)
    if len(json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > 65536:
        raise ContractValidationError("dead_letter.too_large", "dead-letter record exceeds 65536 bytes")


_SENSITIVE_KEYS = {
    "command_line",
    "credentials",
    "decoded_event",
    "headers",
    "original",
    "password",
    "payload",
    "raw_payload",
    "secret",
    "token",
}
_FORBIDDEN_ROOT_KEYS = {"canonical_event", "event", "source_event_id", "suppressed"}


def _reject_sensitive_keys(value: Any, *, path: str = "$") -> None:
    if isinstance(value, Mapping):
        for name, child in value.items():
            normalized = str(name).casefold().replace("-", "_")
            if normalized in _SENSITIVE_KEYS or (path == "$" and normalized in _FORBIDDEN_ROOT_KEYS):
                raise ContractValidationError("artifact.sensitive_field_forbidden", "artifact contains a forbidden sensitive field", path=f"{path}.{name}")
            _reject_sensitive_keys(child, path=f"{path}.{name}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_sensitive_keys(child, path=f"{path}[{index}]")
