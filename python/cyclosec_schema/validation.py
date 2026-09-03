from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping

from pydantic import ValidationError

from cyclosec_schema._detection_finding_v1_generated import (
    DetectionFindingV1GeneratedError,
    canonical_detection_finding_bytes as _canonical_detection_finding_bytes,
    canonical_detection_finding_hash as _canonical_detection_finding_hash,
    parse_detection_finding_json as _parse_detection_finding_json,
    serialize_detection_finding_json as _serialize_detection_finding_json,
    validate_detection_finding_contract as _validate_detection_finding_contract,
    verify_detection_finding_attestation_contract as _verify_detection_finding_attestation_contract,
)
from cyclosec_schema._incident_v1_generated import (
    IncidentV1GeneratedError,
    canonical_incident_bytes as _canonical_incident_bytes,
    canonical_incident_hash as _canonical_incident_hash,
    parse_incident_json as _parse_incident_json,
    serialize_incident_json as _serialize_incident_json,
    validate_incident_contract as _validate_incident_contract,
    verify_incident_attestation_contract as _verify_incident_attestation_contract,
)
from cyclosec_schema.models import (
    CONTRACT_VERSION,
    DEAD_LETTER_SCHEMA_VERSION,
    BusinessEvent,
    DeadLetterRecordV1,
    DetectionFindingV1,
    EnrichmentMetadata,
    IncidentV1,
    PipelineMetadata,
    TransportMetadata,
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


@dataclass(frozen=True, slots=True)
class IncidentAttestationContext:
    topic: str
    key: str
    headers: Mapping[str, str | None]
    schema: RegistrySchemaDescriptor
    trusted_producers: frozenset[str] = frozenset({"cde-engine"})


def _model_json_dict(model: Any) -> dict[str, Any]:
    return model.model_dump(mode="json", by_alias=True, exclude_none=True)


def _canonical_event_sections(event: UnifiedEventV2 | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(event, UnifiedEventV2):
        document = _model_json_dict(event)
    else:
        document = dict(event)

    section_models = (
        ("transport", TransportMetadata),
        ("event", BusinessEvent),
        ("pipeline", PipelineMetadata),
        ("enrichment", EnrichmentMetadata),
    )
    normalized: dict[str, Any] = {}
    for name, model_type in section_models:
        section = document.get(name, {})
        encoded = json.dumps(section, ensure_ascii=False, separators=(",", ":"))
        normalized[name] = _model_json_dict(model_type.model_validate_json(encoded, strict=True))
    return normalized


def canonical_event_bytes(event: UnifiedEventV2 | Mapping[str, Any]) -> bytes:
    covered = _canonical_event_sections(event)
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
    try:
        _verify_detection_finding_attestation_contract(
            finding,
            descriptor=context.schema,
            topic=context.topic,
            key=context.key.encode("utf-8"),
            headers=context.headers,
            trusted_producers=set(context.trusted_producers),
        )
    except DetectionFindingV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def validate_detection_finding(finding: DetectionFindingV1) -> None:
    try:
        _validate_detection_finding_contract(finding)
    except DetectionFindingV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def verify_incident_attestation(
    incident: IncidentV1,
    context: IncidentAttestationContext,
) -> None:
    try:
        _verify_incident_attestation_contract(
            incident,
            descriptor=context.schema,
            topic=context.topic,
            key=context.key.encode("utf-8"),
            headers=context.headers,
            trusted_producers=set(context.trusted_producers),
        )
    except IncidentV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def validate_incident(incident: IncidentV1) -> None:
    try:
        _validate_incident_contract(incident)
    except IncidentV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def canonical_detection_finding_bytes(finding: DetectionFindingV1) -> bytes:
    try:
        return _canonical_detection_finding_bytes(finding)
    except DetectionFindingV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def canonical_detection_finding_hash(finding: DetectionFindingV1) -> str:
    try:
        return _canonical_detection_finding_hash(finding)
    except DetectionFindingV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def canonical_incident_bytes(incident: IncidentV1) -> bytes:
    try:
        return _canonical_incident_bytes(incident)
    except IncidentV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def canonical_incident_hash(incident: IncidentV1) -> str:
    try:
        return _canonical_incident_hash(incident)
    except IncidentV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def serialize_incident_json(incident: IncidentV1) -> bytes:
    try:
        return _serialize_incident_json(incident)
    except IncidentV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def parse_incident(value: bytes | str | Mapping[str, Any]) -> IncidentV1:
    if isinstance(value, Mapping):
        try:
            incident = IncidentV1.model_validate(dict(value), strict=True)
        except ValidationError as exc:
            raise ContractValidationError("incident.schema_invalid", "value is not IncidentV1") from exc
        validate_incident(incident)
        return incident
    try:
        return _parse_incident_json(value)
    except IncidentV1GeneratedError as exc:
        if exc.code == "incident.json_invalid":
            raise ContractValidationError("incident.schema_invalid", "value is not IncidentV1") from exc
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def serialize_detection_finding_json(finding: DetectionFindingV1) -> bytes:
    try:
        return _serialize_detection_finding_json(finding)
    except DetectionFindingV1GeneratedError as exc:
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


def parse_detection_finding(value: bytes | str | Mapping[str, Any]) -> DetectionFindingV1:
    if isinstance(value, Mapping):
        try:
            finding = DetectionFindingV1.model_validate(dict(value), strict=True)
        except ValidationError as exc:
            raise ContractValidationError("finding.schema_invalid", "value is not DetectionFindingV1") from exc
        validate_detection_finding(finding)
        return finding
    try:
        return _parse_detection_finding_json(value)
    except DetectionFindingV1GeneratedError as exc:
        if exc.code == "finding.json_invalid":
            raise ContractValidationError("finding.schema_invalid", "value is not DetectionFindingV1") from exc
        raise ContractValidationError(exc.code, exc.message, path=exc.path) from exc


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
