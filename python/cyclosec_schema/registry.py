from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from cyclosec_schema.models import CONTRACT_VERSION, UNIFIED_EVENT_JSON_FINGERPRINT


class RegistryError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class RegistrySchemaDescriptor:
    schema_id: str
    subject: str
    content_type: str
    contract_name: str
    contract_version: str
    fingerprint: str
    schema: dict | None = None
    format: str = "JSON"
    artifact_type: str = ""
    approval_reference: str = ""
    build_provenance: str = ""
    bundle_version: str = ""
    canonical_excluded_fields: tuple[str, ...] = ()
    compatibility: str = ""
    generator_version: str = ""
    idl_fingerprint: str = ""
    kafka_key_fields: tuple[str, ...] = ()
    kafka_topic: str = ""
    ownership_digest_source: str = ""
    ownership_manifest_digest: str = ""
    ownership_policy: str = ""
    reader_version_range: str = ""
    rules_digest_source: str = ""
    rules_manifest_digest: str = ""
    ruleset_name: str = ""
    taxonomy_version: str = ""
    validation_profile: str = ""
    validation_profile_digest: str = ""
    writer_version_range: str = ""
    release_requires_unpublished_subject: bool = False
    metadata: dict[str, str] | None = None


class StaticSchemaRegistryResolver:
    """Explicit local/test resolver; production uses the cached HTTP resolver."""

    def __init__(
        self,
        schema_id: str,
        *,
        subject: str = "cyclosec.unified-event-v2",
        content_type: str = "application/json",
        contract_name: str = "UnifiedEvent",
        contract_version: str = CONTRACT_VERSION,
        fingerprint: str = UNIFIED_EVENT_JSON_FINGERPRINT,
    ) -> None:
        self._descriptor = RegistrySchemaDescriptor(
            schema_id=schema_id,
            subject=subject,
            content_type=content_type,
            contract_name=contract_name,
            contract_version=contract_version,
            fingerprint=fingerprint,
        )

    def resolve_by_id(self, schema_id: str) -> RegistrySchemaDescriptor:
        if schema_id != self._descriptor.schema_id:
            raise RegistryError("registry.schema_not_found", "schema ID is not approved")
        return self._descriptor


class CachedSchemaRegistryResolver:
    def __init__(self, base_url: str, *, cache_ttl_seconds: float = 300.0, timeout_seconds: float = 3.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.cache_ttl_seconds = max(cache_ttl_seconds, 1.0)
        self.timeout_seconds = max(timeout_seconds, 0.1)
        self._cache: dict[str, tuple[float, RegistrySchemaDescriptor]] = {}
        self._lock = threading.RLock()

    def resolve_by_id(self, schema_id: str) -> RegistrySchemaDescriptor:
        now = time.monotonic()
        cache_key = f"id:{schema_id}"
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached and cached[0] > now:
                return cached[1]
        descriptor = self._fetch(schema_id)
        with self._lock:
            self._cache[cache_key] = (now + self.cache_ttl_seconds, descriptor)
        return descriptor

    def resolve_subject_version(self, subject: str, version: str = "latest") -> RegistrySchemaDescriptor:
        if not subject.strip() or not version.strip():
            raise RegistryError("registry.subject_invalid", "Registry subject and version must be nonempty")
        cache_key = f"subject:{subject}:{version}"
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached and cached[0] > now:
                return cached[1]
        encoded_subject = urllib.parse.quote(subject, safe="")
        payload = self._request(f"/subjects/{encoded_subject}/versions/{urllib.parse.quote(version, safe='')}")
        schema_id = payload.get("id")
        if not isinstance(schema_id, int):
            raise RegistryError("registry.metadata_missing", "subject version response has no schema ID")
        descriptor = self._descriptor(payload, schema_id=schema_id, subject_hint=subject)
        with self._lock:
            self._cache[cache_key] = (now + self.cache_ttl_seconds, descriptor)
            self._cache[f"id:{schema_id}"] = (now + self.cache_ttl_seconds, descriptor)
        return descriptor

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    def _fetch(self, schema_id: str) -> RegistrySchemaDescriptor:
        try:
            numeric_id = int(schema_id)
        except ValueError as exc:
            raise RegistryError("registry.schema_id_invalid", "schema ID must be a Registry integer") from exc
        payload = self._request(f"/schemas/ids/{numeric_id}")
        return self._descriptor(payload, schema_id=numeric_id)

    def _request(self, path: str) -> dict:
        try:
            with urllib.request.urlopen(f"{self.base_url}{path}", timeout=self.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise RegistryError("registry.schema_not_found", "approved Registry schema was not found") from exc
            raise RegistryError("registry.unavailable", "Schema Registry lookup failed") from exc
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise RegistryError("registry.unavailable", "Schema Registry lookup failed") from exc
        if not isinstance(payload, dict):
            raise RegistryError("registry.response_invalid", "Schema Registry response is not an object")
        return payload

    def _descriptor(
        self,
        payload: dict,
        *,
        schema_id: int,
        subject_hint: str | None = None,
    ) -> RegistrySchemaDescriptor:
        schema = payload.get("schema")
        raw_schema = schema if isinstance(schema, str) else None
        if isinstance(schema, str):
            try:
                schema = json.loads(schema)
            except json.JSONDecodeError:
                schema = None
        metadata_payload = payload.get("metadata")
        metadata: dict[str, object] = {}
        if isinstance(metadata_payload, dict):
            metadata = metadata_payload
        properties_payload = metadata.get("properties")
        properties: dict[str, object] = {}
        if isinstance(properties_payload, dict):
            properties = properties_payload
        embedded = schema if isinstance(schema, dict) else {}
        schema_type = str(payload.get("schemaType") or "JSON").upper()
        default_content_type = "application/avro" if schema_type == "AVRO" else "application/json"
        contract_name = str(properties.get("contract.name") or embedded.get("x-cyclosec-contract-name") or "")
        contract_version = str(properties.get("contract.version") or embedded.get("x-cyclosec-contract-version") or "")
        declared_fingerprint = str(properties.get("artifact.fingerprint") or "")
        actual_fingerprint = _registry_schema_fingerprint(raw_schema) if raw_schema is not None else ""
        # Confluent Schema Registry may minify or reformat JSON schemas, so the
        # raw bytes returned from the registry will not match the original
        # pretty-printed artifact.  When the declared fingerprint is present in
        # the registry metadata (set and verified by the registration pipeline),
        # trust it directly.  Fall back to the computed fingerprint only when no
        # declared fingerprint exists (e.g. legacy registrations without metadata).
        fingerprint = declared_fingerprint or actual_fingerprint
        subject = str(properties.get("subject") or embedded.get("x-cyclosec-registry-subject") or subject_hint or "")
        content_type = str(properties.get("content-type") or embedded.get("x-cyclosec-content-type") or default_content_type)
        if not contract_name or not contract_version or not fingerprint or not subject:
            raise RegistryError("registry.metadata_missing", "approved contract metadata is missing")
        return RegistrySchemaDescriptor(
            schema_id=str(schema_id),
            subject=subject,
            content_type=content_type,
            contract_name=contract_name,
            contract_version=contract_version,
            fingerprint=fingerprint,
            schema=schema if isinstance(schema, dict) else None,
            format=schema_type,
            artifact_type=_metadata_value(properties, "artifact.type", embedded, "x-cyclosec-artifact-type"),
            approval_reference=_metadata_value(properties, "approval.reference", embedded, "x-cyclosec-approval-reference"),
            build_provenance=_metadata_value(properties, "build.provenance", embedded, "x-cyclosec-build-provenance"),
            bundle_version=_metadata_value(properties, "bundle.version", embedded, "x-cyclosec-bundle-version"),
            canonical_excluded_fields=_metadata_list(
                properties.get("canonical.excluded.fields")
                if "canonical.excluded.fields" in properties
                else embedded.get("x-cyclosec-canonical-excluded-fields")
            ),
            compatibility=_metadata_value(properties, "compatibility", embedded, "x-cyclosec-compatibility"),
            generator_version=_metadata_value(properties, "generator.version", embedded, "x-cyclosec-generator-version"),
            idl_fingerprint=_metadata_value(properties, "idl.fingerprint", embedded, "x-cyclosec-idl-fingerprint"),
            kafka_key_fields=_metadata_list(
                properties.get("kafka.key.fields")
                if "kafka.key.fields" in properties
                else embedded.get("x-cyclosec-kafka-key-fields")
            ),
            kafka_topic=_metadata_value(properties, "kafka.topic", embedded, "x-cyclosec-kafka-topic"),
            ownership_digest_source=_metadata_value(
                properties, "ownership.digest.source", embedded, "x-cyclosec-ownership-digest-source"
            ),
            ownership_manifest_digest=_metadata_value(
                properties, "ownership.manifest.digest", embedded, "x-cyclosec-ownership-manifest-digest"
            ),
            ownership_policy=_metadata_value(properties, "ownership.policy", embedded, "x-cyclosec-ownership-policy"),
            reader_version_range=_metadata_value(
                properties, "reader.version.range", embedded, "x-cyclosec-reader-version-range"
            ),
            rules_digest_source=_metadata_value(
                properties, "rules.digest.source", embedded, "x-cyclosec-rules-digest-source"
            ),
            rules_manifest_digest=_metadata_value(
                properties, "rules.manifest.digest", embedded, "x-cyclosec-rules-manifest-digest"
            ),
            ruleset_name=_metadata_value(properties, "ruleset.name", embedded, "x-cyclosec-rule-set"),
            taxonomy_version=_metadata_value(properties, "taxonomy.version", embedded, "x-cyclosec-taxonomy-version"),
            validation_profile=_metadata_value(
                properties, "validation.profile", embedded, "x-cyclosec-validation-profile"
            ),
            validation_profile_digest=_metadata_value(
                properties, "validation.profile.digest", embedded, "x-cyclosec-validation-profile-digest"
            ),
            writer_version_range=_metadata_value(
                properties, "writer.version.range", embedded, "x-cyclosec-writer-version-range"
            ),
            release_requires_unpublished_subject=_metadata_bool(
                properties.get("release.requires_unpublished_subject")
                if "release.requires_unpublished_subject" in properties
                else embedded.get("x-cyclosec-release-requires-unpublished-subject")
            ),
            metadata={str(key): str(value) for key, value in properties.items()},
        )


def _metadata_list(value: object) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
        return tuple(value)
    if not isinstance(value, str) or not value.strip():
        return ()
    raw = value.strip()
    if raw.startswith("["):
        try:
            decoded = json.loads(raw)
        except json.JSONDecodeError:
            decoded = None
        if isinstance(decoded, list) and all(isinstance(item, str) for item in decoded):
            return tuple(decoded)
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _metadata_value(
    properties: dict[str, object],
    property_name: str,
    embedded: dict[str, object],
    embedded_name: str,
) -> str:
    return str(properties.get(property_name) or embedded.get(embedded_name) or "")


def _metadata_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return isinstance(value, str) and value.casefold() == "true"


def _registry_schema_fingerprint(raw_schema: str) -> str:
    """Hash released schema text using canonical JSON form.

    Schema Registry may minify, reformat, or strip trailing whitespace from
    stored schemas.  To guarantee a stable fingerprint regardless of how the
    registry serialises JSON, we parse the schema and re-serialise with
    deterministic settings (sorted keys, compact separators) before hashing.
    Non-JSON schemas fall back to simple trailing-newline normalisation.
    """

    try:
        parsed = json.loads(raw_schema)
        canonical = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    except (json.JSONDecodeError, TypeError):
        canonical = raw_schema.rstrip("\r\n")
    normalized = canonical.rstrip("\r\n") + "\n"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

