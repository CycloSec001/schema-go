from __future__ import annotations

import hashlib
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
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        properties = metadata.get("properties") if isinstance(metadata.get("properties"), dict) else {}
        embedded = schema if isinstance(schema, dict) else {}
        schema_type = str(payload.get("schemaType") or "JSON").upper()
        default_content_type = "application/avro" if schema_type == "AVRO" else "application/json"
        contract_name = str(properties.get("contract.name") or embedded.get("x-cyclosec-contract-name") or "")
        contract_version = str(properties.get("contract.version") or embedded.get("x-cyclosec-contract-version") or "")
        fingerprint = str(properties.get("artifact.fingerprint") or "")
        if not fingerprint and raw_schema is not None:
            normalized = raw_schema.rstrip().encode("utf-8") + b"\n"
            fingerprint = hashlib.sha256(normalized).hexdigest()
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
        )
