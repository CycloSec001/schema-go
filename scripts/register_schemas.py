#!/usr/bin/env python3
"""Release-only Schema Registry publication for generated CycloSec artifacts."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import urllib.error
import urllib.parse
import urllib.request
import time
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DESCRIPTORS = ROOT / "generated" / "registry" / "registry-descriptors.json"
REQUIRES_UNPUBLISHED_SUBJECT = "release.requires_unpublished_subject"
REGISTRY_READY_PATH = "/subjects"
REGISTRY_READY_RETRIES = 30
REGISTRY_READY_INITIAL_DELAY_SECONDS = 2.0


def _registration_sort_key(item: dict[str, Any]) -> tuple[str, str, str, str]:
    """Return a deterministic key derived entirely from released metadata."""
    return (
        str(item.get("subject", "")),
        str(item.get("contract_version", "")),
        str(item.get("format", "")),
        str(item.get("artifact_path", "")),
    )


def _artifact_path(item: dict[str, Any], *, root: Path) -> Path:
    relative = item.get("artifact_path")
    if not isinstance(relative, str) or not relative:
        raise RuntimeError("Registry descriptor has no artifact_path")
    root = root.resolve()
    artifact = (root / relative).resolve()
    try:
        artifact.relative_to(root)
    except ValueError as exc:
        raise RuntimeError(f"Registry artifact escapes the release root: {relative}") from exc
    if not artifact.is_file():
        raise RuntimeError(f"Registry artifact does not exist: {relative}")
    return artifact


def verify_registration_artifact(item: dict[str, Any], *, root: Path = ROOT) -> str:
    """Verify one descriptor against the exact bytes that will be published."""
    fingerprint = item.get("artifact_fingerprint")
    if (
        not isinstance(fingerprint, str)
        or len(fingerprint) != 64
        or any(character not in "0123456789abcdef" for character in fingerprint)
    ):
        raise RuntimeError("Registry descriptor has an invalid artifact_fingerprint")
    metadata = item.get("metadata")
    if not isinstance(metadata, dict) or metadata.get("artifact.fingerprint") != fingerprint:
        raise RuntimeError("Registry descriptor fingerprint metadata is inconsistent")
    for descriptor_field, metadata_field in (
        ("subject", "subject"),
        ("contract_name", "contract.name"),
        ("contract_version", "contract.version"),
        ("content_type", "content-type"),
    ):
        if metadata.get(metadata_field) != item.get(descriptor_field):
            raise RuntimeError(
                f"Registry descriptor metadata {metadata_field} does not match {descriptor_field}"
            )
    artifact = _artifact_path(item, root=root)
    content = artifact.read_bytes()
    actual = hashlib.sha256(content).hexdigest()
    if actual != fingerprint:
        raise RuntimeError(
            f"Registry artifact fingerprint mismatch for {item.get('artifact_path')}: "
            f"descriptor={fingerprint} actual={actual}"
        )
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"Registry artifact is not UTF-8 text: {item.get('artifact_path')}") from exc


def prepare_registrations(
    descriptor_set: dict[str, Any],
    schema_format: str,
    *,
    root: Path = ROOT,
    subjects: list[str] | tuple[str, ...] | None = None,
) -> list[tuple[dict[str, Any], str]]:
    """Select, validate, verify, and deterministically order release records."""
    raw_registrations = descriptor_set.get("registrations")
    if not isinstance(raw_registrations, list):
        raise RuntimeError("Registry descriptor set has no registrations list")
    raw_subjects = subjects or ()
    if any(not isinstance(subject, str) or not subject for subject in raw_subjects):
        raise RuntimeError("Registry subject filters must be nonempty exact subject names")
    requested_subjects = set(raw_subjects)
    selected: list[dict[str, Any]] = []
    for item in raw_registrations:
        if not isinstance(item, dict):
            raise RuntimeError("Registry descriptor registration must be an object")
        if item.get("format") != schema_format:
            continue
        if requested_subjects and item.get("subject") not in requested_subjects:
            continue
        for required in (
            "subject",
            "contract_name",
            "contract_version",
            "format",
            "artifact_path",
            "artifact_fingerprint",
            "compatibility",
            "metadata",
        ):
            if required not in item:
                raise RuntimeError(f"Registry descriptor registration is missing {required}")
        _requires_unpublished_subject(item)
        selected.append(item)
    if requested_subjects:
        matched_subjects = {str(item["subject"]) for item in selected}
        missing_subjects = sorted(requested_subjects - matched_subjects)
        if missing_subjects:
            raise RuntimeError(
                f"Registry descriptor set has no {schema_format} registration for requested "
                f"subject(s): {', '.join(missing_subjects)}"
            )
    if not selected:
        raise RuntimeError(f"Registry descriptor set has no {schema_format} registrations")
    selected.sort(key=_registration_sort_key)
    return [(item, verify_registration_artifact(item, root=root)) for item in selected]


class RegistryClient:
    def __init__(self, base_url: str, *, token: str | None, basic_auth: str | None) -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {"Accept": "application/vnd.schemaregistry.v1+json"}
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        elif basic_auth:
            self.headers["Authorization"] = "Basic " + base64.b64encode(basic_auth.encode()).decode()

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        allow_not_found: bool = False,
    ) -> Any:
        data = None
        headers = dict(self.headers)
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode()
            headers["Content-Type"] = "application/vnd.schemaregistry.v1+json"
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                payload = response.read()
        except urllib.error.HTTPError as exc:
            if allow_not_found and method == "GET" and exc.code == 404:
                exc.close()
                return None
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(f"Registry {method} {path} failed with {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Registry {method} {path} is unavailable") from exc
        return json.loads(payload) if payload else {}


def wait_for_registry_ready(
    client: RegistryClient,
    *,
    retries: int = REGISTRY_READY_RETRIES,
    initial_delay_seconds: float = REGISTRY_READY_INITIAL_DELAY_SECONDS,
) -> None:
    """Block until Schema Registry responds successfully or attempts are exhausted."""
    delay_seconds = initial_delay_seconds
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            client.request("GET", REGISTRY_READY_PATH)
            return
        except Exception as exc:  # noqa: BLE001 - surface the last readiness failure
            last_error = exc
            if attempt == retries:
                break
            time.sleep(delay_seconds)
            delay_seconds = min(delay_seconds * 2, 10.0)
    raise RuntimeError(
        f"Schema Registry did not become ready after {retries} attempts"
    ) from last_error


def _requires_unpublished_subject(item: dict[str, Any]) -> bool:
    metadata = item.get("metadata")
    if not isinstance(metadata, dict):
        raise RuntimeError("Registry descriptor registration has invalid metadata")
    value = metadata.get(REQUIRES_UNPUBLISHED_SUBJECT)
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.casefold() in {"true", "false"}:
        return value.casefold() == "true"
    raise RuntimeError(
        f"Registry descriptor metadata {REQUIRES_UNPUBLISHED_SUBJECT} must be true or false"
    )


def verify_release_preconditions(
    client: RegistryClient,
    prepared: list[tuple[dict[str, Any], str]],
) -> None:
    """Verify release history constraints before making any Registry mutation."""
    for item, artifact in prepared:
        if not _requires_unpublished_subject(item):
            continue
        subject = urllib.parse.quote(item["subject"], safe="")
        versions = client.request(
            "GET",
            f"/subjects/{subject}/versions",
            allow_not_found=True,
        )
        if versions is None or versions == []:
            continue
        if not isinstance(versions, list):
            raise RuntimeError(
                f"Registry returned an invalid version history for {item['subject']}"
            )
        existing = _existing_registration(
            client,
            subject=subject,
            artifact=artifact,
            schema_format=item["format"],
            versions=versions,
            expected_fingerprint=item["artifact_fingerprint"],
        )
        if existing is not None:
            continue
        raise RuntimeError(
            f"Registry subject {item['subject']} already has versions; "
            "refusing to publish a pre-release baseline replacement"
        )


def _existing_registration(
    client: RegistryClient,
    *,
    subject: str,
    artifact: str,
    schema_format: str,
    versions: list[Any] | None = None,
    expected_fingerprint: str | None = None,
) -> dict[str, Any] | None:
    if versions is None:
        versions = client.request(
            "GET",
            f"/subjects/{subject}/versions",
            allow_not_found=True,
        )
    if versions is None:
        return None
    if not isinstance(versions, list):
        raise RuntimeError(f"Registry returned an invalid version history for {subject}")
    for version in versions:
        version_document = client.request("GET", f"/subjects/{subject}/versions/{version}")
        if not isinstance(version_document, dict):
            raise RuntimeError(f"Registry returned an invalid version document for {subject}")
        existing_schema = version_document.get("schema")
        if (
            version_document.get("schemaType") != schema_format
            or not _schemas_match(existing_schema, artifact)
        ):
            continue
        metadata = version_document.get("metadata")
        properties = metadata.get("properties") if isinstance(metadata, dict) else None
        existing_fingerprint = (
            properties.get("artifact.fingerprint") if isinstance(properties, dict) else None
        )
        if existing_fingerprint == expected_fingerprint and expected_fingerprint is not None:
            return version_document
        if existing_fingerprint is None and existing_schema == artifact:
            return version_document
    return None


def _schemas_match(existing_schema: Any, artifact: str) -> bool:
    if existing_schema == artifact:
        return True
    if not isinstance(existing_schema, str):
        return False
    try:
        return json.loads(existing_schema) == json.loads(artifact)
    except json.JSONDecodeError:
        return False


def publish_registration(
    client: RegistryClient,
    item: dict[str, Any],
    artifact: str,
) -> dict[str, Any]:
    subject = urllib.parse.quote(item["subject"], safe="")
    existing = _existing_registration(
        client,
        subject=subject,
        artifact=artifact,
        schema_format=item["format"],
        expected_fingerprint=item["artifact_fingerprint"],
    )
    if existing is not None:
        return {
            "subject": item["subject"],
            "contract_version": item["contract_version"],
            "schema_id": existing.get("id"),
            "artifact_fingerprint": item["artifact_fingerprint"],
            "status": "skipped",
        }

    client.request(
        "PUT",
        f"/config/{subject}",
        {"compatibility": item["compatibility"]},
    )
    result = client.request(
        "POST",
        f"/subjects/{subject}/versions",
        {
            "schemaType": item["format"],
            "schema": artifact,
            "metadata": {"properties": item["metadata"]},
        },
    )
    return {
        "subject": item["subject"],
        "contract_version": item["contract_version"],
        "schema_id": result.get("id"),
        "artifact_fingerprint": item["artifact_fingerprint"],
        "status": "published",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Register approved generated CycloSec schemas")
    parser.add_argument("--registry-url", default=os.getenv("CYCLOSEC_SCHEMA_REGISTRY_URL"))
    parser.add_argument(
        "--format",
        choices=("JSON", "AVRO"),
        default="JSON",
        help="approved physical binding to verify and publish",
    )
    parser.add_argument(
        "--subject",
        dest="subjects",
        action="append",
        help="exact Registry subject to select; repeat for multiple subjects (default: all)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="verify descriptors and artifact fingerprints without Registry access",
    )
    args = parser.parse_args()
    if not args.registry_url and not args.dry_run:
        parser.error("--registry-url or CYCLOSEC_SCHEMA_REGISTRY_URL is required")

    descriptor_set = json.loads(DESCRIPTORS.read_text(encoding="utf-8"))
    prepared = prepare_registrations(
        descriptor_set,
        args.format,
        root=ROOT,
        subjects=args.subjects,
    )
    if args.dry_run:
        print(json.dumps({"registrations": [item for item, _ in prepared]}, indent=2, sort_keys=True))
        return 0

    client = RegistryClient(
        args.registry_url,
        token=os.getenv("CYCLOSEC_SCHEMA_REGISTRY_TOKEN"),
        basic_auth=os.getenv("CYCLOSEC_SCHEMA_REGISTRY_BASIC_AUTH"),
    )
    wait_for_registry_ready(client)
    verify_release_preconditions(client, prepared)
    published: list[dict[str, Any]] = []
    for item, artifact in prepared:
        published.append(publish_registration(client, item, artifact))
    print(json.dumps({"registrations": published}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
