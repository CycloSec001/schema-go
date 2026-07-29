#!/usr/bin/env python3
"""Release-only Schema Registry publication for generated CycloSec artifacts."""

from __future__ import annotations

import argparse
import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DESCRIPTORS = ROOT / "generated" / "registry" / "registry-descriptors.json"


class RegistryClient:
    def __init__(self, base_url: str, *, token: str | None, basic_auth: str | None) -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {"Accept": "application/vnd.schemaregistry.v1+json"}
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        elif basic_auth:
            self.headers["Authorization"] = "Basic " + base64.b64encode(basic_auth.encode()).decode()

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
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
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(f"Registry {method} {path} failed with {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Registry {method} {path} is unavailable") from exc
        return json.loads(payload) if payload else {}


def main() -> int:
    parser = argparse.ArgumentParser(description="Register approved generated CycloSec schemas")
    parser.add_argument("--registry-url", default=os.getenv("CYCLOSEC_SCHEMA_REGISTRY_URL"))
    parser.add_argument("--format", choices=("JSON", "AVRO"), default="JSON")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if not args.registry_url and not args.dry_run:
        parser.error("--registry-url or CYCLOSEC_SCHEMA_REGISTRY_URL is required")

    descriptor_set = json.loads(DESCRIPTORS.read_text(encoding="utf-8"))
    subject_order = {
        "cyclosec.unified-event-v2": 0,
        "cyclosec.ingest-batch-v2": 1,
        "cyclosec.detection-finding-v1": 2,
        "cyclosec.dead-letter-v1": 3,
    }
    registrations = sorted(
        (item for item in descriptor_set["registrations"] if item["format"] == args.format),
        key=lambda item: subject_order[item["subject"]],
    )
    if args.dry_run:
        print(json.dumps({"registrations": registrations}, indent=2, sort_keys=True))
        return 0

    client = RegistryClient(
        args.registry_url,
        token=os.getenv("CYCLOSEC_SCHEMA_REGISTRY_TOKEN"),
        basic_auth=os.getenv("CYCLOSEC_SCHEMA_REGISTRY_BASIC_AUTH"),
    )
    published: list[dict[str, Any]] = []
    for item in registrations:
        subject = urllib.parse.quote(item["subject"], safe="")
        artifact = (ROOT / item["artifact_path"]).read_text(encoding="utf-8")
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
        published.append(
            {
                "subject": item["subject"],
                "contract_version": item["contract_version"],
                "schema_id": result.get("id"),
                "artifact_fingerprint": item["artifact_fingerprint"],
            }
        )
    print(json.dumps({"published": published}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
