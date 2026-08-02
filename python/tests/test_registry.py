from __future__ import annotations

import json
import hashlib

import pytest

from cyclosec_schema.registry import (
    CachedSchemaRegistryResolver,
    RegistryError,
    StaticSchemaRegistryResolver,
)


def test_registry_descriptor_exposes_detection_finding_release_metadata() -> None:
    resolver = CachedSchemaRegistryResolver("https://registry.invalid")
    schema = {
        "title": "DetectionFindingV1",
        "x-cyclosec-contract-name": "DetectionFinding",
        "x-cyclosec-contract-version": "1.0.0",
        "x-cyclosec-registry-subject": "cyclosec.detection.findings.v1",
    }
    raw_schema = json.dumps(schema, separators=(",", ":"))
    fingerprint = hashlib.sha256((raw_schema.rstrip("\r\n") + "\n").encode("utf-8")).hexdigest()
    properties = {
        "artifact.fingerprint": fingerprint,
        "artifact.type": "detection_finding",
        "approval.reference": "docs/detection_finding_v1.md",
        "build.provenance": "schemac/0.3.0",
        "bundle.version": "2.1.0",
        "canonical.excluded.fields": "validation,attestation",
        "compatibility": "BACKWARD_TRANSITIVE",
        "content-type": "application/json",
        "contract.name": "DetectionFinding",
        "contract.version": "1.0.0",
        "generator.version": "0.3.0",
        "idl.fingerprint": "b" * 64,
        "kafka.key.fields": "tenant_id,event_ref.event_id",
        "kafka.topic": "cyclosec.detection.findings.v1",
        "ownership.digest.source": "runtime:ownership/ownership.cyschema.yaml",
        "ownership.manifest.digest": "c" * 64,
        "ownership.policy": "detection-finding-v1",
        "reader.version.range": ">=1.0.0 <2.0.0",
        "rules.digest.source": "runtime:rules/validation_rules.cyschema.yaml",
        "rules.manifest.digest": "d" * 64,
        "ruleset.name": "detection-finding-v1",
        "subject": "cyclosec.detection.findings.v1",
        "taxonomy.version": "2.1.0",
        "validation.profile": "finding-v1",
        "validation.profile.digest": "e" * 64,
        "writer.version.range": ">=1.0.0 <2.0.0",
        "release.requires_unpublished_subject": "true",
    }

    descriptor = resolver._descriptor(
        {
            "schemaType": "JSON",
                "schema": raw_schema,
            "metadata": {"properties": properties},
        },
        schema_id=42,
    )

    assert descriptor.schema_id == "42"
    assert descriptor.fingerprint == fingerprint
    assert descriptor.artifact_type == "detection_finding"
    assert descriptor.bundle_version == "2.1.0"
    assert descriptor.canonical_excluded_fields == ("validation", "attestation")
    assert descriptor.kafka_key_fields == ("tenant_id", "event_ref.event_id")
    assert descriptor.kafka_topic == "cyclosec.detection.findings.v1"
    assert descriptor.validation_profile == "finding-v1"
    assert descriptor.validation_profile_digest == "e" * 64
    assert descriptor.ownership_policy == "detection-finding-v1"
    assert descriptor.ownership_manifest_digest == "c" * 64
    assert descriptor.ruleset_name == "detection-finding-v1"
    assert descriptor.rules_manifest_digest == "d" * 64
    assert descriptor.release_requires_unpublished_subject is True
    assert descriptor.metadata == properties


def test_registry_descriptor_fails_closed_without_contract_metadata() -> None:
    resolver = CachedSchemaRegistryResolver("https://registry.invalid")
    with pytest.raises(RegistryError) as error:
        resolver._descriptor({"schemaType": "JSON", "schema": "{}"}, schema_id=1)
    assert error.value.code == "registry.metadata_missing"


def test_static_registry_resolver_remains_backward_compatible() -> None:
    resolver = StaticSchemaRegistryResolver("41")
    assert resolver.resolve_by_id("41").schema_id == "41"
    with pytest.raises(RegistryError) as error:
        resolver.resolve_by_id("42")
    assert error.value.code == "registry.schema_not_found"
