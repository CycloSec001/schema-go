from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
import tomllib
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "register_schemas.py"
SPEC = importlib.util.spec_from_file_location("cyclosec_register_schemas", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
register_schemas = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(register_schemas)


def _registration(
    root: Path,
    *,
    subject: str,
    content: bytes = b"{}\n",
    requires_unpublished_subject: bool = False,
) -> dict[str, object]:
    relative = Path("generated") / "json-schema" / f"{subject}.schema.json"
    artifact = root / relative
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_bytes(content)
    fingerprint = hashlib.sha256(content).hexdigest()
    return {
        "subject": subject,
        "contract_name": subject,
        "contract_version": "1.0.0",
        "format": "JSON",
        "content_type": "application/json",
        "artifact_path": relative.as_posix(),
        "artifact_fingerprint": fingerprint,
        "compatibility": "BACKWARD_TRANSITIVE",
        "metadata": {
            "artifact.fingerprint": fingerprint,
            "subject": subject,
            "contract.name": subject,
            "contract.version": "1.0.0",
            "content-type": "application/json",
            "release.requires_unpublished_subject": str(
                requires_unpublished_subject
            ).lower(),
        },
    }


def test_registration_order_is_derived_and_accepts_new_subjects(tmp_path: Path) -> None:
    later = _registration(tmp_path, subject="z.future-contract-v1")
    earlier = _registration(tmp_path, subject="a.existing-contract-v1")
    prepared = register_schemas.prepare_registrations(
        {"registrations": [later, earlier]},
        "JSON",
        root=tmp_path,
    )

    assert [item["subject"] for item, _ in prepared] == [
        "a.existing-contract-v1",
        "z.future-contract-v1",
    ]


def test_registration_subject_filter_selects_only_exact_requested_subject(tmp_path: Path) -> None:
    finding = _registration(tmp_path, subject="cyclosec.detection.findings.v1")
    event = _registration(tmp_path, subject="cyclosec.unified-event-v2")

    prepared = register_schemas.prepare_registrations(
        {"registrations": [event, finding]},
        "JSON",
        root=tmp_path,
        subjects=["cyclosec.detection.findings.v1"],
    )

    assert [item["subject"] for item, _ in prepared] == ["cyclosec.detection.findings.v1"]


def test_registration_subject_filter_rejects_unknown_subject(tmp_path: Path) -> None:
    finding = _registration(tmp_path, subject="cyclosec.detection.findings.v1")

    with pytest.raises(RuntimeError, match="no JSON registration for requested subject"):
        register_schemas.prepare_registrations(
            {"registrations": [finding]},
            "JSON",
            root=tmp_path,
            subjects=["cyclosec.unknown-v1"],
        )


def test_registration_rejects_invalid_release_precondition_metadata(tmp_path: Path) -> None:
    finding = _registration(tmp_path, subject="cyclosec.detection.findings.v1")
    finding["metadata"]["release.requires_unpublished_subject"] = "treu"  # type: ignore[index]

    with pytest.raises(RuntimeError, match="must be true or false"):
        register_schemas.prepare_registrations(
            {"registrations": [finding]},
            "JSON",
            root=tmp_path,
        )


def test_registration_rejects_artifact_fingerprint_mismatch(tmp_path: Path) -> None:
    item = _registration(tmp_path, subject="cyclosec.detection.findings.v1")
    item["artifact_fingerprint"] = "0" * 64
    item["metadata"]["artifact.fingerprint"] = "0" * 64  # type: ignore[index]

    with pytest.raises(RuntimeError, match="fingerprint mismatch"):
        register_schemas.prepare_registrations(
            {"registrations": [item]},
            "JSON",
            root=tmp_path,
        )


def test_dry_run_fails_before_output_on_fingerprint_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    item = _registration(tmp_path, subject="cyclosec.detection.findings.v1")
    item["artifact_fingerprint"] = "0" * 64
    item["metadata"]["artifact.fingerprint"] = "0" * 64  # type: ignore[index]
    descriptors = tmp_path / "generated" / "registry" / "registry-descriptors.json"
    descriptors.parent.mkdir(parents=True, exist_ok=True)
    descriptors.write_text(json.dumps({"registrations": [item]}))
    monkeypatch.setattr(register_schemas, "ROOT", tmp_path)
    monkeypatch.setattr(register_schemas, "DESCRIPTORS", descriptors)
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--format", "JSON", "--dry-run"])

    with pytest.raises(RuntimeError, match="fingerprint mismatch"):
        register_schemas.main()
    assert capsys.readouterr().out == ""


class _RecordingRegistryClient:
    def __init__(self, versions: object, version_document: object | None = None) -> None:
        self.versions = versions
        self.version_document = version_document or {"schema": "different", "schemaType": "JSON"}
        self.calls: list[tuple[str, str, object, bool]] = []

    def request(
        self,
        method: str,
        path: str,
        body: object = None,
        *,
        allow_not_found: bool = False,
    ) -> object:
        self.calls.append((method, path, body, allow_not_found))
        if method != "GET":
            raise AssertionError("release preflight must not mutate the Registry")
        if "/versions/" in path:
            return self.version_document
        return self.versions


def test_registry_client_maps_allowed_subject_404_to_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing_subject(*args: object, **kwargs: object) -> object:
        raise register_schemas.urllib.error.HTTPError(
            "http://registry.invalid/subjects/missing/versions",
            404,
            "subject not found",
            None,
            io.BytesIO(b'{"error_code":40401}'),
        )

    monkeypatch.setattr(register_schemas.urllib.request, "urlopen", missing_subject)
    client = register_schemas.RegistryClient(
        "http://registry.invalid",
        token=None,
        basic_auth=None,
    )

    assert (
        client.request(
            "GET",
            "/subjects/missing/versions",
            allow_not_found=True,
        )
        is None
    )


@pytest.mark.parametrize("versions", [None, []])
def test_unpublished_subject_preflight_allows_missing_or_empty_history(
    tmp_path: Path,
    versions: object,
) -> None:
    item = _registration(
        tmp_path,
        subject="cyclosec.detection.findings.v1",
        requires_unpublished_subject=True,
    )
    client = _RecordingRegistryClient(versions)

    register_schemas.verify_release_preconditions(client, [(item, "{}\n")])

    assert client.calls == [
        (
            "GET",
            "/subjects/cyclosec.detection.findings.v1/versions",
            None,
            True,
        )
    ]


def test_unpublished_subject_preflight_rejects_existing_history_without_mutation(
    tmp_path: Path,
) -> None:
    item = _registration(
        tmp_path,
        subject="cyclosec.detection.findings.v1",
        requires_unpublished_subject=True,
    )
    client = _RecordingRegistryClient([1])

    with pytest.raises(RuntimeError, match="already has versions"):
        register_schemas.verify_release_preconditions(client, [(item, "{}\n")])

    assert all(method == "GET" for method, _, _, _ in client.calls)


def test_unpublished_subject_preflight_allows_exact_existing_release(
    tmp_path: Path,
) -> None:
    item = _registration(
        tmp_path,
        subject="cyclosec.detection.findings.v1",
        requires_unpublished_subject=True,
    )
    client = _RecordingRegistryClient(
        [1],
        version_document={
            "id": 5,
            "schema": "{}\n",
            "schemaType": "JSON",
            "metadata": {"properties": {"artifact.fingerprint": item["artifact_fingerprint"]}},
        },
    )

    register_schemas.verify_release_preconditions(client, [(item, "{}\n")])

    assert all(method == "GET" for method, _, _, _ in client.calls)


def test_unpublished_subject_preflight_allows_normalized_existing_schema_with_matching_fingerprint(
    tmp_path: Path,
) -> None:
    artifact = b'{"name":"contract","type":"object"}\n'
    item = _registration(
        tmp_path,
        subject="cyclosec.detection.findings.v1",
        content=artifact,
        requires_unpublished_subject=True,
    )
    client = _RecordingRegistryClient(
        [1],
        version_document={
            "id": 5,
            "schema": '{"type":"object","name":"contract"}',
            "schemaType": "JSON",
            "metadata": {"properties": {"artifact.fingerprint": item["artifact_fingerprint"]}},
        },
    )

    register_schemas.verify_release_preconditions(client, [(item, artifact.decode())])

    assert all(method == "GET" for method, _, _, _ in client.calls)


def test_unpublished_subject_preflight_rejects_normalized_schema_with_different_fingerprint(
    tmp_path: Path,
) -> None:
    artifact = b'{"name":"contract","type":"object"}\n'
    item = _registration(
        tmp_path,
        subject="cyclosec.detection.findings.v1",
        content=artifact,
        requires_unpublished_subject=True,
    )
    client = _RecordingRegistryClient(
        [1],
        version_document={
            "id": 5,
            "schema": '{"type":"object","name":"contract"}',
            "schemaType": "JSON",
            "metadata": {"properties": {"artifact.fingerprint": "different"}},
        },
    )

    with pytest.raises(RuntimeError, match="already has versions"):
        register_schemas.verify_release_preconditions(client, [(item, artifact.decode())])

    assert all(method == "GET" for method, _, _, _ in client.calls)


def test_main_runs_all_unpublished_subject_checks_before_registry_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item = _registration(
        tmp_path,
        subject="cyclosec.detection.findings.v1",
        requires_unpublished_subject=True,
    )
    descriptors = tmp_path / "generated" / "registry" / "registry-descriptors.json"
    descriptors.parent.mkdir(parents=True, exist_ok=True)
    descriptors.write_text(json.dumps({"registrations": [item]}))
    client = _RecordingRegistryClient([1])
    monkeypatch.setattr(register_schemas, "ROOT", tmp_path)
    monkeypatch.setattr(register_schemas, "DESCRIPTORS", descriptors)
    monkeypatch.setattr(register_schemas, "RegistryClient", lambda *args, **kwargs: client)
    monkeypatch.setattr(
        sys,
        "argv",
        [str(SCRIPT), "--format", "JSON", "--registry-url", "http://registry.invalid"],
    )

    with pytest.raises(RuntimeError, match="already has versions"):
        register_schemas.main()

    assert all(method == "GET" for method, _, _, _ in client.calls)


@pytest.mark.parametrize("schema_format", ["JSON", "AVRO"])
def test_registry_dry_run_verifies_release_artifacts(
    schema_format: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--format", schema_format, "--dry-run"])

    assert register_schemas.main() == 0
    document = json.loads(capsys.readouterr().out)
    registrations = document["registrations"]
    assert registrations
    assert [item["subject"] for item in registrations] == sorted(
        item["subject"] for item in registrations
    )
    for item in registrations:
        assert item["format"] == schema_format
        register_schemas.verify_registration_artifact(item, root=ROOT)


@pytest.mark.parametrize("schema_format", ["JSON", "AVRO"])
@pytest.mark.parametrize(
    "subject",
    ["cyclosec.detection.findings.v1", "cyclosec.incidents.v1"],
)
def test_derived_subject_scoped_dry_run_selects_only_requested_subject(
    schema_format: str,
    subject: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(SCRIPT),
            "--format",
            schema_format,
            "--subject",
            subject,
            "--dry-run",
        ],
    )

    assert register_schemas.main() == 0
    registrations = json.loads(capsys.readouterr().out)["registrations"]
    assert len(registrations) == 1
    assert registrations[0]["subject"] == subject
    assert registrations[0]["format"] == schema_format


def test_dry_run_rejects_unknown_subject_before_output(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(SCRIPT),
            "--format",
            "JSON",
            "--subject",
            "cyclosec.unknown-v1",
            "--dry-run",
        ],
    )

    with pytest.raises(RuntimeError, match="no JSON registration for requested subject"):
        register_schemas.main()
    assert capsys.readouterr().out == ""


def test_repeatable_subject_filter_selects_each_exact_subject(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    requested = {"cyclosec.detection.findings.v1", "cyclosec.incidents.v1"}
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(SCRIPT),
            "--format",
            "JSON",
            "--subject",
            "cyclosec.detection.findings.v1",
            "--subject",
            "cyclosec.incidents.v1",
            "--dry-run",
        ],
    )

    assert register_schemas.main() == 0
    registrations = json.loads(capsys.readouterr().out)["registrations"]
    assert {item["subject"] for item in registrations} == requested


def test_phase_three_workflow_registry_publication_is_scoped_to_derived_artifacts() -> None:
	workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text()

	assert (
		"python scripts/register_schemas.py --format '${{ inputs.registry_format }}' "
		"--subject cyclosec.detection.findings.v1 --subject cyclosec.incidents.v1"
	) in workflow


def test_release_versions_fingerprints_and_packaged_artifacts_are_aligned() -> None:
    semantic = json.loads((ROOT / "semantic" / "cyclosec_v2.cyschema.yaml").read_text())
    descriptors = json.loads(
        (ROOT / "generated" / "registry" / "registry-descriptors.json").read_text()
    )
    manifest = json.loads((ROOT / "generated" / "conformance" / "manifest.json").read_text())
    package = tomllib.loads((ROOT / "python" / "pyproject.toml").read_text())
    version = (ROOT / "VERSION").read_text().strip()
    idl_fingerprint = hashlib.sha256(
        (ROOT / "semantic" / "cyclosec_v2.cyschema.yaml").read_bytes()
    ).hexdigest()

    assert version == semantic["bundle_version"]
    assert version == package["project"]["version"]
    assert version == descriptors["bundle_version"]
    assert version == manifest["bundle_version"]
    assert descriptors["idl_fingerprint"] == idl_fingerprint
    assert manifest["idl_fingerprint"] == idl_fingerprint

    compatibility_index = json.loads(
        (ROOT / "generated" / "compatibility" / "compatibility-descriptors.json").read_text()
    )
    assert {item["artifact"] for item in compatibility_index["descriptors"]} == {
        "detection_finding_v1",
        "incident_v1",
    }
    for artifact_name, contract_name in (
        ("detection_finding_v1", "DetectionFinding"),
        ("incident_v1", "Incident"),
    ):
        compatibility = json.loads(
            (ROOT / "generated" / "compatibility" / f"{artifact_name}.json").read_text()
        )
        assert compatibility["contract_name"] == contract_name
        assert compatibility["contract_version"] == "1.0.0"
        assert compatibility["idl_fingerprint"] == idl_fingerprint
        assert compatibility["requires_unpublished_baseline"] is True
        assert compatibility["scaffold_compatible"] is False

    derived_registrations = [
        item
        for item in descriptors["registrations"]
        if item["contract_name"] in {"DetectionFinding", "Incident"}
    ]
    assert {
        (item["contract_name"], item["format"])
        for item in derived_registrations
    } == {
        ("DetectionFinding", "JSON"),
        ("DetectionFinding", "AVRO"),
        ("Incident", "JSON"),
        ("Incident", "AVRO"),
    }
    assert all(
        item["metadata"]["release.requires_unpublished_subject"] == "true"
        for item in derived_registrations
    )
    assert all(
        "release.requires_unpublished_subject" not in item["metadata"]
        for item in descriptors["registrations"]
        if item["contract_name"] not in {"DetectionFinding", "Incident"}
    )

    for item in descriptors["registrations"]:
        register_schemas.verify_registration_artifact(item, root=ROOT)
        relative = Path(item["artifact_path"]).relative_to("generated")
        packaged = ROOT / "python" / "cyclosec_schema" / "artifacts" / relative
        assert packaged.read_bytes() == (ROOT / item["artifact_path"]).read_bytes()

    for fixture in manifest["fixtures"]:
        artifact = ROOT / fixture["path"]
        assert hashlib.sha256(artifact.read_bytes()).hexdigest() == fixture["sha256"]
        relative = Path(fixture["path"]).relative_to("generated")
        packaged = ROOT / "python" / "cyclosec_schema" / "artifacts" / relative
        assert packaged.read_bytes() == artifact.read_bytes()

    for relative in (
        Path("openapi/components.json"),
        Path("registry/registry-descriptors.json"),
        Path("compatibility/compatibility-descriptors.json"),
        Path("compatibility/detection_finding_v1.json"),
        Path("compatibility/incident_v1.json"),
        Path("platform/platform-alignment.json"),
        Path("platform/kafka-topic-contracts.json"),
        Path("platform/docker-compose.schema-alignment.yml"),
    ):
        generated = ROOT / "generated" / relative
        packaged = ROOT / "python" / "cyclosec_schema" / "artifacts" / relative
        assert packaged.read_bytes() == generated.read_bytes()

    generated_reference = (ROOT / "generated" / "docs" / "detection_finding_v1.md").read_text()
    assert "<!-- Code generated by schemac; DO NOT EDIT. -->" in generated_reference
    assert f"- IDL fingerprint: `{idl_fingerprint}`" in generated_reference
    incident_reference = (ROOT / "generated" / "docs" / "incident_v1.md").read_text()
    assert "<!-- Code generated by schemac; DO NOT EDIT. -->" in incident_reference
    platform = json.loads((ROOT / "generated" / "platform" / "platform-alignment.json").read_text())
    assert platform["cde_implemented"] is False
    assert {
        (component["component"], tuple(component.get("consumes", ())))
        for component in platform["components"]
        if component["component"] in {"ai-engine", "decision-engine", "storage-consumer"}
    } == {
        ("ai-engine", ("cyclosec.incidents.v1",)),
        ("decision-engine", ("cyclosec.incidents.v1",)),
        ("storage-consumer", ("cyclosec.incidents.v1",)),
    }
