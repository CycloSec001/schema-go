from __future__ import annotations

from importlib.resources import files
from typing import Any


def artifact_resource(*parts: str) -> Any:
    resource = files("cyclosec_schema").joinpath("artifacts")
    for part in parts:
        resource = resource.joinpath(part)
    return resource


def read_artifact_bytes(*parts: str) -> bytes:
    return artifact_resource(*parts).read_bytes()
