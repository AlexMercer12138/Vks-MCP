"""Validation primitives for the managed vks CLI update contract."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass


EXPECTED_ASSET = "vks-win-x64.exe"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
# .NET assembly versions reserve 65535, so every numeric component tops out here.
MAX_VERSION_COMPONENT = 65534

_VERSION_PATTERN = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
)
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_MANIFEST_FIELDS = {"schemaVersion", "version", "asset", "size", "sha256"}


@dataclass(frozen=True)
class Manifest:
    version: str
    version_tuple: tuple[int, int, int]
    asset: str
    size: int
    sha256: str


def _object_from_unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document: dict[str, object] = {}
    for key, value in pairs:
        if key in document:
            raise ValueError(f"duplicate manifest field: {key}")
        document[key] = value
    return document


def parse_version(value: str) -> tuple[int, int, int]:
    """Parse a strict three-component numeric version."""
    if not isinstance(value, str):
        raise ValueError("version must be a string")

    match = _VERSION_PATTERN.fullmatch(value.strip())
    if match is None:
        raise ValueError("version must contain exactly three numeric components")

    components = match.groups()
    maximum = str(MAX_VERSION_COMPONENT)
    if any(
        len(component) > len(maximum)
        or (len(component) == len(maximum) and component > maximum)
        for component in components
    ):
        raise ValueError(f"version components must not exceed {MAX_VERSION_COMPONENT}")
    return tuple(int(component) for component in components)


def parse_manifest(raw: bytes) -> Manifest:
    """Decode and validate a managed CLI release manifest."""
    if not isinstance(raw, bytes):
        raise ValueError("manifest must be bytes")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("manifest is too large")

    try:
        document = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_object_from_unique_pairs
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("manifest is not valid UTF-8 JSON") from exc
    if not isinstance(document, dict):
        raise ValueError("manifest must be a JSON object")
    if set(document) != _MANIFEST_FIELDS:
        raise ValueError("manifest fields do not match the schema")

    schema_version = document["schemaVersion"]
    if type(schema_version) is not int or schema_version != 1:
        raise ValueError("unsupported manifest schema version")

    version = document["version"]
    asset = document["asset"]
    sha256 = document["sha256"]
    if not all(type(value) is str for value in (version, asset, sha256)):
        raise ValueError("manifest string fields must be strings")

    version_tuple = parse_version(version)
    if asset != EXPECTED_ASSET:
        raise ValueError("manifest contains an unexpected asset")

    size = document["size"]
    if type(size) is not int or not 0 < size <= MAX_EXECUTABLE_BYTES:
        raise ValueError("manifest size is outside the allowed range")
    if _SHA256_PATTERN.fullmatch(sha256) is None:
        raise ValueError("manifest sha256 is invalid")

    return Manifest(
        version=version,
        version_tuple=version_tuple,
        asset=asset,
        size=size,
        sha256=sha256,
    )
