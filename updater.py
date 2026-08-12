"""Validation primitives for the managed vks CLI update contract."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable


EXPECTED_ASSET = "vks-win-x64.exe"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
LATEST_BASE_URL = (
    "https://github.com/AlexMercer12138/Vks-MCP/releases/latest/download"
)
MANIFEST_URL = f"{LATEST_BASE_URL}/manifest.json"
HTTP_TIMEOUT_SECONDS = 5
USER_AGENT = "Vks-MCP-Updater/1"
_DOWNLOAD_CHUNK_BYTES = 64 * 1024
# .NET assembly versions reserve 65535, so every numeric component tops out here.
MAX_VERSION_COMPONENT = 65534

_VERSION_PATTERN = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
)
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_MANIFEST_FIELDS = {"schemaVersion", "version", "asset", "size", "sha256"}


class UpdateError(RuntimeError):
    """A safely reportable managed CLI download failure."""


@dataclass(frozen=True)
class Manifest:
    version: str
    version_tuple: tuple[int, int, int]
    asset: str
    size: int
    sha256: str


class UrlDownloader:
    """Download and verify release artifacts from the fixed HTTPS endpoint."""

    def __init__(
        self,
        open_url: Callable[..., object] = urllib.request.urlopen,
    ) -> None:
        self._open_url = open_url

    @staticmethod
    def _require_https(url: object) -> None:
        if not isinstance(url, str):
            raise UpdateError("release server returned an invalid URL")
        try:
            parsed = urllib.parse.urlsplit(url)
        except (TypeError, ValueError) as exc:
            raise UpdateError("release server returned an invalid URL") from exc
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise UpdateError("release downloads require HTTPS")

    @staticmethod
    def _request(url: str, accept: str) -> urllib.request.Request:
        UrlDownloader._require_https(url)
        return urllib.request.Request(
            url,
            headers={"Accept": accept, "User-Agent": USER_AGENT},
        )

    def _open(self, request: urllib.request.Request) -> object:
        try:
            return self._open_url(request, timeout=HTTP_TIMEOUT_SECONDS)
        except urllib.error.HTTPError as exc:
            exc.close()
            raise UpdateError("release server rejected the request") from None
        except urllib.error.URLError:
            raise UpdateError("release server could not be reached") from None
        except (TimeoutError, OSError, http.client.HTTPException):
            raise UpdateError("release request failed") from None

    def fetch_manifest(self) -> Manifest:
        """Fetch and parse the bounded release manifest."""
        request = self._request(MANIFEST_URL, "application/json")
        response = self._open(request)
        try:
            with response:
                self._require_https(response.geturl())
                raw = response.read(MAX_MANIFEST_BYTES + 1)
                if not isinstance(raw, bytes):
                    raise UpdateError("release server returned a malformed response")
                if len(raw) > MAX_MANIFEST_BYTES:
                    raise UpdateError("release manifest is too large")
                try:
                    return parse_manifest(raw)
                except ValueError:
                    raise UpdateError("release manifest is invalid") from None
        except UpdateError:
            raise
        except (TimeoutError, OSError, http.client.HTTPException):
            raise UpdateError("release manifest download failed") from None
        except (AttributeError, TypeError, ValueError):
            raise UpdateError("release server returned a malformed response") from None

    def download(self, manifest: Manifest, destination: Path) -> None:
        """Stream an asset to destination while enforcing its size and digest."""
        if (
            type(manifest.size) is not int
            or manifest.size <= 0
            or manifest.size > MAX_EXECUTABLE_BYTES
        ):
            raise UpdateError("release asset size is outside the allowed range")
        if manifest.asset != EXPECTED_ASSET:
            raise UpdateError("release manifest contains an unexpected asset")

        asset_url = f"{LATEST_BASE_URL}/{EXPECTED_ASSET}"
        request = self._request(asset_url, "application/octet-stream")
        response = self._open(request)
        try:
            with response:
                self._require_https(response.geturl())
                with destination.open("wb") as output:
                    self._stream_verified(response, output, manifest)
        except UpdateError:
            raise
        except (TimeoutError, OSError, http.client.HTTPException):
            raise UpdateError("release asset download failed") from None
        except (AttributeError, TypeError, ValueError):
            raise UpdateError("release server returned a malformed response") from None

    @staticmethod
    def _stream_verified(
        response: object, output: BinaryIO, manifest: Manifest
    ) -> None:
        digest = hashlib.sha256()
        total = 0
        while True:
            maximum_next_read = min(
                _DOWNLOAD_CHUNK_BYTES,
                manifest.size - total + 1,
                MAX_EXECUTABLE_BYTES - total + 1,
            )
            chunk = response.read(maximum_next_read)
            if not isinstance(chunk, bytes):
                raise UpdateError("release server returned a malformed response")
            if not chunk:
                break

            total += len(chunk)
            if total > manifest.size or total > MAX_EXECUTABLE_BYTES:
                raise UpdateError("release asset is larger than declared")
            UrlDownloader._write_all(output, chunk)
            digest.update(chunk)

        if total != manifest.size:
            raise UpdateError("release asset is incomplete")
        if digest.hexdigest() != manifest.sha256:
            raise UpdateError("release asset checksum does not match")

    @staticmethod
    def _write_all(output: BinaryIO, data: bytes) -> None:
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            written = output.write(view[offset:])
            remaining = len(view) - offset
            if type(written) is not int or not 0 < written <= remaining:
                raise UpdateError("release destination returned an invalid write count")
            offset += written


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
