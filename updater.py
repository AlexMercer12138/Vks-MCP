"""Validation primitives for the managed vks CLI update contract."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import secrets
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import BinaryIO, Callable

import vks

try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [
            ("file_attributes", wintypes.DWORD),
            ("reparse_tag", wintypes.DWORD),
        ]

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("file_attributes", wintypes.DWORD),
            ("creation_time", wintypes.FILETIME),
            ("last_access_time", wintypes.FILETIME),
            ("last_write_time", wintypes.FILETIME),
            ("volume_serial_number", wintypes.DWORD),
            ("file_size_high", wintypes.DWORD),
            ("file_size_low", wintypes.DWORD),
            ("number_of_links", wintypes.DWORD),
            ("file_index_high", wintypes.DWORD),
            ("file_index_low", wintypes.DWORD),
        ]

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _kernel32.GetFileInformationByHandleEx.restype = wintypes.BOOL
    _kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_ByHandleFileInformation),
    ]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _kernel32.SetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.ReOpenFile.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _kernel32.ReOpenFile.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
else:
    _kernel32 = None


EXPECTED_ASSET = "vks-win-x64.exe"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
RELEASES_API_URL = (
    "https://api.github.com/repos/AlexMercer12138/Vks-MCP/releases"
)
RELEASE_DOWNLOAD_BASE_URL = (
    "https://github.com/AlexMercer12138/Vks-MCP/releases/download"
)
RELEASES_PER_PAGE = 100
MAX_RELEASE_PAGES = 10
MAX_RELEASE_PAGE_BYTES = 1024 * 1024
HTTP_TIMEOUT_SECONDS = 5
USER_AGENT = "Vks-MCP-Updater/1"
_DOWNLOAD_CHUNK_BYTES = 64 * 1024
# .NET assembly versions reserve 65535, so every numeric component tops out here.
MAX_VERSION_COMPONENT = 65534

_VERSION_PATTERN = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
)
_CLI_RELEASE_TAG_PREFIX = "cli-v"
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_MANIFEST_FIELDS = {"schemaVersion", "version", "asset", "size", "sha256"}
_DEFAULT_DEPENDENCY = object()

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_DELETE = 0x00010000
_FILE_READ_ATTRIBUTES = 0x0080
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_CREATE_NEW = 1
_OPEN_EXISTING = 3
_OPEN_ALWAYS = 4
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_TEMPORARY = 0x00000100
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_ATTRIBUTE_TAG_INFO_CLASS = 9
_FILE_RENAME_INFO_CLASS = 3
_FILE_DISPOSITION_INFO_CLASS = 4


class UpdateError(RuntimeError):
    """A safely reportable managed CLI download failure."""


class UpdateState(Enum):
    SKIPPED = "skipped"
    CURRENT = "current"
    UPDATED = "updated"
    FALLBACK = "fallback"
    FAILED = "failed"


@dataclass(frozen=True)
class UpdateResult:
    state: UpdateState
    executable: Path | None
    message: str = ""

    @property
    def can_start(self) -> bool:
        return self.state is not UpdateState.FAILED


@dataclass(frozen=True)
class Manifest:
    version: str
    version_tuple: tuple[int, int, int]
    asset: str
    size: int
    sha256: str


@dataclass(frozen=True)
class _SelectedRelease:
    tag: str
    version_tuple: tuple[int, int, int]


class UrlDownloader:
    """Download and verify release artifacts from the fixed HTTPS endpoint."""

    def __init__(
        self,
        open_url: Callable[..., object] = urllib.request.urlopen,
    ) -> None:
        self._open_url = open_url
        self._selected_release: _SelectedRelease | None = None
        self._selected_manifest: Manifest | None = None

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
        """Resolve the highest eligible release and fetch its bounded manifest."""
        self._selected_release = None
        self._selected_manifest = None
        selected = self._resolve_release()
        manifest_url = (
            f"{RELEASE_DOWNLOAD_BASE_URL}/{selected.tag}/manifest.json"
        )
        request = self._request(manifest_url, "application/json")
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
                    manifest = parse_manifest(raw)
                except ValueError:
                    raise UpdateError("release manifest is invalid") from None
                if (
                    manifest.version != selected.tag[len(_CLI_RELEASE_TAG_PREFIX) :]
                    or manifest.version_tuple != selected.version_tuple
                ):
                    raise UpdateError(
                        "release manifest version does not match its release tag"
                    )
            self._selected_release = selected
            self._selected_manifest = manifest
            return manifest
        except UpdateError:
            raise
        except (TimeoutError, OSError, http.client.HTTPException):
            raise UpdateError("release manifest download failed") from None
        except (AttributeError, TypeError, ValueError):
            raise UpdateError("release server returned a malformed response") from None

    def download(self, manifest: Manifest, destination: Path) -> None:
        """Stream an asset to destination while enforcing its size and digest."""
        if (
            self._selected_release is None
            or self._selected_manifest is None
            or manifest is not self._selected_manifest
        ):
            raise UpdateError("release manifest does not match the resolved release")
        if (
            type(manifest.size) is not int
            or manifest.size <= 0
            or manifest.size > MAX_EXECUTABLE_BYTES
        ):
            raise UpdateError("release asset size is outside the allowed range")
        if manifest.asset != EXPECTED_ASSET:
            raise UpdateError("release manifest contains an unexpected asset")

        asset_url = (
            f"{RELEASE_DOWNLOAD_BASE_URL}/{self._selected_release.tag}/"
            f"{EXPECTED_ASSET}"
        )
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

    def _resolve_release(self) -> _SelectedRelease:
        highest: _SelectedRelease | None = None
        for page in range(1, MAX_RELEASE_PAGES + 1):
            entries = self._fetch_release_page(page)
            for entry in entries:
                candidate = self._validate_release_entry(entry)
                if candidate is not None and (
                    highest is None
                    or candidate.version_tuple > highest.version_tuple
                ):
                    highest = candidate

            if len(entries) < RELEASES_PER_PAGE:
                if highest is None:
                    raise UpdateError("no eligible immutable CLI release was found")
                return highest

        raise UpdateError("release listing exceeded the pagination limit")

    def _fetch_release_page(self, page: int) -> list[object]:
        query = urllib.parse.urlencode(
            {"per_page": RELEASES_PER_PAGE, "page": page}
        )
        request = self._request(
            f"{RELEASES_API_URL}?{query}", "application/vnd.github+json"
        )
        response = self._open(request)
        try:
            with response:
                self._require_https(response.geturl())
                raw = response.read(MAX_RELEASE_PAGE_BYTES + 1)
                if not isinstance(raw, bytes):
                    raise UpdateError("release server returned a malformed response")
                if len(raw) > MAX_RELEASE_PAGE_BYTES:
                    raise UpdateError("release metadata page is too large")
                try:
                    parsed = json.loads(
                        raw,
                        object_pairs_hook=_object_from_unique_pairs,
                        parse_constant=_reject_json_constant,
                    )
                except (
                    json.JSONDecodeError,
                    UnicodeDecodeError,
                    RecursionError,
                    TypeError,
                    ValueError,
                ):
                    raise UpdateError("release metadata is invalid") from None
                if not isinstance(parsed, list) or len(parsed) > RELEASES_PER_PAGE:
                    raise UpdateError("release metadata is invalid")
                return parsed
        except UpdateError:
            raise
        except (TimeoutError, OSError, http.client.HTTPException):
            raise UpdateError("release metadata download failed") from None
        except (AttributeError, TypeError, ValueError):
            raise UpdateError("release server returned a malformed response") from None

    @staticmethod
    def _validate_release_entry(entry: object) -> _SelectedRelease | None:
        if not isinstance(entry, dict) or any(
            field not in entry
            for field in ("tag_name", "draft", "prerelease", "immutable", "assets")
        ):
            raise UpdateError("release metadata is invalid")

        tag = entry["tag_name"]
        draft = entry["draft"]
        prerelease = entry["prerelease"]
        immutable = entry["immutable"]
        assets = entry["assets"]
        if (
            not isinstance(tag, str)
            or type(draft) is not bool
            or type(prerelease) is not bool
            or type(immutable) is not bool
            or not isinstance(assets, list)
        ):
            raise UpdateError("release metadata is invalid")

        asset_names: list[str] = []
        for asset in assets:
            if (
                not isinstance(asset, dict)
                or "name" not in asset
                or not isinstance(asset["name"], str)
            ):
                raise UpdateError("release metadata is invalid")
            asset_names.append(asset["name"])

        if not tag.startswith(_CLI_RELEASE_TAG_PREFIX):
            return None

        try:
            version = tag[len(_CLI_RELEASE_TAG_PREFIX) :]
            version_tuple = parse_version(version)
        except ValueError:
            raise UpdateError("matching CLI release metadata is invalid") from None
        if version != ".".join(str(component) for component in version_tuple):
            raise UpdateError("matching CLI release metadata is invalid")

        if (
            draft
            or prerelease
            or not immutable
            or len(asset_names) != 2
            or set(asset_names) != {"manifest.json", EXPECTED_ASSET}
        ):
            raise UpdateError("matching CLI release metadata is invalid")

        return _SelectedRelease(tag=tag, version_tuple=version_tuple)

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


class WindowsUpdateLock:
    """Serialize managed CLI updates with a Windows byte-range lock."""

    def __init__(
        self,
        directory: Path,
        *,
        timeout: float = 10.0,
        poll_interval: float = 0.05,
        msvcrt_module: object = _DEFAULT_DEPENDENCY,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._path = Path(directory) / ".vks-update.lock"
        self._timeout = timeout
        self._poll_interval = poll_interval
        self._msvcrt = _msvcrt if msvcrt_module is _DEFAULT_DEPENDENCY else msvcrt_module
        self._monotonic = monotonic
        self._sleep = sleep
        self._file: BinaryIO | None = None
        self._directory_handle: int | None = None
        self._acquired = False

    def __enter__(self) -> "WindowsUpdateLock":
        if self._msvcrt is None:
            return self

        try:
            self._directory_handle = _open_pinned_windows_directory(
                self._path.parent
            )
            self._file = _open_windows_lock_file(self._path)
            self._file.seek(0, os.SEEK_END)
            if self._file.tell() == 0:
                self._file.write(b"\0")
                self._file.flush()

            deadline = self._monotonic() + self._timeout
            while True:
                try:
                    self._file.seek(0)
                    self._msvcrt.locking(
                        self._file.fileno(), self._msvcrt.LK_NBLCK, 1
                    )
                    self._acquired = True
                    return self
                except OSError:
                    now = self._monotonic()
                    if now >= deadline:
                        raise UpdateError("timed out waiting for the CLI update lock")
                    self._sleep(min(self._poll_interval, deadline - now))
        except Exception:
            self._close()
            raise

    def __exit__(self, *args: object) -> None:
        try:
            if self._acquired and self._file is not None:
                self._file.seek(0)
                self._msvcrt.locking(
                    self._file.fileno(), self._msvcrt.LK_UNLCK, 1
                )
        finally:
            self._close()

    def _close(self) -> None:
        self._acquired = False
        try:
            if self._file is not None:
                try:
                    self._file.close()
                finally:
                    self._file = None
        finally:
            if self._directory_handle is not None:
                try:
                    _close_windows_handle(self._directory_handle)
                finally:
                    self._directory_handle = None


class _PathStagingFile:
    def __init__(
        self, directory: Path, replace: Callable[[Path, Path], None]
    ) -> None:
        descriptor, staged_name = tempfile.mkstemp(
            prefix=".vks.", suffix=".tmp", dir=directory
        )
        os.close(descriptor)
        self.path = Path(staged_name)
        self._replace = replace

    @property
    def download_destination(self) -> Path:
        return self.path

    def prepare_probe(self, manifest: Manifest) -> None:
        pass

    def install(self, managed_path: Path) -> None:
        self._replace(self.path, managed_path)

    def close(self) -> None:
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass


class _WindowsStagingFile:
    """Keep one staged file identity pinned from download through install."""

    def __init__(self, directory: Path) -> None:
        self.path: Path | None = None
        self._directory = directory
        self._directory_handle: int | None = None
        self._descriptor: int | None = None
        self._identity: tuple[int, int, int] | None = None
        self._phase = "download"
        self._manifest: Manifest | None = None
        self._installed = False
        self._delete_pending = False

        handle: int | None = None
        try:
            self._directory_handle = _open_pinned_windows_directory(directory)
            self.path, handle = _create_windows_staging_file(directory)
            staging_handle = handle
            handle = None
            self._descriptor = self._descriptor_for_handle(
                staging_handle, writable=True
            )
            _set_windows_delete_disposition(self._native_handle(), True)
            self._delete_pending = True
            self._identity = _windows_file_identity(self._native_handle())
            if _windows_file_link_count(self._native_handle()) != 0:
                raise UpdateError("managed CLI staging path must not be a hard link")
        except Exception:
            if handle is not None:
                _close_windows_handle(handle)
            self._close_file_handle()
            if self.path is not None:
                try:
                    self.path.unlink(missing_ok=True)
                except OSError:
                    pass
            if self._directory_handle is not None:
                _close_windows_handle(self._directory_handle)
                self._directory_handle = None
            raise

    @property
    def download_destination(self) -> "_WindowsStagingFile":
        return self

    def __fspath__(self) -> str:
        if self.path is None:
            raise OSError("managed CLI staging path is unavailable")
        return os.fspath(self.path)

    def exists(self) -> bool:
        return self.path is not None and self.path.exists()

    def unlink(self) -> None:
        if self.path is None:
            raise OSError("managed CLI staging path is unavailable")
        self.path.unlink()

    def open(self, mode: str) -> BinaryIO:
        if mode != "wb" or self._phase != "download":
            raise ValueError("managed CLI staging destination is not writable")
        self._reset_download_stream()
        if self._descriptor is None:
            raise OSError("managed CLI staging descriptor is unavailable")
        return os.fdopen(os.dup(self._descriptor), "wb")

    def write_bytes(self, data: bytes) -> int:
        if not isinstance(data, bytes) or self._phase != "download":
            raise ValueError("managed CLI staging destination is not writable")
        self._reset_download_stream()
        if self._descriptor is None:
            raise OSError("managed CLI staging descriptor is unavailable")
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            written = os.write(self._descriptor, view[offset:])
            if written <= 0:
                raise OSError("managed CLI staging write failed")
            offset += written
        return offset

    def prepare_probe(self, manifest: Manifest) -> None:
        self._validate_contents(manifest)
        self._move_to_probe_handle()
        self._manifest = manifest

    def install(self, managed_path: Path) -> None:
        if self._manifest is None:
            raise UpdateError("managed CLI staging file was not verified")
        if managed_path.parent != self._directory or managed_path.name != "vks.exe":
            raise UpdateError("managed CLI installation target is invalid")

        self._move_to_install_handle()
        self._validate_contents(self._manifest)
        if _windows_file_link_count(self._native_handle()) != 1:
            raise UpdateError("managed CLI staging path must not be a hard link")
        if self._directory_handle is None:
            raise OSError("managed CLI directory handle is unavailable")
        comparison_handle = _open_pinned_windows_directory(managed_path.parent)
        try:
            if _windows_file_identity(
                comparison_handle
            ) != _windows_file_identity(self._directory_handle):
                raise UpdateError("managed CLI directory identity changed")
        finally:
            if comparison_handle is not None:
                _close_windows_handle(comparison_handle)
        _rename_windows_file_by_handle(self._native_handle(), managed_path)
        self._installed = True

    def close(self) -> None:
        try:
            if not self._installed and self._has_open_file():
                if not self._delete_pending:
                    try:
                        self._move_to_install_handle()
                        _set_windows_delete_disposition(
                            self._native_handle(), True
                        )
                        self._delete_pending = True
                    except (UpdateError, OSError):
                        pass
        finally:
            try:
                self._close_file_handle()
            finally:
                if self._directory_handle is not None:
                    _close_windows_handle(self._directory_handle)
                    self._directory_handle = None

    def _move_to_probe_handle(self) -> None:
        if self._phase == "download":
            intermediate = self._reopen_checked_handle(
                access=_GENERIC_READ,
                share=(
                    _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE
                ),
            )
            # Keep deletion armed until the reopened handle has one clear owner.
            intermediate_descriptor = self._descriptor_for_handle(intermediate)
            try:
                _set_windows_delete_disposition(self._native_handle(), False)
            except Exception:
                try:
                    os.close(intermediate_descriptor)
                except OSError:
                    pass
                raise
            self._delete_pending = False
            self._replace_descriptor(intermediate_descriptor)
            self._phase = "transition"

        if self._phase != "transition":
            return
        replacement = self._reopen_checked_handle(
            access=_GENERIC_READ,
            share=_FILE_SHARE_READ,
        )
        try:
            self._require_path_identity(replacement)
        except Exception:
            _close_windows_handle(replacement)
            raise
        replacement_descriptor = self._descriptor_for_handle(replacement)
        self._replace_descriptor(replacement_descriptor)
        self._phase = "probe"

    def _move_to_install_handle(self) -> None:
        self._move_to_probe_handle()
        if self._phase == "install":
            return

        intermediate = self._reopen_checked_handle(
            access=_GENERIC_READ,
            share=_FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
        )
        intermediate_descriptor = self._descriptor_for_handle(intermediate)
        self._replace_descriptor(intermediate_descriptor)

        replacement = self._reopen_checked_handle(
            access=_GENERIC_READ | _DELETE,
            share=_FILE_SHARE_READ,
        )
        replacement_descriptor = self._descriptor_for_handle(replacement)
        self._replace_descriptor(replacement_descriptor)
        self._phase = "install"

    def _reopen_checked_handle(self, *, access: int, share: int) -> int:
        handle = _reopen_windows_handle(
            self._native_handle(),
            access=access,
            share=share,
            flags=0,
        )
        try:
            attributes = _windows_file_attributes(handle)
            if attributes & (
                _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise UpdateError("managed CLI staging path is not a regular file")
            identity = _windows_file_identity(handle)
            if self._identity is not None and identity != self._identity:
                raise UpdateError("managed CLI staging file identity changed")
            return handle
        except Exception:
            _close_windows_handle(handle)
            raise

    def _require_path_identity(self, expected_handle: int) -> None:
        if self.path is None:
            raise OSError("managed CLI staging path is unavailable")
        comparison_handle = _create_windows_handle(
            self.path,
            access=_GENERIC_READ,
            share=_FILE_SHARE_READ,
            creation=_OPEN_EXISTING,
            flags=0,
        )
        try:
            attributes = _windows_file_attributes(comparison_handle)
            if attributes & (
                _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise UpdateError(
                    "managed CLI staging path is not a regular file"
                )
            if _windows_file_identity(
                comparison_handle
            ) != _windows_file_identity(expected_handle):
                raise UpdateError("managed CLI staging file identity changed")
        finally:
            _close_windows_handle(comparison_handle)

    @staticmethod
    def _descriptor_for_handle(handle: int, *, writable: bool = False) -> int:
        try:
            return _msvcrt.open_osfhandle(
                handle,
                (os.O_RDWR if writable else os.O_RDONLY)
                | getattr(os, "O_BINARY", 0),
            )
        except Exception:
            _close_windows_handle(handle)
            raise

    def _reset_download_stream(self) -> None:
        if self._descriptor is None:
            raise OSError("managed CLI staging descriptor is unavailable")
        os.ftruncate(self._descriptor, 0)
        os.lseek(self._descriptor, 0, os.SEEK_SET)

    def _validate_contents(self, manifest: Manifest) -> None:
        if self._descriptor is None:
            raise OSError("managed CLI staging descriptor is unavailable")
        os.lseek(self._descriptor, 0, os.SEEK_SET)
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(self._descriptor, _DOWNLOAD_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > manifest.size or total > MAX_EXECUTABLE_BYTES:
                raise UpdateError("managed CLI staging file is larger than declared")
            digest.update(chunk)
        os.lseek(self._descriptor, 0, os.SEEK_SET)
        if total != manifest.size:
            raise UpdateError("managed CLI staging file size changed")
        if digest.hexdigest() != manifest.sha256:
            raise UpdateError("managed CLI staging file checksum changed")

    def _native_handle(self) -> int:
        if self._descriptor is not None:
            return _msvcrt.get_osfhandle(self._descriptor)
        raise OSError("managed CLI staging handle is unavailable")

    def _has_open_file(self) -> bool:
        return self._descriptor is not None

    def _replace_descriptor(self, replacement: int) -> None:
        try:
            self._close_file_handle()
        except Exception:
            try:
                os.close(replacement)
            except OSError:
                pass
            raise
        self._descriptor = replacement

    def _close_file_handle(self) -> None:
        if self._descriptor is not None:
            try:
                os.close(self._descriptor)
            finally:
                self._descriptor = None


class CliUpdater:
    """Coordinate validation and atomic installation of the managed CLI."""

    def __init__(
        self,
        *,
        downloader: object,
        process_runner: Callable[..., object],
        lock_factory: Callable[[Path], object],
        replace: Callable[[Path, Path], None],
    ) -> None:
        self._downloader = downloader
        self._process_runner = process_runner
        self._lock_factory = lock_factory
        self._replace = replace

    @classmethod
    def production(cls) -> "CliUpdater":
        return cls(
            downloader=UrlDownloader(),
            process_runner=subprocess.run,
            lock_factory=WindowsUpdateLock,
            replace=os.replace,
        )

    def ensure(self, managed_path: Path) -> UpdateResult:
        managed_path = _lexical_absolute_path(managed_path)
        staged: _PathStagingFile | _WindowsStagingFile | None = None
        original_version: tuple[int, int, int] | None = None
        try:
            managed_path.parent.mkdir(parents=True, exist_ok=True)
            _require_safe_managed_target(managed_path)
            with self._lock_factory(managed_path.parent):
                try:
                    _require_safe_managed_target(managed_path)
                    original_version = self._probe(managed_path)
                    manifest = self._downloader.fetch_manifest()
                    if (
                        original_version is not None
                        and manifest.version_tuple <= original_version
                    ):
                        return UpdateResult(UpdateState.CURRENT, managed_path)

                    _require_safe_managed_target(managed_path)
                    if os.name == "nt" and self._replace is os.replace:
                        staged = _WindowsStagingFile(managed_path.parent)
                    else:
                        staged = _PathStagingFile(managed_path.parent, self._replace)
                    self._downloader.download(
                        manifest, staged.download_destination
                    )
                    staged.prepare_probe(manifest)
                    if self._probe(staged.path) != manifest.version_tuple:
                        raise UpdateError(
                            "downloaded CLI version does not match release"
                        )

                    _require_safe_managed_target(managed_path)
                    staged.install(managed_path)
                    return UpdateResult(UpdateState.UPDATED, managed_path)
                finally:
                    if staged is not None:
                        staged.close()
        except (UpdateError, OSError):
            try:
                _require_safe_managed_target(managed_path)
            except (UpdateError, OSError):
                return UpdateResult(
                    UpdateState.FAILED,
                    None,
                    "Managed CLI path is not safe to update",
                )
            if self._probe(managed_path) is not None:
                return UpdateResult(
                    UpdateState.FALLBACK,
                    managed_path,
                    "CLI update failed; continuing with the installed version",
                )
            return UpdateResult(
                UpdateState.FAILED,
                None,
                "CLI update failed and no usable installed version is available",
            )

    def _probe(self, executable: Path) -> tuple[int, int, int] | None:
        return _probe_version(executable, self._process_runner)


def _probe_version(
    executable: Path, process_runner: Callable[..., object]
) -> tuple[int, int, int] | None:
    try:
        result = process_runner(
            [str(executable), "-V"],
            capture_output=True,
            text=True,
            timeout=10,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    stdout = result.stdout
    if not isinstance(stdout, str):
        return None
    version = stdout.removesuffix("\n")
    if stdout not in (version, f"{version}\n"):
        return None
    if _VERSION_PATTERN.fullmatch(version) is None:
        return None
    try:
        return parse_version(version)
    except ValueError:
        return None


def _probe_cli(executable: Path) -> bool:
    """Return whether an executable responds with a valid vks version."""
    return _probe_version(executable, subprocess.run) is not None


def _windows_file_attributes(handle: int) -> int:
    if _kernel32 is None:
        raise OSError("Windows file APIs are unavailable")
    information = _FileAttributeTagInfo()
    if not _kernel32.GetFileInformationByHandleEx(
        handle,
        _FILE_ATTRIBUTE_TAG_INFO_CLASS,
        ctypes.byref(information),
        ctypes.sizeof(information),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return information.file_attributes


def _windows_file_link_count(handle: int) -> int:
    if _kernel32 is None:
        raise OSError("Windows file APIs are unavailable")
    information = _ByHandleFileInformation()
    if not _kernel32.GetFileInformationByHandle(
        handle, ctypes.byref(information)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return information.number_of_links


def _windows_file_identity(handle: int) -> tuple[int, int, int]:
    if _kernel32 is None:
        raise OSError("Windows file APIs are unavailable")
    information = _ByHandleFileInformation()
    if not _kernel32.GetFileInformationByHandle(
        handle, ctypes.byref(information)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return (
        information.volume_serial_number,
        information.file_index_high,
        information.file_index_low,
    )


def _create_windows_handle(
    path: Path,
    *,
    access: int,
    creation: int,
    flags: int,
    share: int = _FILE_SHARE_READ | _FILE_SHARE_WRITE,
) -> int:
    if _kernel32 is None:
        raise OSError("Windows file APIs are unavailable")
    handle = _kernel32.CreateFileW(
        str(path),
        access,
        share,
        None,
        creation,
        flags | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def _create_windows_staging_file(directory: Path) -> tuple[Path, int]:
    for _ in range(128):
        path = directory / f".vks.{secrets.token_hex(16)}.tmp"
        try:
            handle = _create_windows_handle(
                path,
                access=_GENERIC_READ | _GENERIC_WRITE | _DELETE,
                creation=_CREATE_NEW,
                flags=_FILE_ATTRIBUTE_TEMPORARY,
                share=(
                    _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE
                ),
            )
        except OSError as exc:
            if getattr(exc, "winerror", None) in (80, 183):
                continue
            raise
        return path, handle
    raise OSError("could not allocate a managed CLI staging file")


def _reopen_windows_handle(
    handle: int,
    *,
    access: int,
    share: int,
    flags: int,
) -> int:
    if _kernel32 is None:
        raise OSError("Windows file APIs are unavailable")
    reopened = _kernel32.ReOpenFile(handle, access, share, flags)
    if reopened == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return reopened


def _close_windows_handle(handle: int) -> None:
    if _kernel32 is not None:
        _kernel32.CloseHandle(handle)


def _rename_windows_file_by_handle(handle: int, destination: Path) -> None:
    filename = str(destination)
    encoded_name = filename.encode("utf-16-le")

    class _FileRenameInfo(ctypes.Structure):
        _fields_ = [
            ("replace_if_exists", wintypes.BOOL),
            ("root_directory", wintypes.HANDLE),
            ("file_name_length", wintypes.DWORD),
            ("file_name", wintypes.WCHAR * (len(encoded_name) // 2 + 1)),
        ]

    information = _FileRenameInfo()
    information.replace_if_exists = True
    information.root_directory = None
    information.file_name_length = len(encoded_name)
    information.file_name = filename
    if not _kernel32.SetFileInformationByHandle(
        handle,
        _FILE_RENAME_INFO_CLASS,
        ctypes.byref(information),
        ctypes.sizeof(information),
    ):
        raise ctypes.WinError(ctypes.get_last_error())


def _set_windows_delete_disposition(handle: int, delete_file: bool) -> None:
    class _FileDispositionInfo(ctypes.Structure):
        _fields_ = [("delete_file", wintypes.BOOL)]

    information = _FileDispositionInfo(delete_file)
    if not _kernel32.SetFileInformationByHandle(
        handle,
        _FILE_DISPOSITION_INFO_CLASS,
        ctypes.byref(information),
        ctypes.sizeof(information),
    ):
        raise ctypes.WinError(ctypes.get_last_error())


def _open_pinned_windows_directory(directory: Path) -> int | None:
    if os.name != "nt":
        return None
    handle = _create_windows_handle(
        directory,
        access=_FILE_READ_ATTRIBUTES,
        creation=_OPEN_EXISTING,
        flags=_FILE_FLAG_BACKUP_SEMANTICS,
        share=_FILE_SHARE_READ,
    )
    try:
        attributes = _windows_file_attributes(handle)
        if not attributes & _FILE_ATTRIBUTE_DIRECTORY:
            raise UpdateError("managed CLI directory is not a directory")
        if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise UpdateError("managed CLI directory must not be a reparse point")
        return handle
    except Exception:
        _close_windows_handle(handle)
        raise


def _open_windows_lock_file(path: Path) -> BinaryIO:
    if os.name != "nt":
        return path.open("a+b")
    handle = _create_windows_handle(
        path,
        access=_GENERIC_READ | _GENERIC_WRITE,
        creation=_OPEN_ALWAYS,
        flags=0,
    )
    try:
        attributes = _windows_file_attributes(handle)
        if attributes & (
            _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise UpdateError("managed CLI lock path is not a regular file")
        if _windows_file_link_count(handle) != 1:
            raise UpdateError("managed CLI lock path must not be a hard link")
        descriptor = _msvcrt.open_osfhandle(
            handle, os.O_RDWR | getattr(os, "O_BINARY", 0)
        )
    except Exception:
        _close_windows_handle(handle)
        raise
    try:
        return os.fdopen(descriptor, "r+b")
    except Exception:
        os.close(descriptor)
        raise


def _lexical_absolute_path(value: str | os.PathLike[str]) -> Path:
    return Path(os.path.abspath(os.path.normpath(os.fspath(value))))


def _expanded_path(value: str) -> Path:
    return _lexical_absolute_path(os.path.expandvars(os.path.expanduser(value)))


def _same_path(left: Path, right: Path) -> bool:
    return os.path.normcase(str(_lexical_absolute_path(left))) == os.path.normcase(
        str(_lexical_absolute_path(right))
    )


def _path_is_link_or_reparse(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if is_junction is not None and is_junction():
        return True
    try:
        attributes = getattr(path.stat(follow_symlinks=False), "st_file_attributes", 0)
    except FileNotFoundError:
        return False
    reparse_attribute = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(attributes & reparse_attribute)


def _require_safe_managed_target(managed_path: Path) -> None:
    if _path_is_link_or_reparse(managed_path.parent) or _path_is_link_or_reparse(
        managed_path
    ):
        raise UpdateError("managed CLI path must not contain links or reparse points")


def _unavailable_result(message: str) -> UpdateResult:
    return UpdateResult(UpdateState.FAILED, None, message)


def _internal_failure_result(managed_path: Path | None) -> UpdateResult:
    try:
        usable = managed_path is not None and _probe_cli(managed_path)
    except Exception:
        usable = False
    if usable:
        return UpdateResult(
            UpdateState.FALLBACK,
            managed_path,
            "CLI update encountered an internal error; continuing with the "
            "installed version",
        )
    return _unavailable_result(
        "CLI update encountered an internal error and no usable installed "
        "version is available"
    )


def _ensure_managed_cli(
    managed_path: Path,
) -> UpdateResult:
    if os.environ.get("VKS_AUTO_UPDATE") == "0":
        if _probe_cli(managed_path):
            return UpdateResult(UpdateState.SKIPPED, managed_path)
        return _unavailable_result(
            "CLI auto-update is disabled and no usable managed CLI is available"
        )

    return CliUpdater.production().ensure(managed_path)


def _ensure_non_windows_cli() -> UpdateResult:
    try:
        located_path = _lexical_absolute_path(vks.find_vks())
    except FileNotFoundError:
        return _unavailable_result(
            "Managed CLI updates are only available on Windows and no usable "
            "CLI is available"
        )
    try:
        usable = _probe_cli(located_path)
    except Exception:
        return _internal_failure_result(located_path)
    if usable:
        return UpdateResult(
            UpdateState.SKIPPED,
            located_path,
            "Managed CLI updates are only available on Windows",
        )
    return _unavailable_result(
        "Managed CLI updates are only available on Windows and the located "
        "CLI is not usable"
    )


def ensure_managed_cli(*, platform_name: str | None = None) -> UpdateResult:
    """Apply startup policy with a sanitized boundary around all failures."""
    managed_path: Path | None = None
    managed_mode_confirmed = False
    try:
        effective_platform = os.name if platform_name is None else platform_name
        if effective_platform != "nt":
            return _ensure_non_windows_cli()
        candidate = vks.managed_vks_path()
        if not isinstance(candidate, Path):
            raise TypeError("managed CLI helper returned an invalid path")
        managed_path = candidate
        configured_path = os.environ.get("VKS_PATH")
        managed_mode_confirmed = configured_path is None
        lexical_managed_path = _lexical_absolute_path(managed_path)
        if configured_path is not None:
            external_path = _expanded_path(configured_path)
            if not _same_path(external_path, lexical_managed_path):
                if external_path.is_file():
                    return UpdateResult(UpdateState.SKIPPED, external_path)
                return _unavailable_result(
                    "Configured VKS_PATH does not point to a usable CLI"
                )
            managed_mode_confirmed = True
        try:
            _require_safe_managed_target(lexical_managed_path)
        except (UpdateError, OSError):
            return _unavailable_result("Managed CLI path is not safe to update")
        return _ensure_managed_cli(lexical_managed_path)
    except Exception:
        fallback_path = managed_path if managed_mode_confirmed else None
        return _internal_failure_result(fallback_path)


def _object_from_unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document: dict[str, object] = {}
    for key, value in pairs:
        if key in document:
            raise ValueError(f"duplicate manifest field: {key}")
        document[key] = value
    return document


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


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
            raw.decode("utf-8"),
            object_pairs_hook=_object_from_unique_pairs,
            parse_constant=_reject_json_constant,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        ValueError,
    ) as exc:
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
