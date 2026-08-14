import hashlib
import http.client
import io
import json
import multiprocessing
import os
import subprocess
import tempfile
import time
import unittest
import urllib.error
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import updater


def release_api_url(page: int) -> str:
    return (
        f"{updater.RELEASES_API_URL}?per_page={updater.RELEASES_PER_PAGE}"
        f"&page={page}"
    )


def release_entry(tag: str = "cli-v1.2.3", **changes: object) -> dict[str, object]:
    values: dict[str, object] = {
        "tag_name": tag,
        "draft": False,
        "prerelease": False,
        "immutable": True,
        "assets": [
            {
                "name": "manifest.json",
                "browser_download_url": "https://attacker.invalid/manifest.json",
            },
            {
                "name": updater.EXPECTED_ASSET,
                "browser_download_url": "https://attacker.invalid/vks.exe",
            },
        ],
    }
    values.update(changes)
    return values


def release_page(*entries: object) -> bytes:
    return json.dumps(entries).encode("utf-8")


def make_manifest(version: str, binary: bytes) -> updater.Manifest:
    return updater.Manifest(
        version=version,
        version_tuple=updater.parse_version(version),
        asset=updater.EXPECTED_ASSET,
        size=len(binary),
        sha256=hashlib.sha256(binary).hexdigest(),
    )


class FakeDownloader:
    def __init__(
        self,
        manifest: updater.Manifest,
        binary: bytes,
        *,
        fetch_error: BaseException | None = None,
        download_error: BaseException | None = None,
        events: list[str] | None = None,
    ) -> None:
        self.manifest = manifest
        self.binary = binary
        self.fetch_error = fetch_error
        self.download_error = download_error
        self.events = events
        self.fetch_count = 0
        self.download_destinations: list[Path] = []

    def fetch_manifest(self) -> updater.Manifest:
        self.fetch_count += 1
        if self.events is not None:
            self.events.append("fetch")
        if self.fetch_error is not None:
            raise self.fetch_error
        return self.manifest

    def download(self, manifest: updater.Manifest, destination: Path) -> None:
        self.download_destinations.append(destination)
        if self.events is not None:
            self.events.append("download")
        destination.write_bytes(self.binary)
        if self.download_error is not None:
            raise self.download_error


class ContentVersionRunner:
    def __init__(
        self,
        versions: dict[bytes, object],
        *,
        events: list[str] | None = None,
    ) -> None:
        self.versions = versions
        self.events = events
        self.calls: list[tuple[list[str], dict[str, object]]] = []

    def __call__(self, args: list[str], **options: object) -> object:
        self.calls.append((args, options))
        if self.events is not None:
            self.events.append(f"probe:{Path(args[0]).name}")
        try:
            outcome = self.versions[Path(args[0]).read_bytes()]
        except (FileNotFoundError, KeyError):
            raise FileNotFoundError(args[0]) from None
        if isinstance(outcome, BaseException):
            raise outcome
        if isinstance(outcome, tuple):
            return SimpleNamespace(
                returncode=outcome[0], stdout=outcome[1], stderr=outcome[2]
            )
        return SimpleNamespace(returncode=0, stdout=f"{outcome}\n", stderr="")


class RecordingLock:
    def __init__(
        self,
        events: list[str],
        *,
        enter_error: BaseException | None = None,
        on_enter: object = None,
        on_exit: object = None,
    ) -> None:
        self.events = events
        self.enter_error = enter_error
        self.on_enter = on_enter
        self.on_exit = on_exit

    def __enter__(self) -> "RecordingLock":
        self.events.append("lock:enter")
        if self.enter_error is not None:
            raise self.enter_error
        if self.on_enter is not None:
            self.on_enter()
        return self

    def __exit__(self, *args: object) -> None:
        if self.on_exit is not None:
            self.on_exit()
        self.events.append("lock:exit")


class RecordingLockFactory:
    def __init__(
        self,
        events: list[str],
        *,
        enter_error: BaseException | None = None,
        on_enter: object = None,
        on_exit: object = None,
    ) -> None:
        self.events = events
        self.enter_error = enter_error
        self.on_enter = on_enter
        self.on_exit = on_exit
        self.directories: list[Path] = []

    def __call__(self, directory: Path) -> RecordingLock:
        self.directories.append(directory)
        return RecordingLock(
            self.events,
            enter_error=self.enter_error,
            on_enter=self.on_enter,
            on_exit=self.on_exit,
        )


class FakeMsvcrt:
    LK_NBLCK = 1
    LK_UNLCK = 2

    def __init__(
        self,
        *lock_outcomes: object,
        unlock_error: BaseException | None = None,
    ) -> None:
        self.lock_outcomes = list(lock_outcomes)
        self.unlock_error = unlock_error
        self.calls: list[tuple[int, int, int, int]] = []

    def locking(self, descriptor: int, mode: int, byte_count: int) -> None:
        self.calls.append((descriptor, mode, byte_count, os.lseek(descriptor, 0, os.SEEK_CUR)))
        if mode == self.LK_NBLCK and self.lock_outcomes:
            outcome = self.lock_outcomes.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
        if mode == self.LK_UNLCK and self.unlock_error is not None:
            raise self.unlock_error


class ContentionMsvcrtProxy:
    def __init__(self, delegate: object, contention_observed: object) -> None:
        self.delegate = delegate
        self.contention_observed = contention_observed
        self.LK_NBLCK = delegate.LK_NBLCK
        self.LK_UNLCK = delegate.LK_UNLCK

    def locking(self, descriptor: int, mode: int, byte_count: int) -> None:
        try:
            self.delegate.locking(descriptor, mode, byte_count)
        except OSError:
            if mode == self.LK_NBLCK:
                self.contention_observed.set()
            raise


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, duration: float) -> None:
        self.sleeps.append(duration)
        self.now += duration


class ConcurrentDownloader:
    def __init__(
        self,
        marker: str,
        binary: bytes,
        version: str,
        contention_observed: object,
    ) -> None:
        self.marker = Path(marker)
        self.binary = binary
        self.manifest = make_manifest(version, binary)
        self.contention_observed = contention_observed

    def fetch_manifest(self) -> updater.Manifest:
        return self.manifest

    def download(self, manifest: updater.Manifest, destination: Path) -> None:
        if not self.contention_observed.wait(timeout=5):
            raise OSError("second updater did not contend for the held lock")
        with self.marker.open("ab") as marker_output:
            marker_output.write(b"download\n")
        destination.write_bytes(self.binary)


class FirstWindowsLock:
    def __init__(self, directory: Path, first_lock_acquired: object) -> None:
        self.delegate = updater.WindowsUpdateLock(directory)
        self.first_lock_acquired = first_lock_acquired

    def __enter__(self) -> "FirstWindowsLock":
        self.delegate.__enter__()
        self.first_lock_acquired.set()
        return self

    def __exit__(self, *args: object) -> None:
        self.delegate.__exit__(*args)


def concurrent_version_runner(args: list[str], **options: object) -> object:
    try:
        content = Path(args[0]).read_bytes()
    except FileNotFoundError:
        raise
    versions = {b"concurrent release": "1.2.3\n"}
    return SimpleNamespace(
        returncode=0 if content in versions else 1,
        stdout=versions.get(content, ""),
        stderr="",
    )


def concurrent_update_worker(
    role: int,
    managed: str,
    marker: str,
    ready: object,
    start: object,
    first_lock_acquired: object,
    contention_observed: object,
    results: object,
) -> None:
    ready.set()
    if not start.wait(timeout=5):
        results.put("start-timeout")
        return
    if role == 1 and not first_lock_acquired.wait(timeout=5):
        results.put("first-lock-timeout")
        return
    if role == 0:
        lock_factory = lambda directory: FirstWindowsLock(
            directory, first_lock_acquired
        )
    else:
        lock_factory = lambda directory: updater.WindowsUpdateLock(
            directory,
            msvcrt_module=ContentionMsvcrtProxy(
                updater._msvcrt, contention_observed
            ),
        )
    result = updater.CliUpdater(
        downloader=ConcurrentDownloader(
            marker,
            b"concurrent release",
            "1.2.3",
            contention_observed,
        ),
        process_runner=concurrent_version_runner,
        lock_factory=lock_factory,
        replace=os.replace,
    ).ensure(Path(managed))
    results.put(result.state.value)


class FakeHttpResponse:
    def __init__(
        self,
        data: bytes | str,
        url: str,
        *,
        read_error: BaseException | None = None,
        exit_error: BaseException | None = None,
    ) -> None:
        self._stream = io.BytesIO(data) if isinstance(data, bytes) else None
        self._data = data
        self._url = url
        self._read_error = read_error
        self._exit_error = exit_error
        self.read_sizes: list[int] = []
        self.closed = False

    def read(self, size: int = -1) -> bytes | str:
        self.read_sizes.append(size)
        if self._read_error is not None:
            raise self._read_error
        if self._stream is None:
            return self._data
        return self._stream.read(size)

    def geturl(self) -> str:
        return self._url

    def close(self) -> None:
        self.closed = True
        if self._stream is not None:
            self._stream.close()

    def __enter__(self) -> "FakeHttpResponse":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
        if self._exit_error is not None:
            raise self._exit_error


class CapturingOpener:
    def __init__(self, *outcomes: object) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[tuple[object, object]] = []

    def __call__(self, request: object, *, timeout: object = None) -> object:
        self.calls.append((request, timeout))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class TrackingOutput(io.BytesIO):
    def __init__(self, *, write_error: BaseException | None = None) -> None:
        super().__init__()
        self.write_error = write_error
        self.was_closed = False
        self.saved_value = b""

    def write(self, data: bytes) -> int:
        if self.write_error is not None:
            raise self.write_error
        return super().write(data)

    def close(self) -> None:
        if not self.closed:
            self.saved_value = self.getvalue()
        self.was_closed = True
        super().close()


class ShortWritingOutput(TrackingOutput):
    def write(self, data: bytes) -> int:
        written = max(1, len(data) // 2)
        return super().write(data[:written])


class InvalidResultOutput(TrackingOutput):
    def __init__(self, result: object) -> None:
        super().__init__()
        self.result = result

    def write(self, data: bytes) -> object:
        if callable(self.result):
            return self.result(data)
        return self.result


class TrackingDestination:
    def __init__(
        self,
        *,
        open_error: BaseException | None = None,
        write_error: BaseException | None = None,
    ) -> None:
        self.open_error = open_error
        self.output = TrackingOutput(write_error=write_error)
        self.open_calls: list[str] = []

    def open(self, mode: str) -> TrackingOutput:
        self.open_calls.append(mode)
        if self.open_error is not None:
            raise self.open_error
        return self.output


class VersionAndManifestTests(unittest.TestCase):
    VALID_MANIFEST = {
        "schemaVersion": 1,
        "version": "1.2.3",
        "asset": "vks-win-x64.exe",
        "size": 123456,
        "sha256": "a" * 64,
    }

    @staticmethod
    def _encode_manifest(**changes: object) -> bytes:
        manifest = VersionAndManifestTests.VALID_MANIFEST | changes
        return json.dumps(manifest).encode("utf-8")

    def test_parse_version_accepts_strict_three_component_version(self) -> None:
        accepted = {
            "0.0.0": (0, 0, 0),
            "1.2.3": (1, 2, 3),
            "10.20.300": (10, 20, 300),
            "65534.65534.65534": (65534, 65534, 65534),
            " 1.2.3\n": (1, 2, 3),
        }

        for value, expected in accepted.items():
            with self.subTest(value=value):
                self.assertEqual(updater.parse_version(value), expected)

    def test_parse_version_rejects_invalid_versions(self) -> None:
        rejected = [
            "",
            "   ",
            "v1.2.3",
            "1.2",
            "1.2.3.4",
            "1.2.3-alpha",
            "1.2.3+metadata",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "+1.2.3",
            "1.-2.3",
            "65535.0.0",
            f"{'9' * 10_000}.0.0",
        ]

        for value in rejected:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    updater.parse_version(value)

    def test_parse_version_rejects_non_string_values(self) -> None:
        for value in [None, True, 1, 1.0, b"1.2.3", [], {}]:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    updater.parse_version(value)

    def test_parse_manifest_returns_frozen_manifest(self) -> None:
        manifest = updater.parse_manifest(self._encode_manifest())

        self.assertEqual(
            manifest,
            updater.Manifest(
                version="1.2.3",
                version_tuple=(1, 2, 3),
                asset="vks-win-x64.exe",
                size=123456,
                sha256="a" * 64,
            ),
        )
        with self.assertRaises(AttributeError):
            manifest.version = "2.0.0"

    def test_parse_manifest_rejects_oversized_document(self) -> None:
        with self.assertRaises(ValueError):
            updater.parse_manifest(b" " * (updater.MAX_MANIFEST_BYTES + 1))

    def test_parse_manifest_accepts_document_at_size_limit(self) -> None:
        raw = self._encode_manifest()
        raw += b" " * (updater.MAX_MANIFEST_BYTES - len(raw))

        self.assertEqual(len(raw), updater.MAX_MANIFEST_BYTES)
        self.assertEqual(updater.parse_manifest(raw).version, "1.2.3")

    def test_parse_manifest_rejects_non_bytes_values(self) -> None:
        for value in [None, "{}", bytearray(b"{}"), memoryview(b"{}")]:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    updater.parse_manifest(value)

    def test_parse_manifest_rejects_invalid_utf8(self) -> None:
        with self.assertRaises(ValueError) as context:
            updater.parse_manifest(b"\xff")

        self.assertIs(type(context.exception), ValueError)

    def test_parse_manifest_rejects_invalid_json(self) -> None:
        with self.assertRaises(ValueError) as context:
            updater.parse_manifest(b"{")

        self.assertIs(type(context.exception), ValueError)

    def test_parse_manifest_rejects_nonstandard_json_constants(self) -> None:
        for constant in [b"NaN", b"Infinity", b"-Infinity"]:
            with self.subTest(constant=constant):
                raw = self._encode_manifest().replace(b"123456", constant)

                with self.assertRaises(ValueError):
                    updater.parse_manifest(raw)

    def test_parse_manifest_rejects_deeply_nested_document_as_value_error(self) -> None:
        raw = (b"[" * 2_000) + b"0" + (b"]" * 2_000)
        self.assertLess(len(raw), updater.MAX_MANIFEST_BYTES)

        with self.assertRaises(ValueError) as context:
            updater.parse_manifest(raw)

        self.assertNotIsInstance(context.exception, RecursionError)

    def test_parse_manifest_normalizes_parser_recursion_error(self) -> None:
        raw = (b"[" * 2_000) + b"0" + (b"]" * 2_000)
        self.assertLess(len(raw), updater.MAX_MANIFEST_BYTES)

        with patch.object(updater.json, "loads", side_effect=RecursionError):
            with self.assertRaises(ValueError) as context:
                updater.parse_manifest(raw)

        self.assertIs(type(context.exception), ValueError)

    def test_parse_manifest_rejects_non_object_json(self) -> None:
        for value in [None, [], "manifest", 1, True]:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    updater.parse_manifest(json.dumps(value).encode("utf-8"))

    def test_parse_manifest_rejects_each_missing_field(self) -> None:
        for key in self.VALID_MANIFEST:
            with self.subTest(key=key):
                manifest = self.VALID_MANIFEST.copy()
                del manifest[key]
                with self.assertRaises(ValueError):
                    updater.parse_manifest(json.dumps(manifest).encode("utf-8"))

    def test_parse_manifest_rejects_unknown_fields(self) -> None:
        with self.assertRaises(ValueError):
            updater.parse_manifest(self._encode_manifest(extra="unexpected"))

    def test_parse_manifest_rejects_duplicate_fields(self) -> None:
        raw = (
            b'{"schemaVersion":1,"schemaVersion":1,"version":"1.2.3",'
            b'"asset":"vks-win-x64.exe","size":123456,"sha256":"'
            + (b"a" * 64)
            + b'"}'
        )

        with self.assertRaises(ValueError):
            updater.parse_manifest(raw)

    def test_parse_manifest_requires_integer_schema_version_one(self) -> None:
        for value in [0, 2, True, 1.0, "1", None]:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    updater.parse_manifest(self._encode_manifest(schemaVersion=value))

    def test_parse_manifest_requires_string_fields(self) -> None:
        for field in ["version", "asset", "sha256"]:
            for value in [None, True, 1, 1.0, [], {}]:
                with self.subTest(field=field, value=value):
                    with self.assertRaises(ValueError):
                        updater.parse_manifest(self._encode_manifest(**{field: value}))

    def test_parse_manifest_rejects_invalid_version(self) -> None:
        with self.assertRaises(ValueError):
            updater.parse_manifest(self._encode_manifest(version="v1.2.3"))

    def test_parse_manifest_requires_expected_asset(self) -> None:
        with self.assertRaises(ValueError):
            updater.parse_manifest(self._encode_manifest(asset="vks.exe"))

    def test_parse_manifest_requires_integer_size_in_range(self) -> None:
        rejected = [
            None,
            False,
            1.0,
            "1",
            0,
            -1,
            updater.MAX_EXECUTABLE_BYTES + 1,
        ]

        for value in rejected:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    updater.parse_manifest(self._encode_manifest(size=value))

    def test_parse_manifest_accepts_maximum_executable_size(self) -> None:
        manifest = updater.parse_manifest(
            self._encode_manifest(size=updater.MAX_EXECUTABLE_BYTES)
        )

        self.assertEqual(manifest.size, updater.MAX_EXECUTABLE_BYTES)

    def test_parse_manifest_requires_lowercase_sha256(self) -> None:
        rejected = [
            "a" * 63,
            "a" * 65,
            "A" * 64,
            "g" * 64,
            ("a" * 63) + "-",
        ]

        for value in rejected:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    updater.parse_manifest(self._encode_manifest(sha256=value))


class DownloaderTests(unittest.TestCase):
    BINARY = bytes(range(256)) * 600

    @classmethod
    def _manifest(cls, **changes: object) -> updater.Manifest:
        values = {
            "version": "1.2.3",
            "version_tuple": (1, 2, 3),
            "asset": updater.EXPECTED_ASSET,
            "size": len(cls.BINARY),
            "sha256": hashlib.sha256(cls.BINARY).hexdigest(),
        }
        values.update(changes)
        return updater.Manifest(**values)

    @classmethod
    def _manifest_bytes(cls, **changes: object) -> bytes:
        values = {
            "schemaVersion": 1,
            "version": "1.2.3",
            "asset": updater.EXPECTED_ASSET,
            "size": len(cls.BINARY),
            "sha256": hashlib.sha256(cls.BINARY).hexdigest(),
        }
        values.update(changes)
        return json.dumps(values).encode("utf-8")

    @staticmethod
    def _headers(request: object) -> dict[str, str]:
        return {key.lower(): value for key, value in request.header_items()}

    @staticmethod
    def _manifest_url(tag: str = "cli-v1.2.3") -> str:
        return (
            "https://github.com/AlexMercer12138/Vks-MCP/releases/download/"
            f"{tag}/manifest.json"
        )

    @staticmethod
    def _asset_url(tag: str = "cli-v1.2.3") -> str:
        return (
            "https://github.com/AlexMercer12138/Vks-MCP/releases/download/"
            f"{tag}/{updater.EXPECTED_ASSET}"
        )

    def _resolved_downloader(
        self,
        *asset_outcomes: object,
        tag: str = "cli-v1.2.3",
        manifest_changes: dict[str, object] | None = None,
    ) -> tuple[updater.UrlDownloader, CapturingOpener, updater.Manifest]:
        changes = manifest_changes or {}
        outcomes: list[object] = [
            FakeHttpResponse(
                release_page(release_entry(tag)), release_api_url(1)
            ),
            FakeHttpResponse(
                self._manifest_bytes(**changes), self._manifest_url(tag)
            ),
        ]
        outcomes.extend(asset_outcomes)
        opener = CapturingOpener(*outcomes)
        downloader = updater.UrlDownloader(open_url=opener)
        manifest = downloader.fetch_manifest()
        return downloader, opener, manifest

    def test_fetch_manifest_selects_highest_numeric_release_in_any_order(self) -> None:
        for tags in [
            ("cli-v10.0.0", "cli-v9.99.99"),
            ("cli-v9.99.99", "cli-v10.0.0"),
        ]:
            with self.subTest(tags=tags):
                responses = [
                    FakeHttpResponse(
                        release_page(*(release_entry(tag) for tag in tags)),
                        release_api_url(1),
                    ),
                    FakeHttpResponse(
                        self._manifest_bytes(version="10.0.0"),
                        self._manifest_url("cli-v10.0.0"),
                    ),
                ]
                opener = CapturingOpener(*responses)

                manifest = updater.UrlDownloader(open_url=opener).fetch_manifest()

                self.assertEqual(manifest.version, "10.0.0")
                self.assertEqual(manifest.version_tuple, (10, 0, 0))
                self.assertEqual(
                    [call[0].full_url for call in opener.calls],
                    [release_api_url(1), self._manifest_url("cli-v10.0.0")],
                )
                self.assertTrue(all(response.closed for response in responses))

    def test_release_assets_are_an_exact_order_independent_set(self) -> None:
        reversed_assets = list(reversed(release_entry()["assets"]))
        responses = [
            FakeHttpResponse(
                release_page(release_entry(assets=reversed_assets)),
                release_api_url(1),
            ),
            FakeHttpResponse(self._manifest_bytes(), self._manifest_url()),
        ]

        manifest = updater.UrlDownloader(
            CapturingOpener(*responses)
        ).fetch_manifest()

        self.assertEqual(manifest.version_tuple, (1, 2, 3))
        self.assertTrue(all(response.closed for response in responses))

    def test_release_api_request_is_fixed_bounded_and_identified(self) -> None:
        release_response = FakeHttpResponse(
            release_page(release_entry()), release_api_url(1)
        )
        manifest_response = FakeHttpResponse(
            self._manifest_bytes(), self._manifest_url()
        )
        opener = CapturingOpener(release_response, manifest_response)

        updater.UrlDownloader(open_url=opener).fetch_manifest()

        request, timeout = opener.calls[0]
        self.assertEqual(
            request.full_url,
            "https://api.github.com/repos/AlexMercer12138/Vks-MCP/releases"
            "?per_page=100&page=1",
        )
        self.assertEqual(timeout, updater.HTTP_TIMEOUT_SECONDS)
        headers = self._headers(request)
        self.assertEqual(headers["accept"], "application/vnd.github+json")
        self.assertTrue(headers["user-agent"])
        self.assertEqual(
            release_response.read_sizes, [updater.MAX_RELEASE_PAGE_BYTES + 1]
        )

    def test_resolver_rejects_page_with_more_than_requested_entries(self) -> None:
        response = FakeHttpResponse(
            release_page(
                *(release_entry(f"ordinary-{index}") for index in range(101))
            ),
            release_api_url(1),
        )
        opener = CapturingOpener(response)

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(open_url=opener).fetch_manifest()

        self.assertEqual(len(opener.calls), 1)
        self.assertTrue(response.closed)

    def test_resolver_paginates_full_pages_and_stops_on_short_page(self) -> None:
        full_page = release_page(
            *(release_entry(f"ordinary-{index}") for index in range(100))
        )
        responses = [
            FakeHttpResponse(full_page, release_api_url(1)),
            FakeHttpResponse(
                release_page(release_entry("cli-v3.4.5")), release_api_url(2)
            ),
            FakeHttpResponse(
                self._manifest_bytes(version="3.4.5"),
                self._manifest_url("cli-v3.4.5"),
            ),
        ]
        opener = CapturingOpener(*responses)

        manifest = updater.UrlDownloader(open_url=opener).fetch_manifest()

        self.assertEqual(manifest.version_tuple, (3, 4, 5))
        self.assertEqual(
            [call[0].full_url for call in opener.calls[:2]],
            [release_api_url(1), release_api_url(2)],
        )
        self.assertTrue(all(response.closed for response in responses))

    def test_resolver_rejects_full_final_page_as_truncated(self) -> None:
        responses = [
            FakeHttpResponse(
                release_page(
                    *(
                        release_entry(f"ordinary-{page}-{index}")
                        for index in range(100)
                    )
                ),
                release_api_url(page),
            )
            for page in range(1, 11)
        ]
        opener = CapturingOpener(*responses)

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(open_url=opener).fetch_manifest()

        self.assertEqual(len(opener.calls), 10)
        self.assertTrue(all(response.closed for response in responses))

    def test_resolver_ignores_unrelated_releases_but_requires_eligible_cli(self) -> None:
        response = FakeHttpResponse(
            release_page(
                release_entry("ordinary", immutable=False, assets=[]),
                release_entry("v1.2.3", prerelease=True, assets=[]),
            ),
            release_api_url(1),
        )

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).fetch_manifest()

        self.assertTrue(response.closed)

    def test_invalid_matching_cli_release_fails_instead_of_downgrading(self) -> None:
        invalid_matching_releases = [
            release_entry("cli-v2.0.0", draft=True),
            release_entry("cli-v2.0.0", prerelease=True),
            release_entry("cli-v2.0.0", immutable=False),
            release_entry("cli-v02.0.0"),
            release_entry("cli-v65535.0.0"),
            release_entry("cli-v999999999999999999999999.0.0"),
            release_entry("cli-v2.0"),
            release_entry("cli-v2.0.0-beta"),
            release_entry("cli-v2.0.0 "),
            release_entry("cli-v2.0.0", assets=[]),
            release_entry(
                "cli-v2.0.0",
                assets=[
                    {"name": "manifest.json"},
                    {"name": updater.EXPECTED_ASSET},
                    {"name": "extra.txt"},
                ],
            ),
            release_entry(
                "cli-v2.0.0",
                assets=[
                    {"name": "manifest.json"},
                    {"name": "manifest.json"},
                    {"name": updater.EXPECTED_ASSET},
                ],
            ),
        ]

        for invalid in invalid_matching_releases:
            with self.subTest(invalid=invalid):
                response = FakeHttpResponse(
                    release_page(release_entry("cli-v1.0.0"), invalid),
                    release_api_url(1),
                )
                with self.assertRaises(updater.UpdateError):
                    updater.UrlDownloader(CapturingOpener(response)).fetch_manifest()
                self.assertTrue(response.closed)

    def test_resolver_rejects_malformed_schema_and_duplicate_fields(self) -> None:
        malformed_pages = [
            b"not-json",
            b"{}",
            b"[null]",
            release_page({"tag_name": "ordinary"}),
            release_page(
                release_entry("ordinary", draft=0)
            ),
            release_page(
                release_entry("ordinary", assets=[{"name": 1}])
            ),
            b'[{"tag_name":"ordinary","tag_name":"cli-v1.2.3",'
            b'"draft":false,"prerelease":false,"immutable":true,"assets":[]}]',
            *(
                release_page(release_entry(unexpected=value))
                for value in [float("nan"), float("inf"), float("-inf")]
            ),
        ]

        for raw in malformed_pages:
            with self.subTest(raw=raw):
                response = FakeHttpResponse(raw, release_api_url(1))
                with self.assertRaises(updater.UpdateError):
                    updater.UrlDownloader(CapturingOpener(response)).fetch_manifest()
                self.assertTrue(response.closed)

    def test_resolver_rejects_oversized_or_non_bytes_page_and_closes(self) -> None:
        for data in [b" " * (1024 * 1024 + 1), "not-bytes"]:
            with self.subTest(data_type=type(data).__name__):
                response = FakeHttpResponse(data, release_api_url(1))
                with self.assertRaises(updater.UpdateError):
                    updater.UrlDownloader(CapturingOpener(response)).fetch_manifest()
                self.assertTrue(response.closed)

    def test_resolver_normalizes_transport_and_parser_errors(self) -> None:
        failures = [
            urllib.error.URLError("api-secret"),
            TimeoutError("api-secret"),
            OSError("api-secret"),
            http.client.IncompleteRead(b"api-secret", 100),
            RecursionError("api-secret"),
        ]
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                if isinstance(failure, RecursionError):
                    response = FakeHttpResponse(b"[]", release_api_url(1))
                    opener = CapturingOpener(response)
                    patcher = patch.object(
                        updater.json, "loads", side_effect=failure
                    )
                else:
                    response = None
                    opener = CapturingOpener(failure)
                    patcher = patch.object(updater.json, "loads", wraps=json.loads)
                with patcher:
                    with self.assertRaises(updater.UpdateError) as context:
                        updater.UrlDownloader(opener).fetch_manifest()
                self.assertNotIn("secret", str(context.exception))
                if response is not None:
                    self.assertTrue(response.closed)

    def test_manifest_version_must_match_selected_release_before_asset(self) -> None:
        for manifest_version in ["1.9.0", " 2.0.0"]:
            with self.subTest(manifest_version=manifest_version):
                responses = [
                    FakeHttpResponse(
                        release_page(release_entry("cli-v2.0.0")),
                        release_api_url(1),
                    ),
                    FakeHttpResponse(
                        self._manifest_bytes(version=manifest_version),
                        self._manifest_url("cli-v2.0.0"),
                    ),
                ]
                opener = CapturingOpener(*responses)

                with self.assertRaises(updater.UpdateError):
                    updater.UrlDownloader(open_url=opener).fetch_manifest()

                self.assertEqual(len(opener.calls), 2)
                self.assertTrue(all(response.closed for response in responses))

    def test_download_requires_manifest_from_same_resolved_release(self) -> None:
        downloader, opener, manifest = self._resolved_downloader()
        destination = TrackingDestination()

        with self.assertRaises(updater.UpdateError):
            downloader.download(replace(manifest, version="1.2.4"), destination)

        self.assertEqual(len(opener.calls), 2)
        self.assertEqual(destination.open_calls, [])

    def test_failed_refetch_invalidates_the_previous_manifest_binding(self) -> None:
        responses = [
            FakeHttpResponse(
                release_page(release_entry()), release_api_url(1)
            ),
            FakeHttpResponse(self._manifest_bytes(), self._manifest_url()),
            FakeHttpResponse(b"not-json", release_api_url(1)),
        ]
        opener = CapturingOpener(*responses)
        downloader = updater.UrlDownloader(opener)
        manifest = downloader.fetch_manifest()

        with self.assertRaises(updater.UpdateError):
            downloader.fetch_manifest()
        with self.assertRaises(updater.UpdateError):
            downloader.download(manifest, TrackingDestination())

        self.assertEqual(len(opener.calls), 3)
        self.assertTrue(all(response.closed for response in responses))

    def test_manifest_close_failure_does_not_leave_a_download_binding(self) -> None:
        response = FakeHttpResponse(
            self._manifest_bytes(),
            self._manifest_url(),
            exit_error=OSError("close failed"),
        )
        downloader = updater.UrlDownloader(
            CapturingOpener(
                FakeHttpResponse(
                    release_page(release_entry()), release_api_url(1)
                ),
                response,
            )
        )

        with self.assertRaises(updater.UpdateError):
            downloader.fetch_manifest()

        self.assertIsNone(downloader._selected_release)
        self.assertIsNone(downloader._selected_manifest)
        self.assertTrue(response.closed)

    def test_fetch_manifest_uses_bounded_https_json_request(self) -> None:
        release_response = FakeHttpResponse(
            release_page(release_entry()), release_api_url(1)
        )
        response = FakeHttpResponse(self._manifest_bytes(), self._manifest_url())
        opener = CapturingOpener(release_response, response)

        manifest = updater.UrlDownloader(open_url=opener).fetch_manifest()

        self.assertEqual(manifest, self._manifest())
        request, timeout = opener.calls[1]
        self.assertTrue(request.full_url.startswith("https://"))
        self.assertEqual(request.full_url, self._manifest_url())
        self.assertEqual(timeout, updater.HTTP_TIMEOUT_SECONDS)
        headers = self._headers(request)
        self.assertEqual(headers["accept"], "application/json")
        self.assertTrue(headers["user-agent"])
        self.assertEqual(
            response.read_sizes, [updater.MAX_MANIFEST_BYTES + 1]
        )
        self.assertTrue(response.closed)

    def test_fetch_manifest_rejects_oversized_response_and_closes_it(self) -> None:
        response = FakeHttpResponse(
            b" " * (updater.MAX_MANIFEST_BYTES + 1), self._manifest_url()
        )

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(
                CapturingOpener(
                    FakeHttpResponse(
                        release_page(release_entry()), release_api_url(1)
                    ),
                    response,
                )
            ).fetch_manifest()

        self.assertTrue(response.closed)

    def test_fetch_manifest_normalizes_parse_failure_without_raw_content(self) -> None:
        secret = "raw-secret-that-must-not-leak"
        response = FakeHttpResponse(secret.encode("ascii"), self._manifest_url())

        with self.assertRaises(updater.UpdateError) as context:
            updater.UrlDownloader(
                CapturingOpener(
                    FakeHttpResponse(
                        release_page(release_entry()), release_api_url(1)
                    ),
                    response,
                )
            ).fetch_manifest()

        self.assertNotIn(secret, str(context.exception))
        self.assertTrue(response.closed)

    def test_fetch_manifest_rejects_non_https_request_before_network(self) -> None:
        opener = CapturingOpener()

        with patch.object(
            updater, "RELEASES_API_URL", "http://example.test/releases"
        ):
            with self.assertRaises(updater.UpdateError):
                updater.UrlDownloader(opener).fetch_manifest()

        self.assertEqual(opener.calls, [])

    def test_fetch_manifest_rejects_non_https_download_base_after_resolution(self) -> None:
        response = FakeHttpResponse(
            release_page(release_entry()), release_api_url(1)
        )
        opener = CapturingOpener(response)

        with patch.object(
            updater,
            "RELEASE_DOWNLOAD_BASE_URL",
            "http://example.test/releases/download",
        ):
            with self.assertRaises(updater.UpdateError):
                updater.UrlDownloader(opener).fetch_manifest()

        self.assertEqual(len(opener.calls), 1)
        self.assertTrue(response.closed)

    def test_fetch_manifest_rejects_non_https_redirect_and_closes_response(self) -> None:
        response = FakeHttpResponse(
            self._manifest_bytes(), "http://example.test/manifest.json"
        )

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(
                CapturingOpener(
                    FakeHttpResponse(
                        release_page(release_entry()), release_api_url(1)
                    ),
                    response,
                )
            ).fetch_manifest()

        self.assertTrue(response.closed)

    def test_release_api_rejects_non_https_redirect_and_closes_response(self) -> None:
        response = FakeHttpResponse(
            release_page(release_entry()), "http://example.test/releases"
        )

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).fetch_manifest()

        self.assertTrue(response.closed)

    def test_fetch_manifest_normalizes_transport_failures_safely(self) -> None:
        failures = [
            urllib.error.HTTPError(
                "https://example.test/file?token=http-secret",
                503,
                "raw-http-secret",
                {},
                None,
            ),
            urllib.error.URLError("raw-url-secret"),
            TimeoutError("raw-timeout-secret"),
            OSError("raw-os-secret"),
            http.client.IncompleteRead(b"raw-incomplete-secret", 100),
            http.client.BadStatusLine("raw-malformed-secret"),
        ]

        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                release_response = FakeHttpResponse(
                    release_page(release_entry()), release_api_url(1)
                )
                with self.assertRaises(updater.UpdateError) as context:
                    updater.UrlDownloader(
                        CapturingOpener(release_response, failure)
                    ).fetch_manifest()

                message = str(context.exception)
                self.assertNotIn("secret", message)
                self.assertNotIn("?", message)
                self.assertTrue(release_response.closed)

    def test_fetch_manifest_normalizes_read_failure_and_closes_response(self) -> None:
        response = FakeHttpResponse(
            b"",
            self._manifest_url(),
            read_error=http.client.IncompleteRead(b"secret", 10),
        )

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(
                CapturingOpener(
                    FakeHttpResponse(
                        release_page(release_entry()), release_api_url(1)
                    ),
                    response,
                )
            ).fetch_manifest()

        self.assertTrue(response.closed)

    def test_fetch_manifest_normalizes_malformed_response_and_closes_it(self) -> None:
        response = FakeHttpResponse("not bytes", self._manifest_url())

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(
                CapturingOpener(
                    FakeHttpResponse(
                        release_page(release_entry()), release_api_url(1)
                    ),
                    response,
                )
            ).fetch_manifest()

        self.assertTrue(response.closed)

    def test_download_streams_valid_binary_with_asset_headers(self) -> None:
        asset_url = self._asset_url()
        response = FakeHttpResponse(self.BINARY, asset_url)
        downloader, opener, manifest = self._resolved_downloader(response)
        destination = TrackingDestination()

        downloader.download(manifest, destination)

        request, timeout = opener.calls[2]
        self.assertEqual(request.full_url, asset_url)
        self.assertTrue(request.full_url.startswith("https://"))
        self.assertEqual(timeout, updater.HTTP_TIMEOUT_SECONDS)
        headers = self._headers(request)
        self.assertEqual(headers["accept"], "application/octet-stream")
        self.assertTrue(headers["user-agent"])
        self.assertEqual(destination.open_calls, ["wb"])
        self.assertEqual(destination.output.saved_value, self.BINARY)
        self.assertGreater(len(response.read_sizes), 2)
        self.assertTrue(all(size > 0 for size in response.read_sizes))
        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_retries_positive_short_writes_until_chunk_is_complete(self) -> None:
        asset_url = self._asset_url()
        response = FakeHttpResponse(self.BINARY, asset_url)
        destination = TrackingDestination()
        destination.output = ShortWritingOutput()
        downloader, _, manifest = self._resolved_downloader(response)

        downloader.download(manifest, destination)

        self.assertEqual(destination.output.saved_value, self.BINARY)
        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_rejects_invalid_write_results_and_closes_resources(self) -> None:
        invalid_results = [
            None,
            0,
            -1,
            True,
            1.5,
            "1",
            lambda data: len(data) + 1,
        ]
        asset_url = self._asset_url()

        for result in invalid_results:
            with self.subTest(result=result):
                response = FakeHttpResponse(self.BINARY, asset_url)
                destination = TrackingDestination()
                destination.output = InvalidResultOutput(result)
                downloader, _, manifest = self._resolved_downloader(response)

                with self.assertRaises(updater.UpdateError):
                    downloader.download(manifest, destination)

                self.assertTrue(response.closed)
                self.assertTrue(destination.output.was_closed)

    def test_download_rejects_response_larger_than_declared_size(self) -> None:
        data = b"declared-size" + b"!"
        manifest_changes = {
            "size": len(data) - 1,
            "sha256": hashlib.sha256(data[:-1]).hexdigest(),
        }
        asset_url = self._asset_url()
        response = FakeHttpResponse(data, asset_url)
        destination = TrackingDestination()
        downloader, _, manifest = self._resolved_downloader(
            response, manifest_changes=manifest_changes
        )

        with self.assertRaises(updater.UpdateError):
            downloader.download(manifest, destination)

        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_rejects_response_smaller_than_declared_size(self) -> None:
        data = b"incomplete"
        manifest_changes = {
            "size": len(data) + 1,
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        asset_url = self._asset_url()
        response = FakeHttpResponse(data, asset_url)
        destination = TrackingDestination()
        downloader, _, manifest = self._resolved_downloader(
            response, manifest_changes=manifest_changes
        )

        with self.assertRaises(updater.UpdateError):
            downloader.download(manifest, destination)

        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_rejects_declared_over_max_before_network_or_destination(self) -> None:
        destination = TrackingDestination()
        downloader, opener, manifest = self._resolved_downloader()
        object.__setattr__(manifest, "size", updater.MAX_EXECUTABLE_BYTES + 1)

        with self.assertRaises(updater.UpdateError):
            downloader.download(manifest, destination)

        self.assertEqual(len(opener.calls), 2)
        self.assertEqual(destination.open_calls, [])

    def test_download_revalidates_expected_asset_at_boundary(self) -> None:
        destination = TrackingDestination()
        downloader, opener, manifest = self._resolved_downloader()
        object.__setattr__(manifest, "asset", "../vks.exe")

        with self.assertRaises(updater.UpdateError):
            downloader.download(manifest, destination)

        self.assertEqual(len(opener.calls), 2)
        self.assertEqual(destination.open_calls, [])

    def test_download_rejects_sha256_mismatch(self) -> None:
        asset_url = self._asset_url()
        response = FakeHttpResponse(self.BINARY, asset_url)
        destination = TrackingDestination()
        downloader, _, manifest = self._resolved_downloader(
            response, manifest_changes={"sha256": "0" * 64}
        )

        with self.assertRaises(updater.UpdateError):
            downloader.download(manifest, destination)

        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_rejects_non_https_redirect_and_closes_resources(self) -> None:
        response = FakeHttpResponse(
            self.BINARY, "http://example.test/vks-win-x64.exe"
        )
        destination = TrackingDestination()
        downloader, _, manifest = self._resolved_downloader(response)

        with self.assertRaises(updater.UpdateError):
            downloader.download(manifest, destination)

        self.assertTrue(response.closed)
        self.assertEqual(destination.open_calls, [])

    def test_download_normalizes_transport_failures_safely(self) -> None:
        failures = [
            urllib.error.HTTPError(
                "https://example.test/file?token=http-secret",
                500,
                "raw-http-secret",
                {},
                None,
            ),
            urllib.error.URLError("raw-url-secret"),
            TimeoutError("raw-timeout-secret"),
            OSError("raw-os-secret"),
            http.client.IncompleteRead(b"raw-incomplete-secret", 100),
            http.client.BadStatusLine("raw-malformed-secret"),
        ]

        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                downloader, _, manifest = self._resolved_downloader(failure)
                with self.assertRaises(updater.UpdateError) as context:
                    downloader.download(manifest, TrackingDestination())

                message = str(context.exception)
                self.assertNotIn("secret", message)
                self.assertNotIn("?", message)

    def test_download_normalizes_read_failure_and_closes_resources(self) -> None:
        asset_url = self._asset_url()
        response = FakeHttpResponse(
            b"", asset_url, read_error=http.client.IncompleteRead(b"secret", 10)
        )
        destination = TrackingDestination()
        downloader, _, manifest = self._resolved_downloader(response)

        with self.assertRaises(updater.UpdateError):
            downloader.download(manifest, destination)

        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_normalizes_destination_failures_and_closes_resources(self) -> None:
        asset_url = self._asset_url()
        cases = [
            TrackingDestination(open_error=OSError("open secret")),
            TrackingDestination(write_error=OSError("write secret")),
        ]

        for destination in cases:
            with self.subTest(open_error=destination.open_error is not None):
                response = FakeHttpResponse(self.BINARY, asset_url)
                downloader, _, manifest = self._resolved_downloader(response)
                with self.assertRaises(updater.UpdateError) as context:
                    downloader.download(manifest, destination)

                self.assertNotIn("secret", str(context.exception))
                self.assertTrue(response.closed)
                if destination.open_error is None:
                    self.assertTrue(destination.output.was_closed)

    def test_download_writes_only_to_caller_provided_destination(self) -> None:
        data = b"provided destination only"
        manifest_changes = {
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        asset_url = self._asset_url()

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            destination = directory / "staged.bin"
            downloader, _, manifest = self._resolved_downloader(
                FakeHttpResponse(data, asset_url),
                manifest_changes=manifest_changes,
            )
            downloader.download(manifest, destination)

            self.assertEqual(destination.read_bytes(), data)
            self.assertFalse((directory / "tools" / "vks.exe").exists())


class CliUpdaterTests(unittest.TestCase):
    @staticmethod
    def _updater(
        downloader: FakeDownloader,
        runner: ContentVersionRunner,
        *,
        events: list[str] | None = None,
        replace: object = os.replace,
    ) -> updater.CliUpdater:
        lock_events = events if events is not None else []
        return updater.CliUpdater(
            downloader=downloader,
            process_runner=runner,
            lock_factory=RecordingLockFactory(lock_events),
            replace=replace,
        )

    def test_update_result_is_frozen_and_only_failed_cannot_start(self) -> None:
        expected = {
            "SKIPPED": "skipped",
            "CURRENT": "current",
            "UPDATED": "updated",
            "FALLBACK": "fallback",
            "FAILED": "failed",
        }

        self.assertEqual(
            {state.name: state.value for state in updater.UpdateState}, expected
        )
        for state in updater.UpdateState:
            with self.subTest(state=state):
                result = updater.UpdateResult(state, Path("vks.exe"), "message")
                self.assertEqual(
                    result.can_start, state is not updater.UpdateState.FAILED
                )
                with self.assertRaises(AttributeError):
                    result.message = "changed"

    @unittest.skipUnless(os.name == "nt", "requires Windows handle ownership")
    def test_staging_creation_closes_handle_once_when_conversion_fails(
        self,
    ) -> None:
        directory_handle = 101
        staging_handle = 202
        closed_handles: list[int] = []

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            staged_path = directory / ".vks.test.tmp"
            with (
                patch.object(
                    updater,
                    "_open_pinned_windows_directory",
                    return_value=directory_handle,
                ),
                patch.object(
                    updater,
                    "_create_windows_staging_file",
                    return_value=(staged_path, staging_handle),
                ),
                patch.object(
                    updater._msvcrt,
                    "open_osfhandle",
                    side_effect=OSError("conversion failed"),
                ),
                patch.object(
                    updater,
                    "_close_windows_handle",
                    side_effect=closed_handles.append,
                ),
            ):
                with self.assertRaisesRegex(OSError, "conversion failed"):
                    updater._WindowsStagingFile(directory)

        self.assertEqual(closed_handles.count(staging_handle), 1)
        self.assertEqual(closed_handles.count(directory_handle), 1)

    @unittest.skipUnless(os.name == "nt", "requires Windows handle ownership")
    def test_probe_transition_closes_descriptor_when_disposition_fails(
        self,
    ) -> None:
        staged = object.__new__(updater._WindowsStagingFile)
        staged._phase = "download"
        staged._delete_pending = True
        reopened_handle = 202
        closed_handles: list[int] = []
        closed_descriptors: list[int] = []

        with (
            patch.object(
                updater._WindowsStagingFile,
                "_reopen_checked_handle",
                return_value=reopened_handle,
            ),
            patch.object(
                updater._WindowsStagingFile,
                "_native_handle",
                return_value=101,
            ),
            patch.object(
                updater._WindowsStagingFile,
                "_descriptor_for_handle",
                return_value=303,
            ) as descriptor_for_handle,
            patch.object(
                updater,
                "_set_windows_delete_disposition",
                side_effect=OSError("disposition failed"),
            ),
            patch.object(
                updater,
                "_close_windows_handle",
                side_effect=closed_handles.append,
            ),
            patch.object(
                updater.os,
                "close",
                side_effect=closed_descriptors.append,
            ),
        ):
            with self.assertRaisesRegex(OSError, "disposition failed"):
                staged._move_to_probe_handle()

        descriptor_for_handle.assert_called_once_with(reopened_handle)
        self.assertEqual(closed_descriptors, [303])
        self.assertEqual(closed_handles, [])

    @unittest.skipUnless(os.name == "nt", "requires Windows handle ownership")
    def test_probe_conversion_failure_does_not_orphan_staging_path(self) -> None:
        release = b"verified release"
        manifest = make_manifest("1.2.3", release)

        with tempfile.TemporaryDirectory() as temporary_directory:
            staged = updater._WindowsStagingFile(Path(temporary_directory))
            staged_path = staged.path
            self.assertIsNotNone(staged_path)
            staged.write_bytes(release)

            with patch.object(
                updater._msvcrt,
                "open_osfhandle",
                side_effect=OSError("conversion failed"),
            ):
                with self.assertRaisesRegex(OSError, "conversion failed"):
                    staged.prepare_probe(manifest)
                staged.close()

            self.assertFalse(staged_path.exists())

    @unittest.skipUnless(os.name == "nt", "requires Windows handle ownership")
    def test_descriptor_transfer_closes_new_descriptor_when_old_close_fails(
        self,
    ) -> None:
        staged = object.__new__(updater._WindowsStagingFile)
        staged._descriptor = 101
        closed_descriptors: list[int] = []

        def failing_close(descriptor: int) -> None:
            closed_descriptors.append(descriptor)
            if descriptor == 101:
                raise OSError("current descriptor close failed")

        with patch.object(updater.os, "close", side_effect=failing_close):
            with self.assertRaisesRegex(OSError, "current descriptor close failed"):
                staged._replace_descriptor(202)

        self.assertEqual(closed_descriptors, [101, 202])
        self.assertIsNone(staged._descriptor)

    def test_initial_install_is_locked_probed_and_atomically_replaced(self) -> None:
        binary = b"new cli"
        manifest = make_manifest("1.2.3", binary)
        events: list[str] = []
        downloader = FakeDownloader(manifest, binary, events=events)
        runner = ContentVersionRunner({binary: "1.2.3"}, events=events)
        lock_factory = RecordingLockFactory(events)
        replace_calls: list[tuple[Path, Path]] = []

        def replace(source: Path, destination: Path) -> None:
            events.append("replace")
            replace_calls.append((source, destination))
            os.replace(source, destination)

        with tempfile.TemporaryDirectory() as temporary_directory:
            managed = Path(temporary_directory) / "tools" / "vks.exe"
            result = updater.CliUpdater(
                downloader=downloader,
                process_runner=runner,
                lock_factory=lock_factory,
                replace=replace,
            ).ensure(managed)

            self.assertEqual(
                result,
                updater.UpdateResult(updater.UpdateState.UPDATED, managed),
            )
            self.assertEqual(managed.read_bytes(), binary)
            self.assertEqual(lock_factory.directories, [managed.parent])
            self.assertEqual(len(replace_calls), 1)
            staged, destination = replace_calls[0]
            self.assertEqual(staged.parent, managed.parent)
            self.assertRegex(staged.name, r"^\.vks\..+\.tmp$")
            self.assertEqual(destination, managed)
            self.assertFalse(staged.exists())
            self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])

        self.assertEqual(
            events,
            [
                "lock:enter",
                "probe:vks.exe",
                "fetch",
                "download",
                f"probe:{replace_calls[0][0].name}",
                "replace",
                "lock:exit",
            ],
        )
        self.assertEqual(len(runner.calls), 2)
        for args, options in runner.calls:
            self.assertEqual(args[1:], ["-V"])
            self.assertEqual(
                options,
                {
                    "capture_output": True,
                    "text": True,
                    "timeout": 10,
                    "encoding": "utf-8",
                    "errors": "replace",
                },
            )

    @unittest.skipUnless(os.name == "nt", "requires Windows UTF-16 paths")
    def test_initial_install_supports_non_bmp_managed_path(self) -> None:
        release = b"verified release"

        with tempfile.TemporaryDirectory() as temporary_directory:
            managed = (
                Path(temporary_directory)
                / "\U0001f600\U0001f642"
                / "tools"
                / "vks.exe"
            )

            result = self._updater(
                FakeDownloader(make_manifest("1.2.3", release), release),
                ContentVersionRunner({release: "1.2.3"}),
            ).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.UPDATED)
            self.assertEqual(managed.read_bytes(), release)

    @unittest.skipUnless(os.name == "nt", "requires Windows sharing semantics")
    def test_download_cannot_replace_staging_with_an_external_hard_link(
        self,
    ) -> None:
        external_bytes = b"external file must survive"
        release = b"verified release"

        class HardLinkSwapDownloader(FakeDownloader):
            def __init__(self, external: Path) -> None:
                super().__init__(make_manifest("1.2.3", release), release)
                self.external = external

            def download(
                self, manifest: updater.Manifest, destination: Path
            ) -> None:
                self.download_destinations.append(destination)
                destination.unlink()
                os.link(self.external, destination)
                destination.write_bytes(self.binary)

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external = root / "external.exe"
            external.write_bytes(external_bytes)
            managed = root / "tools" / "vks.exe"
            downloader = HardLinkSwapDownloader(external)

            result = self._updater(
                downloader, ContentVersionRunner({release: "1.2.3"})
            ).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertFalse(managed.exists())
            self.assertEqual(external.read_bytes(), external_bytes)
            self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])

    @unittest.skipUnless(os.name == "nt", "requires Windows hard links")
    def test_download_cannot_publish_staging_bytes_through_an_external_hard_link(
        self,
    ) -> None:
        release = b"verified release"

        class ExternalHardLinkDownloader(FakeDownloader):
            def __init__(self, external: Path) -> None:
                super().__init__(make_manifest("1.2.3", release), release)
                self.external = external
                self.link_attempted = False

            def download(
                self, manifest: updater.Manifest, destination: Path
            ) -> None:
                self.link_attempted = True
                os.link(destination, self.external)
                super().download(manifest, destination)

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external = root / "outside-tools.exe"
            managed = root / "tools" / "vks.exe"
            downloader = ExternalHardLinkDownloader(external)

            result = self._updater(
                downloader,
                ContentVersionRunner({release: "1.2.3"}),
            ).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertTrue(downloader.link_attempted)
            self.assertFalse(managed.exists())
            self.assertFalse(external.exists())
            self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])

    @unittest.skipUnless(os.name == "nt", "requires Windows sharing semantics")
    def test_probe_cannot_swap_the_file_object_installed_from_staging(self) -> None:
        release = b"verified release"
        attacker = b"different file object"
        swap_blocked: list[bool] = []

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external = root / "external.exe"
            external.write_bytes(attacker)
            managed = root / "tools" / "vks.exe"

            def swapping_runner(args: list[str], **options: object) -> object:
                executable = Path(args[0])
                content = executable.read_bytes()
                if executable.name.startswith(".vks."):
                    try:
                        executable.unlink()
                        os.link(external, executable)
                    except OSError:
                        swap_blocked.append(True)
                    else:
                        swap_blocked.append(False)
                version = "1.2.3" if content == release else "9.9.9"
                return SimpleNamespace(
                    returncode=0, stdout=f"{version}\n", stderr=""
                )

            result = updater.CliUpdater(
                downloader=FakeDownloader(make_manifest("1.2.3", release), release),
                process_runner=swapping_runner,
                lock_factory=RecordingLockFactory([]),
                replace=os.replace,
            ).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.UPDATED)
            self.assertEqual(managed.read_bytes(), release)
            self.assertEqual(external.read_bytes(), attacker)
            self.assertEqual(swap_blocked, [True])
            self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])

    @unittest.skipUnless(os.name == "nt", "requires Windows sharing semantics")
    def test_probe_rejects_path_swapped_during_handle_transition(self) -> None:
        release = b"verified release"
        attacker = b"unverified executable"
        executed_contents: list[bytes] = []

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external = root / "external.exe"
            external.write_bytes(attacker)
            managed = root / "tools" / "vks.exe"
            original_reopen = updater._reopen_windows_handle
            reopen_count = 0

            def swapping_reopen(
                handle: int, *, access: int, share: int, flags: int
            ) -> int:
                nonlocal reopen_count
                reopen_count += 1
                if reopen_count == 2:
                    staged_paths = list(managed.parent.glob(".vks.*.tmp"))
                    self.assertEqual(len(staged_paths), 1)
                    staged_paths[0].unlink()
                    os.link(external, staged_paths[0])
                return original_reopen(
                    handle, access=access, share=share, flags=flags
                )

            def recording_runner(args: list[str], **options: object) -> object:
                content = Path(args[0]).read_bytes()
                executed_contents.append(content)
                version = "1.2.3" if content == release else "9.9.9"
                return SimpleNamespace(
                    returncode=0, stdout=f"{version}\n", stderr=""
                )

            with patch.object(
                updater, "_reopen_windows_handle", side_effect=swapping_reopen
            ):
                result = updater.CliUpdater(
                    downloader=FakeDownloader(
                        make_manifest("1.2.3", release), release
                    ),
                    process_runner=recording_runner,
                    lock_factory=RecordingLockFactory([]),
                    replace=os.replace,
                ).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertNotIn(attacker, executed_contents)
            self.assertFalse(managed.exists())
            self.assertEqual(external.read_bytes(), attacker)

    def test_managed_file_link_is_rejected_before_network_or_replacement(self) -> None:
        release = b"new cli"
        downloader = FakeDownloader(make_manifest("1.1.0", release), release)
        runner = ContentVersionRunner({b"external cli": "1.0.0", release: "1.1.0"})

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external = root / "external.exe"
            external.write_bytes(b"external cli")
            managed = root / "tools" / "vks.exe"
            managed.parent.mkdir()
            try:
                managed.symlink_to(external)
            except OSError as exc:
                self.skipTest(f"file links are unavailable: {exc}")

            result = self._updater(downloader, runner).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertIsNone(result.executable)
            self.assertTrue(managed.is_symlink())
            self.assertEqual(external.read_bytes(), b"external cli")
            self.assertEqual(downloader.fetch_count, 0)

    def test_managed_directory_link_is_rejected_before_network_or_replacement(self) -> None:
        release = b"new cli"
        downloader = FakeDownloader(make_manifest("1.1.0", release), release)
        runner = ContentVersionRunner({b"external cli": "1.0.0", release: "1.1.0"})

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external_directory = root / "external"
            external_directory.mkdir()
            external = external_directory / "vks.exe"
            external.write_bytes(b"external cli")
            managed_directory = root / "tools"
            try:
                managed_directory.symlink_to(external_directory, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"directory links are unavailable: {exc}")
            managed = managed_directory / "vks.exe"

            result = self._updater(downloader, runner).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertIsNone(result.executable)
            self.assertTrue(managed_directory.is_symlink())
            self.assertEqual(external.read_bytes(), b"external cli")
            self.assertEqual(downloader.fetch_count, 0)

    @unittest.skipUnless(os.name == "nt", "requires Windows directory junctions")
    def test_managed_directory_junction_is_rejected_before_network(self) -> None:
        release = b"new cli"
        downloader = FakeDownloader(make_manifest("1.1.0", release), release)
        runner = ContentVersionRunner({b"external cli": "1.0.0", release: "1.1.0"})

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external_directory = root / "external"
            external_directory.mkdir()
            external = external_directory / "vks.exe"
            external.write_bytes(b"external cli")
            managed_directory = root / "tools"
            junction = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(managed_directory), str(external_directory)],
                capture_output=True,
                text=True,
                check=False,
            )
            if junction.returncode != 0:
                self.skipTest("directory junctions are unavailable")
            managed = managed_directory / "vks.exe"

            result = self._updater(downloader, runner).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertIsNone(result.executable)
            self.assertTrue(managed_directory.is_junction())
            self.assertEqual(external.read_bytes(), b"external cli")
            self.assertEqual(downloader.fetch_count, 0)

    @unittest.skipUnless(os.name == "nt", "requires Windows directory junctions")
    def test_directory_swap_before_lock_cannot_write_outside_managed_tools(
        self,
    ) -> None:
        release = b"new cli"
        downloader = FakeDownloader(make_manifest("1.1.0", release), release)

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            tools = root / "tools"
            tools.mkdir()
            managed = tools / "vks.exe"
            moved_tools = root / "original-tools"
            external = root / "external"
            external.mkdir()

            def swap_then_lock(directory: Path) -> updater.WindowsUpdateLock:
                tools.rename(moved_tools)
                junction = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(tools), str(external)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if junction.returncode != 0:
                    self.skipTest("directory junctions are unavailable")
                return updater.WindowsUpdateLock(directory)

            try:
                result = updater.CliUpdater(
                    downloader=downloader,
                    process_runner=ContentVersionRunner({release: "1.1.0"}),
                    lock_factory=swap_then_lock,
                    replace=os.replace,
                ).ensure(managed)

                self.assertEqual(result.state, updater.UpdateState.FAILED)
                self.assertIsNone(result.executable)
                self.assertEqual(list(external.iterdir()), [])
                self.assertEqual(downloader.fetch_count, 0)
            finally:
                if tools.is_junction():
                    tools.rmdir()
                if moved_tools.exists() and not tools.exists():
                    moved_tools.rename(tools)

    def test_equal_or_newer_valid_local_is_current_without_downloading(self) -> None:
        cases = [("1.2.3", "1.2.3"), ("2.0.0", "1.9.0")]

        for local_version, remote_version in cases:
            with self.subTest(local=local_version, remote=remote_version):
                original = f"local {local_version}".encode("ascii")
                release = f"remote {remote_version}".encode("ascii")
                downloader = FakeDownloader(
                    make_manifest(remote_version, release), release
                )
                runner = ContentVersionRunner({original: local_version})
                with tempfile.TemporaryDirectory() as temporary_directory:
                    managed = Path(temporary_directory) / "tools" / "vks.exe"
                    managed.parent.mkdir()
                    managed.write_bytes(original)

                    result = self._updater(downloader, runner).ensure(managed)

                    self.assertEqual(
                        result,
                        updater.UpdateResult(updater.UpdateState.CURRENT, managed),
                    )
                    self.assertEqual(managed.read_bytes(), original)
                    self.assertEqual(downloader.fetch_count, 1)
                    self.assertEqual(downloader.download_destinations, [])
                    self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])

    def test_newer_remote_replaces_valid_local(self) -> None:
        original = b"old cli"
        release = b"new cli"
        downloader = FakeDownloader(make_manifest("1.1.0", release), release)
        runner = ContentVersionRunner(
            {original: "1.0.0", release: (0, "1.1.0\n", "ignored stderr")}
        )

        with tempfile.TemporaryDirectory() as temporary_directory:
            managed = Path(temporary_directory) / "tools" / "vks.exe"
            managed.parent.mkdir()
            managed.write_bytes(original)

            result = self._updater(downloader, runner).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.UPDATED)
            self.assertEqual(result.executable, managed)
            self.assertEqual(managed.read_bytes(), release)

    def test_invalid_local_is_replaced_by_valid_release(self) -> None:
        invalid = b"broken cli"
        release = b"valid cli"
        downloader = FakeDownloader(make_manifest("1.1.0", release), release)
        runner = ContentVersionRunner(
            {invalid: (1, "1.0.0\n", "error"), release: "1.1.0"}
        )

        with tempfile.TemporaryDirectory() as temporary_directory:
            managed = Path(temporary_directory) / "tools" / "vks.exe"
            managed.parent.mkdir()
            managed.write_bytes(invalid)

            result = self._updater(downloader, runner).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.UPDATED)
            self.assertEqual(managed.read_bytes(), release)

    def test_downloaded_cli_requires_exact_successful_version_stdout(self) -> None:
        original = b"old cli"
        release = b"downloaded cli"
        outcomes = [
            (1, "1.1.0\n", "secret stderr"),
            (0, "1.1.1\n", ""),
            (0, " 1.1.0\n", ""),
            (0, "1.1.0 extra\n", ""),
            (0, "1.1.0\nextra\n", ""),
            subprocess.TimeoutExpired("secret-command", 10),
            OSError("secret process error"),
        ]

        for outcome in outcomes:
            with self.subTest(outcome=outcome):
                downloader = FakeDownloader(
                    make_manifest("1.1.0", release), release
                )
                runner = ContentVersionRunner(
                    {original: "1.0.0", release: outcome}
                )
                with tempfile.TemporaryDirectory() as temporary_directory:
                    managed = Path(temporary_directory) / "tools" / "vks.exe"
                    managed.parent.mkdir()
                    managed.write_bytes(original)

                    result = self._updater(downloader, runner).ensure(managed)

                    self.assertEqual(result.state, updater.UpdateState.FALLBACK)
                    self.assertEqual(managed.read_bytes(), original)
                    self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])
                    self.assertNotIn("secret", result.message)

    def test_update_failures_fallback_and_preserve_valid_original(self) -> None:
        original = b"original bytes that must survive"
        release = b"new cli"

        def cases() -> list[tuple[str, FakeDownloader, object, object]]:
            manifest = make_manifest("1.1.0", release)
            return [
                (
                    "network",
                    FakeDownloader(
                        manifest,
                        release,
                        fetch_error=updater.UpdateError(
                            "https://example.test/file?token=secret"
                        ),
                    ),
                    ContentVersionRunner({original: "1.0.0"}),
                    os.replace,
                ),
                (
                    "manifest",
                    FakeDownloader(
                        manifest,
                        release,
                        fetch_error=updater.UpdateError(
                            "secret malformed manifest"
                        ),
                    ),
                    ContentVersionRunner({original: "1.0.0"}),
                    os.replace,
                ),
                (
                    "download",
                    FakeDownloader(
                        manifest,
                        release,
                        download_error=OSError("secret download failure"),
                    ),
                    ContentVersionRunner(
                        {original: "1.0.0", release: "1.1.0"}
                    ),
                    os.replace,
                ),
                (
                    "replacement",
                    FakeDownloader(manifest, release),
                    ContentVersionRunner(
                        {original: "1.0.0", release: "1.1.0"}
                    ),
                    lambda source, destination: (_ for _ in ()).throw(
                        OSError("secret replacement failure")
                    ),
                ),
            ]

        for name, downloader, runner, replace in cases():
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    managed = Path(temporary_directory) / "tools" / "vks.exe"
                    managed.parent.mkdir()
                    managed.write_bytes(original)

                    result = self._updater(
                        downloader, runner, replace=replace
                    ).ensure(managed)

                    self.assertEqual(result.state, updater.UpdateState.FALLBACK)
                    self.assertEqual(result.executable, managed)
                    self.assertEqual(managed.read_bytes(), original)
                    self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])
                    self.assertNotIn("secret", result.message)
                    self.assertNotIn("?", result.message)

    def test_same_update_failures_fail_without_a_usable_original(self) -> None:
        release = b"new cli"
        manifest = make_manifest("1.1.0", release)
        scenarios = [
            FakeDownloader(
                manifest, release, fetch_error=OSError("secret fetch failure")
            ),
            FakeDownloader(
                manifest, release, download_error=OSError("secret download failure")
            ),
        ]

        for downloader in scenarios:
            with self.subTest(error=downloader.fetch_error or downloader.download_error):
                runner = ContentVersionRunner({release: (1, "1.1.0\n", "secret")})
                with tempfile.TemporaryDirectory() as temporary_directory:
                    managed = Path(temporary_directory) / "tools" / "vks.exe"

                    result = self._updater(downloader, runner).ensure(managed)

                    self.assertEqual(result.state, updater.UpdateState.FAILED)
                    self.assertIsNone(result.executable)
                    self.assertFalse(managed.exists())
                    self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])
                    self.assertNotIn("secret", result.message)

    def test_lock_failure_falls_back_only_when_installed_cli_is_usable(self) -> None:
        release = b"release"
        manifest = make_manifest("1.1.0", release)

        for has_valid_original in [True, False]:
            with self.subTest(has_valid_original=has_valid_original):
                events: list[str] = []
                runner = ContentVersionRunner(
                    {b"valid original": "1.0.0"}, events=events
                )
                lock_factory = RecordingLockFactory(
                    events, enter_error=OSError("secret lock failure")
                )
                with tempfile.TemporaryDirectory() as temporary_directory:
                    managed = Path(temporary_directory) / "tools" / "vks.exe"
                    managed.parent.mkdir()
                    if has_valid_original:
                        managed.write_bytes(b"valid original")
                    result = updater.CliUpdater(
                        downloader=FakeDownloader(manifest, release, events=events),
                        process_runner=runner,
                        lock_factory=lock_factory,
                        replace=os.replace,
                    ).ensure(managed)

                    expected = (
                        updater.UpdateState.FALLBACK
                        if has_valid_original
                        else updater.UpdateState.FAILED
                    )
                    self.assertEqual(result.state, expected)
                    self.assertEqual(events[0], "lock:enter")
                    self.assertNotIn("fetch", events)
                    self.assertNotIn("secret", result.message)

    def test_local_cli_is_reprobed_after_acquiring_lock(self) -> None:
        installed_by_other_process = b"already updated"
        remote = b"same remote"
        manifest = make_manifest("1.1.0", remote)
        events: list[str] = []

        with tempfile.TemporaryDirectory() as temporary_directory:
            managed = Path(temporary_directory) / "tools" / "vks.exe"
            managed.parent.mkdir()

            def install_while_waiting() -> None:
                managed.write_bytes(installed_by_other_process)

            lock_factory = RecordingLockFactory(
                events, on_enter=install_while_waiting
            )
            downloader = FakeDownloader(manifest, remote, events=events)
            runner = ContentVersionRunner(
                {installed_by_other_process: "1.1.0"}, events=events
            )

            result = updater.CliUpdater(
                downloader=downloader,
                process_runner=runner,
                lock_factory=lock_factory,
                replace=os.replace,
            ).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.CURRENT)
            self.assertEqual(downloader.download_destinations, [])
            self.assertEqual(
                events,
                ["lock:enter", "probe:vks.exe", "fetch", "lock:exit"],
            )

    def test_lock_exit_failure_uses_final_installed_cli_state(self) -> None:
        release = b"new installed cli"
        manifest = make_manifest("1.1.0", release)

        for original, exit_error in [
            (None, OSError("secret unlock failure")),
            (b"old valid cli", updater.UpdateError("secret lock release failure")),
        ]:
            with self.subTest(
                has_original=original is not None,
                error=type(exit_error).__name__,
            ):
                versions: dict[bytes, object] = {release: "1.1.0"}
                if original is not None:
                    versions[original] = "1.0.0"
                runner = ContentVersionRunner(versions)

                with tempfile.TemporaryDirectory() as temporary_directory:
                    managed = Path(temporary_directory) / "tools" / "vks.exe"
                    managed.parent.mkdir()
                    if original is not None:
                        managed.write_bytes(original)

                    result = updater.CliUpdater(
                        downloader=FakeDownloader(manifest, release),
                        process_runner=runner,
                        lock_factory=RecordingLockFactory(
                            [],
                            on_exit=lambda error=exit_error: (_ for _ in ()).throw(
                                error
                            ),
                        ),
                        replace=os.replace,
                    ).ensure(managed)

                    self.assertEqual(result.state, updater.UpdateState.FALLBACK)
                    self.assertEqual(result.executable, managed)
                    self.assertEqual(managed.read_bytes(), release)
                    self.assertEqual(Path(runner.calls[-1][0][0]), managed)
                    self.assertEqual(len(runner.calls), 3)
                    self.assertNotIn("secret", result.message)

    def test_dependency_contract_errors_propagate_from_ensure(self) -> None:
        release = b"release"
        manifest = make_manifest("1.1.0", release)

        for error in [
            AssertionError("dependency assertion"),
            TypeError("dependency contract"),
        ]:
            with self.subTest(error=type(error).__name__):
                downloader = FakeDownloader(
                    manifest, release, fetch_error=error
                )
                with tempfile.TemporaryDirectory() as temporary_directory:
                    managed = Path(temporary_directory) / "tools" / "vks.exe"

                    with self.assertRaises(type(error)):
                        self._updater(
                            downloader, ContentVersionRunner({})
                        ).ensure(managed)

        with tempfile.TemporaryDirectory() as temporary_directory:
            managed = Path(temporary_directory) / "tools" / "vks.exe"
            malformed_runner = lambda args, **options: object()
            with self.assertRaises(AttributeError):
                self._updater(
                    FakeDownloader(manifest, release), malformed_runner
                ).ensure(managed)

    def test_each_update_stage_fails_without_a_valid_original(self) -> None:
        release = b"new cli"
        manifest = make_manifest("1.1.0", release)

        def raising_replace(source: Path, destination: Path) -> None:
            raise OSError("secret replacement failure")

        cases = [
            (
                "manifest",
                FakeDownloader(
                    manifest,
                    release,
                    fetch_error=updater.UpdateError("secret manifest failure"),
                ),
                ContentVersionRunner({release: "1.1.0"}),
                os.replace,
            ),
            (
                "temporary probe exit",
                FakeDownloader(manifest, release),
                ContentVersionRunner({release: (1, "1.1.0\n", "secret")}),
                os.replace,
            ),
            (
                "temporary probe stdout",
                FakeDownloader(manifest, release),
                ContentVersionRunner({release: (0, "1.1.1\n", "")}),
                os.replace,
            ),
            (
                "replacement",
                FakeDownloader(manifest, release),
                ContentVersionRunner({release: "1.1.0"}),
                raising_replace,
            ),
        ]

        for name, downloader, runner, replace in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    managed = Path(temporary_directory) / "tools" / "vks.exe"

                    result = self._updater(
                        downloader, runner, replace=replace
                    ).ensure(managed)

                    self.assertEqual(result.state, updater.UpdateState.FAILED)
                    self.assertIsNone(result.executable)
                    self.assertFalse(managed.exists())
                    self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])
                    self.assertNotIn("secret", result.message)

    def test_cleanup_removes_only_the_owned_staging_file(self) -> None:
        release = b"partial release"
        manifest = make_manifest("1.1.0", release)
        downloader = FakeDownloader(
            manifest,
            release,
            download_error=OSError("download failed"),
        )

        with tempfile.TemporaryDirectory() as temporary_directory:
            tools = Path(temporary_directory) / "tools"
            tools.mkdir()
            managed = tools / "vks.exe"
            unrelated = tools / ".vks.not-owned.tmp"
            unrelated.write_bytes(b"keep me")

            result = self._updater(
                downloader, ContentVersionRunner({})
            ).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertEqual(unrelated.read_bytes(), b"keep me")
            self.assertFalse(downloader.download_destinations[0].exists())

    def test_owned_staging_file_is_cleaned_before_lock_release(self) -> None:
        release = b"partial release"
        manifest = make_manifest("1.1.0", release)
        downloader = FakeDownloader(
            manifest, release, download_error=OSError("download failed")
        )
        events: list[str] = []
        staged_exists_at_unlock: list[bool] = []

        with tempfile.TemporaryDirectory() as temporary_directory:
            tools = Path(temporary_directory) / "tools"
            managed = tools / "vks.exe"

            def record_cleanup_state() -> None:
                staged_exists_at_unlock.append(
                    bool(list(tools.glob(".vks.*.tmp")))
                )

            result = updater.CliUpdater(
                downloader=downloader,
                process_runner=ContentVersionRunner({}),
                lock_factory=RecordingLockFactory(
                    events, on_exit=record_cleanup_state
                ),
                replace=os.replace,
            ).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertEqual(staged_exists_at_unlock, [False])

    def test_replace_dependency_is_the_only_installed_path_mutation(self) -> None:
        original = b"original"
        release = b"release"
        manifest = make_manifest("1.1.0", release)
        replace_calls: list[tuple[Path, Path, bytes]] = []

        def observe_replace(source: Path, destination: Path) -> None:
            replace_calls.append((source, destination, source.read_bytes()))
            os.replace(source, destination)

        with tempfile.TemporaryDirectory() as temporary_directory:
            managed = Path(temporary_directory) / "tools" / "vks.exe"
            managed.parent.mkdir()
            managed.write_bytes(original)
            result = self._updater(
                FakeDownloader(manifest, release),
                ContentVersionRunner({original: "1.0.0", release: "1.1.0"}),
                replace=observe_replace,
            ).ensure(managed)

            self.assertEqual(result.state, updater.UpdateState.UPDATED)
            self.assertEqual(managed.read_bytes(), release)
            self.assertEqual(len(replace_calls), 1)
            source, destination, staged_bytes = replace_calls[0]
            self.assertEqual(source.parent, managed.parent)
            self.assertEqual(destination, managed)
            self.assertEqual(staged_bytes, release)
            self.assertFalse(source.exists())

    def test_production_factory_uses_runtime_dependencies(self) -> None:
        instance = updater.CliUpdater.production()

        self.assertIsInstance(instance._downloader, updater.UrlDownloader)
        self.assertIs(instance._process_runner, subprocess.run)
        self.assertIs(instance._replace, os.replace)
        self.assertIs(instance._lock_factory, updater.WindowsUpdateLock)


class WindowsUpdateLockTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "requires Windows file handles")
    def test_lock_rejects_a_hard_link_without_modifying_its_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            tools = root / "tools"
            tools.mkdir()
            external = root / "external-lock"
            external.touch()
            lock_path = tools / ".vks-update.lock"
            os.link(external, lock_path)

            with self.assertRaises(updater.UpdateError):
                with updater.WindowsUpdateLock(tools):
                    pass

            self.assertEqual(external.read_bytes(), b"")

    def test_lock_file_close_failure_still_releases_the_directory_handle(self) -> None:
        class FailingClose:
            def close(self) -> None:
                raise OSError("close failed")

        lock = updater.WindowsUpdateLock(Path("tools"), msvcrt_module=FakeMsvcrt())
        lock._file = FailingClose()
        lock._directory_handle = 123

        with (
            patch.object(updater, "_close_windows_handle") as close_handle,
            self.assertRaisesRegex(OSError, "close failed"),
        ):
            lock._close()

        close_handle.assert_called_once_with(123)
        self.assertIsNone(lock._file)
        self.assertIsNone(lock._directory_handle)

    @unittest.skipUnless(os.name == "nt", "requires Windows directory handles")
    def test_lock_rejects_a_directory_junction_without_writing_through_it(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external = root / "external"
            external.mkdir()
            tools = root / "tools"
            junction = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(tools), str(external)],
                capture_output=True,
                text=True,
                check=False,
            )
            if junction.returncode != 0:
                self.skipTest("directory junctions are unavailable")

            with self.assertRaises(updater.UpdateError):
                with updater.WindowsUpdateLock(tools):
                    pass

            self.assertFalse((external / ".vks-update.lock").exists())

    @unittest.skipUnless(os.name == "nt", "requires Windows directory handles")
    def test_lock_pins_the_directory_identity_until_exit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            tools = root / "tools"
            moved = root / "moved-tools"
            tools.mkdir()

            try:
                with updater.WindowsUpdateLock(tools):
                    with self.assertRaises(OSError):
                        tools.rename(moved)
            finally:
                if moved.exists() and not tools.exists():
                    moved.rename(tools)

            tools.rename(moved)

    def test_contention_proxy_records_only_failed_nonblocking_lock(self) -> None:
        context = multiprocessing.get_context("spawn")
        contention_observed = context.Event()
        successful = FakeMsvcrt()
        proxy = ContentionMsvcrtProxy(successful, contention_observed)

        with tempfile.TemporaryFile() as lock_file:
            proxy.locking(lock_file.fileno(), successful.LK_NBLCK, 1)
            proxy.locking(lock_file.fileno(), successful.LK_UNLCK, 1)
            self.assertFalse(contention_observed.is_set())

            failing = FakeMsvcrt(OSError("busy"))
            proxy = ContentionMsvcrtProxy(failing, contention_observed)
            with self.assertRaises(OSError):
                proxy.locking(lock_file.fileno(), failing.LK_NBLCK, 1)

        self.assertTrue(contention_observed.is_set())
        contention_observed.clear()
        failing_unlock = FakeMsvcrt(unlock_error=OSError("unlock failure"))
        proxy = ContentionMsvcrtProxy(failing_unlock, contention_observed)
        with tempfile.TemporaryFile() as lock_file:
            with self.assertRaises(OSError):
                proxy.locking(lock_file.fileno(), failing_unlock.LK_UNLCK, 1)
        self.assertFalse(contention_observed.is_set())

    def test_lock_creates_byte_retries_from_offset_zero_then_unlocks(self) -> None:
        fake_msvcrt = FakeMsvcrt(OSError("busy"), None)
        clock = FakeClock()

        with tempfile.TemporaryDirectory() as temporary_directory:
            tools = Path(temporary_directory) / "tools"
            tools.mkdir()
            lock_path = tools / ".vks-update.lock"

            with updater.WindowsUpdateLock(
                tools,
                timeout=1.0,
                poll_interval=0.1,
                msvcrt_module=fake_msvcrt,
                monotonic=clock.monotonic,
                sleep=clock.sleep,
            ):
                self.assertEqual(lock_path.read_bytes(), b"\0")

            self.assertEqual(clock.sleeps, [0.1])
            self.assertEqual(
                [mode for _, mode, _, _ in fake_msvcrt.calls],
                [fake_msvcrt.LK_NBLCK, fake_msvcrt.LK_NBLCK, fake_msvcrt.LK_UNLCK],
            )
            self.assertTrue(all(count == 1 for _, _, count, _ in fake_msvcrt.calls))
            self.assertTrue(all(offset == 0 for _, _, _, offset in fake_msvcrt.calls))

    def test_lock_timeout_closes_handle_and_is_reusable(self) -> None:
        fake_msvcrt = FakeMsvcrt(
            OSError("busy"), OSError("busy"), OSError("busy")
        )
        clock = FakeClock()

        with tempfile.TemporaryDirectory() as temporary_directory:
            tools = Path(temporary_directory)
            lock = updater.WindowsUpdateLock(
                tools,
                timeout=0.2,
                poll_interval=0.1,
                msvcrt_module=fake_msvcrt,
                monotonic=clock.monotonic,
                sleep=clock.sleep,
            )

            with self.assertRaises(updater.UpdateError) as context:
                lock.__enter__()

            self.assertNotIn("busy", str(context.exception))
            self.assertIsNone(lock._file)
            self.assertEqual(clock.sleeps, [0.1, 0.1])
            self.assertNotIn(
                fake_msvcrt.LK_UNLCK,
                [mode for _, mode, _, _ in fake_msvcrt.calls],
            )

    def test_lock_releases_and_closes_when_body_raises(self) -> None:
        fake_msvcrt = FakeMsvcrt()
        with tempfile.TemporaryDirectory() as temporary_directory:
            lock = updater.WindowsUpdateLock(
                Path(temporary_directory), msvcrt_module=fake_msvcrt
            )

            with self.assertRaisesRegex(RuntimeError, "body failure"):
                with lock:
                    raise RuntimeError("body failure")

            self.assertIsNone(lock._file)
            self.assertEqual(
                [mode for _, mode, _, _ in fake_msvcrt.calls],
                [fake_msvcrt.LK_NBLCK, fake_msvcrt.LK_UNLCK],
            )

    def test_non_windows_default_lock_is_importable_noop(self) -> None:
        if os.name == "nt":
            self.skipTest("non-Windows behavior")
        with tempfile.TemporaryDirectory() as temporary_directory:
            tools = Path(temporary_directory)
            with updater.WindowsUpdateLock(tools):
                pass

    @unittest.skipUnless(os.name == "nt", "requires Windows byte-range locks")
    def test_two_processes_converge_with_one_download(self) -> None:
        context = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            managed = directory / "tools" / "vks.exe"
            marker = directory / "downloads.txt"
            ready = [context.Event(), context.Event()]
            start = context.Event()
            first_lock_acquired = context.Event()
            contention_observed = context.Event()
            results = context.Queue()
            processes = [
                context.Process(
                    target=concurrent_update_worker,
                    args=(
                        role,
                        str(managed),
                        str(marker),
                        ready[role],
                        start,
                        first_lock_acquired,
                        contention_observed,
                        results,
                    ),
                )
                for role in range(2)
            ]

            for process in processes:
                process.start()
            self.assertTrue(all(event.wait(timeout=5) for event in ready))
            start.set()
            for process in processes:
                process.join(timeout=15)

            self.assertTrue(all(not process.is_alive() for process in processes))
            self.assertEqual([process.exitcode for process in processes], [0, 0])
            states = sorted(results.get(timeout=2) for _ in range(2))
            self.assertEqual(states, ["current", "updated"])
            self.assertTrue(contention_observed.is_set())
            self.assertEqual(marker.read_bytes(), b"download\n")
            self.assertEqual(managed.read_bytes(), b"concurrent release")
            self.assertEqual(list(managed.parent.glob(".vks.*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
