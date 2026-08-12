import hashlib
import http.client
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import updater


class FakeHttpResponse:
    def __init__(
        self,
        data: bytes | str,
        url: str,
        *,
        read_error: BaseException | None = None,
    ) -> None:
        self._stream = io.BytesIO(data) if isinstance(data, bytes) else None
        self._data = data
        self._url = url
        self._read_error = read_error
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

    def test_fetch_manifest_uses_bounded_https_json_request(self) -> None:
        response = FakeHttpResponse(self._manifest_bytes(), updater.MANIFEST_URL)
        opener = CapturingOpener(response)

        manifest = updater.UrlDownloader(open_url=opener).fetch_manifest()

        self.assertEqual(manifest, self._manifest())
        request, timeout = opener.calls[0]
        self.assertTrue(request.full_url.startswith("https://"))
        self.assertEqual(request.full_url, updater.MANIFEST_URL)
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
            b" " * (updater.MAX_MANIFEST_BYTES + 1), updater.MANIFEST_URL
        )

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).fetch_manifest()

        self.assertTrue(response.closed)

    def test_fetch_manifest_normalizes_parse_failure_without_raw_content(self) -> None:
        secret = "raw-secret-that-must-not-leak"
        response = FakeHttpResponse(secret.encode("ascii"), updater.MANIFEST_URL)

        with self.assertRaises(updater.UpdateError) as context:
            updater.UrlDownloader(CapturingOpener(response)).fetch_manifest()

        self.assertNotIn(secret, str(context.exception))
        self.assertTrue(response.closed)

    def test_fetch_manifest_rejects_non_https_request_before_network(self) -> None:
        opener = CapturingOpener()

        with patch.object(updater, "MANIFEST_URL", "http://example.test/manifest.json"):
            with self.assertRaises(updater.UpdateError):
                updater.UrlDownloader(opener).fetch_manifest()

        self.assertEqual(opener.calls, [])

    def test_fetch_manifest_rejects_non_https_redirect_and_closes_response(self) -> None:
        response = FakeHttpResponse(
            self._manifest_bytes(), "http://example.test/manifest.json"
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
                with self.assertRaises(updater.UpdateError) as context:
                    updater.UrlDownloader(CapturingOpener(failure)).fetch_manifest()

                message = str(context.exception)
                self.assertNotIn("secret", message)
                self.assertNotIn("?", message)

    def test_fetch_manifest_normalizes_read_failure_and_closes_response(self) -> None:
        response = FakeHttpResponse(
            b"",
            updater.MANIFEST_URL,
            read_error=http.client.IncompleteRead(b"secret", 10),
        )

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).fetch_manifest()

        self.assertTrue(response.closed)

    def test_fetch_manifest_normalizes_malformed_response_and_closes_it(self) -> None:
        response = FakeHttpResponse("not bytes", updater.MANIFEST_URL)

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).fetch_manifest()

        self.assertTrue(response.closed)

    def test_download_streams_valid_binary_with_asset_headers(self) -> None:
        asset_url = f"{updater.LATEST_BASE_URL}/{updater.EXPECTED_ASSET}"
        response = FakeHttpResponse(self.BINARY, asset_url)
        opener = CapturingOpener(response)
        destination = TrackingDestination()

        updater.UrlDownloader(opener).download(self._manifest(), destination)

        request, timeout = opener.calls[0]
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
        asset_url = f"{updater.LATEST_BASE_URL}/{updater.EXPECTED_ASSET}"
        response = FakeHttpResponse(self.BINARY, asset_url)
        destination = TrackingDestination()
        destination.output = ShortWritingOutput()

        updater.UrlDownloader(CapturingOpener(response)).download(
            self._manifest(), destination
        )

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
        asset_url = f"{updater.LATEST_BASE_URL}/{updater.EXPECTED_ASSET}"

        for result in invalid_results:
            with self.subTest(result=result):
                response = FakeHttpResponse(self.BINARY, asset_url)
                destination = TrackingDestination()
                destination.output = InvalidResultOutput(result)

                with self.assertRaises(updater.UpdateError):
                    updater.UrlDownloader(CapturingOpener(response)).download(
                        self._manifest(), destination
                    )

                self.assertTrue(response.closed)
                self.assertTrue(destination.output.was_closed)

    def test_download_rejects_response_larger_than_declared_size(self) -> None:
        data = b"declared-size" + b"!"
        manifest = self._manifest(
            size=len(data) - 1, sha256=hashlib.sha256(data[:-1]).hexdigest()
        )
        asset_url = f"{updater.LATEST_BASE_URL}/{updater.EXPECTED_ASSET}"
        response = FakeHttpResponse(data, asset_url)
        destination = TrackingDestination()

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).download(
                manifest, destination
            )

        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_rejects_response_smaller_than_declared_size(self) -> None:
        data = b"incomplete"
        manifest = self._manifest(
            size=len(data) + 1, sha256=hashlib.sha256(data).hexdigest()
        )
        asset_url = f"{updater.LATEST_BASE_URL}/{updater.EXPECTED_ASSET}"
        response = FakeHttpResponse(data, asset_url)
        destination = TrackingDestination()

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).download(
                manifest, destination
            )

        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_rejects_declared_over_max_before_network_or_destination(self) -> None:
        opener = CapturingOpener()
        destination = TrackingDestination()
        manifest = self._manifest(size=updater.MAX_EXECUTABLE_BYTES + 1)

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(opener).download(manifest, destination)

        self.assertEqual(opener.calls, [])
        self.assertEqual(destination.open_calls, [])

    def test_download_revalidates_expected_asset_at_boundary(self) -> None:
        opener = CapturingOpener()
        destination = TrackingDestination()

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(opener).download(
                self._manifest(asset="../vks.exe"), destination
            )

        self.assertEqual(opener.calls, [])
        self.assertEqual(destination.open_calls, [])

    def test_download_rejects_sha256_mismatch(self) -> None:
        asset_url = f"{updater.LATEST_BASE_URL}/{updater.EXPECTED_ASSET}"
        response = FakeHttpResponse(self.BINARY, asset_url)
        destination = TrackingDestination()

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).download(
                self._manifest(sha256="0" * 64), destination
            )

        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_rejects_non_https_redirect_and_closes_resources(self) -> None:
        response = FakeHttpResponse(
            self.BINARY, "http://example.test/vks-win-x64.exe"
        )
        destination = TrackingDestination()

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).download(
                self._manifest(), destination
            )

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
                with self.assertRaises(updater.UpdateError) as context:
                    updater.UrlDownloader(CapturingOpener(failure)).download(
                        self._manifest(), TrackingDestination()
                    )

                message = str(context.exception)
                self.assertNotIn("secret", message)
                self.assertNotIn("?", message)

    def test_download_normalizes_read_failure_and_closes_resources(self) -> None:
        asset_url = f"{updater.LATEST_BASE_URL}/{updater.EXPECTED_ASSET}"
        response = FakeHttpResponse(
            b"", asset_url, read_error=http.client.IncompleteRead(b"secret", 10)
        )
        destination = TrackingDestination()

        with self.assertRaises(updater.UpdateError):
            updater.UrlDownloader(CapturingOpener(response)).download(
                self._manifest(), destination
            )

        self.assertTrue(response.closed)
        self.assertTrue(destination.output.was_closed)

    def test_download_normalizes_destination_failures_and_closes_resources(self) -> None:
        asset_url = f"{updater.LATEST_BASE_URL}/{updater.EXPECTED_ASSET}"
        cases = [
            TrackingDestination(open_error=OSError("open secret")),
            TrackingDestination(write_error=OSError("write secret")),
        ]

        for destination in cases:
            with self.subTest(open_error=destination.open_error is not None):
                response = FakeHttpResponse(self.BINARY, asset_url)
                with self.assertRaises(updater.UpdateError) as context:
                    updater.UrlDownloader(CapturingOpener(response)).download(
                        self._manifest(), destination
                    )

                self.assertNotIn("secret", str(context.exception))
                self.assertTrue(response.closed)
                if destination.open_error is None:
                    self.assertTrue(destination.output.was_closed)

    def test_download_writes_only_to_caller_provided_destination(self) -> None:
        data = b"provided destination only"
        manifest = self._manifest(
            size=len(data), sha256=hashlib.sha256(data).hexdigest()
        )
        asset_url = f"{updater.LATEST_BASE_URL}/{updater.EXPECTED_ASSET}"

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            destination = directory / "staged.bin"
            updater.UrlDownloader(
                CapturingOpener(FakeHttpResponse(data, asset_url))
            ).download(manifest, destination)

            self.assertEqual(destination.read_bytes(), data)
            self.assertFalse((directory / "tools" / "vks.exe").exists())


if __name__ == "__main__":
    unittest.main()
