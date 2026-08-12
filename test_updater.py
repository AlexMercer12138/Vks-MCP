import json
import unittest

import updater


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
        ]

        for value in rejected:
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

    def test_parse_manifest_rejects_invalid_utf8(self) -> None:
        with self.assertRaises(ValueError):
            updater.parse_manifest(b"\xff")

    def test_parse_manifest_rejects_invalid_json(self) -> None:
        with self.assertRaises(ValueError):
            updater.parse_manifest(b"{")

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


if __name__ == "__main__":
    unittest.main()
