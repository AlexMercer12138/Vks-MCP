import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import updater
import vks


class VksDiscoveryTests(unittest.TestCase):
    def test_managed_vks_path_is_repository_tools_executable(self) -> None:
        self.assertEqual(
            vks.managed_vks_path(),
            Path(vks.__file__).resolve().parent / "tools" / "vks.exe",
        )

    def test_explicit_path_expands_environment_and_user_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            executable = Path(temporary_directory) / "bin" / "vks.exe"
            executable.parent.mkdir()
            executable.touch()
            environment = {
                "VKS_ROOT": temporary_directory,
                "VKS_PATH": "$VKS_ROOT/bin/../bin/vks.exe",
            }

            with patch.dict(os.environ, environment, clear=True):
                self.assertEqual(vks.find_vks(), str(executable.resolve()))

    def test_explicit_path_expands_home_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            executable = Path(temporary_directory) / "vks.exe"
            executable.touch()
            environment = {
                "HOME": temporary_directory,
                "USERPROFILE": temporary_directory,
                "VKS_PATH": "~/vks.exe",
            }

            with patch.dict(os.environ, environment, clear=True):
                self.assertEqual(vks.find_vks(), str(executable.resolve()))

    def test_explicit_missing_path_never_falls_through(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            managed = root / "tools" / "vks.exe"
            managed.parent.mkdir()
            managed.touch()
            missing = root / "missing.exe"

            with (
                patch.dict(os.environ, {"VKS_PATH": str(missing)}, clear=True),
                patch.object(vks, "managed_vks_path", return_value=managed),
                patch.object(vks.shutil, "which", return_value="path-vks.exe") as which,
            ):
                with self.assertRaisesRegex(
                    FileNotFoundError, "VKS_PATH.*does not point to a file"
                ):
                    vks.find_vks()

            which.assert_not_called()

    def test_explicit_directory_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patch.dict(
                os.environ, {"VKS_PATH": temporary_directory}, clear=True
            ):
                with self.assertRaisesRegex(
                    FileNotFoundError, "VKS_PATH.*does not point to a file"
                ):
                    vks.find_vks()

    def test_managed_executable_precedes_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            managed = Path(temporary_directory) / "tools" / "vks.exe"
            managed.parent.mkdir()
            managed.touch()

            with (
                patch.dict(os.environ, {}, clear=True),
                patch.object(vks, "managed_vks_path", return_value=managed),
                patch.object(vks.shutil, "which", return_value="path-vks.exe") as which,
            ):
                self.assertEqual(vks.find_vks(), str(managed))

            which.assert_not_called()

    def test_path_checks_vks_before_vks_exe(self) -> None:
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(
                vks, "managed_vks_path", return_value=Path("missing-managed.exe")
            ),
            patch.object(vks.shutil, "which", return_value="path-vks") as which,
        ):
            self.assertEqual(vks.find_vks(), "path-vks")

        which.assert_called_once_with("vks")

    def test_path_falls_back_to_vks_exe(self) -> None:
        def find_on_path(name: str) -> str | None:
            return "path-vks.exe" if name == "vks.exe" else None

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(
                vks, "managed_vks_path", return_value=Path("missing-managed.exe")
            ),
            patch.object(vks.shutil, "which", side_effect=find_on_path) as which,
        ):
            self.assertEqual(vks.find_vks(), "path-vks.exe")

        self.assertEqual([call.args for call in which.call_args_list], [("vks",), ("vks.exe",)])

    def test_legacy_development_candidate_is_retained(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            module_directory = root / "mcp"
            module_directory.mkdir()
            legacy = root / "publish" / "vks-win-x64" / "vks.exe"
            legacy.parent.mkdir(parents=True)
            legacy.touch()

            with (
                patch.dict(os.environ, {}, clear=True),
                patch.object(vks, "__file__", str(module_directory / "vks.py")),
                patch.object(vks.shutil, "which", return_value=None),
            ):
                self.assertTrue(Path(vks.find_vks()).samefile(legacy))


class ManagedCliStartupPolicyTests(unittest.TestCase):
    def assert_sanitized_result(
        self,
        operation: object,
        *,
        expected_state: updater.UpdateState,
        secret: str,
    ) -> updater.UpdateResult:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            result = operation()

        self.assertEqual(result.state, expected_state)
        self.assertNotIn(secret, result.message)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")
        return result

    def _ensure(
        self,
        managed: Path,
        environment: dict[str, str],
        *,
        platform_name: str,
        usable: bool = False,
        production: object | None = None,
    ) -> tuple[updater.UpdateResult, Mock, Mock]:
        production_factory = Mock(return_value=production)
        probe = Mock(return_value=usable)
        with (
            patch.dict(os.environ, environment, clear=True),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(updater.CliUpdater, "production", production_factory),
            patch("updater._probe_cli", probe, create=True),
        ):
            result = updater.ensure_managed_cli(platform_name=platform_name)
        return result, production_factory, probe

    def test_unset_vks_path_delegates_once_on_windows(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        expected = updater.UpdateResult(updater.UpdateState.CURRENT, managed)
        instance = Mock()
        instance.ensure.return_value = expected

        result, production, probe = self._ensure(
            managed, {}, platform_name="nt", production=instance
        )

        self.assertEqual(result, expected)
        production.assert_called_once_with()
        instance.ensure.assert_called_once_with(managed)
        probe.assert_not_called()

    def test_equivalent_managed_vks_path_enables_updates(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        alternate_spelling = managed.parent / ".." / "tools" / "vks.exe"
        expected = updater.UpdateResult(updater.UpdateState.CURRENT, managed)
        instance = Mock()
        instance.ensure.return_value = expected

        result, production, _ = self._ensure(
            managed,
            {"VKS_PATH": str(alternate_spelling), "VKS_AUTO_UPDATE": "1"},
            platform_name="nt",
            production=instance,
        )

        self.assertEqual(result, expected)
        production.assert_called_once_with()
        instance.ensure.assert_called_once_with(managed)

    def test_expanded_managed_vks_path_enables_updates(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            managed = Path(temporary_directory) / "tools" / "vks.exe"
            expected = updater.UpdateResult(updater.UpdateState.CURRENT, managed)
            instance = Mock()
            instance.ensure.return_value = expected

            result, production, _ = self._ensure(
                managed,
                {
                    "VKS_ROOT": temporary_directory,
                    "VKS_PATH": "$VKS_ROOT/tools/vks.exe",
                },
                platform_name="nt",
                production=instance,
            )

        self.assertEqual(result, expected)
        production.assert_called_once_with()
        instance.ensure.assert_called_once_with(managed)

    def test_managed_file_link_fails_before_constructing_the_updater(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external = root / "external.exe"
            external.touch()
            managed = root / "tools" / "vks.exe"
            managed.parent.mkdir()
            try:
                managed.symlink_to(external)
            except OSError as exc:
                self.skipTest(f"file links are unavailable: {exc}")

            result, production, probe = self._ensure(
                managed, {}, platform_name="nt", usable=True
            )

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertIsNone(result.executable)
            production.assert_not_called()
            probe.assert_not_called()

    def test_managed_directory_link_fails_before_constructing_the_updater(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external_directory = root / "external"
            external_directory.mkdir()
            (external_directory / "vks.exe").touch()
            managed_directory = root / "tools"
            try:
                managed_directory.symlink_to(external_directory, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"directory links are unavailable: {exc}")
            managed = managed_directory / "vks.exe"

            result, production, probe = self._ensure(
                managed, {}, platform_name="nt", usable=True
            )

            self.assertEqual(result.state, updater.UpdateState.FAILED)
            self.assertIsNone(result.executable)
            production.assert_not_called()
            probe.assert_not_called()

    def test_custom_vks_path_skips_managed_network_update(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            external = Path(temporary_directory) / "external.exe"
            external.touch()
            managed = Path(temporary_directory) / "tools" / "vks.exe"

            result, production, probe = self._ensure(
                managed,
                {"VKS_PATH": str(external)},
                platform_name="nt",
            )

            self.assertEqual(result.state, updater.UpdateState.SKIPPED)
            self.assertTrue(result.executable.samefile(external))
        production.assert_not_called()
        probe.assert_not_called()

    def test_missing_custom_vks_path_fails_without_network(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            missing = Path(temporary_directory) / "missing.exe"
            managed = Path(temporary_directory) / "tools" / "vks.exe"

            result, production, probe = self._ensure(
                managed,
                {"VKS_PATH": str(missing)},
                platform_name="nt",
            )

        self.assertEqual(result.state, updater.UpdateState.FAILED)
        self.assertIsNone(result.executable)
        self.assertNotIn(str(missing), result.message)
        production.assert_not_called()
        probe.assert_not_called()

    def test_exact_zero_disables_network_with_usable_managed_cli(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()

        result, production, probe = self._ensure(
            managed,
            {"VKS_AUTO_UPDATE": "0"},
            platform_name="nt",
            usable=True,
        )

        self.assertEqual(result.state, updater.UpdateState.SKIPPED)
        self.assertEqual(result.executable, managed)
        production.assert_not_called()
        probe.assert_called_once_with(managed)

    def test_exact_zero_fails_without_usable_managed_cli(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()

        result, production, probe = self._ensure(
            managed,
            {"VKS_AUTO_UPDATE": "0"},
            platform_name="nt",
            usable=False,
        )

        self.assertEqual(result.state, updater.UpdateState.FAILED)
        self.assertIsNone(result.executable)
        production.assert_not_called()
        probe.assert_called_once_with(managed)

    def test_values_other_than_exact_zero_leave_updates_enabled(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        expected = updater.UpdateResult(updater.UpdateState.CURRENT, managed)
        instance = Mock()
        instance.ensure.return_value = expected

        result, production, probe = self._ensure(
            managed,
            {"VKS_AUTO_UPDATE": "00"},
            platform_name="nt",
            production=instance,
        )

        self.assertEqual(result, expected)
        production.assert_called_once_with()
        probe.assert_not_called()

    def test_non_windows_skips_when_managed_cli_is_usable(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()

        with patch.object(vks, "find_vks", return_value=str(managed)) as find_vks:
            result, production, probe = self._ensure(
                managed, {}, platform_name="posix", usable=True
            )

        self.assertEqual(result.state, updater.UpdateState.SKIPPED)
        self.assertEqual(result.executable, managed)
        production.assert_not_called()
        probe.assert_called_once_with(managed)
        find_vks.assert_called_once_with()

    def test_non_windows_uses_a_valid_cli_from_the_normal_locator(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        external = Path("path/vks").resolve()

        with patch.object(vks, "find_vks", return_value=str(external)) as find_vks:
            result, production, probe = self._ensure(
                managed, {}, platform_name="posix", usable=True
            )

        self.assertEqual(result.state, updater.UpdateState.SKIPPED)
        self.assertEqual(result.executable, external)
        production.assert_not_called()
        probe.assert_called_once_with(external)
        find_vks.assert_called_once_with()

    def test_non_windows_ignores_an_unsafe_managed_path_when_locator_is_valid(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            external = root / "path" / "vks"
            external.parent.mkdir()
            external.touch()
            managed = root / "tools" / "vks.exe"
            managed.parent.mkdir()
            try:
                managed.symlink_to(root / "missing.exe")
            except OSError as exc:
                self.skipTest(f"file links are unavailable: {exc}")

            with patch.object(vks, "find_vks", return_value=str(external)) as find_vks:
                result, production, probe = self._ensure(
                    managed, {}, platform_name="posix", usable=True
                )

        self.assertEqual(result.state, updater.UpdateState.SKIPPED)
        self.assertEqual(result.executable, external)
        production.assert_not_called()
        probe.assert_called_once_with(external)
        find_vks.assert_called_once_with()

    def test_non_windows_disabled_update_still_uses_the_normal_locator(self) -> None:
        managed = Path("missing/tools/vks.exe").resolve()
        external = Path("path/vks").resolve()

        with (
            patch.dict(os.environ, {"VKS_AUTO_UPDATE": "0"}, clear=True),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(vks, "find_vks", return_value=str(external)) as find_vks,
            patch.object(updater.CliUpdater, "production") as production,
            patch.object(
                updater, "_probe_cli", side_effect=lambda path: path == external
            ) as probe,
        ):
            result = updater.ensure_managed_cli(platform_name="posix")

        self.assertEqual(result.state, updater.UpdateState.SKIPPED)
        self.assertEqual(result.executable, external)
        production.assert_not_called()
        probe.assert_called_once_with(external)
        find_vks.assert_called_once_with()

    def test_non_windows_fails_when_the_normal_locator_finds_no_cli(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(vks, "find_vks", side_effect=FileNotFoundError) as find_vks,
            patch.object(updater.CliUpdater, "production") as production,
            patch.object(updater, "_probe_cli") as probe,
        ):
            result = updater.ensure_managed_cli(platform_name="posix")

        self.assertEqual(result.state, updater.UpdateState.FAILED)
        self.assertIsNone(result.executable)
        production.assert_not_called()
        probe.assert_not_called()
        find_vks.assert_called_once_with()

    def test_unexpected_updater_error_uses_fresh_probe_and_sanitized_fallback(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        instance = Mock()
        instance.ensure.side_effect = RuntimeError("secret updater detail")

        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            result, production, probe = self._ensure(
                managed,
                {},
                platform_name="nt",
                usable=True,
                production=instance,
            )

        self.assertEqual(result.state, updater.UpdateState.FALLBACK)
        self.assertEqual(result.executable, managed)
        self.assertNotIn("secret updater detail", result.message)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")
        production.assert_called_once_with()
        probe.assert_called_once_with(managed)

    def test_unexpected_updater_error_fails_when_fresh_probe_is_invalid(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        instance = Mock()
        instance.ensure.side_effect = RuntimeError("secret updater detail")

        result, _, probe = self._ensure(
            managed,
            {},
            platform_name="nt",
            usable=False,
            production=instance,
        )

        self.assertEqual(result.state, updater.UpdateState.FAILED)
        self.assertIsNone(result.executable)
        self.assertNotIn("secret updater detail", result.message)
        probe.assert_called_once_with(managed)

    def test_managed_path_helper_error_is_sanitized_failure(self) -> None:
        secret = "secret managed helper detail"
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(
                vks, "managed_vks_path", side_effect=RuntimeError(secret)
            ) as managed_path,
            patch.object(updater, "_probe_cli") as probe,
        ):
            result = self.assert_sanitized_result(
                lambda: updater.ensure_managed_cli(platform_name="nt"),
                expected_state=updater.UpdateState.FAILED,
                secret=secret,
            )

        self.assertIsNone(result.executable)
        managed_path.assert_called_once_with()
        probe.assert_not_called()

    def test_managed_path_normalization_error_falls_back_after_fresh_probe(self) -> None:
        managed = Path("managed/tools/vks.exe")
        secret = "secret managed normalization detail"
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(
                updater, "_lexical_absolute_path", side_effect=RuntimeError(secret)
            ),
            patch.object(updater, "_probe_cli", return_value=True) as probe,
        ):
            result = self.assert_sanitized_result(
                lambda: updater.ensure_managed_cli(platform_name="nt"),
                expected_state=updater.UpdateState.FALLBACK,
                secret=secret,
            )

        self.assertEqual(result.executable, managed)
        probe.assert_called_once_with(managed)

    def test_external_path_resolution_error_fails_even_if_managed_cli_is_usable(
        self,
    ) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        secret = "secret external resolution detail"
        with (
            patch.dict(os.environ, {"VKS_PATH": "external.exe"}, clear=True),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(updater, "_expanded_path", side_effect=RuntimeError(secret)),
            patch.object(updater, "_probe_cli", return_value=True) as probe,
        ):
            result = self.assert_sanitized_result(
                lambda: updater.ensure_managed_cli(platform_name="nt"),
                expected_state=updater.UpdateState.FAILED,
                secret=secret,
            )

        self.assertIsNone(result.executable)
        probe.assert_not_called()

    def test_external_path_inspection_error_fails_even_if_managed_cli_is_usable(
        self,
    ) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        external = Mock()
        secret = "secret external inspection detail"
        external.is_file.side_effect = RuntimeError(secret)
        with (
            patch.dict(os.environ, {"VKS_PATH": "external.exe"}, clear=True),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(updater, "_expanded_path", return_value=external),
            patch.object(updater, "_same_path", return_value=False),
            patch.object(updater, "_probe_cli", return_value=True) as probe,
        ):
            result = self.assert_sanitized_result(
                lambda: updater.ensure_managed_cli(platform_name="nt"),
                expected_state=updater.UpdateState.FAILED,
                secret=secret,
            )

        self.assertIsNone(result.executable)
        probe.assert_not_called()

    def test_confirmed_managed_path_probe_error_uses_second_fresh_probe(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        secret = "secret confirmed managed probe detail"
        with (
            patch.dict(
                os.environ,
                {"VKS_PATH": str(managed), "VKS_AUTO_UPDATE": "0"},
                clear=True,
            ),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(
                updater, "_probe_cli", side_effect=[RuntimeError(secret), True]
            ) as probe,
        ):
            result = self.assert_sanitized_result(
                lambda: updater.ensure_managed_cli(platform_name="nt"),
                expected_state=updater.UpdateState.FALLBACK,
                secret=secret,
            )

        self.assertEqual(result.executable, managed)
        self.assertEqual(probe.call_args_list, [call(managed), call(managed)])

    def test_disabled_policy_probe_error_uses_second_fresh_probe(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        secret = "secret disabled probe detail"
        with (
            patch.dict(os.environ, {"VKS_AUTO_UPDATE": "0"}, clear=True),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(
                updater, "_probe_cli", side_effect=[RuntimeError(secret), True]
            ) as probe,
        ):
            result = self.assert_sanitized_result(
                lambda: updater.ensure_managed_cli(platform_name="nt"),
                expected_state=updater.UpdateState.FALLBACK,
                secret=secret,
            )

        self.assertEqual(result.executable, managed)
        self.assertEqual(probe.call_args_list, [call(managed), call(managed)])

    def test_non_windows_probe_error_uses_second_fresh_probe(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        secret = "secret platform probe detail"
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(vks, "find_vks", return_value=str(managed)),
            patch.object(
                updater, "_probe_cli", side_effect=[RuntimeError(secret), False]
            ) as probe,
        ):
            result = self.assert_sanitized_result(
                lambda: updater.ensure_managed_cli(platform_name="posix"),
                expected_state=updater.UpdateState.FAILED,
                secret=secret,
            )

        self.assertIsNone(result.executable)
        self.assertEqual(probe.call_args_list, [call(managed), call(managed)])

    def test_production_factory_error_falls_back_after_fresh_probe(self) -> None:
        managed = Path("managed/tools/vks.exe").resolve()
        secret = "secret production factory detail"
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(vks, "managed_vks_path", return_value=managed),
            patch.object(
                updater.CliUpdater, "production", side_effect=RuntimeError(secret)
            ),
            patch.object(updater, "_probe_cli", return_value=True) as probe,
        ):
            result = self.assert_sanitized_result(
                lambda: updater.ensure_managed_cli(platform_name="nt"),
                expected_state=updater.UpdateState.FALLBACK,
                secret=secret,
            )

        self.assertEqual(result.executable, managed)
        probe.assert_called_once_with(managed)


if __name__ == "__main__":
    unittest.main()
