import inspect
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import server
import updater


class VksSimulateToolTests(unittest.TestCase):
    def test_vks_simulate_mcp_tool_does_not_expose_time_limit(self) -> None:
        signature = inspect.signature(server.vks_simulate)

        self.assertNotIn("simulation_time", signature.parameters)

    def test_vks_simulate_mcp_tool_does_not_pass_time_limit(self) -> None:
        def fake_simulate(
            *,
            compiled_file: str,
            plus_args: list[str] | None = None,
            cwd: str | None = None,
        ) -> dict:
            self.assertEqual(compiled_file, "tb.vks")
            self.assertEqual(plus_args, ["+VERBOSE"])
            self.assertEqual(cwd, "D:\\work")
            return {
                "stdout": "display output\n",
                "stderr": "",
                "exit_code": 0,
                "command": "vks -s tb.vks",
            }

        with patch.object(server.vks, "simulate", side_effect=fake_simulate):
            output = server.vks_simulate(
                compiled_file="tb.vks",
                plus_args=["+VERBOSE"],
                working_dir="D:\\work",
            )

        self.assertIn("display output", output)
        self.assertNotIn(" -t ", output)


class ServerStartupTests(unittest.TestCase):
    def test_main_updates_once_before_starting_mcp(self) -> None:
        events: list[str] = []
        result = updater.UpdateResult(
            updater.UpdateState.CURRENT, Path("tools/vks.exe")
        )
        with (
            patch.object(
                server.updater,
                "ensure_managed_cli",
                side_effect=lambda: events.append("update") or result,
            ) as ensure,
            patch.object(server.mcp, "run", side_effect=lambda: events.append("mcp")),
        ):
            server.main()

        self.assertEqual(events, ["update", "mcp"])
        ensure.assert_called_once_with()

    def test_current_result_is_silent(self) -> None:
        result = updater.UpdateResult(
            updater.UpdateState.CURRENT, Path("tools/vks.exe")
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.object(server.updater, "ensure_managed_cli", return_value=result),
            patch.object(server.mcp, "run"),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            server.main()

        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")

    def test_nonempty_startup_messages_use_only_stderr(self) -> None:
        for state in (
            updater.UpdateState.UPDATED,
            updater.UpdateState.FALLBACK,
            updater.UpdateState.SKIPPED,
        ):
            with self.subTest(state=state):
                result = updater.UpdateResult(
                    state, Path("tools/vks.exe"), f"{state.value} message"
                )
                stdout = io.StringIO()
                stderr = io.StringIO()
                with (
                    patch.object(
                        server.updater, "ensure_managed_cli", return_value=result
                    ),
                    patch.object(server.mcp, "run") as run,
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    server.main()

                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), f"{state.value} message\n")
                run.assert_called_once_with()

    def test_empty_skipped_message_is_silent(self) -> None:
        result = updater.UpdateResult(
            updater.UpdateState.SKIPPED, Path("external.exe")
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.object(server.updater, "ensure_managed_cli", return_value=result),
            patch.object(server.mcp, "run"),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            server.main()

        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")

    def test_failed_update_exits_before_mcp_without_stdout(self) -> None:
        result = updater.UpdateResult(
            updater.UpdateState.FAILED, None, "No usable vks CLI is available"
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.object(server.updater, "ensure_managed_cli", return_value=result),
            patch.object(server.mcp, "run") as run,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            with self.assertRaisesRegex(SystemExit, "1") as raised:
                server.main()

        self.assertEqual(raised.exception.code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "No usable vks CLI is available\n")
        run.assert_not_called()

    def test_unexpected_startup_exception_is_sanitized_and_exits_before_mcp(self) -> None:
        secret = "secret startup exception detail"
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.object(
                server.updater,
                "ensure_managed_cli",
                side_effect=RuntimeError(secret),
            ),
            patch.object(server.mcp, "run") as run,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            with self.assertRaises(SystemExit) as raised:
                server.main()

        self.assertEqual(raised.exception.code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn(secret, stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertTrue(stderr.getvalue().strip())
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
