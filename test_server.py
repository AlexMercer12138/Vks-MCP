import inspect
import unittest
from unittest.mock import patch

import server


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


if __name__ == "__main__":
    unittest.main()
