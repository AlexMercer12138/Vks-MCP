import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

import generate_config


class GenerateConfigTests(unittest.TestCase):
    def test_config_points_to_managed_path_without_missing_cli_warning(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            project = Path(temporary_directory)
            (project / "server.py").touch()
            stderr = io.StringIO()

            with redirect_stderr(stderr):
                config = generate_config.generate_config(project)

        server = config["mcpServers"]["vks"]
        self.assertEqual(server["args"], [(project / "server.py").as_posix()])
        self.assertEqual(
            server["env"]["VKS_PATH"],
            (project / "tools" / "vks.exe").as_posix(),
        )
        self.assertEqual(stderr.getvalue(), "")

    def test_missing_server_warning_is_retained(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            project = Path(temporary_directory)
            stderr = io.StringIO()

            with redirect_stderr(stderr):
                generate_config.generate_config(project)

        self.assertIn("server.py not found", stderr.getvalue())
        self.assertNotIn("vks.exe not found", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
