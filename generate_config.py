"""Generate MCP server configuration with paths relative to this project.

Produces a JSON snippet that can be pasted into an IDE's MCP client settings.
The vks executable path is set to ``tools/vks.exe`` via the ``VKS_PATH``
environment variable so that ``vks.find_vks()`` picks it up automatically.

Usage::

    python generate_config.py            # print config to stdout
    python generate_config.py -o file    # also write to *file*
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _to_forward_slashes(path: Path) -> str:
    """Return *path* as a string using forward slashes (JSON-safe)."""
    return path.as_posix()


def generate_config(project_dir: Path | None = None) -> dict:
    """Build the MCP server configuration dict.

    Args:
        project_dir: Root directory of the VksMcpServer project.  Defaults
            to the directory containing this script.

    Returns:
        A dict structured as ``{"mcpServers": {"vks": {...}}}`` ready to be
        serialised to JSON.
    """
    if project_dir is None:
        project_dir = Path(__file__).resolve().parent

    server_path = project_dir / "server.py"
    vks_path = project_dir / "tools" / "vks.exe"

    if not server_path.is_file():
        print(
            f"Warning: server.py not found at {server_path}",
            file=sys.stderr,
        )
    if not vks_path.is_file():
        print(
            f"Warning: vks.exe not found at {vks_path}",
            file=sys.stderr,
        )

    config: dict = {
        "mcpServers": {
            "vks": {
                "command": "python",
                "args": [_to_forward_slashes(server_path)],
                "env": {
                    "VKS_PATH": _to_forward_slashes(vks_path),
                },
            }
        }
    }
    return config


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate MCP server configuration for VksMcpServer."
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write the configuration to this file in addition to stdout.",
    )
    args = parser.parse_args()

    config = generate_config()
    text = json.dumps(config, indent=2)
    print(text)

    if args.output is not None:
        args.output.write_text(text, encoding="utf-8")
        print(f"\nConfiguration written to {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
