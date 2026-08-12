"""Wrapper for the vks (VerilogSimulator) CLI tool."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


def managed_vks_path() -> Path:
    """Return the repository-owned CLI location."""
    return Path(__file__).resolve().parent / "tools" / "vks.exe"


def _expanded_path(value: str) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(value))
    return Path(expanded).resolve()


def find_vks() -> str:
    """Locate the vks executable.

    Search order:
    1. ``VKS_PATH`` environment variable
    2. Managed ``tools/vks.exe``
    3. ``PATH``
    4. Project build outputs (publish / bin)
    """
    if "VKS_PATH" in os.environ:
        env_path = _expanded_path(os.environ["VKS_PATH"])
        if env_path.is_file():
            return str(env_path)
        raise FileNotFoundError(
            "VKS_PATH is set but does not point to a file; "
            "set it to a valid vks executable"
        )

    managed_path = managed_vks_path()
    if managed_path.is_file():
        return str(managed_path)

    found = shutil.which("vks") or shutil.which("vks.exe")
    if found:
        return found

    project_root = Path(__file__).resolve().parent.parent
    candidates = [
        project_root / "publish" / "vks-win-x64" / "vks.exe",
        project_root / "bin" / "Release" / "net9.0" / "win-x64" / "vks.exe",
        project_root / "bin" / "Release" / "net9.0" / "vks.exe",
        project_root / "bin" / "Debug" / "net9.0" / "vks.exe",
    ]
    for c in candidates:
        if c.is_file():
            return str(c)

    raise FileNotFoundError(
        "vks.exe not found. Set VKS_PATH, install the managed CLI, or ensure "
        "vks is in PATH."
    )


def run_vks(args: list[str], cwd: str | None = None, timeout: int = 120) -> dict:
    """Execute vks with *args* and return stdout / stderr / exit_code."""
    exe = find_vks()
    cmd = [exe] + args
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=cwd,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return {
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "exit_code": proc.returncode,
            "command": subprocess.list2cmdline(cmd),
        }
    except subprocess.TimeoutExpired:
        return {
            "stdout": "",
            "stderr": f"Timeout after {timeout}s",
            "exit_code": -1,
            "command": subprocess.list2cmdline(cmd),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "stdout": "",
            "stderr": str(exc),
            "exit_code": -1,
            "command": subprocess.list2cmdline(cmd),
        }


def _build_project_args(
    include_dirs: list[str] | None,
    library_dirs: list[str] | None,
    library_files: list[str] | None,
    defines: dict[str, str] | None,
    library_exts: list[str] | None,
    min_typ_max: str | None,
) -> list[str]:
    """Build common project-option argument list."""
    args: list[str] = []
    for d in include_dirs or []:
        args += ["-I", d]
    for d in library_dirs or []:
        args += ["-y", d]
    for f in library_files or []:
        args += ["-v", f]
    for ext in library_exts or []:
        args += ["-Y", ext]
    for name, val in (defines or {}).items():
        args += ["-D", f"{name}={val}" if val != "1" else name]
    if min_typ_max:
        args += ["-T", min_typ_max]
    return args


def lint(
    files: list[str],
    include_dirs: list[str] | None = None,
    library_dirs: list[str] | None = None,
    library_files: list[str] | None = None,
    defines: dict[str, str] | None = None,
    library_exts: list[str] | None = None,
    min_typ_max: str | None = None,
    cwd: str | None = None,
) -> dict:
    """Run ``vks -l`` (linter / static analysis)."""
    args = ["-l"] + files
    args += _build_project_args(
        include_dirs, library_dirs, library_files, defines, library_exts, min_typ_max
    )
    return run_vks(args, cwd=cwd)


def compile_files(
    files: list[str],
    output_path: str | None = None,
    include_dirs: list[str] | None = None,
    library_dirs: list[str] | None = None,
    library_files: list[str] | None = None,
    defines: dict[str, str] | None = None,
    library_exts: list[str] | None = None,
    min_typ_max: str | None = None,
    cwd: str | None = None,
) -> dict:
    """Run ``vks -c`` (compile to .vks)."""
    args = ["-c"] + files
    if output_path:
        args += ["-o", output_path]
    args += _build_project_args(
        include_dirs, library_dirs, library_files, defines, library_exts, min_typ_max
    )
    return run_vks(args, cwd=cwd)


def simulate(
    compiled_file: str,
    simulation_time: int | None = None,
    plus_args: list[str] | None = None,
    cwd: str | None = None,
) -> dict:
    """Run ``vks -s`` (simulate a compiled .vks file)."""
    args = ["-s", compiled_file]
    if simulation_time is not None:
        args += ["-t", str(simulation_time)]
    args += plus_args or []
    return run_vks(args, cwd=cwd)
