"""Detection and invocation of third-party EDA simulators for cross-checking.

When vks simulation results are in doubt, these utilities can invoke
iverilog or ModelSim to produce a reference result for comparison.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

# (display_name, [executable candidates])
_SIMULATOR_PROBES: list[tuple[str, list[str]]] = [
    ("iverilog", ["iverilog", "iverilog.exe"]),
    ("vvp", ["vvp", "vvp.exe"]),
    ("vsim", ["vsim", "vsim.exe"]),
    ("vlog", ["vlog", "vlog.exe"]),
    ("vlib", ["vlib", "vlib.exe"]),
    ("verilator", ["verilator", "verilator.exe"]),
]


def _which(names: list[str]) -> str | None:
    """Return the path of the first found executable in *names*."""
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def detect_simulators() -> dict[str, str | None]:
    """Detect available EDA simulators in the current environment.

    Returns a dict mapping tool name to its full path (or ``None``).
    """
    return {name: _which(names) for name, names in _SIMULATOR_PROBES}


def is_iverilog_available() -> bool:
    return _which(["iverilog", "iverilog.exe"]) is not None and (
        _which(["vvp", "vvp.exe"]) is not None
    )


def is_modelsim_available() -> bool:
    return _which(["vsim", "vsim.exe"]) is not None and (
        _which(["vlog", "vlog.exe"]) is not None
    )


def _run(cmd: list[str], cwd: str | None, timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        cwd=cwd,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
    )


# --------------------------------------------------------------------------- #
#  Icarus Verilog (iverilog + vvp)
# --------------------------------------------------------------------------- #
def run_iverilog(
    files: list[str],
    top_module: str | None = None,
    include_dirs: list[str] | None = None,
    defines: dict[str, str] | None = None,
    plus_args: list[str] | None = None,
    cwd: str | None = None,
    timeout: int = 120,
) -> dict:
    """Compile with iverilog then simulate with vvp.

    Returns a dict with keys: stdout, stderr, exit_code, command.
    """
    iverilog = _which(["iverilog", "iverilog.exe"])
    vvp = _which(["vvp", "vvp.exe"])
    if not iverilog or not vvp:
        return {
            "stdout": "",
            "stderr": "iverilog/vvp not found in PATH.",
            "exit_code": -1,
            "command": "",
        }

    out_vvp = tempfile.mktemp(suffix=".vvp")

    # --- compile --------------------------------------------------------- #
    compile_args: list[str] = [iverilog, "-o", out_vvp]
    if top_module:
        compile_args += ["-s", top_module]
    for d in include_dirs or []:
        compile_args += ["-I", d]
    for name, val in (defines or {}).items():
        compile_args += ["-D", f"{name}={val}" if val != "1" else name]
    compile_args += files

    try:
        cp = _run(compile_args, cwd, timeout)
    except subprocess.TimeoutExpired:
        return _err(f"iverilog compile timeout after {timeout}s", compile_args)
    except Exception as exc:  # noqa: BLE001
        return _err(str(exc), compile_args)

    if cp.returncode != 0:
        return {
            "stdout": cp.stdout,
            "stderr": f"[iverilog compile failed]\n{cp.stderr}",
            "exit_code": cp.returncode,
            "command": subprocess.list2cmdline(compile_args),
        }

    # --- simulate -------------------------------------------------------- #
    sim_args: list[str] = [vvp, out_vvp] + (plus_args or [])
    try:
        sp = _run(sim_args, cwd, timeout)
        result = {
            "stdout": (
                f"[iverilog compile]\n{cp.stdout}\n"
                f"[vvp simulate]\n{sp.stdout}"
            ),
            "stderr": sp.stderr,
            "exit_code": sp.returncode,
            "command": (
                f"{subprocess.list2cmdline(compile_args)}\n"
                f"{subprocess.list2cmdline(sim_args)}"
            ),
        }
    except subprocess.TimeoutExpired:
        return _err(f"vvp simulate timeout after {timeout}s", sim_args)
    except Exception as exc:  # noqa: BLE001
        return _err(str(exc), sim_args)
    finally:
        try:
            os.unlink(out_vvp)
        except OSError:
            pass

    return result


# --------------------------------------------------------------------------- #
#  ModelSim (vlib + vlog + vsim)
# --------------------------------------------------------------------------- #
def run_modelsim(
    files: list[str],
    top_module: str,
    include_dirs: list[str] | None = None,
    defines: dict[str, str] | None = None,
    plus_args: list[str] | None = None,
    cwd: str | None = None,
    timeout: int = 120,
) -> dict:
    """Compile with vlog then simulate with vsim in batch mode.

    *top_module* is required (e.g. ``"tb_adder"``).
    """
    vlog = _which(["vlog", "vlog.exe"])
    vsim = _which(["vsim", "vsim.exe"])
    if not vlog or not vsim:
        return {
            "stdout": "",
            "stderr": "ModelSim (vlog/vsim) not found in PATH.",
            "exit_code": -1,
            "command": "",
        }

    vlib = _which(["vlib", "vlib.exe"])
    work_dir = cwd or os.getcwd()
    commands: list[str] = []
    stdout_parts: list[str] = []
    stderr_parts: list[str] = []

    # --- vlib (create work library) ------------------------------------- #
    work_lib = os.path.join(work_dir, "work")
    if vlib and not os.path.exists(work_lib):
        vlib_args = [vlib, "work"]
        commands.append(subprocess.list2cmdline(vlib_args))
        try:
            lp = _run(vlib_args, work_dir, timeout)
            stdout_parts.append(f"[vlib]\n{lp.stdout}")
            if lp.stderr:
                stderr_parts.append(f"[vlib]\n{lp.stderr}")
        except subprocess.TimeoutExpired:
            return _err(f"vlib timeout after {timeout}s", vlib_args)
        except Exception as exc:  # noqa: BLE001
            return _err(str(exc), vlib_args)

    # --- vlog (compile) ------------------------------------------------- #
    vlog_args: list[str] = [vlog]
    for d in include_dirs or []:
        vlog_args.append(f"+incdir+{d}")
    for name, val in (defines or {}).items():
        vlog_args.append(f"+define+{name}={val}")
    vlog_args += files

    commands.append(subprocess.list2cmdline(vlog_args))
    try:
        vp = _run(vlog_args, work_dir, timeout)
        stdout_parts.append(f"[vlog]\n{vp.stdout}")
        if vp.stderr:
            stderr_parts.append(f"[vlog]\n{vp.stderr}")
        if vp.returncode != 0:
            return {
                "stdout": "\n".join(stdout_parts),
                "stderr": "\n".join(stderr_parts) or "vlog compilation failed",
                "exit_code": vp.returncode,
                "command": "\n".join(commands),
            }
    except subprocess.TimeoutExpired:
        return _err(f"vlog timeout after {timeout}s", vlog_args)
    except Exception as exc:  # noqa: BLE001
        return _err(str(exc), vlog_args)

    # --- vsim (simulate) ------------------------------------------------ #
    do_script = "run -all; quit -f"
    vsim_args: list[str] = [vsim, "-c", "-do", do_script]
    vsim_args += plus_args or []
    vsim_args.append(f"work.{top_module}")

    commands.append(subprocess.list2cmdline(vsim_args))
    try:
        sp = _run(vsim_args, work_dir, timeout)
        stdout_parts.append(f"[vsim]\n{sp.stdout}")
        if sp.stderr:
            stderr_parts.append(f"[vsim]\n{sp.stderr}")
        return {
            "stdout": "\n".join(stdout_parts),
            "stderr": "\n".join(stderr_parts),
            "exit_code": sp.returncode,
            "command": "\n".join(commands),
        }
    except subprocess.TimeoutExpired:
        return _err(f"vsim timeout after {timeout}s", vsim_args)
    except Exception as exc:  # noqa: BLE001
        return _err(str(exc), vsim_args)


# --------------------------------------------------------------------------- #
#  Verilator (single-step: verilator --sim)
# --------------------------------------------------------------------------- #
def run_verilator(
    files: list[str],
    top_module: str | None = None,
    include_dirs: list[str] | None = None,
    defines: dict[str, str] | None = None,
    cwd: str | None = None,
    timeout: int = 120,
) -> dict:
    """Run verilator in simulation mode for a quick cross-check."""
    verilator = _which(["verilator", "verilator.exe"])
    if not verilator:
        return {
            "stdout": "",
            "stderr": "verilator not found in PATH.",
            "exit_code": -1,
            "command": "",
        }

    args: list[str] = [verilator, "--lint-only", "-Wall"]
    if top_module:
        args += ["--top-module", top_module]
    for d in include_dirs or []:
        args += ["-I", d]
    for name, val in (defines or {}).items():
        args += ["-D", f"{name}={val}" if val != "1" else name]
    args += files

    try:
        cp = _run(args, cwd, timeout)
        return {
            "stdout": cp.stdout,
            "stderr": cp.stderr,
            "exit_code": cp.returncode,
            "command": subprocess.list2cmdline(args),
        }
    except subprocess.TimeoutExpired:
        return _err(f"verilator timeout after {timeout}s", args)
    except Exception as exc:  # noqa: BLE001
        return _err(str(exc), args)


def _err(msg: str, cmd: list[str]) -> dict:
    return {
        "stdout": "",
        "stderr": msg,
        "exit_code": -1,
        "command": subprocess.list2cmdline(cmd),
    }
