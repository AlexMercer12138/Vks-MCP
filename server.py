"""MCP Server for Verilog development and debugging with vks.

Exposes tools for:
  - vks syntax checking (lint)
  - vks compilation
  - vks simulation
  - vks version / help
  - detection of third-party EDA simulators
  - cross-check simulation with iverilog / ModelSim / Verilator

Usage (stdio transport, for IDE MCP client config)::

    {
      "mcpServers": {
        "vks": {
          "command": "python",
          "args": ["~/server.py"],
          "env": {
            "VKS_PATH": "~/tools/vks.exe"
          }
        }
      }
    }
"""

from __future__ import annotations

import sys
from pathlib import Path

# Ensure sibling modules are importable whether run as script or module
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp.server.fastmcp import FastMCP

import simulators
import updater
import vks

mcp = FastMCP("vks-verilog")


# --------------------------------------------------------------------------- #
#  Formatting helpers
# --------------------------------------------------------------------------- #
def _format_result(result: dict, label: str) -> str:
    """Format a vks/simulator result dict into a readable string."""
    lines = [f"=== {label} ==="]
    lines.append(f"Command: {result['command']}")
    lines.append(f"Exit code: {result['exit_code']}")
    if result["stdout"]:
        lines.append("")
        lines.append("--- stdout ---")
        lines.append(result["stdout"].rstrip())
    if result["stderr"]:
        lines.append("")
        lines.append("--- stderr ---")
        lines.append(result["stderr"].rstrip())
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
#  vks tools
# --------------------------------------------------------------------------- #
@mcp.tool()
def vks_lint(
    files: list[str],
    include_dirs: list[str] | None = None,
    library_dirs: list[str] | None = None,
    library_files: list[str] | None = None,
    defines: dict[str, str] | None = None,
    library_exts: list[str] | None = None,
    min_typ_max: str | None = None,
    working_dir: str | None = None,
) -> str:
    """Run Verilog syntax and semantic checking using vks linter (vks -l).

    This is the primary tool for checking Verilog code correctness during
    development.  It runs static analysis through semantic analysis without
    producing any output file.

    Args:
        files: List of Verilog source files (.v / .vh) or directories
            containing them.
        include_dirs: Additional include search directories (-I).
        library_dirs: Library module search directories (-y).
        library_files: Library source files (-v).
        defines: Preprocessor macro definitions, e.g. {"DEBUG": "1"}.
        library_exts: Library file extensions (-Y), e.g. [".v", ".sv"].
        min_typ_max: Select min:typ:max expression value: "min", "typ", or "max".
        working_dir: Working directory for relative path resolution.

    Returns:
        Formatted output containing command, exit code, stdout, and stderr.
        Exit code 0 means no errors found.
    """
    result = vks.lint(
        files=files,
        include_dirs=include_dirs,
        library_dirs=library_dirs,
        library_files=library_files,
        defines=defines,
        library_exts=library_exts,
        min_typ_max=min_typ_max,
        cwd=working_dir,
    )
    return _format_result(result, "vks lint")


@mcp.tool()
def vks_compile(
    files: list[str],
    output_path: str | None = None,
    include_dirs: list[str] | None = None,
    library_dirs: list[str] | None = None,
    library_files: list[str] | None = None,
    defines: dict[str, str] | None = None,
    library_exts: list[str] | None = None,
    min_typ_max: str | None = None,
    working_dir: str | None = None,
) -> str:
    """Compile Verilog source files into a .vks file using vks (vks -c).

    The compiled .vks file can then be simulated with vks_simulate.
    If output_path is omitted, vks defaults to <top-module>.vks.

    Args:
        files: List of Verilog source files (.v / .vh) or directories.
        output_path: Output .vks file path (-o).  If omitted, defaults to
            <top-module>.vks.
        include_dirs: Additional include search directories (-I).
        library_dirs: Library module search directories (-y).
        library_files: Library source files (-v).
        defines: Preprocessor macro definitions.
        library_exts: Library file extensions (-Y).
        min_typ_max: Select min:typ:max value: "min", "typ", or "max".
        working_dir: Working directory for relative path resolution.

    Returns:
        Formatted output with compilation result.  Exit code 0 means success.
    """
    result = vks.compile_files(
        files=files,
        output_path=output_path,
        include_dirs=include_dirs,
        library_dirs=library_dirs,
        library_files=library_files,
        defines=defines,
        library_exts=library_exts,
        min_typ_max=min_typ_max,
        cwd=working_dir,
    )
    return _format_result(result, "vks compile")


@mcp.tool()
def vks_simulate(
    compiled_file: str,
    plus_args: list[str] | None = None,
    working_dir: str | None = None,
) -> str:
    """Run simulation from a compiled .vks file using vks (vks -s).

    Use vks_compile first to produce the .vks file from Verilog sources,
    then call this tool to run the simulation.

    Args:
        compiled_file: Path to the compiled .vks or C# source file.
        plus_args: Additional $plusargs to pass to the simulation, e.g.
            ["+VERBOSE", "+SEED=42"].
        working_dir: Working directory for relative path resolution.

    Returns:
        Formatted output with simulation result, including $display output
        and any VCD file information.
    """
    result = vks.simulate(
        compiled_file=compiled_file,
        plus_args=plus_args,
        cwd=working_dir,
    )
    return _format_result(result, "vks simulate")


@mcp.tool()
def vks_info(what: str = "version") -> str:
    """Get vks version or help text.

    Args:
        what: "version" for version info, "help" for full usage help.

    Returns:
        The requested information from vks.
    """
    if what == "help":
        result = vks.run_vks(["-h"])
    else:
        result = vks.run_vks(["-V"])
    return _format_result(result, f"vks {what}")


# --------------------------------------------------------------------------- #
#  Cross-check tools
# --------------------------------------------------------------------------- #
@mcp.tool()
def check_simulators() -> str:
    """Detect available EDA simulators in the current environment.

    Checks for iverilog, vvp, vsim (ModelSim), vlog, vlib, and verilator.
    Use this tool when vks simulation results are questionable and you want
    to cross-check with another simulator.

    Returns:
        A list of detected simulators with their paths and availability
        status for iverilog, ModelSim, and Verilator cross-check flows.
    """
    detected = simulators.detect_simulators()
    lines = ["=== Available EDA Simulators ==="]
    for name, path in detected.items():
        status = path if path else "(not found)"
        lines.append(f"  {name:12s}: {status}")

    lines.append("")
    lines.append("Cross-check availability:")
    lines.append(
        f"  iverilog : {'available' if simulators.is_iverilog_available() else 'not available'}"
    )
    lines.append(
        f"  ModelSim : {'available' if simulators.is_modelsim_available() else 'not available'}"
    )
    has_verilator = detected.get("verilator") is not None
    lines.append(
        f"  Verilator: {'available' if has_verilator else 'not available'}"
    )
    return "\n".join(lines)


@mcp.tool()
def iverilog_simulate(
    files: list[str],
    top_module: str | None = None,
    include_dirs: list[str] | None = None,
    defines: dict[str, str] | None = None,
    plus_args: list[str] | None = None,
    working_dir: str | None = None,
) -> str:
    """Run simulation using Icarus Verilog (iverilog + vvp) for cross-checking.

    Use this tool to compare simulation results when vks output is questionable.
    iverilog is a widely-used open-source Verilog simulator.

    The tool compiles the Verilog files with iverilog, then runs the
    simulation with vvp.  A temporary .vvp file is created and cleaned up
    automatically.

    Args:
        files: List of Verilog source files (.v).
        top_module: Top-level module name for simulation (-s).  If omitted,
            iverilog auto-detects the top module.
        include_dirs: Include search directories (-I).
        defines: Preprocessor macro definitions (-D).
        plus_args: Additional plusargs passed to vvp.
        working_dir: Working directory for relative path resolution.

    Returns:
        Formatted output from both the compile and simulate steps.
    """
    result = simulators.run_iverilog(
        files=files,
        top_module=top_module,
        include_dirs=include_dirs,
        defines=defines,
        plus_args=plus_args,
        cwd=working_dir,
    )
    return _format_result(result, "iverilog cross-check")


@mcp.tool()
def modelsim_simulate(
    files: list[str],
    top_module: str,
    include_dirs: list[str] | None = None,
    defines: dict[str, str] | None = None,
    plus_args: list[str] | None = None,
    working_dir: str | None = None,
) -> str:
    """Run simulation using ModelSim (vlog + vsim) for cross-checking.

    Use this tool to compare simulation results when vks output is questionable.
    ModelSim is a commercial Verilog simulator widely used in industry.

    The tool creates a work library (if needed), compiles with vlog, then runs
    vsim in batch mode (``run -all; quit -f``).

    Args:
        files: List of Verilog source files (.v).
        top_module: Top-level module name (required, e.g. "tb_adder").
        include_dirs: Include search directories (+incdir+).
        defines: Preprocessor macro definitions (+define+).
        plus_args: Additional plusargs passed to vsim.
        working_dir: Working directory for relative path resolution.

    Returns:
        Formatted output from vlib, vlog, and vsim steps.
    """
    result = simulators.run_modelsim(
        files=files,
        top_module=top_module,
        include_dirs=include_dirs,
        defines=defines,
        plus_args=plus_args,
        cwd=working_dir,
    )
    return _format_result(result, "ModelSim cross-check")


@mcp.tool()
def verilator_lint(
    files: list[str],
    top_module: str | None = None,
    include_dirs: list[str] | None = None,
    defines: dict[str, str] | None = None,
    working_dir: str | None = None,
) -> str:
    """Run Verilator lint-only mode for syntax cross-checking.

    Verilator provides a fast and strict lint check.  Use this as an
    additional reference when vks linter results are uncertain.

    Args:
        files: List of Verilog source files (.v).
        top_module: Top-level module name (--top-module).
        include_dirs: Include search directories (-I).
        defines: Preprocessor macro definitions (-D).
        working_dir: Working directory for relative path resolution.

    Returns:
        Formatted output from verilator.
    """
    result = simulators.run_verilator(
        files=files,
        top_module=top_module,
        include_dirs=include_dirs,
        defines=defines,
        cwd=working_dir,
    )
    return _format_result(result, "Verilator lint")


# --------------------------------------------------------------------------- #
#  Entry point
# --------------------------------------------------------------------------- #
def main() -> None:
    try:
        result = updater.ensure_managed_cli()
    except Exception:
        print(
            "Managed CLI startup check failed; no usable CLI is available",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
    if result.message:
        print(result.message, file=sys.stderr)
    if not result.can_start:
        raise SystemExit(1)
    mcp.run()


if __name__ == "__main__":
    main()
