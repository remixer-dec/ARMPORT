"""First-product D2 semantic execution fixtures (not production link policy)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..errors import InputError, ToolchainError
from ..io import read_json, write_json
from ..sr_product import load_product_profile, safe_library_name
from ..sr_thunkgen import validate_thunk_plan

def run_linux_thunk_gate(output: Path, *, compiler: Path | None = None) -> dict[str, Any]:
    """Execute the D2 direct/reverse/DATA class fixture on native AArch64."""

    plan = read_json(output / "thunk-plan.json")
    validate_thunk_plan(plan)
    if plan.get("stub_mode"):
        raise InputError("SR_D2_GATE: Linux class execution requires a full-mode kit")
    selected = str(compiler) if compiler is not None else shutil.which("gcc")
    if not selected:
        raise ToolchainError("SR_D2_COMPILER_MISSING")
    root = Path(__file__).resolve().parents[3]
    runtime = root / "native" / "sr_runtime"
    fixture = root / "native" / "sr_thunk" / "tests" / "thunk_linux_tests.c"
    profile = load_product_profile()
    if set(plan["libraries"]) != {v["name"] for v in profile["libraries"]}:
        raise InputError("SR_D2_FIXTURE_SCOPE: supply a product-specific execution fixture")
    library = output / safe_library_name(profile["lookup_owners"][0])
    binary = output / "sr-d2-linux-gate"
    command = [
        selected, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
        "-fno-builtin", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra",
        "-Werror", "-I", str(runtime), str(library / "sr_thunks.c"),
        str(output / "sr_thunk_support.c"), str(output / "sr_boundary_data.c"),
        str(fixture), "-Wl,--gc-sections", "-lm",
        "-o", str(binary),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode:
        detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                      "Linux class fixture build failed")
        raise ToolchainError(f"SR_D2_GATE_BUILD_FAILED: {detail}")
    executed = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    if executed.returncode or "SR-D2 Linux thunk gate PASS" not in executed.stdout:
        detail = (executed.stderr or executed.stdout).strip()[:1000]
        raise ToolchainError(f"SR_D2_GATE_FAILED: {detail}")
    f64_fixture = root / "native" / "sr_thunk" / "tests" / "thunk_f64_linux_test.c"
    fmod = output / safe_library_name(profile["runtime_owner"])
    f64_binary = output / "sr-d2-f64-gate"
    f64_command = [
        selected, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
        "-fno-builtin", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra",
        "-Werror", "-I", str(runtime), str(fmod / "sr_thunks.c"), str(f64_fixture),
        "-Wl,--gc-sections", "-lm", "-o", str(f64_binary),
    ]
    completed = subprocess.run(f64_command, capture_output=True, text=True, check=False)
    if completed.returncode:
        detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                      "f64 fixture build failed")
        raise ToolchainError(f"SR_D2_GATE_BUILD_FAILED: {detail}")
    executed = subprocess.run([str(f64_binary)], capture_output=True, text=True, check=False)
    if executed.returncode or "SR-D2 f64 thunk gate PASS" not in executed.stdout:
        detail = (executed.stderr or executed.stdout).strip()[:1000]
        raise ToolchainError(f"SR_D2_GATE_FAILED: {detail}")
    report = {
        "schema": "armport_sr_d2_linux_gate_v1", "decision": "PASS",
        "classes": ["int64_pair", "f32_softfp", "f64_softfp", "gptr", "window_range",
                    "errno_sync", "lp64_signed_widening", "guest_slots",
                    "pointer_array", "gl_buffer_offset", "reverse_entry",
                    "data_initializer"],
        "cases": 12,
    }
    write_json(output / "linux-gate.json", report)
    return report
