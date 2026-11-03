#!/usr/bin/env python3
"""Prepare or build a standalone GLES2 uniform bridge diagnostic for any GPU."""
import argparse
import shutil
import subprocess
from pathlib import Path

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_boundary import PROTOTYPES, _import_entry
from armport.sr_gl_abi import GL_UNIFORM_ARRAYS
from armport.sr_thunkgen import _assembly, _direct_c


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compiler", help="AArch64 Android NDK clang wrapper, or native AArch64 GCC")
    parser.add_argument("--headers", type=Path, help="Optional EGL/GLES/KHR include directory")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    reporter = ProgressReporter(script_name="GLES uniform GPU probe")
    reporter.report(stage="prepare", phase="Generate vendor independent GLES2 probe", progress=0)
    symbols = [*GL_UNIFORM_ARRAYS, "glGetError"]
    entries = [_import_entry(symbol, ["probe"], "HLE_DIRECT", PROTOTYPES[symbol]) for symbol in symbols]
    root = Path(__file__).resolve().parents[1]
    (args.output / "calls.c").write_text(_direct_c("gpu-probe", entries))
    (args.output / "bridges.S").write_text(_assembly(entries, stub_mode=False))
    for name in ("gles_uniform_gpu_probe.c", "gles_scalar_invoke.S"):
        shutil.copyfile(root / "native/sr_thunk/tests" / name, args.output / name)
    shutil.copyfile(root / "native/sr_runtime/sr_runtime.h", args.output / "sr_runtime.h")
    report = dict(classification="DIAGNOSTIC_ONLY", apis=11, symbols=symbols,
                  minimum_context="OpenGL ES 2.0", gpu_selection="CURRENT_EGL_DRIVER",
                  hardware_execution="NOT_RUN", decision="PREPARED")
    write_json(args.output / "probe-report.json", report)
    if args.compiler:
        compiler = shutil.which(args.compiler)
        if not compiler:
            parser.error("compiler is unavailable")
        reporter.report(stage="build", phase="Build real EGL/GLES2 probe", progress=40)
        command = [compiler, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I"+str(args.output)]
        if args.headers:
            command.append("-I"+str(args.headers))
        command.extend([*(str(args.output / name) for name in (
            "calls.c", "bridges.S", "gles_scalar_invoke.S", "gles_uniform_gpu_probe.c")),
            "-lEGL", "-lGLESv2", "-o", str(args.output / "gpu-probe")])
        result = subprocess.run(command, capture_output=True, text=True)
        (args.output / "build.log").write_text(result.stdout+result.stderr)
        report.update(decision="BUILT" if result.returncode == 0 else "STOP", build_returncode=result.returncode)
        write_json(args.output / "probe-report.json", report)
        if result.returncode:
            reporter.report(stage="build", phase="STOP; probe build failed", progress=40)
            print("STOP: see build.log")
            return 1
    reporter.report(stage="prepare", phase=report["decision"]+"; hardware execution pending", progress=100)
    print(f"{report['decision']}: uniform_apis=11 hardware_execution=NOT_RUN")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
