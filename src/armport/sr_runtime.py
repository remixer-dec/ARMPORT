"""Build the native Linux SR-C3 runtime gate without external dependencies."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .errors import ToolchainError


_RUNTIME_CORE_SOURCES = (
    "sr_log.c",
    "sr_live.c",
    "sr_window.c",
    "sr_heap.c",
    "sr_thread.c",
    "sr_dispatch.c",
    "sr_ehabi.c",
    "sr_trap.c",
    "sr_init.c",
    "sr_runtime_layout.c",
    "sr_variants.c",
    "sr_entry.S",
)

_RUNTIME_SOURCES = (
    *_RUNTIME_CORE_SOURCES,
    "sr_stubs.S",
    "tests/runtime_tests.c",
    "tests/runtime_guest.S",
)


def build_sr_runtime_tests(output: Path, *, defines: tuple[str, ...] = ()) -> Path:
    """Build the Linux-flavor runtime and its single-case test driver.

    ``defines`` selects diagnostic builds, e.g. ``SR_DISPATCH_PROFILE``.
    """

    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_RUNTIME_COMPILER_MISSING: gcc")
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_runtime"
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        compiler,
        "-std=c11",
        "-D_GNU_SOURCE",
        "-march=armv8-a",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pthread",
        *(f"-D{name}" for name in defines),
        "-I",
        str(native),
        *(str(native / source) for source in _RUNTIME_SOURCES),
        "-o",
        str(output),
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode:
        detail = next(
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
            "native runtime test build failed",
        )
        raise ToolchainError(f"SR_RUNTIME_BUILD_FAILED: {detail}")
    return output


def build_sr_duplicate_runtime_test(output_dir: Path) -> tuple[Path, Path, Path]:
    """Build two runtime-bearing DSOs and a loader for the C6 singleton gate."""

    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_RUNTIME_COMPILER_MISSING: gcc")
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_runtime"
    output_dir.mkdir(parents=True, exist_ok=True)
    libraries = (output_dir / "libsr-duplicate-a.so", output_dir / "libsr-duplicate-b.so")
    common = [
        compiler,
        "-std=c11",
        "-D_GNU_SOURCE",
        "-march=armv8-a",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pthread",
        "-fPIC",
        "-fvisibility=hidden",
        "-shared",
        "-I",
        str(native),
        f"-Wl,--version-script={native / 'sr_runtime.map'}",
        *(str(native / source) for source in _RUNTIME_CORE_SOURCES),
        str(native / "sr_library_ctor.c"),
        str(native / "tests" / "runtime_duplicate_fixture.c"),
    ]
    for library in libraries:
        completed = subprocess.run(
            [*common, "-o", str(library)], check=False, capture_output=True, text=True
        )
        if completed.returncode:
            detail = next(
                (line.strip() for line in completed.stderr.splitlines() if line.strip()),
                "duplicate runtime fixture build failed",
            )
            raise ToolchainError(f"SR_RUNTIME_DUPLICATE_BUILD_FAILED: {detail}")
    loader = output_dir / "sr-runtime-dlopen"
    completed = subprocess.run(
        [
            compiler,
            "-std=c11",
            "-D_GNU_SOURCE",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(native / "tests" / "runtime_dlopen.c"),
            "-ldl",
            "-o",
            str(loader),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode:
        detail = next(
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
            "duplicate runtime loader build failed",
        )
        raise ToolchainError(f"SR_RUNTIME_DUPLICATE_LOADER_BUILD_FAILED: {detail}")
    return loader, libraries[0], libraries[1]
