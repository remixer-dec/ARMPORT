"""Shared-library linking with normal AArch64/Android tools."""

from __future__ import annotations

import os
import shlex
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .errors import ToolchainError
from .io import safe_name


def link_shared_library(
    manifests: list[dict[str, Any]],
    *,
    object_dir: Path,
    output: Path,
    linker_command: str | None,
    target: str,
    sysroot: Path | None,
    allow_gnu_ld: bool = False,
    library_paths: list[Path] | None = None,
    libraries: list[str] | None = None,
    extra_arguments: list[str] | None = None,
    extra_objects: list[Path] | None = None,
    version_script: Path | None = None,
    module_metadata: dict[str, Any] | None = None,
    required_elf_load_alignment: int = 4096,
) -> Path:
    if (
        type(required_elf_load_alignment) is not int
        or required_elf_load_alignment <= 0
        or required_elf_load_alignment & (required_elf_load_alignment - 1)
    ):
        raise ToolchainError(
            "required ELF load alignment must be a positive power of two"
        )
    verified = [
        item for item in manifests if item.get("status") == "verified"
    ]
    objects = [
        object_dir / f"{safe_name(item['function_id'])}.o" for item in verified
    ]
    objects.extend(extra_objects or [])
    missing = [path for path in objects if not path.is_file()]
    if missing:
        raise ToolchainError(f"verified object is missing: {missing[0]}")
    if not objects:
        raise ToolchainError("there are no verified functions to link")

    arguments, kind = _resolve_linker(linker_command, allow_gnu_ld=allow_gnu_ld)
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.", suffix=".linking", dir=output.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    if kind == "clang":
        command = [
            *arguments,
            f"--target={target}",
            "-shared",
            "-nostdlib",
            "-Wl,--build-id=sha1",
            "-o",
            str(temporary),
            *(str(item) for item in objects),
        ]
        if sysroot:
            command.insert(len(arguments) + 1, f"--sysroot={sysroot}")
        for path in library_paths or []:
            command.extend(["-L", str(path)])
        for library in libraries or []:
            command.append(f"-l{library}")
    else:
        command = [
            *arguments,
            "-shared",
            "--build-id=sha1",
            "-o",
            str(temporary),
            *(str(item) for item in objects),
        ]
        for path in library_paths or []:
            command.extend(["-L", str(path)])
        for library in libraries or []:
            command.append(f"-l{library}")
    command.extend(
        _module_link_arguments(
            kind,
            version_script=version_script,
            metadata=module_metadata or {},
        )
    )
    command.extend(extra_arguments or [])

    try:
        completed = subprocess.run(
            command, text=True, capture_output=True, check=False, timeout=180
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        temporary.unlink(missing_ok=True)
        raise ToolchainError(f"linker invocation failed: {error}") from error
    if completed.returncode != 0:
        temporary.unlink(missing_ok=True)
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise ToolchainError(
            f"linker exited with {completed.returncode}: {detail[-8000:]}"
        )
    try:
        _validate_aarch64_elf(temporary)
        os.replace(temporary, output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return output


def _resolve_linker(
    command: str | None, *, allow_gnu_ld: bool
) -> tuple[list[str], str]:
    if command:
        arguments = shlex.split(command)
        if not arguments:
            raise ToolchainError("linker command is empty")
        kind = "clang" if "clang" in Path(arguments[0]).name else "gnu"
        if kind == "gnu" and not allow_gnu_ld:
            raise ToolchainError(
                "non-Android linker selected; pass --allow-non-android-toolchain "
                "only for local testing"
            )
        return arguments, kind
    configured = os.environ.get("ARMPORT_CLANG")
    if configured:
        return [configured], "clang"
    clang = shutil.which("clang")
    if clang:
        return [clang], "clang"
    if allow_gnu_ld:
        linker = shutil.which("aarch64-linux-gnu-ld")
        if linker:
            return [linker], "gnu"
    raise ToolchainError(
        "Android Clang linker was not found; set ARMPORT_CLANG or pass --linker"
    )


def _validate_aarch64_elf(path: Path) -> None:
    with path.open("rb") as handle:
        header = handle.read(20)
    if len(header) < 20 or header[:4] != b"\x7fELF":
        raise ToolchainError("linker output is not an ELF file")
    if header[4] != 2:
        raise ToolchainError("linker output is not ELF64")
    endian = "<" if header[5] == 1 else ">"
    machine = struct.unpack_from(f"{endian}H", header, 18)[0]
    if machine != 183:
        raise ToolchainError(f"linker output machine is {machine}, expected AArch64")


def _module_link_arguments(
    kind: str,
    *,
    version_script: Path | None,
    metadata: dict[str, Any],
) -> list[str]:
    linker: list[str] = ["-z", "noexecstack"]
    if version_script:
        linker.append(f"--version-script={version_script}")
    if metadata.get("soname"):
        linker.extend(["-soname", str(metadata["soname"])])
    if metadata.get("bind_now"):
        linker.extend(["-z", "now"])
    rpath = [str(item) for item in metadata.get("rpath", [])]
    runpath = [str(item) for item in metadata.get("runpath", [])]
    if rpath:
        linker.extend(["--disable-new-dtags", "-rpath", ":".join(rpath)])
    elif runpath:
        linker.extend(["--enable-new-dtags", "-rpath", ":".join(runpath)])
    needed = [str(item) for item in metadata.get("needed", [])]
    if needed:
        linker.append("--no-as-needed")
        linker.extend(f"-l:{item}" for item in needed)
    if kind == "clang":
        return [f"-Wl,{item}" for item in linker]
    return linker
