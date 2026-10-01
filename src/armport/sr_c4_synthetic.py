"""SR-C4 synthetic gate: the native ARM32 fixture log versus the SR-translated log.

The fixture (``native/sr_c4_eh_fixture``) is an NDK r23 C++ image that imports
the EHABI unwinder from ``libfmodex.so`` as MBExp does.  The device worker
runs it natively (``GET /v1/sr-eh-reference``); this module links its SR-B1
code with fmodex's and the SR-C1 support image's into one linux-flavor
executable, runs it, and compares the two logs byte for byte.

Link composition (one executable, product per-importer boundary code):

* SR-B1 objects of the three libraries, each between its own text markers,
  with SR-C5 runtime tables rendered by :mod:`armport.sr_module`;
* G2G imports become ``b sr_f_<target>`` (the exporting image's entry);
* the fixture's other imports use the accepted MBExp-importer D2/D4 kit
  (the fixture's import set is a subset of MBExp's), plus the D3/D4 natives;
* every remaining import is a ``brk`` stub: an import the test does not
  expect to reach traps instead of silently running.
"""

from __future__ import annotations

import gzip
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .errors import InputError, ToolchainError
from .io import read_json, write_json
from .sr_module import ModuleImage, ModuleLibrary, render_library_tables
from .sr_runtime import _RUNTIME_CORE_SOURCES

FIXTURE: Final = "libsr_c4_eh_fixture.so"
FMODEX: Final = "libfmodex.so"
SUPPORT: Final = "libsr_guest_support.so"
SUPPORT_IMAGE: Final = "sr_guest_support"
ENTRY_SYMBOL: Final = "sr_c4_eh_run"
_LIBRARIES: Final = (  # (emit name, image name, table prefix, guest base)
    (FIXTURE, FIXTURE, "sr_fixture", 0x1000_0000),
    (FMODEX, FMODEX, "sr_fmodex", 0x1400_0000),
    (SUPPORT, SUPPORT_IMAGE, "sr_support", 0x1600_0000),
)
_RUNTIME_SYMBOLS: Final = frozenset({
    "sr_dispatch_call", "sr_dispatch_jump", "sr_resume", "sr_svc", "sr_setjmp",
})
_HLE_SOURCES: Final = ("sr_hle_core.c", "sr_hle_format.c", "sr_hle_syscall.c",
                       "sr_hle_thread.c", "sr_hle_width.c")
_MARSHAL_SOURCES: Final = ("sr_marshal_activity.c", "sr_marshal_bridge.c",
                           "sr_marshal_handle.c", "sr_marshal_jni.c", "sr_marshal_wide.c")
_THUNK_LINE: Final = re.compile(r"^\s+SR_(?:DIRECT|NATIVE|TRAP)_THUNK\s+(sr_thunk_\w+)\b")
# Android-only host functions the D4 natives reference; never reached here.
_HOST_STUBS: Final = ("eglGetConfigs",)


def _undefined(objects: list[Path], nm: str) -> dict[Path, set[str]]:
    result: dict[Path, set[str]] = {}
    for chunk in range(0, len(objects), 400):
        batch = objects[chunk:chunk + 400]
        completed = subprocess.run([nm, "-u", "-A", *map(str, batch)], capture_output=True,
                                   text=True, check=True)
        for line in completed.stdout.splitlines():
            path, _, rest = line.partition(":")
            result.setdefault(Path(path), set()).add(rest.split()[-1])
    return result


def _defined(objects: list[Path], nm: str) -> set[str]:
    result: set[str] = set()
    for chunk in range(0, len(objects), 400):
        completed = subprocess.run([nm, "-g", "--defined-only", *map(str, objects[chunk:chunk + 400])],
                                   capture_output=True, text=True, check=True)
        result |= {line.split()[-1] for line in completed.stdout.splitlines()
                   if len(line.split()) == 3}
    return result


def _exports(path: Path) -> dict[str, int]:
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        return {
            symbol.name: int(symbol["st_value"])
            for symbol in elf.get_section_by_name(".dynsym").iter_symbols()
            if symbol.name and symbol["st_shndx"] != "SHN_UNDEF"
        }


def build_sr_c4_synthetic_gate(
    *,
    emit_dir: Path,
    prelink_dir: Path,
    ledger: Path,
    kit: Path,
    sources: dict[str, Path],
    output_dir: Path,
    build_id: str = "sr-c4-synthetic-v1",
) -> dict[str, Any]:
    compiler = shutil.which("gcc")
    nm = shutil.which("aarch64-linux-gnu-nm") or shutil.which("nm")
    if compiler is None or nm is None:
        raise ToolchainError("SR_C4_GATE_TOOLS: gcc and nm are required")
    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_C4_GATE_OUTPUT: output namespace is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    root = Path(__file__).resolve().parents[2]
    runtime = root / "native" / "sr_runtime"
    hle = root / "native" / "sr_hle"
    marshal = root / "native" / "sr_marshal"
    importer = kit / "libMBExpMobile_so"

    bindings = {item["symbol"]: item for item in read_json(ledger)["bindings"]}
    image_names = {image: emit for emit, image, _, _ in _LIBRARIES}
    bases = {emit: base for emit, _, _, base in _LIBRARIES}
    objects: dict[str, list[Path]] = {}
    defined: set[str] = set()
    for emit, _, _, _ in _LIBRARIES:
        objects[emit] = sorted((emit_dir / emit / "functions").glob("sr_f_*.o"))
        if not objects[emit]:
            raise InputError(f"SR_C4_GATE_INPUT: no function objects for {emit}")
        defined |= _defined(objects[emit], nm)
    undefined_by_object = _undefined([item for group in objects.values() for item in group], nm)
    fixture_objects = set(objects[FIXTURE])
    fixture_thunks: set[str] = set()
    thunks: set[str] = set()
    for path, names in undefined_by_object.items():
        for name in names:
            if name.startswith("sr_thunk_"):
                thunks.add(name)
                if path in fixture_objects:
                    fixture_thunks.add(name)
            elif name.startswith(("sr_f_", "sr_fc_")):
                if name not in defined:
                    raise InputError(f"SR_C4_GATE_SYMBOLS: undefined translated entry {name}")
            elif name not in _RUNTIME_SYMBOLS:
                raise InputError(f"SR_C4_GATE_SYMBOLS: unexpected undefined symbol {name}")

    # G2G: branch straight to the exporting image's translated entry.
    exports = {emit: _exports(sources[emit]) for emit, _, _, _ in _LIBRARIES}
    g2g: dict[str, str] = {}
    for name in sorted(thunks):
        binding = bindings.get(name[len("sr_thunk_"):])
        if binding is None or binding["class"] != "G2G":
            continue
        target = image_names.get(binding["target_image"])
        value = exports.get(target, {}).get(binding["target_symbol"])
        if target is None or value is None:
            raise InputError(f"SR_C4_GATE_G2G: {name} has no exported target")
        entry = f"sr_f_{(bases[target] + (value & ~1)) & 0xFFFF_FFFF:08x}"
        if entry not in defined:
            raise InputError(f"SR_C4_GATE_G2G: {name} target {entry} is not a translated entry")
        g2g[name] = entry

    # A PLT slot SR-C2 resolved inside its own image (class INTERNAL, an
    # exported symbol the image also calls through its PLT) binds like G2G.
    internal: dict[str, set[int]] = {}
    for emit, image, _, _ in _LIBRARIES:
        path = prelink_dir / f"{image}.relocations.jsonl.gz"
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            for line in handle:
                record = json.loads(line)
                if record["class"] == "INTERNAL" and record["type"] == "R_ARM_JUMP_SLOT":
                    internal.setdefault(record["symbol"], set()).add(int(record["result"]))
    for name in sorted(thunks - set(g2g)):
        targets = internal.get(name[len("sr_thunk_"):])
        if not targets:
            continue
        if len(targets) != 1:
            raise InputError(f"SR_C4_GATE_INTERNAL: {name} has several self targets")
        entry = f"sr_f_{next(iter(targets)) & ~1:08x}"
        if entry not in defined:
            raise InputError(f"SR_C4_GATE_INTERNAL: {name} target {entry} is not an entry")
        g2g[name] = entry

    # Real D2/D4 thunks for the fixture's own imports; brk for the rest.
    kit_lines = (importer / "sr_thunks.S").read_text(encoding="utf-8").splitlines()
    kit_thunks = {match.group(1) for line in kit_lines if (match := _THUNK_LINE.match(line))}
    real = sorted((fixture_thunks - set(g2g)) & kit_thunks)
    missing = sorted(fixture_thunks - set(g2g) - kit_thunks)
    if missing:
        raise InputError(f"SR_C4_GATE_THUNKS: fixture imports without a kit thunk: {missing}")
    selected = set(real)
    (output_dir / "sr_thunks.S").write_text("\n".join(
        line for line in kit_lines
        if not (match := _THUNK_LINE.match(line)) or match.group(1) in selected
    ) + "\n", encoding="utf-8")
    stubs = sorted(thunks - set(g2g) - selected)
    lines = ['#include "sr_runtime.h"', ".arch armv8-a", ".text", ".p2align 2"]
    for name, entry in sorted(g2g.items()):
        lines += [f".global {name}", f".type {name}, %function", f"{name}:", f"    b {entry}",
                  f".size {name}, .-{name}"]
    # A contract trap, so the runtime reports it; the word after the brk is
    # the stub's index into link-summary.json "stub_names".
    stub_names = [*stubs, *_HOST_STUBS]
    for index, name in enumerate(stub_names):
        lines += [f".global {name}", f".type {name}, %function", f"{name}:",
                  "    brk #SR_TRAP_IMPORT_UNIMPLEMENTED", f"    .word {index}",
                  f".size {name}, .-{name}"]
    lines.append('.section .note.GNU-stack,"",%progbits')
    (output_dir / "boundary.S").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Tables and per-library text markers.
    images = {
        emit: ModuleImage(image, prelink_dir / f"{image}.srimg", sources[emit], base)
        for emit, image, _, base in _LIBRARIES
    }
    expected = tuple(emit for emit, _, _, _ in _LIBRARIES)
    response: list[str] = []
    summaries = []
    defsyms = []
    for emit, _, prefix, _ in _LIBRARIES:
        begin, end = f"{prefix}_text_begin", f"{prefix}_text_end"
        # Retained (SHF_GNU_RETAIN) so --gc-sections keeps both markers; the
        # end marker is referenced only by the --defsym text size.
        (output_dir / f"{prefix}-begin.S").write_text(
            f'.section .text.{begin},"axR",%progbits\n.p2align 4\n.global {begin}\n{begin}:\n'
            '.section .note.GNU-stack,"",%progbits\n', encoding="utf-8")
        (output_dir / f"{prefix}-end.S").write_text(
            f'.section .text.{end},"axR",%progbits\n.global {end}\n{end}:\n'
            '.section .note.GNU-stack,"",%progbits\n', encoding="utf-8")
        tables, summary = render_library_tables(
            ModuleLibrary(emit, emit_dir / emit, (images[emit],)),
            build_id=build_id, expected_libraries=expected,
            text_begin=begin, text_end=end, symbol=f"{prefix}_tables",
        )
        (output_dir / f"{prefix}-tables.S").write_text(tables, encoding="utf-8")
        summaries.append(summary)
        response += [str(output_dir / f"{prefix}-begin.S"), *map(str, objects[emit]),
                     str(output_dir / f"{prefix}-end.S"), str(output_dir / f"{prefix}-tables.S")]
        defsyms.append(f"-Wl,--defsym={end}_size={end}-{begin}")
    (output_dir / "objects.rsp").write_text("\n".join(response) + "\n", encoding="utf-8")

    executable = output_dir / "sr-c4-linux-gate"
    command = [
        compiler, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2", "-fno-builtin",
        "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror", "-pthread",
        "-I", str(runtime), "-I", str(hle), "-I", str(marshal), "-I", str(kit / "include"),
        f"@{output_dir / 'objects.rsp'}",
        str(output_dir / "sr_thunks.S"), str(output_dir / "boundary.S"),
        str(importer / "sr_thunks.c"), str(importer / "sr_marshal_calls.c"),
        str(kit / "sr_reverse_templates.S"), str(kit / "sr_thunk_support.c"),
        str(kit / "sr_boundary_data.c"),
        *(str(hle / name) for name in _HLE_SOURCES),
        *(str(marshal / name) for name in _MARSHAL_SOURCES),
        *(str(runtime / name) for name in _RUNTIME_CORE_SOURCES), str(runtime / "sr_stubs.S"),
        str(root / "native" / "sr_c4_eh_fixture" / "linux_gate.c"),
        "-Wl,--gc-sections", *defsyms, "-ldl", "-lm", "-o", str(executable),
    ]
    (output_dir / "link-command.json").write_text(json.dumps(command, indent=1) + "\n",
                                                  encoding="utf-8")
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode:
        (output_dir / "link-stderr.txt").write_text(completed.stderr, encoding="utf-8")
        detail = next((line.strip() for line in completed.stderr.splitlines()
                       if "error" in line.lower()), completed.stderr.strip()[:300])
        raise ToolchainError(f"SR_C4_GATE_LINK: {detail}")
    entry = bases[FIXTURE] + exports[FIXTURE][ENTRY_SYMBOL]
    report = {
        "schema": "armport_sr_c4_synthetic_link_v1",
        "entry": entry,
        "tables": summaries,
        "g2g_thunks": g2g,
        "kit_thunks": real,
        "brk_stubs": len(stubs),
        "stub_names": stub_names,
        "objects": {emit: len(items) for emit, items in objects.items()},
        "executable": executable.name,
    }
    write_json(output_dir / "link-summary.json", report)
    return report


def run_sr_c4_synthetic_gate(gate_dir: Path, *, runs: int = 2) -> dict[str, Any]:
    summary = read_json(gate_dir / "link-summary.json")
    records = []
    for _ in range(runs):
        completed = subprocess.run(
            [str(gate_dir / summary["executable"]), f"0x{summary['entry']:x}",
             str(gate_dir / "run.log")],
            capture_output=True, text=True, check=False, timeout=120,
        )
        if completed.returncode or not completed.stdout.strip():
            raise ToolchainError(
                f"SR_C4_GATE_RUN: exit {completed.returncode}: "
                f"{(completed.stderr or completed.stdout).strip()[-600:]}")
        records.append(json.loads(completed.stdout.strip().splitlines()[-1]))
    if any(record != records[0] for record in records[1:]):
        raise ToolchainError("SR_C4_GATE_RUN: repeated runs differ")
    return records[0]


def decode_log(log_hex: str) -> list[tuple[int, int, int]]:
    raw = bytes.fromhex(log_hex)
    if len(raw) % 12:
        raise InputError("SR_C4_LOG: log is not a whole number of records")
    return [tuple(int.from_bytes(raw[index + offset:index + offset + 4], "little")
                  for offset in (0, 4, 8)) for index in range(0, len(raw), 12)]


def compare_logs(reference: dict[str, Any], translated: dict[str, Any],
                 *, fixture_sha256: str, fmodex_sha256: str) -> dict[str, Any]:
    failed = []
    if reference.get("status") != "OK":
        failed.append("reference_status")
    if translated.get("status") != "OK":
        failed.append("translated_status")
    if reference.get("fixture_sha256") != fixture_sha256:
        failed.append("reference_fixture_digest")
    if reference.get("fmodex_sha256") != fmodex_sha256:
        failed.append("reference_fmodex_digest")
    ref_log = decode_log(reference.get("log_hex", ""))
    sr_log = decode_log(translated.get("log_hex", ""))
    first = next((index for index, (a, b) in enumerate(zip(ref_log, sr_log)) if a != b), None)
    if first is None and len(ref_log) != len(sr_log):
        first = min(len(ref_log), len(sr_log))
    if first is not None:
        failed.append("log")
    if reference.get("return_value") != translated.get("return_value"):
        failed.append("return_value")
    return {
        "schema": "armport_sr_c4_synthetic_compare_v1",
        "decision": "PASS" if not failed else "FAIL",
        "failed_checks": failed,
        "records": {"reference": len(ref_log), "translated": len(sr_log)},
        "first_difference": None if first is None else {
            "index": first,
            "reference": ref_log[first] if first < len(ref_log) else None,
            "translated": sr_log[first] if first < len(sr_log) else None,
        },
        "return_value": {"reference": reference.get("return_value"),
                         "translated": translated.get("return_value")},
    }
