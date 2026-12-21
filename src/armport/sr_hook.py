"""SR-M1 hook contract: native trampoline builds and the per-build hook map."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .errors import ToolchainError
from .io import env_setting
from .sr_module import ModuleImage
from .sr_runtime import _RUNTIME_CORE_SOURCES


def build_sr_hook_tests(output: Path) -> Path:
    """Build the Linux-flavor runtime, hook trampoline, and synthetic gate."""

    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_HOOK_COMPILER_MISSING: gcc")
    root = Path(__file__).resolve().parents[2]
    runtime = root / "native" / "sr_runtime"
    hook = root / "native" / "sr_hook"
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    configured_cpp = env_setting("ARMPORT_MOD_CPP_DIR")
    if configured_cpp is None:
        raise ToolchainError("SR_HOOK_MOD_SOURCES_MISSING: set ARMPORT_MOD_CPP_DIR")
    cpp = Path(configured_cpp).expanduser()
    typed_objects = []
    for source in (hook / 'tests/stack_native_tests.cpp', hook / 'tests/leaf_adapter_tests.cpp',
                   hook / 'tests/detached_original_tests.cpp',
                   cpp / 'modding/callbacks.cpp'):
        obj = output.with_suffix('.' + source.stem + '.o')
        completed = subprocess.run([
            'g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
            '-I', str(runtime), '-I', str(hook), '-I', str(cpp),
            '-c', str(source), '-o', str(obj),
        ], check=False, capture_output=True, text=True)
        if completed.returncode:
            raise ToolchainError(f"SR_HOOK_TYPED_BUILD_FAILED: {completed.stderr.strip()[:2000]}")
        typed_objects.append(str(obj))
    command = [
        compiler, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
        "-Wall", "-Wextra", "-Werror", "-pthread",
        "-I", str(runtime), "-I", str(hook),
        *(str(runtime / source) for source in _RUNTIME_CORE_SOURCES),
        str(runtime / "sr_stubs.S"),
        str(hook / "sr_hook.c"),
        # As in the embedded launcher: accessors check the window bitmaps inline.
        str(hook / "sr_mod_window_view.c"),
        str(hook / "sr_hook_trampoline.S"),
        str(hook / "tests" / "hook_tests.c"),
        str(hook / "tests" / "hook_guest.S"),
        *typed_objects, '-lstdc++',
        "-o", str(output),
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode:
        detail = next(
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
            "native hook test build failed",
        )
        raise ToolchainError(f"SR_HOOK_BUILD_FAILED: {detail}")
    return output


SR_HOOK_MAP_SCHEMA = "armport_sr_hook_map_v1"
_HOOKABLE_KINDS = frozenset({
    "primary_function_entry", "alternate_entry", "call_target_entry", "direct_tail_entry",
    "address_taken_entry", "abi_callback_entry", "multi_source_entry",
})


def _linked_symbols(image: Path) -> dict[str, int]:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    from .errors import InputError

    symbols: dict[str, int] = {}
    with image.open("rb") as handle:
        elf = ELFFile(handle)
        for section in elf.iter_sections():
            if not isinstance(section, SymbolTableSection):
                continue
            for symbol in section.iter_symbols():
                name = str(symbol.name)
                if not name.startswith("sr_f_") or symbol["st_shndx"] == "SHN_UNDEF":
                    continue
                value = int(symbol["st_value"])
                if symbols.setdefault(name, value) != value:
                    raise InputError(f"SR_HOOK_MAP: duplicate linked symbol {name}")
    return symbols


def hook_entries(library_dir: Path) -> list[dict]:
    """Validate callable entry classifications and source coordinates."""

    from .errors import InputError
    from .io import read_jsonl

    rows = []
    seen = set()
    for record in read_jsonl(library_dir / "entries.jsonl"):
        kind = str(record.get("kind", ""))
        symbol = str(record.get("symbol", ""))
        if kind in {"continuation", "direct_control_entry"}:
            continue
        if kind not in _HOOKABLE_KINDS or not symbol.startswith("sr_f_"):
            raise InputError(f"SR_HOOK_MAP: unknown entry class {kind!r} for {symbol!r}")
        guest = record.get("guest")
        rva = record.get("rva")
        mode = record.get("mode")
        if (type(guest) is not int or type(rva) is not int or guest < 0 or rva < 0
                or mode not in {"arm", "thumb"} or not isinstance(record.get("function"), str)):
            raise InputError(f"SR_HOOK_MAP: invalid source coordinates for {symbol}")
        if guest in seen:
            raise InputError(f"SR_HOOK_MAP: duplicate guest entry 0x{guest:x}")
        seen.add(guest)
        rows.append({
            "arm32_offset": rva,
            "guest": guest | int(mode == "thumb"),
            "isa": mode,
            "kind": kind,
            "function": record["function"],
            "symbol": symbol,
        })
    return sorted(rows, key=lambda row: row["arm32_offset"])


def build_hook_map(library_dir: Path, linked_image: Path, *, build_id: str) -> dict:
    """Map every hookable ARM32 entry of one library to its arm64 entry.

    Hookable entries are the B1 callable entries, including proved callbacks
    and escaped code addresses. Continuations and direct-control entries do
    not prove a callable boundary and have no hook patch site. Each
    row keys the ARM32 library offset and interworking address used by hook
    declarations to the recompiled symbol and its offset in the linked
    library.  ``sr_rt_guest_entry`` answers the same question on device.
    """

    from .errors import InputError
    from .io import stable_digest

    if not build_id:
        raise InputError("SR_HOOK_MAP: build ID is required")
    linked = _linked_symbols(linked_image)
    rows = hook_entries(library_dir)
    for row in rows:
        symbol = row["symbol"]
        if symbol not in linked:
            raise InputError(f"SR_HOOK_MAP: linked library lacks {symbol}")
        row["arm64_offset"] = linked[symbol]
    if len({row["arm64_offset"] for row in rows}) != len(rows):
        raise InputError("SR_HOOK_MAP: two entries share an arm64 offset")
    library = library_dir.name
    return {
        "schema": SR_HOOK_MAP_SCHEMA,
        "schema_version": 1,
        "build_id": build_id,
        "library": library,
        "entries": len(rows),
        "kinds": {kind: sum(row["kind"] == kind for row in rows)
                  for kind in sorted({row["kind"] for row in rows})},
        "artifact_identity": stable_digest({"build_id": build_id, "library": library,
                                            "rows": rows}),
        "map": rows,
    }


_INTERCEPT_STUB = "brk #0x8b30"


def _undefined(objects: list[Path], nm: str) -> set[str]:
    values: set[str] = set()
    for offset in range(0, len(objects), 400):
        completed = subprocess.run([nm, "-u", *map(str, objects[offset:offset + 400])],
                                   check=False, capture_output=True, text=True)
        if completed.returncode:
            raise ToolchainError(f"SR_M1_GATE_NM: {completed.stderr.strip()[:200]}")
        values.update(line.split()[-1] for line in completed.stdout.splitlines()
                      if line.split() and not line.endswith(":"))
    return values


def build_sr_m1_real_gate(emit_dir: Path, image: ModuleImage, output_dir: Path,
                          *, build_id: str = "sr-m1-real-gate-v1",
                          trampoline: Path | None = None) -> dict:
    """Link every real MBExp function with the runtime, generated tables, the
    hook trampoline, and the gate driver into one Linux executable."""

    from .errors import InputError
    from .io import write_json
    from .sr_module import ModuleLibrary, render_library_tables

    compiler = shutil.which("gcc")
    nm = shutil.which("aarch64-linux-gnu-nm") or shutil.which("nm")
    if compiler is None or nm is None:
        raise ToolchainError("SR_M1_GATE_TOOLS: gcc and nm are required")
    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_M1_GATE_OUTPUT: output namespace is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    root = Path(__file__).resolve().parents[2]
    runtime = root / "native" / "sr_runtime"
    hook = root / "native" / "sr_hook"
    objects = sorted((emit_dir / "functions").glob("sr_f_*.o"))
    if not objects:
        raise InputError("SR_M1_GATE_INPUT: no function objects")
    undefined = _undefined(objects, nm)
    defined = {path.stem for path in objects}
    product = {name for name in undefined if name.startswith(("sr_f_", "sr_fc_"))}
    thunks = sorted(name for name in undefined if name.startswith("sr_thunk_"))
    other = undefined - product - set(thunks) - {
        "sr_dispatch_call", "sr_dispatch_jump", "sr_resume", "sr_svc", "sr_setjmp",
        "sr_rt_region_cache_enabled"}
    if other:
        raise InputError(f"SR_M1_GATE_SYMBOLS: unexpected undefined symbols {sorted(other)[:5]}")
    del defined
    tables, summary = render_library_tables(
        ModuleLibrary(image.name, emit_dir, (image,)),
        build_id=build_id,
        expected_libraries=(image.name, "sr-m1-probe"),
        text_begin="sr_module_text_begin",
        text_end="sr_module_text_end",
    )
    (output_dir / "tables.S").write_text(tables, encoding="utf-8")
    (output_dir / "text-begin.S").write_text(
        ".text\n.p2align 4\n.global sr_module_text_begin\nsr_module_text_begin:\n"
        '.section .note.GNU-stack,"",%progbits\n', encoding="utf-8")
    (output_dir / "text-end.S").write_text(
        ".text\n.global sr_module_text_end\nsr_module_text_end:\n"
        '.section .note.GNU-stack,"",%progbits\n', encoding="utf-8")
    stub_lines = [".arch armv8-a", ".text", ".p2align 2"]
    for name in thunks:
        stub_lines += [f".global {name}", f".type {name}, %function", f"{name}:",
                       _INTERCEPT_STUB, f".size {name}, .-{name}"]
    stub_lines.append('.section .note.GNU-stack,"",%progbits')
    (output_dir / "intercepts.S").write_text("\n".join(stub_lines) + "\n", encoding="utf-8")
    response = output_dir / "objects.rsp"
    response.write_text("\n".join(
        [str(output_dir / "text-begin.S"), *map(str, objects), str(output_dir / "text-end.S")]
    ) + "\n", encoding="utf-8")
    executable = output_dir / "sr-m1-real-gate"
    command = [
        compiler, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2", "-Wall", "-Wextra",
        "-Werror", "-pthread", "-I", str(runtime), "-I", str(hook),
        f"@{response}", str(output_dir / "tables.S"), str(output_dir / "intercepts.S"),
        *(str(runtime / source) for source in _RUNTIME_CORE_SOURCES),
        str(runtime / "sr_stubs.S"), str(hook / "sr_hook.c"),
        str(trampoline or hook / "sr_hook_trampoline.S"),
        str(hook / "tests" / "hook_mbexp_probe.S"),
        str(hook / "tests" / "hook_mbexp_gate.c"), "-ldl",
        "-Wl,--defsym=sr_module_text_end_size=sr_module_text_end-sr_module_text_begin",
        "-o", str(executable),
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode:
        detail = next((line.strip() for line in completed.stderr.splitlines()
                       if "error" in line.lower()), completed.stderr.strip()[:300])
        raise ToolchainError(f"SR_M1_GATE_LINK: {detail}")
    hook_map = build_hook_map(emit_dir, executable, build_id=build_id)
    write_json(output_dir / "hook-map.json", hook_map)
    (output_dir / "hook-map.txt").write_text(
        "".join(f"{row['guest']:x} {row['arm64_offset']:x}\n" for row in hook_map["map"]),
        encoding="utf-8")
    report = {"tables": summary, "objects": len(objects), "intercepted_thunks": len(thunks),
              "hook_map_entries": hook_map["entries"], "executable": executable.name}
    write_json(output_dir / "link-summary.json", report)
    return report


_REAL_SCENARIOS = ("unhooked", "replace_time", "chain_time", "chain_vec3", "nested_vec3",
                   "chain_all")
_PROBE_SCENARIOS = ("unhooked", "chain_vec3", "nested_vec3")


def probe_checksum() -> int:
    """The probe's fold of its own r4-r11 and q4-q7 patterns (see
    hook_mbexp_probe.S); x15 and sp contribute 0 when preserved."""

    def ror(value: int, amount: int, bits: int) -> int:
        mask = (1 << bits) - 1
        value &= mask
        return ((value >> amount) | (value << (bits - amount))) & mask

    core = (0x41414141, 0x4242, 0x4343, 0x4444, 0x4545, 0x4646, 0x4747, 0x4848)
    value = core[0]
    for register in core[1:]:
        value = register ^ ror(value, 3, 32)
    lane = 0xCDEF_89AB_4567_0123
    for _ in range(8):
        value = lane ^ ror(value, 7, 64)
        lane ^= ror(lane, 11, 64)
    return (value ^ (value >> 32)) & 0xFFFF_FFFF


def _fields(line: str) -> dict[str, str]:
    return dict(item.split("=", 1) for item in line.split() if "=" in item)


def run_sr_m1_real_gate(gate_dir: Path) -> dict:
    """Run the linked real-function gate and decide it.

    Chains, nested chains, and hooks on three real functions (one with five
    arguments, one an FP-using caller) must leave every observable result,
    the MBExp globals, and the buffer identical to the unhooked run.  The
    ARM32-convention probe proves the caller's r4-r11, V4-V7, x15 and ARM32
    sp survive a hooked call bit for bit.  A replacement hook must run in
    place of the original and still return to the caller.
    """

    from .errors import InputError
    from .io import write_json

    executable = gate_dir / "sr-m1-real-gate"

    def run(*arguments: str) -> dict[str, str]:
        completed = subprocess.run([str(executable), *arguments], check=False,
                                   capture_output=True, text=True, timeout=120)
        if completed.returncode:
            raise InputError(f"SR_M1_GATE_RUN: {' '.join(arguments)}: "
                             f"{completed.stderr.strip()[:300]}")
        return _fields(completed.stdout.strip().splitlines()[-1])

    hook_map = run("map", str(gate_dir / "hook-map.txt"))
    runs = {name: run("run", name) for name in _REAL_SCENARIOS}
    probes = {name: run("probe", name) for name in _PROBE_SCENARIOS}
    observed = ("status", "r0", "r1", "position", "client", "globals", "buffer")
    base = {key: runs["unhooked"][key] for key in observed}
    failures = []
    if hook_map["mismatches"] != "0":
        failures.append("hook map disagrees with sr_rt_guest_entry")
    for name in ("chain_time", "chain_vec3", "nested_vec3", "chain_all"):
        if {key: runs[name][key] for key in observed} != base:
            failures.append(f"{name} changed the unhooked result")
    expected_calls = {"chain_time": "2,0,0,0", "chain_vec3": "0,1,0,0",
                      "nested_vec3": "0,1,1,0", "chain_all": "2,1,1,1",
                      "replace_time": "2,0,0,0"}
    for name, calls in expected_calls.items():
        if runs[name]["calls"] != calls:
            failures.append(f"{name} hook calls {runs[name]['calls']} != {calls}")
    if runs["replace_time"]["status"] != "0" or runs["replace_time"]["position"] == base["position"]:
        failures.append("replace_time did not replace read_time")
    if runs["chain_vec3"]["fifth"] == "0x00000000":
        failures.append("hook could not read the fifth ARM32 argument")
    probe_base = probes["unhooked"]
    if probe_base["checksum"] != f"0x{probe_checksum():08x}":
        failures.append("unhooked probe does not preserve its own registers")
    for name in ("chain_vec3", "nested_vec3"):
        for key in ("status", "checksum", "vec", "position"):
            if probes[name][key] != probe_base[key]:
                failures.append(f"probe {name} {key} differs")
    report = {
        "schema_version": 1,
        "decision": "FAIL" if failures else "PASS",
        "failures": failures,
        "hook_map": hook_map,
        "runs": runs,
        "probes": probes,
        "functions": {
            "Client_network::read_player_movement_data": "0x100b6044 (FP-using caller)",
            "Network_buffer::read_vec3": "0x100b6604 (five ARM32 arguments)",
            "Network_buffer::read_time": "0x100b6464",
        },
    }
    write_json(gate_dir / "sr-m1-real-gate.json", report)
    return report
