"""Product-independent GL upload boundary checks and Android ELF audit."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile

from .errors import InputError
from .io import write_json
from .sr_marshal import load_marshal_plan
from .sr_product import GL_UPLOAD_SYMBOLS, load_product_profile, safe_library_name, validate_product_profile
from .sr_thunkgen import load_thunk_plan

_POST_CALL_ALLOWED = frozenset({
    "  int host_errno = sr_rt_capture_host_errno();",
    "  if (!f->status) sr_sync_errno(f, host_errno);",
})


def _upload_scope(plan: Mapping[str, Any]) -> dict[str, tuple[str, ...]]:
    records: dict[str, list[str]] = {name: [] for name in plan["libraries"]}
    for item in plan["trampolines"]:
        if item["symbol"] not in GL_UPLOAD_SYMBOLS:
            continue
        if (item["boundary_class"], item["implementation"]) != ("HLE_DIRECT", "direct_plt"):
            raise InputError(f"SR_W0_THUNK: {item['symbol']} is not a direct per-caller PLT thunk")
        records[item["image"]].append(item["symbol"])
    return {name: tuple(v for v in GL_UPLOAD_SYMBOLS if v in values) for name, values in records.items()}


def _hostcall_body(source: str, symbol: str) -> list[str]:
    header = (f'__attribute__((visibility("hidden"))) void sr_hostcall_{symbol}'
              "(struct sr_thunk_frame *f) {")
    lines = source.splitlines()
    try:
        start = lines.index(header)
        end = lines.index("}", start)
    except ValueError as exc:
        raise InputError(f"SR_W0_THUNK: no generated direct hostcall for {symbol}") from exc
    return lines[start + 1:end]


def check_w0_boundary(kit: Path) -> dict[str, Any]:
    """Check every importer/upload pair declared in the validated thunk plan."""

    thunk_plan = load_thunk_plan(kit / "thunk-plan.json")
    marshal_plan = load_marshal_plan(kit / "marshal-plan.json")
    scope = _upload_scope(thunk_plan)
    marshalled = {(item["image"], item["symbol"]) for item in marshal_plan["slots"]}
    for importer, imported in scope.items():
        if not imported:
            continue
        directory = kit / safe_library_name(importer)
        source = (directory / "sr_thunks.c").read_text(encoding="utf-8")
        assembly = (directory / "sr_thunks.S").read_text(encoding="utf-8")
        for symbol in imported:
            if (importer, symbol) in marshalled:
                raise InputError(f"SR_W0_THUNK: {importer}:{symbol} acquired a marshal overlay")
            if f"    SR_DIRECT_THUNK sr_thunk_{symbol}, sr_hostcall_{symbol}" not in assembly:
                raise InputError(f"SR_W0_THUNK: {symbol} is not entered through its direct thunk")
            body = _hostcall_body(source, symbol)
            calls = [index for index, line in enumerate(body)
                     if re.match(r"^  (\w+ host_result = )?sr_host_import_\d+\(", line)]
            if len(calls) != 1:
                raise InputError(f"SR_W0_THUNK: {symbol} must make exactly one host call")
            before, after = body[:calls[0]], body[calls[0] + 1:]
            if symbol in {"glTexImage2D", "glTexSubImage2D"} and "static int sr_pixel_upload(" in source:
                if not any("!sr_pixel_upload(" in line for line in before):
                    raise InputError(f"SR_W0_THUNK: {symbol} does not validate unpack rows")
            elif (symbol in {"glBufferData", "glBufferSubData", "glCompressedTexImage2D"}
                  and "static __attribute__((unused)) void *sr_guest_span_checked(" in source):
                if not any(" = sr_guest_span_checked(" in line for line in before):
                    raise InputError(f"SR_W0_THUNK: {symbol} does not validate its upload extent")
            elif not any("sr_guest_pointer_checked(" in line for line in before):
                raise InputError(f"SR_W0_THUNK: {symbol} does not convert its data pointer")
            unexpected = [line for line in after if line not in _POST_CALL_ALLOWED]
            if unexpected:
                raise InputError(f"SR_W0_THUNK: {symbol} validates after the host call: "
                                 f"{unexpected[0].strip()}")
    imported_set = {v for values in scope.values() for v in values}
    return {
        "imported": [v for v in GL_UPLOAD_SYMBOLS if v in imported_set],
        "not_imported": [v for v in GL_UPLOAD_SYMBOLS if v not in imported_set],
        "importers": {name: list(values) for name, values in scope.items()},
        "post_call_pointer_uses": 0,
        "thunk_plan_id": thunk_plan["thunk_plan_id"],
        "marshal_plan_id": marshal_plan["marshal_plan_id"],
    }


def audit_w0_android(libraries: Path, report_path: Path, *,
                     objdump: str = "objdump", plan_path: Path | None = None,
                     product: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Audit GL ownership for any product; a plan supplies the import census.

    A supplied profile can constrain the census too. The bundled profile is
    used only as an adapter for old callers that provide neither input.
    """

    if plan_path is not None:
        scope = _upload_scope(load_thunk_plan(plan_path))
    else:
        product = product if product is not None else load_product_profile()
        validate_product_profile(product)
        scope = {v["name"]: tuple(product.get("gl_uploads", {}).get(v["name"], ()))
                 for v in product["libraries"]}
    if product is not None:
        validate_product_profile(product)
        expected = {v["name"]: set(product.get("gl_uploads", {}).get(v["name"], ()))
                    for v in product["libraries"]}
        if {name: set(values) for name, values in scope.items()} != expected:
            raise InputError("SR_W0_ANDROID: profile GL scope differs from thunk-plan census")
    if {p.name for p in libraries.glob("*.so")} != set(scope):
        raise InputError("SR_W0_ANDROID: library set differs from declared product")
    jump_slot_count = 0
    rows = []
    for importer, imported in sorted(scope.items()):
        path = libraries / importer
        counts: dict[str, int] = {}
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            if elf["e_machine"] != "EM_AARCH64" or elf["e_type"] != "ET_DYN":
                raise InputError(f"SR_W0_ANDROID: {path.name} is not an AArch64 DSO")
            for section in elf.iter_sections():
                if section.name not in {".rela.plt", ".rel.plt"}:
                    continue
                table = elf.get_section(section["sh_link"])
                for relocation in section.iter_relocations():
                    if relocation["r_info_type"] == 1026:  # R_AARCH64_JUMP_SLOT
                        name = table.get_symbol(relocation["r_info_sym"]).name
                        counts[name] = counts.get(name, 0) + 1
        if set(counts) & set(GL_UPLOAD_SYMBOLS) != set(imported):
            raise InputError(f"SR_W0_ANDROID: {importer} GL slots differ from census")
        for symbol in imported:
            if counts.get(symbol) != 1:
                raise InputError(f"SR_W0_ANDROID: {importer}:{symbol} is not exactly one JUMP_SLOT")
            listing = subprocess.run(
                [objdump, "-d", "--no-show-raw-insn", f"--disassemble=sr_hostcall_{symbol}", str(path)],
                capture_output=True, text=True, check=False)
            calls = [line.split("<", 1)[1].rstrip(">") for line in listing.stdout.splitlines()
                     if re.search(r"\sbl\s+[0-9a-f]+ <", line)]
            target = f"{symbol}@plt"
            if listing.returncode or calls.count(target) != 1:
                raise InputError(f"SR_W0_ANDROID: {importer}:sr_hostcall_{symbol} does not call {target} once")
            after = calls[calls.index(target) + 1:]
            # Current GLES wrappers preserve guest errno per the boundary
            # ledger. Retained source-bound kits may still synchronize it.
            if after and after[:1] != ["sr_rt_capture_host_errno@plt"]:
                raise InputError(f"SR_W0_ANDROID: {symbol} does more than sync errno after the call")
        jump_slot_count += len(imported)
        rows.append({"library": importer, "jump_slots": len(imported)})
    report = {"schema": "armport_sr_w0_android_audit_v2", "decision": "PASS",
              "target": "android-aarch64-api24", "libraries": len(scope),
              "jump_slots": jump_slot_count, "plt_calls_through_own_got": jump_slot_count,
              "importers": rows}
    write_json(report_path, report)
    return report


def run_sr_w0_linux_gate(kit: Path, output: Path, *, compiler: Path | None = None) -> dict[str, Any]:
    """Compatibility entry for the isolated first-product execution fixture.

    Production source/ELF checks above do not depend on this fixture.
    """
    from .products.mbexp_wide_fixture import run_sr_w0_linux_gate as run_fixture
    return run_fixture(kit, output, compiler=compiler)
