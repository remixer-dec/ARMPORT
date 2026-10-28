"""SR-C1 guest support image: requirements, build audit, image table, and
device equivalence.

The support image is an ARM32 shared object that defines the runtime symbols
the product guest images import but no guest image exports.  The required
export set is derived from the SR-D1 boundary ledger (every import classified
``G2G`` with target image ``sr_guest_support``) and cross-checked against the
product ELFs; it is never listed by hand.  The image is built on the remote
NDK r23 builder (``native/sr_guest_support/build.sh``), audited here, placed
at its contract guest base by SR-C2 (which fills its guest image table), and
compared on the reference ARM32 device against the device's own ``libc.so``
through the ``a32_support_equivalence_v1`` worker capability.

One identity is recorded per published artifact; nested records carry none.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from .errors import InputError
from .io import stable_digest
from .sr_boundary import validate_boundary_ledger
from .sr_contract import SR_CONTRACT_ID, get_sr_contract


SR_SUPPORT_SCHEMA_VERSION: Final = 1
SR_SUPPORT_IMAGE_NAME: Final = "sr_guest_support"
SR_SUPPORT_SONAME: Final = "libsr_guest_support.so"

# native/sr_guest_support/sr_guest_support_abi.h
SR_SUPPORT_TABLE_SECTION: Final = ".sr_image_table"
SR_SUPPORT_TABLE_MAGIC: Final = 0x5449_5253
SR_SUPPORT_TABLE_VERSION: Final = 1
SR_SUPPORT_TABLE_CAPACITY: Final = 64
SR_SUPPORT_TABLE_BYTES: Final = 16 + 16 * SR_SUPPORT_TABLE_CAPACITY

# native/sr_guest_support/support_oracle_abi.h
SR_SUPPORT_ORACLE_PROFILE: Final = "a32_support_equivalence_v1"
SR_SUPPORT_ORACLE_ABI_VERSION: Final = 1
SR_SUPPORT_ORACLE_SEMANTICS_VERSION: Final = 1
SR_SUPPORT_ORACLE_INPUT_MAGIC: Final = 0x3150_5353
SR_SUPPORT_ORACLE_OUTPUT_MAGIC: Final = 0x3153_5053
SR_SUPPORT_ORACLE_MAX_EXPORTS: Final = 32
SR_SUPPORT_ORACLE_MAX_FAMILIES: Final = 16
SR_SUPPORT_ORACLE_MAX_MISMATCHES: Final = 64
SR_SUPPORT_ORACLE_MAX_TRIALS: Final = 4_000_000
SR_SUPPORT_ORACLE_STACK_CHECK_MAX_TRIALS: Final = 256
SR_SUPPORT_ORACLE_SYMBOL_BYTES: Final = 48
SR_SUPPORT_ORACLE_MAX_BATCH_BYTES: Final = 2 * 1024 * 1024
SR_SUPPORT_ORACLE_MAX_OUTPUT_BYTES: Final = 1024 * 1024
SR_SUPPORT_ORACLE_TRANSPORT_ATTEMPTS: Final = 3

SR_SUPPORT_OK: Final = 0
SR_SUPPORT_STATUS_NAMES: Final = {
    0: "OK", 1: "INPUT_INVALID", 2: "ADDRESS_BUSY", 3: "LOAD_FAILED",
    4: "SYMBOL_UNRESOLVED", 5: "TABLE_CAPACITY", 6: "OUTPUT_LIMIT", 7: "INTERNAL_ERROR",
}

FAMILY_MEMCPY: Final = 1
FAMILY_MEMMOVE: Final = 2
FAMILY_MEMSET: Final = 3
FAMILY_ATEXIT: Final = 4
FAMILY_FIND_EXIDX: Final = 5
FAMILY_STACK_CHECK: Final = 6
# The equivalence semantics of each family live in the device child; this is
# the only hand-written symbol list, and every required symbol must map here.
SR_SUPPORT_FAMILY_SYMBOLS: Final[Mapping[int, tuple[str, ...]]] = {
    FAMILY_MEMCPY: ("__aeabi_memcpy",),
    FAMILY_MEMMOVE: ("__aeabi_memmove",),
    FAMILY_MEMSET: ("__aeabi_memset",),
    FAMILY_ATEXIT: ("__cxa_atexit", "__aeabi_atexit", "__cxa_finalize"),
    FAMILY_FIND_EXIDX: ("__gnu_Unwind_Find_exidx",),
    FAMILY_STACK_CHECK: ("__stack_chk_fail",),
}
SR_SUPPORT_FAMILY_NAMES: Final[Mapping[int, str]] = {
    FAMILY_MEMCPY: "memcpy", FAMILY_MEMMOVE: "memmove", FAMILY_MEMSET: "memset",
    FAMILY_ATEXIT: "atexit", FAMILY_FIND_EXIDX: "find_exidx",
    FAMILY_STACK_CHECK: "stack_check",
}
# FASTPATH SR-C1: 10^5 seeded inputs per shim.  __stack_chk_fail takes no
# input and terminates its caller, so each trial is a forked process whose
# termination is compared; a bounded count (named rule, not a waiver) avoids
# flooding the device log with fatal aborts.
SR_SUPPORT_MIN_TRIALS: Final[Mapping[int, int]] = {
    FAMILY_MEMCPY: 100_000, FAMILY_MEMMOVE: 100_000, FAMILY_MEMSET: 100_000,
    FAMILY_ATEXIT: 100_000, FAMILY_FIND_EXIDX: 100_000, FAMILY_STACK_CHECK: 64,
}
SR_SUPPORT_SYMBOL_FAMILY: Final[Mapping[str, int]] = {
    symbol: family
    for family, symbols in SR_SUPPORT_FAMILY_SYMBOLS.items()
    for symbol in symbols
}


def family_exports_sufficient(family: int, names: Iterable[str]) -> bool:
    """Whether the exported members of a family make it observable.

    Only exported symbols are exported (SR-C1 rule), so a title may need a
    subset of a family.  The atexit family needs __cxa_finalize plus at least
    one registration entry point; every other family is one symbol.
    """

    present = set(names)
    members = set(SR_SUPPORT_FAMILY_SYMBOLS[family])
    if not present <= members:
        return False
    if family == FAMILY_ATEXIT:
        return "__cxa_finalize" in present and bool(
            present & {"__cxa_atexit", "__aeabi_atexit"}
        )
    return present == members

_ALLOWED_RELOCATIONS: Final = {2: "R_ARM_ABS32", 21: "R_ARM_GLOB_DAT",
                                22: "R_ARM_JUMP_SLOT", 23: "R_ARM_RELATIVE"}
_FORBIDDEN_DYNAMIC_TAGS: Final = frozenset({
    "DT_TEXTREL", "DT_RELA", "DT_RELASZ", "DT_INIT", "DT_FINI", "DT_INIT_ARRAY",
    "DT_FINI_ARRAY", "DT_PREINIT_ARRAY", "DT_RELR",
})
_FORBIDDEN_DYNAMIC_TAG_VALUES: Final = frozenset({
    36, 0x6000000F, 0x60000010, 0x60000011, 0x60000012, 0x6FFFE000,
})
_EF_ARM_ABI_FLOAT_HARD: Final = 0x400
_DF_TEXTREL: Final = 0x4
_DF_BIND_NOW: Final = 0x8
_DF_1_NOW: Final = 0x1
_SYMBOL: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# One llvm-readelf --syms --wide row: Num, Value, Size, Type, Bind, Vis,
# optional [<other>], Ndx, optional Name.
_READELF_ROW: Final = re.compile(
    r"^\s*(\d+):\s+([0-9a-fA-F]+)\s+(\S+)\s+(\w+)\s+(\w+)\s+(\w+)"
    r"(?:\s+\[[^\]]*\])?\s+(\S+)(?:\s+(\S.*?))?\s*$"
)


# ---------------------------------------------------------------------------
# Requirements


@dataclass(frozen=True, slots=True)
class SupportRequirements:
    """The ledger-derived export set of the support image."""

    symbols: tuple[str, ...]
    importers: Mapping[str, tuple[str, ...]]
    boundary_ledger_id: str
    product_images: tuple[str, ...]

    def record(self) -> dict[str, Any]:
        return {
            "schema_version": SR_SUPPORT_SCHEMA_VERSION,
            "sr_contract_id": SR_CONTRACT_ID,
            "boundary_ledger_id": self.boundary_ledger_id,
            "product_images": list(self.product_images),
            "symbols": [
                {
                    "symbol": symbol,
                    "importers": list(self.importers[symbol]),
                    "family": SR_SUPPORT_FAMILY_NAMES[SR_SUPPORT_SYMBOL_FAMILY[symbol]],
                }
                for symbol in self.symbols
            ],
        }


@dataclass(frozen=True, slots=True)
class _ElfSymbol:
    index: int
    name: str
    value: int
    size: int
    kind: str
    bind: str
    visibility: str
    defined: bool


def _elf_dynamic_symbols(elf: ELFFile) -> list[_ElfSymbol]:
    section = elf.get_section_by_name(".dynsym")
    if section is None:
        raise InputError("SR_SUPPORT_ELF: image has no .dynsym")
    result = []
    for index, symbol in enumerate(section.iter_symbols()):
        if index == 0 or not symbol.name:
            continue
        result.append(_ElfSymbol(
            index=index,
            name=symbol.name,
            value=int(symbol["st_value"]),
            size=int(symbol["st_size"]),
            kind=str(symbol["st_info"]["type"]),
            bind=str(symbol["st_info"]["bind"]),
            visibility=str(symbol["st_other"]["visibility"]),
            defined=symbol["st_shndx"] != "SHN_UNDEF",
        ))
    return result


def _open_arm32(path: Path) -> tuple[Any, ELFFile]:
    handle = path.open("rb")
    try:
        elf = ELFFile(handle)
    except Exception as failure:
        handle.close()
        raise InputError(f"SR_SUPPORT_ELF: unreadable ELF: {path.name}") from failure
    if elf.elfclass != 32 or not elf.little_endian or elf["e_machine"] != "EM_ARM":
        handle.close()
        raise InputError(f"SR_SUPPORT_ELF: expected little-endian ELF32 ARM: {path.name}")
    return handle, elf


def _image_inventory(path: Path) -> tuple[set[str], set[str]]:
    handle, elf = _open_arm32(path)
    with handle:
        symbols = _elf_dynamic_symbols(elf)
    imports = {item.name for item in symbols if not item.defined}
    exports = {
        item.name for item in symbols
        if item.defined and item.bind in {"STB_GLOBAL", "STB_WEAK"}
    }
    return imports, exports


def derive_support_requirements(
    ledger: Mapping[str, Any],
    product_images: Mapping[str, Path],
) -> SupportRequirements:
    """Derive the export set from the ledger and prove it against the ELFs.

    Every ledger import routed to the support image must be imported by
    exactly the images the ledger names, exported by no product image, and
    covered by an equivalence family.  The ledger's own validation binds its
    identity and summary.
    """

    validate_boundary_ledger(ledger)
    if not product_images or SR_SUPPORT_IMAGE_NAME in product_images:
        raise InputError("SR_SUPPORT_REQUIREMENTS: product images are required")
    sources = {
        str(item["name"]): str(item["source_sha256"]) for item in ledger.get("sources", ())
        if item.get("name") != SR_SUPPORT_IMAGE_NAME
    }
    if set(sources) != set(product_images):
        raise InputError("SR_SUPPORT_REQUIREMENTS: product images differ from the ledger sources")
    for name, path in product_images.items():
        if _file_sha256(path) != sources[name]:
            raise InputError(f"SR_SUPPORT_REQUIREMENTS: {name} differs from the ledger source")
    inventories = {name: _image_inventory(path) for name, path in sorted(product_images.items())}
    entries = [
        item for item in ledger["entries"]
        if item.get("kind") == "import" and item.get("boundary_class") == "G2G"
        and item.get("target_image") == SR_SUPPORT_IMAGE_NAME
    ]
    if not entries:
        raise InputError("SR_SUPPORT_REQUIREMENTS: the ledger routes no import to the support image")
    importers: dict[str, tuple[str, ...]] = {}
    for item in entries:
        symbol = str(item["symbol"])
        if not _SYMBOL.match(symbol):
            raise InputError(f"SR_SUPPORT_REQUIREMENTS: invalid symbol {symbol!r}")
        named = tuple(sorted(
            image for image in item.get("images", ()) if image != SR_SUPPORT_IMAGE_NAME
        ))
        observed = tuple(sorted(
            name for name, (imports, _) in inventories.items() if symbol in imports
        ))
        if not named or named != observed:
            raise InputError(f"SR_SUPPORT_REQUIREMENTS: importer set differs for {symbol}")
        exporters = sorted(name for name, (_, exports) in inventories.items() if symbol in exports)
        if exporters:
            raise InputError(
                f"SR_SUPPORT_REQUIREMENTS: {symbol} is exported by a product image"
            )
        if symbol not in SR_SUPPORT_SYMBOL_FAMILY:
            raise InputError(f"SR_SUPPORT_REQUIREMENTS: no equivalence family for {symbol}")
        importers[symbol] = named
    return SupportRequirements(
        symbols=tuple(sorted(importers)),
        importers=importers,
        boundary_ledger_id=str(ledger["boundary_ledger_id"]),
        product_images=tuple(sorted(product_images)),
    )


def write_support_plan(requirements: SupportRequirements, output_dir: Path) -> dict[str, Any]:
    """Write the remote build inputs: the sorted export list and its plan."""

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "required-symbols.txt").write_text(
        "".join(f"{symbol}\n" for symbol in requirements.symbols), encoding="ascii",
    )
    plan = requirements.record()
    plan["support_plan_id"] = stable_digest(plan)
    _write_json(output_dir / "support-plan.json", plan)
    return plan


# ---------------------------------------------------------------------------
# Provider diff (build step 1): required exports vs archive and shim exports


@dataclass(frozen=True, slots=True)
class SymbolDefinition:
    source: str
    name: str
    kind: str
    bind: str
    visibility: str
    defined: bool

    @property
    def exportable(self) -> bool:
        return (
            self.defined and self.bind in {"GLOBAL", "WEAK"}
            and self.visibility in {"DEFAULT", "PROTECTED"}
        )


def parse_readelf_symbols(text: str, *, default_source: str) -> list[SymbolDefinition]:
    """Parse ``llvm-readelf --syms --wide`` output for archives or objects."""

    source = default_source
    result: list[SymbolDefinition] = []
    for line in text.splitlines():
        if line.startswith("File: "):
            source = line[len("File: "):].strip()
            continue
        match = _READELF_ROW.match(line)
        if match is None:
            continue
        name = (match.group(8) or "").strip()
        if not name or name.startswith("$"):
            continue
        result.append(SymbolDefinition(
            source=source,
            name=name,
            kind=match.group(4),
            bind=match.group(5),
            visibility=match.group(6),
            defined=match.group(7) != "UND",
        ))
    return result


def _member_label(source: str) -> str:
    """Reduce an archive path to its stable basename(member) label."""

    return os.path.basename(source.strip())


def provider_diff(
    requirements: SupportRequirements,
    *,
    shims: Sequence[SymbolDefinition],
    builtins: Sequence[SymbolDefinition],
    libunwind: Sequence[SymbolDefinition],
) -> dict[str, Any]:
    """Assign every required export exactly one exportable provider.

    AD-6 prefers the NDK archives; a shim may only fill a gap.  An archive
    definition with hidden visibility is recorded but cannot provide an
    export from a shared object.
    """

    sources = {"shim": shims, "builtins": builtins, "libunwind": libunwind}
    records = []
    counts: Counter[str] = Counter()
    for symbol in requirements.symbols:
        exportable: list[tuple[str, str]] = []
        hidden: list[tuple[str, str]] = []
        for origin, definitions in sources.items():
            for item in definitions:
                if item.name != symbol or not item.defined:
                    continue
                target = exportable if item.exportable else hidden
                target.append((origin, _member_label(item.source)))
        exportable.sort()
        hidden.sort()
        archive_providers = [item for item in exportable if item[0] != "shim"]
        shim_providers = [item for item in exportable if item[0] == "shim"]
        if len(exportable) == 1:
            status = "provided"
        elif not exportable:
            status = "missing"
        elif archive_providers and shim_providers:
            status = "shim_shadows_archive"
        else:
            status = "ambiguous"
        counts[status] += 1
        records.append({
            "symbol": symbol,
            "status": status,
            "provider": exportable[0][0] if status == "provided" else None,
            "exportable_definitions": [f"{origin}:{label}" for origin, label in exportable],
            "hidden_archive_definitions": [
                f"{origin}:{label}" for origin, label in hidden if origin != "shim"
            ],
        })
    provider_counts = Counter(item["provider"] for item in records if item["provider"])
    return {
        "decision": "PASS" if counts["provided"] == len(records) else "FAIL",
        "required": len(records),
        "status_counts": dict(sorted(counts.items())),
        "provider_counts": dict(sorted(provider_counts.items())),
        "hidden_archive_symbols": sum(bool(item["hidden_archive_definitions"]) for item in records),
        "symbols": records,
    }


# ---------------------------------------------------------------------------
# ELF audit of the built image


def _check(checks: dict[str, Any], name: str, passed: bool, **detail: Any) -> None:
    checks[name] = {"status": "passed" if passed else "failed", **detail}


def audit_support_image(
    path: Path,
    requirements: SupportRequirements,
    *,
    ledger: Mapping[str, Any],
) -> dict[str, Any]:
    """Fail-closed structural audit of the built support image."""

    contract = get_sr_contract()
    reservation = next(
        item for item in contract["window"]["guest_images"]
        if item["name"] == SR_SUPPORT_IMAGE_NAME
    )
    reserved_bytes = int(reservation["reserved_end"]) - int(reservation["base"])
    ledger_imports = {
        str(item["symbol"]): item for item in ledger["entries"] if item.get("kind") == "import"
    }
    checks: dict[str, Any] = {}
    handle, elf = _open_arm32(path)
    with handle:
        header = elf.header
        flags = int(header["e_flags"])
        _check(checks, "elf_kind", header["e_type"] == "ET_DYN" and flags >> 24 == 5
               and not flags & _EF_ARM_ABI_FLOAT_HARD, eabi_version=flags >> 24,
               hard_float=bool(flags & _EF_ARM_ABI_FLOAT_HARD))
        segments = list(elf.iter_segments())
        loads = [item for item in segments if item["p_type"] == "PT_LOAD"]
        kinds = Counter(str(item["p_type"]) for item in segments)
        low = min((int(item["p_vaddr"]) for item in loads), default=-1)
        high = max((int(item["p_vaddr"]) + int(item["p_memsz"]) for item in loads), default=0)
        writable_executable = sum(
            1 for item in loads if int(item["p_flags"]) & 0x3 == 0x3
        )
        _check(checks, "segments", bool(loads) and low == 0 and writable_executable == 0
               and not kinds["PT_TLS"] and not kinds["PT_INTERP"],
               loads=len(loads), writable_executable=writable_executable,
               tls=kinds["PT_TLS"], interp=kinds["PT_INTERP"])
        _check(checks, "span", 0 < high <= reserved_bytes, measured_span=high,
               reserved_bytes=reserved_bytes, guest_base=int(reservation["base"]))
        dynamic = next(
            (item for item in elf.iter_sections() if isinstance(item, DynamicSection)), None
        )
        tags: list[tuple[Any, int]] = []
        needed: list[str] = []
        soname = None
        if dynamic is not None:
            for tag in dynamic.iter_tags():
                name = tag.entry.d_tag
                tags.append((name, int(tag.entry.d_val)))
                if name == "DT_NEEDED":
                    needed.append(str(tag.needed))
                elif name == "DT_SONAME":
                    soname = str(tag.soname)
        forbidden = sorted(
            str(name) for name, value in tags
            if name in _FORBIDDEN_DYNAMIC_TAGS
            or (isinstance(name, int) and name in _FORBIDDEN_DYNAMIC_TAG_VALUES)
            or (name == "DT_FLAGS" and value & _DF_TEXTREL)
        )
        bind_now = any(
            (name == "DT_FLAGS" and value & _DF_BIND_NOW)
            or (name == "DT_FLAGS_1" and value & _DF_1_NOW)
            or name == "DT_BIND_NOW"
            for name, value in tags
        )
        _check(checks, "dynamic", dynamic is not None and soname == SR_SUPPORT_SONAME
               and not forbidden, soname=soname, needed=needed, forbidden_tags=forbidden,
               bind_now=bind_now)
        version_sections = sorted(
            section.name for section in elf.iter_sections()
            if section.name.startswith(".gnu.version")
        )
        _check(checks, "symbol_versions", not version_sections,
               sections=version_sections)
        relocation_types: Counter[str] = Counter()
        unsupported_relocations: Counter[int] = Counter()
        packed = 0
        for section in elf.iter_sections():
            if section["sh_type"] in {"SHT_ANDROID_REL", "SHT_ANDROID_RELA", 0x60000001,
                                      0x60000002, "SHT_RELR", 19}:
                packed += 1
            if not isinstance(section, RelocationSection) or not section["sh_flags"] & 0x2:
                continue
            if section.is_RELA():
                packed += 1
                continue
            for relocation in section.iter_relocations():
                kind = int(relocation["r_info_type"])
                if kind in _ALLOWED_RELOCATIONS:
                    relocation_types[_ALLOWED_RELOCATIONS[kind]] += 1
                else:
                    unsupported_relocations[kind] += 1
        _check(checks, "relocations", not unsupported_relocations and not packed,
               counts=dict(sorted(relocation_types.items())),
               unsupported=sum(unsupported_relocations.values()), packed_sections=packed)
        symbols = _elf_dynamic_symbols(elf)
        exported = sorted(
            item.name for item in symbols
            if item.defined and item.bind in {"STB_GLOBAL", "STB_WEAK"}
            and item.visibility in {"STV_DEFAULT", "STV_PROTECTED"}
        )
        required = set(requirements.symbols)
        unexpected = sorted(set(exported) - required)
        absent = sorted(required - set(exported))
        malformed = sorted(
            item.name for item in symbols
            if item.name in required and item.defined and not (
                item.kind == "STT_FUNC" and item.bind == "STB_GLOBAL"
                and item.visibility == "STV_DEFAULT"
            )
        )
        _check(checks, "export_set", not unexpected and not absent and not malformed,
               exported=len(exported), required=len(required), unexpected=unexpected,
               absent=absent, malformed=malformed)
        imports = sorted(item.name for item in symbols if not item.defined)
        unclassified = sorted(symbol for symbol in imports if symbol not in ledger_imports)
        cyclic = sorted(
            symbol for symbol in imports
            if ledger_imports.get(symbol, {}).get("target_image") == SR_SUPPORT_IMAGE_NAME
        )
        unwinder = sorted(symbol for symbol in imports if symbol.startswith("__aeabi_unwind_cpp_pr"))
        _check(checks, "imports_classified", not unclassified and not cyclic and not unwinder,
               imports=imports, unclassified=unclassified, routed_to_self=cyclic,
               personality_references=unwinder,
               ledger_lists_support_importer=all(
                   SR_SUPPORT_IMAGE_NAME in ledger_imports[symbol].get("images", ())
                   for symbol in imports if symbol in ledger_imports
               ))
        arm_state = sum(1 for item in symbols if item.name in required and not item.value & 1)
        _check(checks, "export_isa", arm_state == len(required), arm_state=arm_state,
               thumb_state=len(required) - arm_state)
        table = _audit_table_section(elf, segments)
        checks["image_table"] = table
    decision = "PASS" if all(item["status"] == "passed" for item in checks.values()) else "FAIL"
    failed = sorted(name for name, item in checks.items() if item["status"] != "passed")
    return {
        "decision": decision,
        "failed_checks": failed,
        "image_sha256": _file_sha256(path),
        "image_bytes": path.stat().st_size,
        "measured_span": high,
        "checks": checks,
    }


def _audit_table_section(elf: ELFFile, segments: Sequence[Any]) -> dict[str, Any]:
    section = elf.get_section_by_name(SR_SUPPORT_TABLE_SECTION)
    if section is None:
        return {"status": "failed", "reason": "section_missing"}
    address = int(section["sh_addr"])
    size = int(section["sh_size"])
    flags = int(section["sh_flags"])
    inside = any(
        item["p_type"] == "PT_LOAD" and int(item["p_flags"]) & 0x2
        and int(item["p_vaddr"]) <= address
        and address + size <= int(item["p_vaddr"]) + int(item["p_filesz"])
        for item in segments
    )
    relro = [item for item in segments if item["p_type"] == "PT_GNU_RELRO"]
    page = 4096
    in_relro = any(
        address < -(-(int(item["p_vaddr"]) + int(item["p_memsz"])) // page) * page
        and address + size > int(item["p_vaddr"]) // page * page
        for item in relro
    )
    data = section.data() if section["sh_type"] == "SHT_PROGBITS" else b""
    header = struct.unpack_from("<4I", data) if len(data) >= 16 else (0, 0, 0, 0)
    initial = (
        len(data) == SR_SUPPORT_TABLE_BYTES
        and header == (SR_SUPPORT_TABLE_MAGIC, SR_SUPPORT_TABLE_VERSION,
                       SR_SUPPORT_TABLE_CAPACITY, 0)
        and not any(data[16:])
    )
    passed = (
        size == SR_SUPPORT_TABLE_BYTES and address % 4 == 0 and flags & 0x3 == 0x3
        and inside and not in_relro and initial
    )
    return {
        "status": "passed" if passed else "failed",
        "rva": address,
        "size": size,
        "writable_load": inside,
        "in_relro": in_relro,
        "initial_contents": initial,
    }


def locate_support_image_table(path: Path) -> tuple[int, int]:
    """Return the (rva, size) of the support image's guest image table."""

    handle, elf = _open_arm32(path)
    with handle:
        table = _audit_table_section(elf, list(elf.iter_segments()))
    if table["status"] != "passed":
        raise InputError("SR_SUPPORT_TABLE: image table section is missing or invalid")
    return int(table["rva"]), int(table["size"])


# ---------------------------------------------------------------------------
# Guest image table (filled by the SR-C2 prelinker)


@dataclass(frozen=True, slots=True)
class SupportLoadRange:
    start: int
    end: int
    exidx: int
    exidx_count: int


# SR-C4 host-boundary index entry, written by the runtime (sr_runtime.h:
# SR_EH_BOUNDARY_RANGE_LO/HI, SR_GUEST_RUNTIME_EH_BASE).  Listing it lets the
# guest unwinder classify the native-caller return sentinel instead of
# failing to find any index for it.
SR_EH_BOUNDARY_RANGE: Final = SupportLoadRange(0xFFFF_FF00, 0xFFFF_FFFF, 0x00FF_0000, 1)


def support_image_table_ranges(
    images: Sequence[tuple[str, Path, int]],
) -> list[SupportLoadRange]:
    """Every PT_LOAD of every guest image at its guest base, in image order.

    Matches bionic's find_containing_library(): the answer for a PC in a
    module's PT_LOAD is that module's first PT_ARM_EXIDX (address and
    p_memsz / 8), or 0/0 without one.
    """

    ranges: list[SupportLoadRange] = []
    for name, path, base in images:
        if base % 0x1_0000 or not 0 < base < 0x1_0000_0000:
            raise InputError(f"SR_SUPPORT_TABLE: invalid guest base for {name}")
        handle, elf = _open_arm32(path)
        with handle:
            segments = list(elf.iter_segments())
        exidx = next((item for item in segments if item["p_type"] == "PT_ARM_EXIDX"), None)
        exidx_address = 0 if exidx is None else base + int(exidx["p_vaddr"])
        exidx_count = 0 if exidx is None else int(exidx["p_memsz"]) // 8
        for item in segments:
            if item["p_type"] != "PT_LOAD":
                continue
            start = base + int(item["p_vaddr"])
            end = start + int(item["p_memsz"])
            if end > 0x1_0000_0000 or exidx_address > 0xFFFF_FFFF:
                raise InputError(f"SR_SUPPORT_TABLE: {name} exceeds the guest window")
            ranges.append(SupportLoadRange(start, end, exidx_address, exidx_count))
    ranges.append(SR_EH_BOUNDARY_RANGE)
    if len(ranges) > SR_SUPPORT_TABLE_CAPACITY:
        raise InputError("SR_SUPPORT_TABLE: guest load ranges exceed the table capacity")
    ordered = sorted(ranges, key=lambda item: item.start)
    for left, right in zip(ordered, ordered[1:]):
        if left.end > right.start:
            raise InputError("SR_SUPPORT_TABLE: guest load ranges overlap")
    return ranges


def fill_support_image_table(
    image: bytearray, table_offset: int, ranges: Sequence[SupportLoadRange],
) -> None:
    """Write ranges into an unfilled table inside a prelinked image buffer."""

    if table_offset < 0 or table_offset + SR_SUPPORT_TABLE_BYTES > len(image):
        raise InputError("SR_SUPPORT_TABLE: table lies outside the image")
    header = struct.unpack_from("<4I", image, table_offset)
    if header != (SR_SUPPORT_TABLE_MAGIC, SR_SUPPORT_TABLE_VERSION,
                  SR_SUPPORT_TABLE_CAPACITY, 0):
        raise InputError("SR_SUPPORT_TABLE: table header is not an unfilled v1 table")
    if len(ranges) > SR_SUPPORT_TABLE_CAPACITY:
        raise InputError("SR_SUPPORT_TABLE: guest load ranges exceed the table capacity")
    for index, item in enumerate(ranges):
        struct.pack_into("<4I", image, table_offset + 16 + 16 * index,
                         item.start, item.end, item.exidx, item.exidx_count)
    struct.pack_into("<I", image, table_offset + 12, len(ranges))


# ---------------------------------------------------------------------------
# Device equivalence batch


@dataclass(frozen=True, slots=True)
class SupportExport:
    family: int
    symbol_index: int
    value: int
    name: str


@dataclass(frozen=True, slots=True)
class SupportFamilyRequest:
    family: int
    seed: int
    first_trial: int
    trial_count: int

    def __post_init__(self) -> None:
        limit = (SR_SUPPORT_ORACLE_STACK_CHECK_MAX_TRIALS
                 if self.family == FAMILY_STACK_CHECK else SR_SUPPORT_ORACLE_MAX_TRIALS)
        if (
            self.family not in SR_SUPPORT_FAMILY_SYMBOLS
            or not 0 <= self.seed < 1 << 64
            or not 0 <= self.first_trial < 1 << 64
            or not 1 <= self.trial_count <= limit
            or self.first_trial + self.trial_count >= 1 << 64
        ):
            raise InputError("SR_SUPPORT_BATCH: family request is invalid")


def support_exports(path: Path, requirements: SupportRequirements) -> list[SupportExport]:
    """Bind every required export to its .dynsym index and value."""

    handle, elf = _open_arm32(path)
    with handle:
        symbols = {item.name: item for item in _elf_dynamic_symbols(elf) if item.defined}
    exports = []
    for symbol in requirements.symbols:
        item = symbols.get(symbol)
        if item is None or len(symbol.encode("ascii")) >= SR_SUPPORT_ORACLE_SYMBOL_BYTES:
            raise InputError(f"SR_SUPPORT_BATCH: export {symbol} is absent or unencodable")
        exports.append(SupportExport(
            SR_SUPPORT_SYMBOL_FAMILY[symbol], item.index, item.value, symbol,
        ))
    return exports


_INPUT_HEADER: Final = struct.Struct("<16I32s")
_EXPORT: Final = struct.Struct("<4I48s")
_FAMILY_REQUEST: Final = struct.Struct("<IIQQQ")
_OUTPUT_HEADER: Final = struct.Struct("<12I32sQ4I")
_FAMILY_RESULT: Final = struct.Struct("<IIQQQQ32s")
_MISMATCH: Final = struct.Struct("<IIQ8I8I")
assert _INPUT_HEADER.size == 96 and _EXPORT.size == 64 and _FAMILY_REQUEST.size == 32
assert _OUTPUT_HEADER.size == 104 and _FAMILY_RESULT.size == 72 and _MISMATCH.size == 80


def encode_support_batch(
    image: bytes,
    *,
    table_rva: int,
    exports: Sequence[SupportExport],
    families: Sequence[SupportFamilyRequest],
    max_output_bytes: int = 64 * 1024,
) -> bytes:
    if not image or not exports or not families:
        raise InputError("SR_SUPPORT_BATCH: image, exports, and families are required")
    if len(exports) > SR_SUPPORT_ORACLE_MAX_EXPORTS or len(families) > SR_SUPPORT_ORACLE_MAX_FAMILIES:
        raise InputError("SR_SUPPORT_BATCH: too many exports or families")
    if len({item.name for item in exports}) != len(exports):
        raise InputError("SR_SUPPORT_BATCH: duplicate export")
    if len({item.family for item in families}) != len(families):
        raise InputError("SR_SUPPORT_BATCH: duplicate family request")
    for family in families:
        present = {item.name for item in exports if item.family == family.family}
        if not family_exports_sufficient(family.family, present):
            raise InputError("SR_SUPPORT_BATCH: a requested family lacks its exports")
    if not _OUTPUT_HEADER.size <= max_output_bytes <= SR_SUPPORT_ORACLE_MAX_OUTPUT_BYTES:
        raise InputError("SR_SUPPORT_BATCH: output limit is invalid")
    exports_offset = _INPUT_HEADER.size
    families_offset = exports_offset + _EXPORT.size * len(exports)
    image_offset = families_offset + _FAMILY_REQUEST.size * len(families)
    total = image_offset + len(image)
    if total > SR_SUPPORT_ORACLE_MAX_BATCH_BYTES:
        raise InputError("SR_SUPPORT_BATCH: batch exceeds the capability limit")
    header = _INPUT_HEADER.pack(
        SR_SUPPORT_ORACLE_INPUT_MAGIC, SR_SUPPORT_ORACLE_ABI_VERSION, _INPUT_HEADER.size, total,
        SR_SUPPORT_ORACLE_SEMANTICS_VERSION, _support_guest_base(), image_offset, len(image),
        table_rva, SR_SUPPORT_TABLE_BYTES, len(exports), exports_offset, len(families),
        families_offset, max_output_bytes, 0, hashlib.sha256(image).digest(),
    )
    body = bytearray(header)
    for item in exports:
        body += _EXPORT.pack(item.family, item.symbol_index, item.value, 0,
                             item.name.encode("ascii"))
    for item in families:
        body += _FAMILY_REQUEST.pack(item.family, 0, item.seed, item.first_trial,
                                     item.trial_count)
    body += image
    return bytes(body)


# find_exidx draws its pcs from, and answers with, the addresses of the
# modules actually loaded in the worker process (support_oracle.cpp).
SR_SUPPORT_LAYOUT_DEPENDENT_FAMILIES: Final = frozenset({FAMILY_FIND_EXIDX})


def layout_dependent_support_batch(batch: bytes) -> bool:
    """Whether a batch's result depends on more than its own bytes."""

    header = _INPUT_HEADER.unpack_from(batch)
    count, offset = header[12], header[13]
    if offset + _FAMILY_REQUEST.size * count > len(batch):
        raise InputError("SR_SUPPORT_CLIENT: batch family table is truncated")
    return any(
        _FAMILY_REQUEST.unpack_from(batch, offset + index * _FAMILY_REQUEST.size)[0]
        in SR_SUPPORT_LAYOUT_DEPENDENT_FAMILIES
        for index in range(count)
    )


def _support_guest_base() -> int:
    return int(next(
        item["base"] for item in get_sr_contract()["window"]["guest_images"]
        if item["name"] == SR_SUPPORT_IMAGE_NAME
    ))


@dataclass(frozen=True, slots=True)
class SupportFamilyResult:
    family: int
    status: int
    first_trial: int
    trial_count: int
    trials_run: int
    mismatches: int
    reference_digest: bytes


@dataclass(frozen=True, slots=True)
class SupportMismatch:
    family: int
    trial: int
    reference: tuple[int, ...]
    candidate: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class SupportOracleResult:
    status: int
    status_detail: int
    table_ranges: int
    image_sha256: bytes
    elapsed_nanoseconds: int
    families: tuple[SupportFamilyResult, ...]
    mismatches: tuple[SupportMismatch, ...]


def parse_support_output(data: bytes) -> SupportOracleResult:
    if len(data) < _OUTPUT_HEADER.size:
        raise InputError("SR_SUPPORT_RESULT: output is truncated")
    fields = _OUTPUT_HEADER.unpack_from(data)
    (magic, version, header_size, total, status, detail, family_count, families_offset,
     mismatch_count, mismatches_offset, table_ranges, reserved0) = fields[:12]
    digest, elapsed = fields[12], fields[13]
    if (
        magic != SR_SUPPORT_ORACLE_OUTPUT_MAGIC or version != SR_SUPPORT_ORACLE_ABI_VERSION
        or header_size != _OUTPUT_HEADER.size or total != len(data) or reserved0
        or any(fields[14:]) or status not in SR_SUPPORT_STATUS_NAMES
    ):
        raise InputError("SR_SUPPORT_RESULT: output header is invalid")
    if (
        family_count > SR_SUPPORT_ORACLE_MAX_FAMILIES
        or mismatch_count > SR_SUPPORT_ORACLE_MAX_MISMATCHES
        or families_offset != _OUTPUT_HEADER.size
        or mismatches_offset != families_offset + _FAMILY_RESULT.size * family_count
        or total != mismatches_offset + _MISMATCH.size * mismatch_count
        or (status != SR_SUPPORT_OK and (family_count or mismatch_count))
    ):
        raise InputError("SR_SUPPORT_RESULT: output layout is invalid")
    families = []
    for index in range(family_count):
        values = _FAMILY_RESULT.unpack_from(data, families_offset + _FAMILY_RESULT.size * index)
        result = SupportFamilyResult(*values)
        if (
            result.family not in SR_SUPPORT_FAMILY_SYMBOLS
            or result.trials_run > result.trial_count
            or result.mismatches > result.trials_run
            or result.status not in SR_SUPPORT_STATUS_NAMES
        ):
            raise InputError("SR_SUPPORT_RESULT: family result is invalid")
        families.append(result)
    mismatches = []
    for index in range(mismatch_count):
        values = _MISMATCH.unpack_from(data, mismatches_offset + _MISMATCH.size * index)
        if values[1]:
            raise InputError("SR_SUPPORT_RESULT: mismatch record is invalid")
        mismatches.append(SupportMismatch(values[0], values[2], values[3:11], values[11:19]))
    if sum(item.mismatches for item in families) < len(mismatches):
        raise InputError("SR_SUPPORT_RESULT: mismatch records exceed the family counts")
    return SupportOracleResult(
        status=status, status_detail=detail, table_ranges=table_ranges, image_sha256=digest,
        elapsed_nanoseconds=elapsed, families=tuple(families), mismatches=tuple(mismatches),
    )


def support_equivalence_report(
    result: SupportOracleResult,
    *,
    requirements: SupportRequirements,
    image_sha256: str,
    families: Sequence[SupportFamilyRequest],
) -> dict[str, Any]:
    """Evaluate the SR-C1 device-equivalence gate for one or more results."""

    reasons: list[str] = []
    if result.status != SR_SUPPORT_OK:
        reasons.append(f"device_status:{SR_SUPPORT_STATUS_NAMES[result.status]}")
    if result.image_sha256.hex() != image_sha256:
        reasons.append("image_identity_differs")
    if result.status == SR_SUPPORT_OK and result.table_ranges == 0:
        reasons.append("empty_module_table")
    requested = [(item.family, item.first_trial, item.trial_count) for item in families]
    returned = [(item.family, item.first_trial, item.trial_count) for item in result.families]
    if result.status == SR_SUPPORT_OK and requested != returned:
        reasons.append("family_results_differ_from_request")
    family_records = []
    for item in result.families:
        name = SR_SUPPORT_FAMILY_NAMES[item.family]
        complete = item.status == SR_SUPPORT_OK and item.trials_run == item.trial_count
        if not complete:
            reasons.append(f"family_incomplete:{name}")
        if item.mismatches:
            reasons.append(f"family_mismatches:{name}")
        family_records.append({
            "family": name,
            "symbols": list(SR_SUPPORT_FAMILY_SYMBOLS[item.family]),
            "status": SR_SUPPORT_STATUS_NAMES[item.status],
            "first_trial": item.first_trial,
            "trials": item.trial_count,
            "trials_run": item.trials_run,
            "mismatches": item.mismatches,
            "minimum_trials": SR_SUPPORT_MIN_TRIALS[item.family],
            "reference_digest": item.reference_digest.hex(),
        })
    trials_by_family: Counter[int] = Counter()
    for item in result.families:
        if item.status == SR_SUPPORT_OK:
            trials_by_family[item.family] += item.trials_run
    for symbol in requirements.symbols:
        family = SR_SUPPORT_SYMBOL_FAMILY[symbol]
        if trials_by_family[family] < SR_SUPPORT_MIN_TRIALS[family]:
            reasons.append(f"insufficient_trials:{symbol}")
    return {
        "decision": "PASS" if not reasons else "FAIL",
        "reasons": sorted(set(reasons)),
        "device_status": SR_SUPPORT_STATUS_NAMES[result.status],
        "status_detail": result.status_detail,
        "table_ranges": result.table_ranges,
        "families": family_records,
        "mismatch_records": [
            {
                "family": SR_SUPPORT_FAMILY_NAMES.get(item.family, str(item.family)),
                "trial": item.trial,
                "reference": [f"0x{value:08x}" for value in item.reference],
                "candidate": [f"0x{value:08x}" for value in item.candidate],
            }
            for item in result.mismatches
        ],
        "elapsed_seconds": round(result.elapsed_nanoseconds / 1e9, 3),
    }


# ---------------------------------------------------------------------------
# Worker client


class _SupportTransportError(InputError):
    pass


class SrSupportHttpClient:
    """Authenticated a32_support_equivalence_v1 client: one blocking wait."""

    def __init__(
        self,
        endpoint: str,
        token: str,
        cache_dir: Path,
        *,
        cache_read_policy: str = "reuse",
    ):
        if not endpoint or not token:
            raise InputError("SR_SUPPORT_CLIENT: endpoint and token are required")
        if cache_read_policy not in {"reuse", "fresh"}:
            raise InputError("SR_SUPPORT_CLIENT: cache-read policy is invalid")
        from .sr_http_transport import worker_endpoint
        self.endpoint = worker_endpoint(endpoint)
        self.token = token
        self.cache_dir = cache_dir.resolve()
        self.cache_read_policy = cache_read_policy
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.capabilities = self._request("GET", "/v1/sr-support/capabilities")
        limits = self.capabilities.get("limits")
        if (
            self.capabilities.get("provider_profile") != SR_SUPPORT_ORACLE_PROFILE
            or self.capabilities.get("support_abi_version") != SR_SUPPORT_ORACLE_ABI_VERSION
            or self.capabilities.get("execution_semantics_version") !=
                SR_SUPPORT_ORACLE_SEMANTICS_VERSION
            or not self.capabilities.get("job_submission_available")
            or not isinstance(limits, dict)
            or limits.get("max_address_reservation_attempts") != 3
        ):
            raise InputError("SR_SUPPORT_CLIENT: worker capability is stale or unavailable")

    def execute(self, batch: bytes, *, run_label: str) -> tuple[SupportOracleResult, bool, float]:
        if not run_label or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run_label):
            raise InputError("SR_SUPPORT_CLIENT: run label is invalid")
        if len(batch) < _INPUT_HEADER.size:
            raise InputError("SR_SUPPORT_CLIENT: batch is truncated")
        header = _INPUT_HEADER.unpack_from(batch)
        if header[0] != SR_SUPPORT_ORACLE_INPUT_MAGIC or header[3] != len(batch):
            raise InputError("SR_SUPPORT_CLIENT: batch binding is invalid")
        max_output = header[14]
        limits = self.capabilities["limits"]
        if len(batch) > limits.get("max_batch_bytes", 0) or max_output > limits.get(
            "max_output_bytes", 0
        ):
            raise InputError("SR_SUPPORT_CLIENT: batch exceeds worker capability")
        batch_identity = hashlib.sha256(batch).hexdigest()
        cache_key = stable_digest({
            "schema": "sr_support_result_cache_v1",
            "support_abi_version": SR_SUPPORT_ORACLE_ABI_VERSION,
            "execution_semantics_version": SR_SUPPORT_ORACLE_SEMANTICS_VERSION,
            "capability_identity": self.capabilities.get("capability_identity"),
            "batch_identity": batch_identity,
        })
        cache_path = self.cache_dir / "accepted" / cache_key[:2] / cache_key
        # The key binds only the batch and capability. A result that also
        # depends on the worker's live module layout is never cached or
        # replay-compared: a reboot legitimately changes it.
        cacheable = not layout_dependent_support_batch(batch)
        if cacheable and self.cache_read_policy == "reuse" and cache_path.is_file():
            result = parse_support_output(cache_path.read_bytes())
            if result.status != SR_SUPPORT_OK:
                raise InputError("SR_SUPPORT_CLIENT: accepted cache contains a rejected result")
            return result, True, 0.0
        started = time.monotonic()
        artifact_identity = f"sr-c1-support-{batch_identity}"
        self._request_idempotent("POST", "/v1/artifacts", {
            "reference": {
                "kind": "runtime_artifact",
                "identity": artifact_identity,
                "size_bytes": len(batch),
                "content_hex": None,
            },
            "content_hex": batch.hex(),
        })
        wall = min(300_000, int(limits.get("max_wall_time_ms", 300_000)))
        body: dict[str, Any] = {
            "schema_version": SR_SUPPORT_ORACLE_ABI_VERSION,
            "provider_profile": SR_SUPPORT_ORACLE_PROFILE,
            "provider_identity": self.capabilities["provider_identity"],
            "capability_identity": self.capabilities["capability_identity"],
            "worker_session_generation": self.capabilities["worker_session_generation"],
            "batch_artifact": {
                "kind": "runtime_artifact",
                "identity": artifact_identity,
                "size_bytes": len(batch),
            },
            "limits": {
                "max_batch_bytes": len(batch),
                "max_output_bytes": max_output,
                "max_wall_time_ms": wall,
            },
            "run_label": run_label,
        }
        body["request_identity"] = stable_digest(body)
        submission = self._request_idempotent("POST", "/v1/sr-support/jobs", body)
        job_id = submission.get("job_id")
        if submission.get("request_identity") != body["request_identity"] or not isinstance(
            job_id, str
        ):
            raise InputError("SR_SUPPORT_CLIENT: job submission binding is invalid")
        terminal = self._request_idempotent(
            "POST", f"/v1/sr-support/jobs/{job_id}/wait", {"timeout_ms": wall + 5000},
            timeout=(wall + 15_000) / 1000,
        )
        if (
            terminal.get("request_identity") != body["request_identity"]
            or terminal.get("job_id") != job_id
            or terminal.get("status") != "completed"
            or not isinstance(terminal.get("output_hex"), str)
        ):
            reason = terminal.get("reason_code", "SUPPORT_JOB_FAILED")
            raise InputError(f"SR_SUPPORT_CLIENT: job did not complete: {reason}")
        try:
            raw = bytes.fromhex(terminal["output_hex"])
        except ValueError as failure:
            raise InputError("SR_SUPPORT_CLIENT: result encoding is invalid") from failure
        if terminal.get("output_bytes") != len(raw):
            raise InputError("SR_SUPPORT_CLIENT: result size binding is invalid")
        result = parse_support_output(raw)
        rejected = self.cache_dir / "rejected" / cache_key
        if result.status == SR_SUPPORT_OK:
            if cacheable and not _write_once(cache_path, raw):
                cached = parse_support_output(cache_path.read_bytes())
                if replace(cached, elapsed_nanoseconds=0) != replace(result, elapsed_nanoseconds=0):
                    _write_recovery(rejected, raw)
                    raise InputError("SR_SUPPORT_CLIENT: fresh replay differs from accepted cache")
        else:
            _write_recovery(rejected, raw)
        return result, False, time.monotonic() - started

    def _request_idempotent(self, method: str, path: str, value: object | None = None,
                            *, timeout: float = 20.0) -> dict[str, Any]:
        # Immutable, request-identity-bound POSTs: repeating one after
        # transport loss recovers the retained response.  Protocol failures
        # are never retried and job status is never polled.
        for attempt in range(SR_SUPPORT_ORACLE_TRANSPORT_ATTEMPTS):
            try:
                return self._request(method, path, value, timeout=timeout)
            except _SupportTransportError:
                if attempt + 1 == SR_SUPPORT_ORACLE_TRANSPORT_ATTEMPTS:
                    raise
        raise AssertionError("unreachable transport retry state")

    def _request(self, method: str, path: str, value: object | None = None,
                 *, timeout: float = 20.0) -> dict[str, Any]:
        body = b"" if value is None else json.dumps(
            value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
        ).encode("ascii")
        request = urllib.request.Request(
            self.endpoint + path,
            data=body if method != "GET" else None,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                parsed = json.loads(response.read())
        except urllib.error.HTTPError as failure:
            label = failure.read().decode("utf-8", "replace")[:160]
            raise InputError(
                f"SR_SUPPORT_CLIENT: {method} {path} failed with HTTP {failure.code}: {label}"
            ) from failure
        except OSError as failure:
            raise _SupportTransportError(
                f"SR_SUPPORT_CLIENT: {method} {path} transport failed"
            ) from failure
        except json.JSONDecodeError as failure:
            raise InputError(f"SR_SUPPORT_CLIENT: {method} {path} failed") from failure
        if not isinstance(parsed, dict):
            raise InputError("SR_SUPPORT_CLIENT: response is not an object")
        return parsed


def _write_once(path: Path, data: bytes) -> bool:
    """Publish immutable bytes once; False when the path already exists."""

    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path)
        return True
    except FileExistsError:
        return False
    finally:
        os.unlink(temporary)


def _write_recovery(path: Path, data: bytes) -> None:
    ordinal = 0
    while not _write_once(path.with_name(f"{path.name}.recovery-{ordinal:04d}.bin"), data):
        ordinal += 1


# ---------------------------------------------------------------------------
# SR-C1 gate


_OWNED_BYTE_CLASSES: Final = frozenset({
    "proved_instruction_bytes", "proved_embedded_data", "proved_alignment",
    "linker_owned_code", "proved_shared_tail",
})


def ownership_component(ownership: Mapping[str, Any]) -> dict[str, Any]:
    denominator = ownership.get("denominator")
    if not isinstance(denominator, Mapping) or not isinstance(
        denominator.get("byte_counts"), Mapping
    ):
        return {"status": "FAIL", "reason": "ownership_ledger_invalid"}
    counts = {str(key): int(value) for key, value in denominator["byte_counts"].items()}
    residual = {key: value for key, value in counts.items()
                if key not in _OWNED_BYTE_CLASSES and value}
    owned = sum(value for key, value in counts.items() if key in _OWNED_BYTE_CLASSES)
    executable = int(denominator.get("executable_bytes", -1))
    passed = not residual and owned == executable
    return {
        "status": "PASS" if passed else "FAIL",
        "executable_bytes": executable,
        "owned_bytes": owned,
        "residual_bytes": dict(sorted(residual.items())),
    }


def c1_gate_report(
    *,
    build_report: Mapping[str, Any],
    equivalence_report: Mapping[str, Any] | None = None,
    ownership: Mapping[str, Any] | None = None,
    census_summary: Mapping[str, Any] | None = None,
    f_tier_summary: Mapping[str, Any] | None = None,
    structural_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate the SR-C1 gate from its component artifacts.

    ``PENDING`` means an artifact has not been produced yet;
    ``BLOCKED_ON_SR_A9`` means the component waits on F-tier publication.
    """

    components: dict[str, dict[str, Any]] = {}
    diff = build_report.get("provider_diff", {})
    components["symbol_set_diff"] = {
        "status": "PASS" if diff.get("decision") == "PASS" else "FAIL",
        "status_counts": diff.get("status_counts", {}),
    }
    audit = build_report.get("audit", {})
    components["image_audit"] = {
        "status": "PASS" if audit.get("decision") == "PASS" else "FAIL",
        "failed_checks": audit.get("failed_checks", []),
    }
    determinism = build_report.get("determinism", {})
    components["build_determinism"] = {
        "status": {"PASS": "PASS", "FAIL": "FAIL"}.get(determinism.get("decision"), "PENDING"),
    }
    components["ownership"] = (
        {"status": "PENDING"} if ownership is None else ownership_component(ownership)
    )
    if census_summary is None:
        components["census"] = {"status": "PENDING"}
    else:
        counts = census_summary.get("counts", {})
        passed = (
            census_summary.get("gate", {}).get("decision") == "PASS"
            and counts.get("unknown_or_undecodable") == 0
            and counts.get("sr_unowned_pcs", 0) == 0
        )
        components["census"] = {
            "status": "PASS" if passed else "FAIL",
            "instances": counts.get("instances"),
            "census_pcs": counts.get("census_pcs"),
        }
    # Formal F-tier is published only by SR-A9 for every image. Require the
    # exact-PC publication to cover its complete scope with no trap remainder,
    # and cross-check the census denominator when it is available.
    if f_tier_summary is None:
        components["f_tier"] = {"status": "BLOCKED_ON_SR_A9"}
    else:
        exact = f_tier_summary.get("exact_pc", {})
        trap = f_tier_summary.get("trap_gate", {})
        published = exact.get("published_pcs")
        scope = exact.get("scope_pcs")
        f_tier_pcs = f_tier_summary.get("f_tier_exact_pcs")
        census_pcs = (
            None if census_summary is None
            else census_summary.get("counts", {}).get("census_pcs")
        )
        passed = (
            f_tier_summary.get("decision") == "PASS"
            and f_tier_summary.get("gate") == "sr-a9-f-tier-publication"
            and type(published) is int
            and published == scope == f_tier_pcs
            and trap.get("exact_pcs") == 0
            and (census_pcs is None or published == census_pcs)
        )
        components["f_tier"] = {
            "status": "PASS" if passed else "FAIL",
            "published_pcs": published,
            "scope_pcs": scope,
        }
    if structural_summary is None:
        components["s_tier"] = {"status": "PENDING"}
    elif int(structural_summary.get("structural_violations", -1)) != 0:
        components["s_tier"] = {"status": "FAIL",
                                "violations": structural_summary.get("structural_violations")}
    elif structural_summary.get("s_tier_published"):
        components["s_tier"] = {"status": "PASS"}
    else:
        components["s_tier"] = {"status": "BLOCKED_ON_SR_A9", "structural_violations": 0}
    components["device_equivalence"] = (
        {"status": "PENDING"} if equivalence_report is None else {
            "status": "PASS" if equivalence_report.get("decision") == "PASS" else "FAIL",
            "reasons": list(equivalence_report.get("reasons", [])),
        }
    )
    statuses = {item["status"] for item in components.values()}
    if "FAIL" in statuses:
        decision = "FAIL"
    elif "PENDING" in statuses:
        decision = "PENDING"
    elif "BLOCKED_ON_SR_A9" in statuses:
        decision = "BLOCKED_ON_SR_A9"
    else:
        decision = "PASS"
    report = {
        "schema_version": SR_SUPPORT_SCHEMA_VERSION,
        "sr_contract_id": SR_CONTRACT_ID,
        "decision": decision,
        "components": components,
    }
    report["c1_gate_id"] = stable_digest(report)
    return report


# ---------------------------------------------------------------------------
# Build report assembly (remote build outputs -> one artifact)


def parse_toolchain_record(text: str) -> dict[str, str]:
    record = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip():
            record[key.strip()] = value.strip()
    required = {"ndk_revision", "clang", "lld", "target", "builtins_sha256", "libunwind_sha256"}
    if not required <= set(record):
        raise InputError("SR_SUPPORT_BUILD: toolchain record is incomplete")
    return record


def support_build_report(
    build_dir: Path,
    requirements: SupportRequirements,
    *,
    ledger: Mapping[str, Any],
    determinism_peer: Path | None = None,
) -> dict[str, Any]:
    """Assemble the provider diff, audit, and toolchain record of one build."""

    image = build_dir / SR_SUPPORT_SONAME
    for name in (SR_SUPPORT_SONAME, "symbols-shims.txt", "symbols-builtins.txt",
                 "symbols-libunwind.txt", "toolchain.txt", "exports.map"):
        if not (build_dir / name).is_file():
            raise InputError(f"SR_SUPPORT_BUILD: build output is missing {name}")
    expected_exports = _version_script_symbols((build_dir / "exports.map").read_text("ascii"))
    if expected_exports != list(requirements.symbols):
        raise InputError("SR_SUPPORT_BUILD: version script differs from the requirements")
    diff = provider_diff(
        requirements,
        shims=parse_readelf_symbols(
            (build_dir / "symbols-shims.txt").read_text("utf-8"), default_source="shims"),
        builtins=parse_readelf_symbols(
            (build_dir / "symbols-builtins.txt").read_text("utf-8"), default_source="builtins"),
        libunwind=parse_readelf_symbols(
            (build_dir / "symbols-libunwind.txt").read_text("utf-8"), default_source="libunwind"),
    )
    audit = audit_support_image(image, requirements, ledger=ledger)
    toolchain = parse_toolchain_record((build_dir / "toolchain.txt").read_text("utf-8"))
    determinism: dict[str, Any] = {"decision": "NOT_CHECKED"}
    if determinism_peer is not None:
        same = _file_sha256(determinism_peer / SR_SUPPORT_SONAME) == audit["image_sha256"]
        determinism = {"decision": "PASS" if same else "FAIL", "independent_builds": 2}
    report = {
        "schema_version": SR_SUPPORT_SCHEMA_VERSION,
        "sr_contract_id": SR_CONTRACT_ID,
        "boundary_ledger_id": requirements.boundary_ledger_id,
        "required_symbols": list(requirements.symbols),
        "toolchain": toolchain,
        "provider_diff": diff,
        "audit": audit,
        "determinism": determinism,
        "decision": "PASS" if (
            diff["decision"] == "PASS" and audit["decision"] == "PASS"
            and determinism["decision"] in {"PASS", "NOT_CHECKED"}
        ) else "FAIL",
    }
    report["support_build_id"] = stable_digest(report)
    return report


def _version_script_symbols(text: str) -> list[str]:
    match = re.fullmatch(r"\{\s*global:\s*(.*?)\s*local:\s*\*;\s*\};\s*", text, re.S)
    if match is None:
        raise InputError("SR_SUPPORT_BUILD: version script is malformed")
    symbols = [item.strip() for item in match.group(1).split(";") if item.strip()]
    if not all(_SYMBOL.match(item) for item in symbols):
        raise InputError("SR_SUPPORT_BUILD: version script symbol is invalid")
    return symbols


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def iter_required_families(requirements: SupportRequirements) -> Iterable[int]:
    """Families that together cover every required export, in family order."""

    return sorted({SR_SUPPORT_SYMBOL_FAMILY[symbol] for symbol in requirements.symbols})


def equivalence_family_plan(
    requirements: SupportRequirements,
    *,
    seed: int,
    trials: int = 100_000,
    stack_check_trials: int = SR_SUPPORT_MIN_TRIALS[FAMILY_STACK_CHECK],
    shard_trials: int = 250_000,
) -> list[list[SupportFamilyRequest]]:
    """Deterministic job shards covering every family's minimum trial count."""

    if trials < 1 or stack_check_trials < 1 or shard_trials < 1:
        raise InputError("SR_SUPPORT_PLAN: trial counts must be positive")
    shards: list[list[SupportFamilyRequest]] = []
    for family in iter_required_families(requirements):
        total = stack_check_trials if family == FAMILY_STACK_CHECK else trials
        first = 0
        while first < total:
            count = min(total - first, shard_trials, SR_SUPPORT_ORACLE_MAX_TRIALS)
            if family == FAMILY_STACK_CHECK:
                count = min(count, SR_SUPPORT_ORACLE_STACK_CHECK_MAX_TRIALS)
            shards.append([SupportFamilyRequest(family, seed, first, count)])
            first += count
    return shards


def merge_support_results(results: Sequence[SupportOracleResult]) -> SupportOracleResult:
    """Combine shard results for one image into one gate input."""

    if not results:
        raise InputError("SR_SUPPORT_RESULT: no results to merge")
    digests = {item.image_sha256 for item in results}
    if len(digests) != 1:
        raise InputError("SR_SUPPORT_RESULT: shard results name different images")
    worst = next((item for item in results if item.status != SR_SUPPORT_OK), results[0])
    return SupportOracleResult(
        status=worst.status,
        status_detail=worst.status_detail,
        table_ranges=min(item.table_ranges for item in results),
        image_sha256=results[0].image_sha256,
        elapsed_nanoseconds=sum(item.elapsed_nanoseconds for item in results),
        families=tuple(family for item in results for family in item.families),
        mismatches=tuple(mismatch for item in results for mismatch in item.mismatches),
    )
