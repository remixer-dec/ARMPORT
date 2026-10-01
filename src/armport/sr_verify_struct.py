"""SR-B2 structural verification and fail-closed S-tier publication."""

from __future__ import annotations

import re
import struct
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from .errors import InputError
from .io import (
    read_json,
    read_jsonl,
    stable_digest,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from .sr_coverage_fn import iter_map_groups
from .sr_contract import get_sr_contract
from .sr_decode import UnsupportedEncoding
from .sr_function import (
    CATCH_POP_LINES,
    LONG_BRANCH_GUEST_BYTES,
    EmitLibrary,
    attach_landing_pads,
    continuation_symbol,
    entry_symbol,
    load_library_functions,
)
from .sr_template_core import TemplateContext, TemplateInstance
from .sr_templates_ctl import ControlUnsupported, bind_control, control_template


SR_STRUCTURAL_SCHEMA_VERSION: Final = 2
_FALLBACK_OWNERSHIP: Final = "fallback_lookup_qualified"
_ENTRY_WORDS: Final = (
    0xD503201F,  # nop patch site
    0xA9BE7BFD,  # stp x29, x30, [sp, #-32]!
    0x910003FD,  # mov x29, sp
    0xB90013AA,  # str w10, [x29, #16]
)
# SR-C4 catch registration after the entry frame: sub sp; ldr; str;
# mov w17, #1; stp; adrp (relocated); add (relocated); str; mov x17, sp; stp;
# str xzr; str.  Relocated immediates are masked.
_CATCH_PUSH_WORDS: Final = (
    (0xD100C3FF, 0xFFFFFFFF),
    (0xF94019F1, 0xFFFFFFFF),
    (0xF90003F1, 0xFFFFFFFF),
    (0x52800031, 0xFFFFFFFF),
    (0x29016FF1, 0xFFFFFFFF),
    (0x90000011, 0x9F00001F),
    (0x91000231, 0xFFC003FF),
    (0xF9000BF1, 0xFFFFFFFF),
    (0x910003F1, 0xFFFFFFFF),
    (0xA901F7F1, 0xFFFFFFFF),
    (0xF90017FF, 0xFFFFFFFF),
    (0xF90019F1, 0xFFFFFFFF),
)
_EH_SECTION: Final = ".data.rel.ro.sr_eh"
_CATCH_EXITS: Final = frozenset({"return", "tail", "tail_import", "dispatch_jump", "continuation"})
_PRODUCT_PREFIX_TRANSFERS: Final = frozenset(
    {"call", "dispatch_call", "dispatch_jump", "local", "continuation"}
)
_R_AARCH64_JUMP26: Final = 282
_R_AARCH64_CALL26: Final = 283
_ALLOWED_EXTERNAL = re.compile(
    r"^(?:sr_f_[0-9a-f]{8}|sr_fc_[0-9a-f]{8}|sr_thunk_[A-Za-z0-9_.$]+|"
    r"sr_dispatch_[A-Za-z0-9_.$]+|sr_resume|sr_svc|sr_setjmp)$"
)


@dataclass(frozen=True, slots=True)
class SrStructuralViolation:
    category: str
    function: str
    label: str

    def to_record(self) -> dict[str, str]:
        return {
            "category": self.category,
            "function": self.function,
            "label": self.label,
        }


class _Violations:
    def __init__(self, limit: int = 100) -> None:
        self.counts: Counter[str] = Counter()
        self.first: list[SrStructuralViolation] = []
        self.limit = limit

    def add(self, category: str, function: str, label: str) -> None:
        self.counts[category] += 1
        if len(self.first) < self.limit:
            self.first.append(SrStructuralViolation(category, function, label))

    @property
    def total(self) -> int:
        return sum(self.counts.values())


@dataclass(frozen=True, slots=True)
class _InstructionMapContract:
    product: str
    expected_mapped_pcs: int | None


def _instruction_map_contract(
    emit_library: Path,
    library: str,
    planned_functions: int,
) -> _InstructionMapContract:
    """Resolve the product-map policy without treating a missing map as stripped.

    Emissions predating the explicit product policy retain their embedded-map
    requirement.  A stripped object is admissible only when a passing emission
    summary declares that every planned object was stripped.
    """

    summary_path = emit_library / "emit-summary.json"
    if not summary_path.is_file():
        return _InstructionMapContract("embedded", None)
    summary = read_json(summary_path)
    instruction_map = summary.get("instruction_map")
    if instruction_map is None:
        return _InstructionMapContract("embedded", None)
    assembly = summary.get("assembly")
    coverage = summary.get("coverage")
    if (
        not isinstance(instruction_map, Mapping)
        or not isinstance(assembly, Mapping)
        or not isinstance(coverage, Mapping)
        or summary.get("decision") != "PASS"
        or summary.get("library") != library
        or type(summary.get("functions")) is not int
        or int(summary["functions"]) != planned_functions
        or type(summary.get("mapped_pcs")) is not int
        or int(summary["mapped_pcs"]) < 0
        or type(assembly.get("assembled")) is not int
        or int(assembly["assembled"]) != planned_functions
        or type(assembly.get("failures")) is not int
        or int(assembly["failures"]) != 0
        or coverage.get("status") != "passed"
    ):
        raise InputError("SR_B2_INPUT: emission instruction-map contract is invalid")
    product = instruction_map.get("product")
    stripped = instruction_map.get("objects_stripped")
    if (
        product not in {"embedded", "stripped"}
        or type(stripped) is not int
        or int(stripped) != (planned_functions if product == "stripped" else 0)
    ):
        raise InputError("SR_B2_INPUT: emission instruction-map contract is invalid")
    return _InstructionMapContract(str(product), int(summary["mapped_pcs"]))


def verify_structural_library(
    library: EmitLibrary,
    emit_library: Path,
    output_dir: Path,
    *,
    f_tier: Path | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    """Verify B1 objects; publish S-tier only with complete SR-A9 bytes."""

    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_B2_OUTPUT: output namespace is not empty: {output_dir}")
    required = (
        emit_library / "sr-map.jsonl.gz",
        emit_library / "entries.jsonl",
        emit_library / "functions",
    )
    if any(not path.exists() for path in required):
        raise InputError("SR_B2_INPUT: B1 artifact is incomplete")
    f_records = _load_f_tier(f_tier, library.name) if f_tier is not None else None
    functions, _, _ = load_library_functions(library)
    attach_landing_pads(library, functions)
    map_contract = _instruction_map_contract(
        emit_library, library.name, len(functions),
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    violations = _Violations()
    functions_by_id = {item.function_id: item for item in functions}
    if len(functions_by_id) != len(functions):
        raise InputError("SR_B2_INPUT: packet function IDs are duplicated")
    entries_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    product_entries: set[str] = set()
    for record in read_jsonl(emit_library / "entries.jsonl"):
        function = str(record.get("function", ""))
        if not function:
            raise InputError("SR_B2_INPUT: entry owner is invalid")
        entries_by_function[function].append(record)
        symbol = record.get("symbol")
        if not isinstance(symbol, str):
            raise InputError("SR_B2_INPUT: entry symbol is invalid")
        product_entries.add(symbol)
        if record.get("kind") == "continuation":
            if re.fullmatch(r"sr_fc_[0-9a-f]{8}", symbol) is None:
                raise InputError("SR_B2_INPUT: continuation entry is invalid")

    f_missing_required = 0
    f_held_out = 0
    f_checked = 0
    function_records: list[dict[str, Any]] = []
    records_by_function: dict[str, tuple[Mapping[str, Any], ...]] = {}
    promotable_functions: set[str] = set()
    mapped_pcs = 0
    object_count = 0
    owners_by_rva: dict[int, set[str]] = defaultdict(set)
    _structural_progress(progress_callback, "objects", 0, len(functions))
    for symbol, records in iter_map_groups(emit_library / "sr-map.jsonl.gz"):
        function_id = str(records[0].get("function", ""))
        records_by_function[function_id] = tuple(records)
        function = functions_by_id.get(function_id)
        if function is None:
            violations.add("unknown_function", function_id, symbol)
            continue
        object_count += 1
        mapped_pcs += len(records)
        expected = tuple(pc.rva for pc in function.pcs)
        actual = tuple(int(record["rva"]) for record in records)
        if actual != expected:
            violations.add("pc_map_order", function_id, symbol)
        for record in records:
            owners_by_rva[int(record["rva"])].add(function_id)
        source_path = emit_library / "functions" / f"{symbol}.s"
        object_path = source_path.with_suffix(".o")
        if not source_path.is_file() or not object_path.is_file():
            violations.add("missing_object", function_id, symbol)
            continue
        source = source_path.read_text(encoding="utf-8")
        for index, record in enumerate(records[:-1]):
            if record.get("transfer") == "setjmp":
                function.catch_pads.setdefault(int(records[index + 1]["rva"]), "setjmp")
        text, spans = _audit_object(
            object_path, records, entries_by_function.get(function_id, ()),
            violations, function_id, function, library.image_base,
            instruction_map_product=map_contract.product,
        )
        product_bindings = _audit_transfer_rules(
            function, records, source, violations,
            product_entries=product_entries,
            require_product_bindings=True,
        )
        function_byte_complete = f_records is not None
        if f_records is not None:
            for pc, record in zip(function.pcs, records, strict=False):
                qualified = f_records.get(pc.rva)
                if qualified is None:
                    function_byte_complete = False
                    if _missing_f_tier_disposition(record) == "held_out_fallback":
                        f_held_out += 1
                    else:
                        f_missing_required += 1
                    continue
                instance = qualified.get("instance", {})
                if (
                    instance.get("isa"), instance.get("encoding"), instance.get("it_cond")
                ) != (pc.isa, pc.encoding.hex(), pc.it_cond):
                    violations.add("f_tier_instance", function_id, f"rva=0x{pc.rva:x}")
                    function_byte_complete = False
                    continue
                start, end = int(record["host_start"]), int(record["host_end"])
                if not _qualified_bytes_match(
                    text[start:end], qualified, record,
                    catch_owner=function.catch_owner,
                    product_binding_verified=pc.rva in product_bindings,
                ):
                    violations.add("qualified_bytes", function_id, f"rva=0x{pc.rva:x}")
                    function_byte_complete = False
                else:
                    f_checked += 1
        if function_byte_complete:
            promotable_functions.add(function_id)
        function_records.append({
            "schema_version": SR_STRUCTURAL_SCHEMA_VERSION,
            "library": library.name,
            "function_id": function_id,
            "entry": library.image_base + function.entries[0][0],
            "exact_pcs": len(records),
            "object": object_path.name,
            "structural_status": "PASS",
            "byte_identity_status": (
                "PASS" if function_byte_complete else "HELD_OUT_OR_INCOMPLETE"
            ),
        })
        if object_count % 128 == 0 or object_count == len(functions):
            _structural_progress(
                progress_callback, "objects", object_count, len(functions),
            )

    _audit_shared_tail_owners(library, owners_by_rva, violations)
    if object_count != len(functions):
        violations.add("function_count", library.name, f"{object_count}/{len(functions)}")
    if (
        map_contract.expected_mapped_pcs is not None
        and mapped_pcs != map_contract.expected_mapped_pcs
    ):
        violations.add(
            "emit_summary", library.name,
            f"mapped_pcs={mapped_pcs}/{map_contract.expected_mapped_pcs}",
        )
    structural_pass = violations.total == 0
    f_ready = f_records is not None and f_missing_required == 0
    decision = "PASS" if structural_pass and f_ready else (
        "BLOCKED_ON_SR_A9" if structural_pass else "FAIL"
    )
    promoted_function_records = [
        item for item in function_records if item["function_id"] in promotable_functions
    ]
    s_tier_exact, exact_denominator = _s_tier_exact_records(
        library.name, records_by_function, promotable_functions,
    )
    if decision == "PASS":
        ordered = sorted(
            promoted_function_records,
            key=lambda item: (item["entry"], item["function_id"]),
        )
        write_jsonl(output_dir / "sr-s-tier-functions.jsonl", ordered)
        write_gzip_jsonl(output_dir / "sr-s-tier-exact-pcs.jsonl.gz", s_tier_exact)
    write_jsonl(
        output_dir / "structural-violations.jsonl",
        (item.to_record() for item in violations.first),
    )
    summary = {
        "schema_version": SR_STRUCTURAL_SCHEMA_VERSION,
        "decision": decision,
        "library": library.name,
        "functions": object_count,
        "planned_functions": len(functions),
        "mapped_pcs": mapped_pcs,
        "structural_violations": violations.total,
        "violation_categories": dict(sorted(violations.counts.items())),
        "f_tier": {
            "provided": f_records is not None,
            "checked_pc_copies": f_checked,
            "missing_pc_copies": (
                f_missing_required + f_held_out if f_records is not None else mapped_pcs
            ),
            "missing_required_pc_copies": (
                f_missing_required if f_records is not None else mapped_pcs
            ),
            "held_out_fallback_pc_copies": f_held_out if f_records is not None else 0,
        },
        "instruction_map": {"product": map_contract.product},
        "promotion": {
            "functions": {
                "numerator": len(promoted_function_records),
                "denominator": len(functions),
            },
            "exact_pc_copies": {
                "numerator": sum(int(item["exact_pcs"]) for item in promoted_function_records),
                "denominator": mapped_pcs,
            },
            "exact_pcs": {
                "numerator": len(s_tier_exact),
                "denominator": exact_denominator,
            },
        },
        "s_tier_published": decision == "PASS",
    }
    summary["artifact_identity"] = stable_digest({
        "schema": "sr_b2_structural_report_v1",
        "library": library.name,
        "decision": decision,
        "functions": object_count,
        "mapped_pcs": mapped_pcs,
        "violation_categories": summary["violation_categories"],
        "f_tier": summary["f_tier"],
        "instruction_map": summary["instruction_map"],
        "promotion": summary["promotion"],
    })
    write_json(output_dir / "sr-b2-summary.json", summary)
    _structural_progress(progress_callback, "complete", len(functions), len(functions))
    return summary


def _structural_progress(
    callback: Callable[[Mapping[str, Any]], object] | None,
    phase: str,
    completed: int,
    total: int,
) -> None:
    if callback is None:
        return
    progress = 100.0 * completed / total if total else 100.0
    try:
        callback({
            "stage": "sr-b2-structural-verifier",
            "phase": phase,
            "progress": progress,
            "total_progress_all_tasks": progress,
            "items_completed": completed,
            "items_total": total,
            "cpus_active": 1,
            "cpus_total": 1,
        })
    except Exception:
        pass


def _audit_object(
    path: Path,
    records: Sequence[Mapping[str, Any]],
    entries: Sequence[Mapping[str, Any]],
    violations: _Violations,
    function_id: str,
    function: Any = None,
    image_base: int = 0,
    *,
    instruction_map_product: str = "embedded",
) -> tuple[bytes, tuple[tuple[int, int], ...]]:
    catch_owner = bool(function is not None and function.catch_owner)
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        text_section = elf.get_section_by_name(".text")
        map_section = elf.get_section_by_name(".sr_map")
        symtab = elf.get_section_by_name(".symtab")
        if text_section is None or not isinstance(symtab, SymbolTableSection):
            violations.add("object_sections", function_id, path.name)
            return b"", ()
        if instruction_map_product not in {"embedded", "stripped"} or (
            instruction_map_product == "embedded" and map_section is None
        ) or (
            instruction_map_product == "stripped" and map_section is not None
        ):
            violations.add("instruction_map_contract", function_id, path.name)
            return b"", ()
        text = text_section.data()
        map_data = map_section.data() if map_section is not None else None
        symbols = {symbol.name: symbol for symbol in symtab.iter_symbols()}
        eh_section = elf.get_section_by_name(_EH_SECTION)
        eh_index = next((index for index, section in enumerate(elf.iter_sections())
                         if section.name == _EH_SECTION), None)
        text_index = next(index for index, section in enumerate(elf.iter_sections())
                          if section.name == ".text")
        relocation_offsets: set[int] = set()
        text_relocations: list[tuple[int, int, str]] = []
        eh_relocations: list[tuple[int, int, int]] = []
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            target = elf.get_section(section["sh_info"])
            linked = elf.get_section(section["sh_link"])
            if target.name == _EH_SECTION:
                for relocation in section.iter_relocations():
                    symbol = linked.get_symbol(relocation["r_info_sym"])
                    eh_relocations.append((
                        int(relocation["r_offset"]), int(relocation["r_info_type"]),
                        int(relocation["r_addend"]) if symbol["st_shndx"] == text_index
                        and symbol["st_info"]["type"] == "STT_SECTION" else -1,
                    ))
                continue
            if target.name != ".text":
                continue
            for relocation in section.iter_relocations():
                relocation_offset = int(relocation["r_offset"])
                relocation_offsets.add(relocation_offset)
                symbol = linked.get_symbol(relocation["r_info_sym"])
                text_relocations.append((
                    relocation_offset, int(relocation["r_info_type"]), symbol.name,
                ))
                if (catch_owner and eh_index is not None and symbol["st_shndx"] == eh_index
                        and symbol["st_info"]["type"] == "STT_SECTION"):
                    continue
                if not _ALLOWED_EXTERNAL.fullmatch(symbol.name):
                    violations.add("external_branch", function_id, symbol.name or "<anonymous>")
        data_offsets = _mapping_data_offsets(symtab, len(text))
        eh_data = eh_section.data() if eh_section is not None else None
    if catch_owner != (eh_data is not None):
        violations.add("catch_table", function_id, path.name)
    elif catch_owner:
        _audit_pad_table(eh_data, eh_relocations, records, function, image_base,
                         violations, function_id)

    if map_data is not None and len(map_data) != 20 * len(records):
        violations.add("map_section_size", function_id, path.name)
    spans: list[tuple[int, int]] = []
    previous_end = 0
    for index, record in enumerate(records):
        start = int(record.get("host_start", -1))
        end = int(record.get("host_end", -1))
        if start < previous_end or start < 0 or end <= start or end > len(text) or start % 4 or end % 4:
            violations.add("host_range", function_id, f"record={index}")
            continue
        previous_end = end
        spans.append((start, end))
        if map_data is not None and 20 * index + 20 <= len(map_data):
            (guest, isa, size, reserved0, reserved1, embedded_start,
             embedded_end, hash_prefix) = struct.unpack_from(
                "<IBBBBIII", map_data, 20 * index,
            )
            expected_prefix = int(str(record.get("template_hash", "0"))[:8], 16)
            if (
                guest != int(record["guest_pc"])
                or isa != {"A32": 1, "T16": 2, "T32": 3}.get(record["isa"])
                or size != int(record["size"])
                or reserved0 != 0
                or reserved1 != 0
                or embedded_start != start
                or embedded_end != end
                or hash_prefix != expected_prefix
            ):
                violations.add("embedded_map", function_id, f"record={index}")

    _audit_product_transfer_relocations(
        text, records, spans, text_relocations, violations, function_id,
    )

    allowed = bytearray(len(text))
    for start, end in spans:
        allowed[start:end] = b"\x01" * (end - start)
    for entry in entries:
        symbol_name = entry.get("symbol")
        if not isinstance(symbol_name, str) or re.fullmatch(
            r"sr_f_[0-9a-f]{8}", symbol_name
        ) is None:
            continue
        symbol = symbols.get(symbol_name) if isinstance(symbol_name, str) else None
        if symbol is None or symbol["st_shndx"] == "SHN_UNDEF":
            violations.add("entry_symbol", function_id, str(symbol_name))
            continue
        offset = int(symbol["st_value"])
        push = _CATCH_PUSH_WORDS if catch_owner else ()
        stub_bytes = 4 * (len(_ENTRY_WORDS) + len(push) + 1)
        if offset + stub_bytes > len(text):
            violations.add("entry_frame", function_id, str(symbol_name))
            continue
        words = struct.unpack_from(f"<{stub_bytes // 4}I", text, offset)
        if (words[:4] != _ENTRY_WORDS or words[-1] & 0x7C00_0000 != 0x1400_0000
                or any(word & mask != value
                       for word, (value, mask) in zip(words[4:-1], push, strict=True))):
            violations.add("entry_frame", function_id, str(symbol_name))
        allowed[offset:offset + stub_bytes] = b"\x01" * stub_bytes
    offset = 0
    while offset < len(text):
        if allowed[offset]:
            offset += 4
            continue
        if offset + 8 <= len(text):
            word = int.from_bytes(text[offset:offset + 4], "little")
            if word & 0xFFE0_001F == 0xD420_0000:
                allowed[offset:offset + 8] = b"\x01" * 8
                offset += 8
                continue
        violations.add("unmapped_host_instruction", function_id, f"offset=0x{offset:x}")
        offset += 4
    for offset in range(0, len(text), 4):
        if offset in data_offsets or offset in relocation_offsets:
            continue
        target = _direct_branch_target(int.from_bytes(text[offset:offset + 4], "little"), offset)
        if target is not None and (
            target < 0 or target >= len(text) or target % 4 or target in data_offsets
        ):
            violations.add("branch_target", function_id, f"offset=0x{offset:x}")
    return text, tuple(spans)


def _audit_pad_table(
    data: bytes,
    relocations: Sequence[tuple[int, int, int]],
    records: Sequence[Mapping[str, Any]],
    function: Any,
    image_base: int,
    violations: _Violations,
    function_id: str,
) -> None:
    """``struct sr_eh_function`` + pads must name exactly the expected pads."""

    thumb = int(function.mode == "thumb")
    pads = sorted(function.catch_pads)
    low = min(pc.rva for pc in function.pcs)
    high = max(pc.rva + pc.size for pc in function.pcs)
    host = {int(record["rva"]): int(record["host_start"]) for record in records}
    expected_size = 24 + 16 * len(pads)
    if len(data) != expected_size:
        violations.add("catch_table", function_id, "size")
        return
    header = struct.unpack_from("<4I", data, 0)
    if header != ((image_base + low) & 0xFFFF_FFFF, (image_base + high) & 0xFFFF_FFFF,
                  len(pads), 0):
        violations.add("catch_table", function_id, "descriptor")
    by_offset = {offset: (kind, addend) for offset, kind, addend in relocations}
    # R_AARCH64_ABS64 == 257.  The descriptor's pads pointer is section-
    # relative; every pad host address is .text + the pad's host start.
    if by_offset.get(16, (None,))[0] != 257:
        violations.add("catch_table", function_id, "pads_pointer")
    for index, pad in enumerate(pads):
        offset = 24 + 16 * index
        guest, reserved = struct.unpack_from("<2I", data, offset)
        kind, addend = by_offset.get(offset + 8, (None, None))
        if (guest != ((image_base + pad) | thumb) & 0xFFFF_FFFF or reserved != 0
                or kind != 257 or addend != host.get(pad)):
            violations.add("catch_table", function_id, f"pad=0x{pad:x}")
    if len(relocations) != 1 + len(pads):
        violations.add("catch_table", function_id, "relocations")


def _mapping_data_offsets(symtab: SymbolTableSection, text_size: int) -> set[int]:
    markers = sorted(
        (int(symbol["st_value"]), symbol.name)
        for symbol in symtab.iter_symbols()
        if symbol.name in {"$x", "$d"} and symbol["st_shndx"] != "SHN_UNDEF"
    )
    result: set[int] = set()
    for index, (start, kind) in enumerate(markers):
        end = markers[index + 1][0] if index + 1 < len(markers) else text_size
        if kind == "$d":
            result.update(range(start, end, 4))
    return result


def _direct_branch_target(word: int, offset: int) -> int | None:
    if word & 0x7C00_0000 == 0x1400_0000:  # b / bl
        return offset + _sign_extend(word & 0x03FF_FFFF, 26) * 4
    if word & 0xFF00_0010 == 0x5400_0000:  # b.cond
        return offset + _sign_extend((word >> 5) & 0x7_FFFF, 19) * 4
    if word & 0x7E00_0000 == 0x3400_0000:  # cbz / cbnz
        return offset + _sign_extend((word >> 5) & 0x7_FFFF, 19) * 4
    if word & 0x7E00_0000 == 0x3600_0000:  # tbz / tbnz
        return offset + _sign_extend((word >> 5) & 0x3_FFFF, 14) * 4
    return None


def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _source_body(source: str, rva: int) -> str:
    start_marker = f".Lg_{rva:08x}:"
    end_marker = f".Lge_{rva:08x}:"
    start = source.find(start_marker)
    end = source.find(end_marker, start + len(start_marker))
    if start < 0 or end < 0:
        return ""
    return source[start + len(start_marker):end]


def _audit_product_transfer_relocations(
    text: bytes,
    records: Sequence[Mapping[str, Any]],
    spans: Sequence[tuple[int, int]],
    relocations: Sequence[tuple[int, int, str]],
    violations: _Violations,
    function_id: str,
) -> None:
    """Bind prefix-only control ranges to their product object transfers."""

    mapped_starts = {start for start, _ in spans}
    for record in records:
        transfer = str(record.get("transfer", ""))
        if transfer not in _PRODUCT_PREFIX_TRANSFERS:
            continue
        rva = int(record["rva"])
        start = int(record.get("host_start", -1))
        end = int(record.get("host_end", -1))
        if start < 0 or end > len(text) or end <= start:
            continue
        local_relocations = [
            item for item in relocations if start <= item[0] < end
        ]
        valid = False
        if transfer == "local":
            targets = [
                _direct_branch_target(
                    int.from_bytes(text[offset:offset + 4], "little"), offset,
                )
                for offset in range(start, end, 4)
            ]
            valid = not local_relocations and any(
                target in mapped_starts for target in targets if target is not None
            )
        else:
            expected = {
                "call": (_R_AARCH64_CALL26, None, 0x9400_0000),
                "dispatch_call": (_R_AARCH64_CALL26, "sr_dispatch_call", 0x9400_0000),
                "dispatch_jump": (_R_AARCH64_JUMP26, "sr_dispatch_jump", 0x1400_0000),
                "continuation": (_R_AARCH64_JUMP26, None, 0x1400_0000),
            }[transfer]
            if len(local_relocations) == 1:
                offset, kind, symbol = local_relocations[0]
                word = int.from_bytes(text[offset:offset + 4], "little")
                symbol_ok = (
                    re.fullmatch(r"sr_fc_[0-9a-f]{8}", symbol) is not None
                    if transfer == "continuation" else symbol == expected[1]
                )
                if transfer == "call":
                    symbol_ok = re.fullmatch(r"sr_f_[0-9a-f]{8}", symbol) is not None
                valid = (
                    kind == expected[0]
                    and symbol_ok
                    and word & 0xFC00_0000 == expected[2]
                )
        if not valid:
            violations.add(
                "product_transfer_relocation", function_id, f"rva=0x{rva:x}",
            )


def _expected_product_control_lines(
    function: Any,
    record: Mapping[str, Any],
    product_entries: set[str] | frozenset[str],
) -> tuple[str, ...] | None:
    """Rebuild one prefix-only binding from decoded semantics and packet facts."""

    rva = int(record["rva"])
    transfer = str(record.get("transfer", ""))
    pc = next((item for item in function.pcs if item.rva == rva), None)
    guest = record.get("guest_pc")
    if pc is None or type(guest) is not int:
        return None
    instance = TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {})
    try:
        template = control_template(
            instance,
            TemplateContext(guest, get_sr_contract(), guest_pc=guest),
        )
    except (UnsupportedEncoding, ControlUnsupported):
        return None
    if template.elided:
        return None

    labels = {item.rva for item in function.pcs}
    long_function = sum(item.size for item in function.pcs) >= LONG_BRANCH_GUEST_BYTES
    transfer_lines: tuple[str, ...]
    long_form = True
    if transfer in {"call", "local", "continuation"}:
        if template.static_target is None:
            return None
        target_guest = template.static_target & ~1
        image_base = (guest - rva) & 0xFFFF_FFFF
        target_rva = (target_guest - image_base) & 0xFFFF_FFFF
        target_pc = next((item for item in function.pcs if item.rva == target_rva), None)
        is_call = template.links or rva in function.call_branches
        if transfer == "call":
            symbol = entry_symbol(target_guest)
            if not is_call or symbol not in product_entries:
                return None
            transfer_lines = (f"bl {symbol}",)
        elif is_call:
            return None
        elif transfer == "local":
            if target_pc is None or (
                (target_pc.isa != "A32") != bool(template.static_target & 1)
            ):
                return None
            transfer_lines = (f"b .Lg_{target_rva:08x}",)
            long_form = long_function
        else:
            symbol = continuation_symbol(target_guest)
            if target_pc is not None or symbol not in product_entries:
                return None
            transfer_lines = (
                *(() if not function.catch_owner else CATCH_POP_LINES),
                f"b {symbol}",
            )
    elif transfer == "dispatch_call":
        if (
            template.static_target is not None
            or not (template.links or rva in function.indirect_call_idioms)
        ):
            return None
        transfer_lines = ("bl sr_dispatch_call",)
    elif transfer == "dispatch_jump":
        if (
            template.static_target is not None
            or template.links
            or rva in function.indirect_call_idioms
            or rva in function.returns
            or rva in function.jump_tables
            or function.terminal_indirect.get(rva)
                == "exact_libgcc_a32_restore_core_regs_v1"
        ):
            return None
        transfer_lines = (
            *(() if not function.catch_owner else CATCH_POP_LINES),
            "ldp x29, x30, [sp], #32",
            "b sr_dispatch_jump",
        )
    else:
        return None
    return bind_control(
        template,
        transfer_lines,
        skip_label=f".Lsr_cond_skip_{guest:08x}",
        long_form=long_form,
    ).lines


def _product_body_lines(
    body: str, record: Mapping[str, Any],
) -> tuple[str, ...]:
    """Remove only the emitter's exact continuation-entry alias preamble."""

    lines = tuple(line.strip() for line in body.splitlines() if line.strip())
    guest = record.get("guest_pc")
    if type(guest) is not int:
        return lines
    symbol = continuation_symbol(guest)
    alias = (f".globl {symbol}", f"{symbol}:")
    return lines[2:] if lines[:2] == alias else lines


def _audit_transfer_rules(
    function: Any,
    records: Sequence[Mapping[str, Any]],
    source: str,
    violations: _Violations,
    *,
    product_entries: set[str] | frozenset[str] = frozenset(),
    require_product_bindings: bool = False,
) -> frozenset[int]:
    by_rva = {int(record["rva"]): record for record in records}
    verified_product_bindings: set[int] = set()
    pop = "\n".join(CATCH_POP_LINES)
    for record in records:
        transfer = record.get("transfer")
        rva = int(record["rva"])
        body = _source_body(source, rva)
        if require_product_bindings and transfer in _PRODUCT_PREFIX_TRANSFERS:
            expected = _expected_product_control_lines(
                function, record, product_entries,
            )
            actual = _product_body_lines(body, record)
            if expected is None or actual != expected:
                violations.add(
                    "product_transfer_binding", function.function_id, f"rva=0x{rva:x}",
                )
            else:
                verified_product_bindings.add(rva)
        if transfer == "setjmp" and "bl sr_setjmp" not in body:
            violations.add("setjmp_binding", function.function_id, f"rva=0x{int(record['rva']):x}")
        if transfer in _CATCH_EXITS:
            lines = [line.strip() for line in body.splitlines() if line.strip()]
            exits = [index for index, line in enumerate(lines)
                     if line == "ldp x29, x30, [sp], #32" or line.startswith("b sr_fc_")]
            for index in exits:
                popped = "\n".join(lines[max(0, index - 3):index]) == pop
                if popped != bool(getattr(function, "catch_owner", False)):
                    violations.add("catch_exit", function.function_id,
                                   f"rva=0x{int(record['rva']):x}")
    for rva in function.returns:
        record = by_rva.get(rva)
        body = _source_body(source, rva)
        required = (
            "ldr w17, [x29, #16]", "eor w17, w17, w16",
            "ldp x29, x30, [sp], #32", "ret",
        )
        check = "cbnz w17," in body or "cbz w17," in body
        if (record is None or record.get("transfer") != "return" or not check
                or any(value not in body for value in required)):
            violations.add("return_binding", function.function_id, f"rva=0x{rva:x}")
    for rva, status in function.tail_edges.items():
        record = by_rva.get(rva)
        body = _source_body(source, rva)
        transfer = str(record.get("transfer", "")) if record else ""
        if transfer == "elided":
            # A statically recorded edge can belong to an architecturally
            # never-executed condition (for example A32 condition 0xf).  The
            # qualified value template is then the semantic NOP and no product
            # transfer may be emitted.
            valid = body.strip() == "nop"
        elif transfer == "trap:SR_UNOWNED":
            valid = True
        elif status == "function_entry":
            valid = transfer in {"tail", "tail_import"} and "ldp x29, x30, [sp], #32" in body
        else:
            valid = transfer == "continuation" and "b sr_fc_" in body
        if not valid:
            violations.add("cross_function_binding", function.function_id, f"rva=0x{rva:x}")
    for rva, targets in function.jump_tables.items():
        record = by_rva.get(rva)
        body = _source_body(source, rva)
        actual = {int(value, 16) for value in re.findall(
            r"(?:b|cbz w13,) \.Lg_([0-9a-f]{8})", body
        )}
        expected = set(int(value) for value in targets)
        if record is None or record.get("transfer") != "jump_table" or actual != expected:
            violations.add("jump_table_binding", function.function_id, f"rva=0x{rva:x}")
    return frozenset(verified_product_bindings)


def _audit_shared_tail_owners(
    library: EmitLibrary,
    owners_by_rva: Mapping[int, set[str]],
    violations: _Violations,
) -> None:
    if library.executable_ownership is None:
        return
    with library.source.open("rb") as handle:
        elf = ELFFile(handle)
        section_addresses = {
            index: int(section["sh_addr"]) for index, section in enumerate(elf.iter_sections())
        }
    ledger = read_json(library.executable_ownership)
    expected: dict[int, set[str]] = {}
    for section in ledger.get("sections", ()):
        base = section_addresses[int(section["section_index"])]
        for region in section.get("regions", ()):
            if region.get("classification") != "proved_shared_tail":
                continue
            owners = set(map(str, region.get("owners", ())))
            start = base + int(region["offset"])
            end = start + int(region["size"])
            for rva in range(start, end, 2):
                if rva in owners_by_rva:
                    expected[rva] = owners
    for rva, owners in owners_by_rva.items():
        if len(owners) > 1 and expected.get(rva) != owners:
            violations.add("shared_tail_owners", library.name, f"rva=0x{rva:x}")


def _missing_f_tier_disposition(record: Mapping[str, Any]) -> str:
    """Classify a missing exact-PC byte record without weakening ownership."""

    return (
        "held_out_fallback"
        if record.get("ownership") == _FALLBACK_OWNERSHIP
        else "missing_required"
    )


def _s_tier_exact_records(
    library: str,
    records_by_function: Mapping[str, Sequence[Mapping[str, Any]]],
    promotable_functions: set[str],
) -> tuple[tuple[dict[str, Any], ...], int]:
    """Publish an exact PC only when all of its function owners are S-tier."""

    owners: dict[tuple[int, str, int], set[str]] = defaultdict(set)
    representatives: dict[tuple[int, str, int], Mapping[str, Any]] = {}
    for function_id, records in records_by_function.items():
        for record in records:
            key = (int(record["rva"]), str(record["isa"]), int(record["size"]))
            owners[key].add(function_id)
            representatives.setdefault(key, record)
    result = []
    for key in sorted(owners):
        pc_owners = owners[key]
        if not pc_owners or not pc_owners <= promotable_functions:
            continue
        record = representatives[key]
        result.append({
            "schema_version": SR_STRUCTURAL_SCHEMA_VERSION,
            "tier": "S",
            "library": library,
            "rva": key[0],
            "guest_pc": int(record["guest_pc"]),
            "isa": key[1],
            "size": key[2],
            "owners": sorted(pc_owners),
            "structural_status": "PASS",
        })
    return tuple(result), len(owners)


def _load_f_tier(path: Path, library: str) -> dict[int, dict[str, Any]]:
    if not path.is_file():
        raise InputError("SR_B2_F_TIER: artifact is missing")
    records = {}
    for record in read_jsonl(path):
        if record.get("library") != library:
            continue
        instance = record.get("instance")
        if not isinstance(instance, dict):
            raise InputError("SR_B2_F_TIER: instance binding is invalid")
        key = record.get("rva")
        instance_key = (instance.get("isa"), instance.get("encoding"), instance.get("it_cond"))
        if (
            type(key) is not int
            or key in records
            or not all(isinstance(instance_key[index], str) for index in (0, 1))
        ):
            raise InputError("SR_B2_F_TIER: instance key is invalid")
        encoded_fields = (
            "qualified_bytes", "byte_mask", "binding_prefix_bytes", "binding_prefix_mask",
        )
        decoded = []
        try:
            for field in encoded_fields:
                value = record.get(field)
                if not isinstance(value, str):
                    raise ValueError
                decoded.append(bytes.fromhex(value))
        except ValueError as failure:
            raise InputError("SR_B2_F_TIER: qualified byte evidence is invalid") from failure
        if len(decoded[0]) != len(decoded[1]) or len(decoded[2]) != len(decoded[3]):
            raise InputError("SR_B2_F_TIER: qualified byte masks are invalid")
        records[key] = record
    return records


def _qualified_bytes_match(
    product: bytes, qualified: Mapping[str, Any], map_record: Mapping[str, Any],
    *, catch_owner: bool = False, product_binding_verified: bool = False,
) -> bool:
    try:
        expected = bytes.fromhex(str(qualified["qualified_bytes"]))
        mask = bytes.fromhex(str(qualified["byte_mask"]))
    except (KeyError, ValueError):
        return False
    if qualified.get("template_hash") != map_record.get("template_hash"):
        return False
    if len(product) == len(expected) and len(mask) == len(expected) and all(
        (actual & selected) == (wanted & selected)
        for actual, wanted, selected in zip(product, expected, mask, strict=True)
    ):
        return True
    prefix_transfers = {"return", "tail", "tail_import", "jump_table", "setjmp"}
    if catch_owner:
        # Catch exits unlink the record inside the transfer binding, which
        # _audit_transfer_rules checks line by line.
        prefix_transfers |= {"dispatch_jump", "continuation"}
    if product_binding_verified:
        prefix_transfers |= _PRODUCT_PREFIX_TRANSFERS
    if map_record.get("transfer") not in prefix_transfers:
        return False
    try:
        prefix = bytes.fromhex(str(qualified["binding_prefix_bytes"]))
        prefix_mask = bytes.fromhex(str(qualified["binding_prefix_mask"]))
    except (KeyError, ValueError):
        return False
    return (
        len(prefix) == len(prefix_mask)
        and len(product) >= len(prefix)
        and all(
            (actual & selected) == (wanted & selected)
            for actual, wanted, selected in zip(
                product[:len(prefix)], prefix, prefix_mask, strict=True,
            )
        )
    )
