"""SR-M2 instruction patch conversion for an immutable linked build.

This produces a mod-build patch plan, never edits a library or promotes PCs.
Every owner copy is converted. Inline replacements preserve source width and
Thumb IT context. Control-transfer replacements, merged ranges and function-end
changes explicitly request wider re-emission instead of guessing.
"""

from __future__ import annotations

import io
import gzip
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from .errors import InputError
from .io import read_json, read_jsonl, sha256_file, stable_digest, write_json
from .sr_contract import SR_CONTRACT_ID
from .sr_decode import UnsupportedEncoding, decode
from .sr_emitter import template_identity_hash
from .sr_function import product_registry
from .sr_program import EmitLibrary, load_library_functions
from .sr_ledger import (
    emitted_bundle_identity, exact_key, load_a9_publication, validate_census_source,
    validate_emission_summary,
)
from .io import require_identity
from .sr_patch_data import LiteralBinding, LiteralImage
from .sr_range_optimizer import RangeOptimizerTemplateRegistry
from .json_stream import selected_json
from .sr_target_exec import assemble_template
from .sr_template_core import TemplateContext, TemplateInstance
from .sr_templates_ctl import decode_instance
from .sr_verify_struct import _qualified_bytes_match


SCHEMA = "armport_sr_patch_plan_v1"
NOP = bytes.fromhex("1f2003d5")
_CONDITIONS = {name: index for index, name in enumerate(
    ("eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"))}


def _uint(value: Any, label: str, bits: int = 64) -> int:
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise InputError(f"SR_PATCH_INPUT: invalid {label}")
    return value


def _bytes(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or not value or len(value) % 2:
        raise InputError(f"SR_PATCH_INPUT: invalid {label}")
    try:
        result = bytes.fromhex(value)
    except ValueError as failure:
        raise InputError(f"SR_PATCH_INPUT: invalid {label}") from failure
    if result.hex() != value.lower():
        raise InputError(f"SR_PATCH_INPUT: noncanonical {label}")
    return result


def branch_bytes(start: int, target: int) -> bytes:
    """Encode B without a scratch register, including both signed endpoints."""
    _uint(start, "branch address")
    _uint(target, "branch target")
    delta = target - start
    if start % 4 or target % 4 or not -(1 << 27) <= delta < 1 << 27:
        raise InputError("SR_PATCH_BRANCH_RANGE: direct island branch is out of reach")
    return (0x14000000 | ((delta // 4) & 0x03FFFFFF)).to_bytes(4, "little")


def local_branch_matches(*, encoding: bytes, guest_pc: int, start: int,
                         target: int, code: bytes) -> bool:
    """Recognize B1's short and long local B bindings from branch semantics.

    This also checks the real linked destination, which A9's displacement mask
    intentionally cannot establish. Calls and PC-writing arithmetic near-misses
    cannot use this rule.
    """
    try:
        decoded = decode("A32", encoding, guest_pc)
        control = decoded.control
        if (control is None or control.kind != "branch" or control.link
                or control.target is None or control.target.isa != "arm"):
            return False
        if decoded.cond in {None, "al"}:
            return code == branch_bytes(start, target)
        condition = _CONDITIONS.get(decoded.cond)
        if condition is None:
            return False
        delta = target - start
        if delta % 4 == 0 and -(1 << 20) <= delta < 1 << 20:
            short = (0x54000000 | (((delta // 4) & 0x7FFFF) << 5) | condition).to_bytes(4, "little")
            if code == short:
                return True
        skip = (0x54000000 | (2 << 5) | (condition ^ 1)).to_bytes(4, "little")
        return code == skip + branch_bytes(start + 4, target)
    except (InputError, UnsupportedEncoding):
        return False


def place_replacement(*, start: int, end: int, code: bytes,
                      island: tuple[int, int] | None = None) -> list[tuple[int, bytes]]:
    """Pure placement; the caller proves executable ownership and preimages."""
    _uint(start, "range start")
    _uint(end, "range end")
    if start % 4 or end % 4 or end <= start or not code or len(code) % 4:
        raise InputError("SR_PATCH_RANGE: invalid instruction range or replacement")
    if len(code) <= end - start:
        return [(start, code + NOP * ((end - start - len(code)) // 4))]
    if island is None:
        raise InputError("SR_PATCH_ISLAND_REQUIRED: replacement exceeds its instruction range")
    low, high = island
    _uint(low, "island start")
    _uint(high, "island end")
    if (low % 4 or high % 4 or high - low < len(code) + 4
            or low < end and start < high):
        raise InputError("SR_PATCH_ISLAND: invalid or overlapping reserved island")
    # Templates admitted below have no external PC-relative relocations.
    # Their internal branches retain their relative displacements on movement.
    return [(start, branch_bytes(start, low) + NOP * ((end - start - 4) // 4)),
            (low, code + branch_bytes(low + len(code), end))]


def require_same_instruction_boundary(isa: str, before: bytes, after: bytes) -> None:
    size = {"A32": 4, "T16": 2, "T32": 4}.get(isa)
    if size is None or len(before) != size or len(after) != size:
        raise InputError("SR_PATCH_REEMIT_FUNCTION_REQUIRED: instruction width changes require new extraction")
    if isa == "A32":
        return
    for raw in (before, after):
        half = int.from_bytes(raw[:2], "little")
        if half & 0xFF00 == 0xBF00 and half & 0xF:
            raise InputError("SR_PATCH_REEMIT_FUNCTION_REQUIRED: IT-block changes require new extraction")
        if (half >> 11 in {0b11101, 0b11110, 0b11111}) != (isa == "T32"):
            raise InputError("SR_PATCH_REEMIT_FUNCTION_REQUIRED: Thumb instruction width changes")


class _UniqueSymbolIndex(dict):
    """Local names may repeat across compilation units; named use must be unique."""
    def __init__(self):
        super().__init__()
        self.ambiguous = set()

    def add(self, name, value):
        if name in self.ambiguous: return False
        old = dict.get(self, name)
        if old is not None and old != value:
            self.ambiguous.add(name)
            dict.pop(self, name)
            return False
        dict.__setitem__(self, name, value)
        return True

    def reject(self, name):
        self.ambiguous.add(name)
        dict.pop(self, name, None)

    def get(self, name, default=None):
        if name in self.ambiguous: raise InputError("SR_PATCH_SYMBOL: requested linked symbol is ambiguous")
        return dict.get(self, name, default)

    def __getitem__(self, name):
        if name in self.ambiguous: raise InputError("SR_PATCH_SYMBOL: requested linked symbol is ambiguous")
        return dict.__getitem__(self, name)

    def __contains__(self, name):
        if name in self.ambiguous: raise InputError("SR_PATCH_SYMBOL: requested linked symbol is ambiguous")
        return dict.__contains__(self, name)


class _Elf:
    def __init__(self, path: Path, *, machine: str, bits: int):
        self.data = path.read_bytes()
        self.elf = ELFFile(io.BytesIO(self.data))
        if (self.elf.elfclass != bits or not self.elf.little_endian
                or self.elf["e_machine"] != machine or self.elf["e_type"] != "ET_DYN"):
            raise InputError("SR_PATCH_ELF: expected a little-endian shared library")
        self.loads = [segment for segment in self.elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
        self.symbols = _UniqueSymbolIndex()
        self.symbol_types = _UniqueSymbolIndex()
        self.function_ranges = set()
        self.relocations = defaultdict(list)
        for section in self.elf.iter_sections():
            if isinstance(section, RelocationSection):
                for relocation in section.iter_relocations():
                    self.relocations[int(relocation["r_offset"])].append((section, relocation))
            if not isinstance(section, SymbolTableSection):
                continue
            for symbol in section.iter_symbols():
                if not symbol.name or symbol["st_shndx"] == "SHN_UNDEF":
                    continue
                value = int(symbol["st_value"]), int(symbol["st_size"])
                kind = symbol["st_info"]["type"]
                if kind == 'STT_FUNC' and value[1]: self.function_ranges.add((value[0], value[0]+value[1]))
                if not self.symbols.add(symbol.name, value) or not self.symbol_types.add(symbol.name, kind):
                    self.symbols.reject(symbol.name)
                    self.symbol_types.reject(symbol.name)
        self.relocation_targets = sorted(self.relocations)

    def offset(self, address: int, length: int, *, execute: bool = False) -> int:
        _uint(address, "ELF address")
        if type(length) is not int or length <= 0:
            raise InputError("SR_PATCH_ELF: empty byte span")
        matches = [segment for segment in self.loads
                   if int(segment["p_vaddr"]) <= address
                   and address + length <= int(segment["p_vaddr"]) + int(segment["p_filesz"])]
        if len(matches) != 1:
            raise InputError("SR_PATCH_ELF: span is not uniquely file-backed")
        segment = matches[0]
        if execute and int(segment["p_flags"]) & 3 != 1:
            raise InputError("SR_PATCH_ELF: executable patch span must be non-writable")
        offset = int(segment["p_offset"]) + address - int(segment["p_vaddr"])
        if offset + length > len(self.data):
            raise InputError("SR_PATCH_ELF: truncated load segment")
        return offset

    def read(self, address: int, length: int, *, execute: bool = False) -> bytes:
        offset = self.offset(address, length, execute=execute)
        return self.data[offset:offset + length]

    def local_pointer(self, address: int) -> int:
        """Resolve one C5 local LP64 pointer before the ELF loader applies RELA."""
        raw = int.from_bytes(self.read(address, 8), "little")
        records = self.relocations.get(address, [])
        index = bisect_left(self.relocation_targets, address + 1)
        if (len(records) > 1 or index < len(self.relocation_targets)
                and self.relocation_targets[index] < address + 8):
            raise InputError("SR_PATCH_LITERAL_BUILD: ambiguous local image pointer relocation")
        if not records:
            return raw
        _, relocation = records[0]
        if (not relocation.is_RELA() or int(relocation["r_info_type"]) != 1027
                or int(relocation["r_info_sym"]) != 0):
            raise InputError("SR_PATCH_LITERAL_BUILD: image pointer requires a local AArch64 RELATIVE relocation")
        value = int(relocation["r_addend"])
        if value < 0 or raw not in {0, value}:
            raise InputError("SR_PATCH_LITERAL_BUILD: image pointer preimage differs from its relocation")
        return value


class QualificationIndex:
    """Index only requested encodings, retaining distinct qualified templates."""

    def __init__(self, a9: Path, wanted: set[tuple[str, str, str | None]], *,
                 original_library: str | None = None, original_rvas: frozenset[int] = frozenset()):
        self.report, ledger = load_a9_publication(a9)
        self.form_id = ledger["form_ledger_id"]
        self.forms = {}
        for form in ledger["forms"]:
            for item in form["instances"]:
                instance = item["instance"]
                key = instance["isa"], instance["encoding"], instance["it_cond"]
                if key not in wanted or item["status"] != "qualified":
                    continue
                old = self.forms.setdefault(key, form["form_key"])
                if old != form["form_key"]:
                    raise InputError("SR_PATCH_QUALIFICATION: conflicting instance forms")
        self.templates = defaultdict(set)
        self.originals = {}
        self.compiled = {}
        for row in read_jsonl(a9 / "sr-f-tier-exact-pcs.jsonl.gz"):
            instance = row["instance"]
            key = instance["isa"], instance["encoding"], instance["it_cond"]
            if (key in wanted and row.get("tier") == "F" and row.get("status") == "qualified"
                    and type(row.get("vector_count")) is int and row["vector_count"] >= 64):
                self.templates[key].add(row["template_hash"])
            if row.get("library") == original_library and row.get("rva") in original_rvas:
                if row["rva"] in self.originals:
                    raise InputError("SR_PATCH_QUALIFICATION: duplicate original exact PC")
                self.originals[row["rva"]] = row

    def compile(self, *, encoding: bytes, guest_pc: int, range_optimizer: str | None,
                isa: str = "A32", it_cond: str | None = None) -> bytes:
        cache_key = isa, encoding, it_cond, guest_pc, range_optimizer
        if cache_key in self.compiled:
            return self.compiled[cache_key]
        key = isa, encoding.hex(), it_cond
        form = self.forms.get(key)
        if form is None or not self.templates[key]:
            raise InputError("SR_PATCH_QUALIFICATION_REQUIRED: replacement instance needs device qualification")
        instance = TemplateInstance(isa, encoding, it_cond, form)
        context = TemplateContext.create(guest_pc, guest_pc=guest_pc)
        try:
            decoded = decode_instance(instance, guest_pc)
        except UnsupportedEncoding as failure:
            raise InputError("SR_PATCH_UNSUPPORTED: replacement decoding failed") from failure
        if decoded.mnemonic == "it" or decoded.control is not None or decoded.unpredictable is not None:
            raise InputError("SR_PATCH_REEMIT_FUNCTION_REQUIRED: replacement changes control flow")
        registry = product_registry()
        if range_optimizer is not None:
            registry = RangeOptimizerTemplateRegistry(registry, range_optimizer)
        result = registry.emit(instance, context)
        if result.trap_code is not None or result.control_kind != "fallthrough":
            raise InputError("SR_PATCH_UNSUPPORTED: replacement is not a supported fall-through template")
        if template_identity_hash(result, guest_pc) not in self.templates[key]:
            raise InputError("SR_PATCH_QUALIFICATION_REQUIRED: replacement template or PC binding changed")
        assembled = assemble_template(result)
        code = assembled.code[:assembled.template_size]
        self.compiled[cache_key] = code
        return code


def _linked_map(emitted: Path, symbolizer: Path, linked: _Elf, *,
                library: str, build_id: str, guest_base: int,
                requested_rvas: frozenset[int] | None = None) -> tuple[dict, dict]:
    # Scope is declared before conversion, never inferred from successful edits.
    # Keep every instruction of every source owner of a requested coordinate.
    selected = None
    if requested_rvas is not None:
        selected = {row['function'] for row in read_jsonl(emitted / 'sr-map.jsonl.gz')
                    if exact_key(row)[0] in requested_rvas}
    headers, libraries, kits = {}, {}, defaultdict(dict)
    patterns = [('schema',), ('schema_version',), ('build_id',),
                ('libraries', '*', 'library'), ('libraries', '*', 'address_basis'),
                ('libraries', '*', 'instructions', '*')]
    with gzip.open(symbolizer, 'rt', encoding='utf-8') as stream:
        for path, value in selected_json(stream, patterns):
            if len(path) == 1:
                headers[path[0]] = value
            elif len(path) == 3:
                libraries.setdefault(path[1], {})[path[2]] = value
            else:
                if not isinstance(value, dict):
                    raise InputError('SR_PATCH_MAP: invalid instruction record')
                if selected is not None and value.get('function') not in selected:
                    continue
                key = value.get('function'), value.get('guest_pc')
                kit = kits[path[1]]
                if key in kit:
                    raise InputError('SR_PATCH_MAP: duplicate link-kit owner')
                kit[key] = value
    if (headers.get('schema') != 'armport_sr_symbolizer_v1'
            or headers.get('schema_version') != 1):
        raise InputError('SR_C7_SYMBOLIZE: unsupported map artifact')
    indices = [index for index, value in libraries.items() if value.get('library') == library]
    if headers.get("build_id") != build_id or len(indices) != 1:
        raise InputError("SR_PATCH_BUILD: link-kit build or library differs")
    index = indices[0]
    view = libraries[index]
    if view.get("address_basis") != "linked_elf_virtual_address":
        raise InputError("SR_PATCH_BUILD: a linked C7 map is required")
    kit = kits[index]
    owners, by_function = defaultdict(list), {}
    ranges = []
    for raw in read_jsonl(emitted / "sr-map.jsonl.gz"):
        if selected is not None and raw['function'] not in selected:
            continue
        row = dict(raw)
        rva, _, size = exact_key(row)
        if row["guest_pc"] != guest_base + rva:
            raise InputError("SR_PATCH_MAP: guest base differs")
        symbol = linked.symbols.get(row["symbol"])
        if symbol is None:
            raise InputError("SR_PATCH_MAP: linked function symbol is missing")
        low, high = _uint(row["host_start"], "range start"), _uint(row["host_end"], "range end")
        if high <= low or high > symbol[1] or low % 4 or high % 4:
            raise InputError("SR_PATCH_REEMIT_FUNCTION_REQUIRED: empty or merged instruction range")
        row["host_start"], row["host_end"] = symbol[0] + low, symbol[0] + high
        key = row["function"], row["guest_pc"]
        counterpart = kit.pop(key, None)
        if counterpart is None or any(counterpart.get(field) != row.get(field) for field in (
                "host_start", "host_end", "guest_pc", "isa", "size", "encoding", "symbol")):
            raise InputError("SR_PATCH_MAP: linked and emitter maps differ")
        owner_key = row["function"], rva
        if owner_key in by_function:
            raise InputError("SR_PATCH_MAP: duplicate instruction owner")
        owners[rva].append(row)
        by_function[owner_key] = row
        ranges.append((row["host_start"], row["host_end"]))
    if kit:
        raise InputError("SR_PATCH_MAP: link kit has unmatched instruction owners")
    ranges.sort()
    if any(right[0] < left[1] for left, right in zip(ranges, ranges[1:])):
        raise InputError("SR_PATCH_REEMIT_FUNCTION_REQUIRED: merged or overlapping instruction ranges")
    return dict(owners), by_function


def plan_instruction_patches(*, library: str, build_id: str, guest_base: int,
                             source: Path, linked: Path, emitted: Path, symbolizer: Path,
                             a9: Path, patches: Sequence[Mapping[str, Any]],
                             island_symbols: Sequence[str] = (), census: Path | None = None,
                             packets: Path | None = None, literal_image: LiteralImage | None = None) -> dict:
    """Convert a complete declaration atomically; the first unsupported case stops it.

    ``island_symbols`` names explicitly reserved STT_OBJECT/NOP spans in an RX
    segment of the linked build. No arbitrary code caves or ELF growth.
    Returned offsets are ELF virtual offsets AND file offsets, never confused.
    """
    _uint(guest_base, "guest base", 32)
    if not library or not build_id or not patches:
        raise InputError("SR_PATCH_INPUT: library, build and nonempty declarations are required")
    if census is None:
        raise InputError("SR_PATCH_SOURCE_BINDING_REQUIRED: provide the build's census instances")
    paths = {"source": source, "linked": linked, "emitter_map": emitted / "sr-map.jsonl.gz",
             "emit_summary": emitted / "emit-summary.json", "symbolizer": symbolizer,
             "census": census, "census_summary": census.with_name("census-summary.json")}
    if packets is not None:
        paths["packets"] = packets
    if literal_image is not None:
        paths.update({"literal_image": literal_image.srimg,
                      "literal_manifest": literal_image.srimg.with_name(literal_image.srimg.name + ".json"),
                      "ownership": literal_image.ownership})
    identities = {key: sha256_file(path) for key, path in paths.items()}
    identities["emitted_bundle"] = emitted_bundle_identity(emitted)
    source_elf = _Elf(source, machine="EM_ARM", bits=32)
    linked_elf = _Elf(linked, machine="EM_AARCH64", bits=64)
    emission = validate_emission_summary(emitted, library=library, image_base=guest_base)
    census_report = validate_census_source(census, library=library, source_sha256=identities["source"])
    owners, by_function = _linked_map(emitted, symbolizer, linked_elf,
                                     library=library, build_id=build_id, guest_base=guest_base,
                                     requested_rvas=(None if any(p.get('kind') == 'literal' for p in patches)
                                        else frozenset(_uint(p.get('rva'), 'ARM32 offset', 32) for p in patches)))
    contexts = {}
    if packets is not None:
        if census_report.get("inputs", {}).get("packets", {}).get("sha256") != identities["packets"]:
            raise InputError("SR_PATCH_SOURCE_BINDING_REQUIRED: packets differ from the census")
        functions, _, _ = load_library_functions(EmitLibrary(library, source, packets, census, guest_base))
        for function in functions:
            for pc in function.pcs:
                key = function.function_id, pc.rva
                if key in contexts:
                    raise InputError("SR_PATCH_MAP: duplicate packet instruction owner")
                contexts[key] = pc
    # Bind all source instructions, not only patched coordinates. Shared owners
    # must agree on bytes, ISA and (when reconstructed) IT context.
    for rva, copies in owners.items():
        first = copies[0]
        if source_elf.read(rva, first["size"], execute=True).hex() != first["encoding"]:
            raise InputError("SR_PATCH_PREIMAGE: source differs from the emitter map")
        for row in copies:
            if any(row[field] != first[field] for field in ("isa", "size", "encoding")):
                raise InputError("SR_PATCH_MAP: source owner copies disagree")
            if packets is not None:
                pc = contexts.get((row["function"], rva))
                if (pc is None or pc.isa != row["isa"] or pc.size != row["size"]
                        or pc.encoding.hex() != row["encoding"]):
                    raise InputError("SR_PATCH_MAP: packets differ from the instruction map")
    declarations = []
    literal_declarations = []
    requested = set()
    spans = []
    for patch in patches:
        kind = patch.get("kind", "instruction")
        if kind not in {"instruction", "literal"}:
            raise InputError("SR_PATCH_INPUT: unknown patch kind")
        if patch.get("library", library) != library:
            raise InputError("SR_PATCH_INPUT: patch library differs")
        rva = _uint(patch.get("rva"), "ARM32 offset", 32)
        before = _bytes(patch.get("expected"), "expected ARM32 bytes")
        after = _bytes(patch.get("replacement"), "replacement ARM32 bytes")
        if rva in requested:
            raise InputError("SR_PATCH_OVERLAP: duplicate patch declaration")
        requested.add(rva)
        spans.append((rva, rva + len(before)))
        if kind == "literal":
            if literal_image is None:
                raise InputError("SR_PATCH_DATA_OWNERSHIP_REQUIRED: provide C2/C5 image and ownership bindings")
            literal_declarations.append((rva, before, after))
            continue
        if rva not in owners:
            raise InputError("SR_PATCH_UNOWNED: no exact instruction starts at this offset")
        first = owners[rva][0]
        isa, size = first["isa"], first["size"]
        require_same_instruction_boundary(isa, before, after)
        it_cond = None
        if isa != "A32":
            if packets is None:
                raise InputError("SR_PATCH_IT_CONTEXT_REQUIRED: Thumb patches require the bound packet stream")
            conditions = {contexts[row["function"], rva].it_cond for row in owners[rva]}
            if len(conditions) != 1:
                raise InputError("SR_PATCH_IT_CONTEXT_REQUIRED: shared owners disagree on IT context")
            it_cond = conditions.pop()
        if source_elf.read(rva, size, execute=True) != before:
            raise InputError("SR_PATCH_PREIMAGE: original ARM32 bytes differ")
        declarations.append((rva, before, after, isa, it_cond))
    spans.sort()
    if any(right[0] < left[1] for left, right in zip(spans, spans[1:])):
        raise InputError("SR_PATCH_OVERLAP: source declarations overlap")
    qualification = QualificationIndex(
        a9, {(isa, after.hex(), it_cond) for _, _, after, isa, it_cond in declarations},
        original_library=library, original_rvas=frozenset(rva for rva, *_ in declarations),
    )
    literals = None
    literal_edits = []
    if literal_declarations:
        # Current B4 keeps literal loads at runtime and preserves PC ranges.
        # A later F2 optimizer must provide an explicit patch-exclusion contract.
        if (emission.get("schema_version") != 1 or emission.get("literal_folds")
                or emission.get("range_merges")
                or emission.get("range_optimizer", emission.get("peephole", {})).get("version") not in {None, "v1"}):
            raise InputError("SR_PATCH_LITERAL_REBUILD_REQUIRED: literal-fold exclusion is not established")
        literals = LiteralBinding(literal_image, source=source_elf, linked=linked_elf,
                                  library=library, guest_base=guest_base, build_id=build_id,
                                  census=census_report,
                                  instruction_ranges=((rva, rva + copies[0]["size"]) for rva, copies in owners.items()))
        identities["literal_link_kit"] = literals.kit_identity
        literal_edits = [literals.edit(rva=rva, before=before, after=after, source=source_elf, linked=linked_elf)
                         for rva, before, after in sorted(literal_declarations)]

    # An interval index checks each reserved island against all linked function
    # symbols, including prologues and trailers absent from instruction maps.
    functions = sorted(linked_elf.function_ranges)
    starts = [low for low, _ in functions]
    prefix_ends = []
    for _, high in functions:
        prefix_ends.append(max(high, prefix_ends[-1] if prefix_ends else 0))
    islands = []
    if len(island_symbols) != len(set(island_symbols)):
        raise InputError("SR_PATCH_ISLAND: duplicate reservation")
    for name in sorted(island_symbols):
        if (not name.startswith("sr_patch_island_") or name not in linked_elf.symbols
                or linked_elf.symbol_types[name] != "STT_OBJECT"):
            raise InputError("SR_PATCH_ISLAND: explicit reserved island symbol required")
        low, size = linked_elf.symbols[name]
        high = low + size
        index = bisect_left(starts, high)
        if size < 8 or low % 4 or size % 4 or index and prefix_ends[index - 1] > low:
            raise InputError("SR_PATCH_ISLAND: reservation overlaps a function or is misaligned")
        if linked_elf.read(low, size, execute=True) != NOP * (size // 4):
            raise InputError("SR_PATCH_ISLAND: reservation is not pristine NOP storage")
        islands.append([low, high])
    islands.sort()
    if any(right[0] < left[1] for left, right in zip(islands, islands[1:])):
        raise InputError("SR_PATCH_ISLAND: overlapping reservations")

    edits, maps = literal_edits, []
    for rva, before, after, isa, it_cond in sorted(declarations):
        qualified = qualification.originals.get(rva)
        if qualified is None or qualified.get("tier") != "F":
            raise InputError("SR_PATCH_QUALIFICATION: original instruction is not F-tier")
        for row in sorted(owners[rva], key=lambda value: (value["host_start"], value["function"])):
            if row["isa"] != isa or row["size"] != len(before) or row["encoding"] != before.hex():
                raise InputError("SR_PATCH_MAP: source instruction differs from owner map")
            if qualified.get("instance") != {"isa": isa, "encoding": before.hex(), "it_cond": it_cond}:
                raise InputError("SR_PATCH_QUALIFICATION: original instance binding differs")
            following = by_function.get((row["function"], rva + len(before)))
            if following is None or following["host_start"] != row["host_end"]:
                raise InputError("SR_PATCH_REEMIT_FUNCTION_REQUIRED: no contiguous same-owner fall-through")
            if row.get("transfer") not in {"template", "local"}:
                raise InputError("SR_PATCH_REEMIT_FUNCTION_REQUIRED: range has runtime transfer obligations")
            low, high = row["host_start"], row["host_end"]
            original_code = linked_elf.read(low, high - low, execute=True)
            original_matches = _qualified_bytes_match(original_code, qualified, row)
            if row.get("transfer") == "local":
                if isa != "A32":
                    raise InputError("SR_PATCH_REEMIT_FUNCTION_REQUIRED: Thumb control binding needs whole-function re-emission")
                decoded = decode("A32", before, row["guest_pc"])
                control = decoded.control
                target_owner = (by_function.get((row["function"], control.target.address - guest_base))
                                if control is not None and control.target is not None else None)
                original_matches = (target_owner is not None
                                    and qualified.get("template_hash") == row.get("template_hash")
                                    and local_branch_matches(encoding=before, guest_pc=row["guest_pc"],
                                                             start=low, target=target_owner["host_start"],
                                                             code=original_code))
            if not original_matches:
                raise InputError("SR_PATCH_PREIMAGE: original range differs from qualified bytes")
            range_optimizer = row.get("peephole", {}).get("version")
            code = qualification.compile(encoding=after, guest_pc=row["guest_pc"], range_optimizer=range_optimizer,
                                         isa=isa, it_cond=it_cond)
            island = None
            if len(code) > high - low:
                for span in islands:
                    if span[1] - span[0] < len(code) + 4:
                        continue
                    try:
                        branch_bytes(low, span[0])
                        branch_bytes(span[0] + len(code), high)
                    except InputError:
                        continue
                    island = (span[0], span[0] + len(code) + 4)
                    span[0] = island[1]
                    break
                if island is None:
                    raise InputError("SR_PATCH_ISLAND_REQUIRED: no sufficient reachable reservation")
            for address, data in place_replacement(start=low, end=high, code=code, island=island):
                edits.append({"arm64_offset": address,
                              "file_offset": linked_elf.offset(address, len(data), execute=True),
                              "expected": linked_elf.read(address, len(data), execute=True).hex(),
                              "replacement": data.hex(), "rva": rva, "function": row["function"],
                              "kind": "instruction"})
            maps.append({"rva": rva, "guest_pc": row["guest_pc"], "function": row["function"],
                         "replacement_encoding": after.hex(), "isa": isa, "size": len(after),
                         "it_cond": it_cond, "host_start": low, "host_end": high,
                         "island_start": island[0] if island else None,
                         "island_end": island[1] if island else None})
    edits.sort(key=lambda value: value["file_offset"])
    for left, right in zip(edits, edits[1:]):
        if right["file_offset"] < left["file_offset"] + len(bytes.fromhex(left["replacement"])):
            raise InputError("SR_PATCH_OVERLAP: output edits overlap")
    after_identities = {key: sha256_file(path) for key, path in paths.items()}
    after_identities["emitted_bundle"] = emitted_bundle_identity(emitted)
    if literals is not None:
        if not literals.unchanged():
            raise InputError("SR_PATCH_INPUT_CHANGED: C5 link kit changed during conversion")
        after_identities["literal_link_kit"] = literals.kit_identity
    if identities != after_identities:
        raise InputError("SR_PATCH_INPUT_CHANGED: build changed during conversion")
    if load_a9_publication(a9)[0]["report_id"] != qualification.report["report_id"]:
        raise InputError("SR_PATCH_INPUT_CHANGED: qualification changed during conversion")
    body = {"schema": SCHEMA, "decision": "CONVERTED", "build_id": build_id, "library": library,
            "sr_contract_id": SR_CONTRACT_ID, "inputs": identities, "guest_base": guest_base,
            "source_patches": sorted(
                [{"kind": "instruction", "rva": rva, "expected": before.hex(), "replacement": after.hex()}
                 for rva, before, after, _, _ in declarations]
                + [{"kind": "literal", "rva": rva, "expected": before.hex(), "replacement": after.hex()}
                   for rva, before, after in literal_declarations], key=lambda value: value["rva"]),
            "a9_report_id": qualification.report["report_id"], "form_ledger_id": qualification.form_id,
            "patches": len(patches), "instruction_patches": len(declarations),
            "literal_words": len(literal_declarations), "owner_copies": len(maps), "edits": edits,
            "instruction_map_updates": maps,
            "affected_functions": sorted({row["function"] for row in maps} if not literal_declarations
                                         else {function for function, _ in by_function}),
            "revalidation_scope": "all_source_functions" if literal_declarations else "affected_owner_functions",
            "follow_up": ["apply_to_new_mod_build", "regenerate_link_kit_and_build_identity",
                          "revalidate_affected_functions"], "accepted_exact_pcs": 0}
    return {**body, "artifact_identity": stable_digest(body)}


def write_patch_plan(report: Mapping[str, Any], output: Path) -> None:
    if output.exists():
        raise InputError("SR_PATCH_OUTPUT: use a new artifact path")
    require_identity(report, "artifact_identity", "patch plan")
    if report.get("schema") != SCHEMA or report.get("decision") != "CONVERTED":
        raise InputError("SR_PATCH_OUTPUT: incompatible patch plan")
    write_json(output, report)
