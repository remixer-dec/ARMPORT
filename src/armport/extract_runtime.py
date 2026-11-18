"""Replay runtime object relocations before transferring build metadata.

Byte signatures alone are candidates. Admission requires all immutable bytes,
all relocation expressions, and referenced symbol correspondences to agree.
"""
from __future__ import annotations

import base64
from collections import defaultdict, Counter
from dataclasses import dataclass, field
import io
import json
from pathlib import Path
from typing import Any

from .io import sha256_file


# Immutable bytes may establish where an archive section was linked even when
# that function's own outgoing relocations cannot yet be replayed.  Keep this
# deliberately stronger than the four-byte minimum accepted for a leaf-state
# proof: these correspondences are allowed to resolve other functions' symbols.
_MIN_LINK_PLACEMENT_FIXED_BYTES = 16
_MIN_RELOCATION_TARGET_FIXED_BYTES = 8
_SUPPORTED_ARM_RUNTIME_RELOCATIONS = {2, 3, 25, 26, 27, 28, 29, 96}


def _prel31_target(word: int, place: int) -> int:
    delta = word & 0x7FFFFFFF
    if delta & 0x40000000:
        delta -= 0x80000000
    return (place + delta) & 0xFFFFFFFF


def archive_members(raw: bytes):
    data = raw if raw.startswith(b"!<arch>\n") else base64.b64decode(raw)
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    cursor, names = 8, b""
    while cursor < len(data):
        header = data[cursor:cursor+60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise ValueError("invalid ar member header")
        size = int(header[48:58])
        name = header[:16].decode().strip()
        content = data[cursor+60:cursor+60+size]
        cursor += 60+size+(size % 2)
        if name == "//":
            names = content
        elif name != "/":
            if name.startswith("/"):
                name = names[int(name[1:]):].split(b"/\n", 1)[0].decode()
            yield name.rstrip("/"), content


@dataclass(frozen=True, slots=True)
class RuntimeLayoutRegion:
    """One compiler mapping-symbol span in an exact runtime function match."""

    offset: int
    size: int
    kind: str


@dataclass(frozen=True, slots=True)
class RuntimeStateProof:
    mode: str
    section_index: int
    section_offset: int
    archive_sha256: str
    member: str
    reference_section: int
    reference_offset: int
    symbol: str
    size: int
    method: str = "runtime_object_link_replay_v1"
    # Layout is decode metadata, not part of the established serialized state
    # proof.  Keeping it out of equality and to_dict preserves existing packet
    # and cache identities while allowing a validated object correspondence to
    # classify otherwise unreachable bytes.
    layout_regions: tuple[RuntimeLayoutRegion, ...] = field(
        default=(), compare=False, hash=False, repr=False
    )

    @property
    def sort_key(self):
        return (self.archive_sha256, self.member, self.reference_section, self.reference_offset, self.symbol)

    def to_dict(self):
        return {
            "mode": self.mode,
            "section_index": self.section_index,
            "section_offset": self.section_offset,
            "archive_sha256": self.archive_sha256,
            "member": self.member,
            "reference_section": self.reference_section,
            "reference_offset": self.reference_offset,
            "symbol": self.symbol,
            "size": self.size,
            "method": self.method,
        }


def validate_runtime_matches(
    elf: Any,
    archive: Path,
    matches: Path,
    *,
    diagnostic_records: list[dict[str, Any]] | None = None,
):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection
    from elftools.elf.relocation import RelocationSection
    from .extract import _collect_address_relocations
    from .extract_elf import collect_plt_symbols

    archive_id = sha256_file(archive)
    objects = {name: ELFFile(io.BytesIO(raw)) for name, raw in archive_members(archive.read_bytes()) if raw.startswith(b"\x7fELF")}
    object_symbols = {}
    object_relocations = {}
    object_bytes = {}
    object_unwind = {}
    object_mappings = {}
    for member, obj in objects.items():
        symbols = defaultdict(list)
        rels = defaultdict(list)
        data = {}
        mappings = defaultdict(list)
        for section_index, section in enumerate(obj.iter_sections()):
            if section["sh_type"] != "SHT_NOBITS":
                data[section_index] = section.data()
            if isinstance(section, SymbolTableSection):
                for symbol in section.iter_symbols():
                    mapping_kind = next(
                        (
                            kind
                            for kind in ("a", "t", "d")
                            if symbol.name == f"${kind}"
                            or symbol.name.startswith(f"${kind}.")
                        ),
                        None,
                    )
                    if (
                        mapping_kind is not None
                        and isinstance(symbol["st_shndx"], int)
                    ):
                        mappings[int(symbol["st_shndx"])].append(
                            (int(symbol["st_value"]) & ~1, mapping_kind)
                        )
                    if symbol["st_info"]["type"] == "STT_FUNC" and isinstance(symbol["st_shndx"], int):
                        symbols[(symbol.name, symbol["st_shndx"], int(symbol["st_value"]) & ~1, int(symbol["st_size"]))].append(symbol)
            elif isinstance(section, RelocationSection):
                table = obj.get_section(int(section["sh_link"]))
                for rel in section.iter_relocations():
                    rels[int(section["sh_info"])].append((rel, table.get_symbol(int(rel["r_info_sym"]))))
        unwind = {}
        for section_index, section in enumerate(obj.iter_sections()):
            if not section.name.startswith(".ARM.exidx"):
                continue
            raw = data.get(section_index, b"")
            code_section = int(section["sh_link"])
            section_relocations = rels.get(section_index, ())
            for entry_offset in range(0, len(raw)-7, 8):
                first_relocation = next((
                    (rel, symbol)
                    for rel, symbol in section_relocations
                    if int(rel["r_offset"]) == entry_offset
                    and int(rel["r_info_type"]) == 42
                    and isinstance(symbol["st_shndx"], int)
                    and int(symbol["st_shndx"]) == code_section
                ), None)
                if first_relocation is None:
                    continue
                first_word = int.from_bytes(raw[entry_offset:entry_offset+4], "little")
                function_offset = (
                    int(first_relocation[1]["st_value"])
                    + _prel31_target(first_word, 0)
                ) & 0xFFFFFFFE
                second_word = int.from_bytes(raw[entry_offset+4:entry_offset+8], "little")
                if second_word == 1:
                    signature = ("cantunwind",)
                elif second_word & 0x80000000:
                    signature = ("inline", second_word)
                else:
                    second_relocation = next((
                        (rel, symbol)
                        for rel, symbol in section_relocations
                        if int(rel["r_offset"]) == entry_offset+4
                        and int(rel["r_info_type"]) == 42
                        and isinstance(symbol["st_shndx"], int)
                    ), None)
                    if second_relocation is None:
                        continue
                    target_section = int(second_relocation[1]["st_shndx"])
                    target_raw = data.get(target_section)
                    if target_raw is None:
                        continue
                    target_offset = (
                        int(second_relocation[1]["st_value"])
                        + _prel31_target(second_word, 0)
                    )
                    target_raw = target_raw[target_offset:]
                    variable = set()
                    for rel, _symbol in rels.get(target_section, ()):
                        relative = int(rel["r_offset"])-target_offset
                        if 0 <= relative < len(target_raw):
                            variable.update(range(relative, min(relative+4, len(target_raw))))
                    if sum(i not in variable for i in range(len(target_raw))) < 4:
                        continue
                    signature = ("extab", target_raw, frozenset(variable))
                key = (code_section, function_offset)
                if key in unwind and unwind[key] != signature:
                    unwind[key] = None
                else:
                    unwind[key] = signature
        object_symbols[member], object_relocations[member], object_bytes[member] = symbols, rels, data
        object_unwind[member] = unwind
        object_mappings[member] = {
            section_index: tuple(sorted(set(items)))
            for section_index, items in mappings.items()
        }
    leaf_definitions = defaultdict(list)
    for member, symbols in object_symbols.items():
        for (name, section_index, start, size), choices in symbols.items():
            if not name or size < _MIN_RELOCATION_TARGET_FIXED_BYTES:
                continue
            symbol = choices[0]
            if symbol["st_info"]["bind"] not in {"STB_GLOBAL", "STB_WEAK"}:
                continue
            if any(
                start <= int(rel["r_offset"]) < start+size
                for rel, _target in object_relocations[member].get(
                    section_index, ()
                )
            ):
                continue
            raw = object_bytes[member].get(section_index, b"")[start:start+size]
            if len(raw) != size:
                continue
            leaf_definitions[name].append(
                ("thumb" if int(symbol["st_value"]) & 1 else "arm", raw)
            )
    source_sections = {i: s for i, s in enumerate(elf.iter_sections())}
    section_bytes = {i: s.data() for i, s in source_sections.items() if int(s["sh_flags"]) & 4}
    named_addresses = defaultdict(set)
    for section in elf.iter_sections():
        if isinstance(section, SymbolTableSection):
            for symbol in section.iter_symbols():
                if isinstance(symbol["st_shndx"], int) and symbol.name:
                    named_addresses[symbol.name].add(int(symbol["st_value"]))
    for address, name in collect_plt_symbols(elf, RelocationSection, SymbolTableSection).items():
        named_addresses[name].add(address)
    address_relocations = _collect_address_relocations(elf, RelocationSection, SymbolTableSection)
    got = elf.get_section_by_name(".got")
    got_base = int(got["sh_addr"]) if got is not None else None
    loaded_sections = [
        (int(section["sh_addr"]), section.data())
        for section in elf.iter_sections()
        if int(section["sh_flags"]) & 2 and section["sh_type"] != "SHT_NOBITS"
    ]
    final_unwind = {}
    exidx = elf.get_section_by_name(".ARM.exidx")
    if exidx is not None:
        exidx_base, exidx_raw = int(exidx["sh_addr"]), exidx.data()
        for entry_offset in range(0, len(exidx_raw)-7, 8):
            first_word = int.from_bytes(exidx_raw[entry_offset:entry_offset+4], "little")
            address = _prel31_target(first_word, exidx_base+entry_offset) & 0xFFFFFFFE
            final_unwind[address] = (
                exidx_base+entry_offset+4,
                int.from_bytes(exidx_raw[entry_offset+4:entry_offset+8], "little"),
            )

    def read_loaded(address, size):
        for base, data in loaded_sections:
            offset = address-base
            if 0 <= offset and offset+size <= len(data):
                return data[offset:offset+size]
        return None
    candidates = []
    rejected = Counter()
    for line in matches.read_text().splitlines():
        record = json.loads(line)
        index, offset = int(record["section_index"]), int(record["section_offset"])
        source = section_bytes.get(index)
        if source is None:
            raise ValueError("runtime reference names nonexecutable section")
        for item in record["matches"]:
            obj = objects[item["member"]]
            section_index, start, size = (int(item[key]) for key in ("reference_section", "reference_offset", "size"))
            section = obj.get_section(section_index)
            if obj.header["e_machine"] != "EM_ARM" or not obj.little_endian or not int(section["sh_flags"]) & 4:
                raise ValueError("invalid runtime object architecture/section")
            symbols = object_symbols[item["member"]].get((item["symbol"], section_index, start, size), [])
            if not symbols:
                raise ValueError("runtime reference does not identify an exact function symbol")
            mode = "thumb" if int(symbols[0]["st_value"]) & 1 else "arm"
            if mode != item["mode"] or offset < 0 or offset+size > len(source):
                raise ValueError("runtime reference state/range mismatch")
            raw = object_bytes[item["member"]][section_index][start:start+size]
            if len(raw) != size:
                raise ValueError("runtime object function range mismatch")
            rels = []
            variable = set()
            for rel, symbol in object_relocations[item["member"]].get(section_index, ()):
                relative = int(rel["r_offset"])-start
                if 0 <= relative < size:
                    if relative+4 > size or rel.is_RELA():
                        raise ValueError("unsupported runtime relocation extent")
                    rels.append((relative, int(rel["r_info_type"]), symbol))
                    variable.update(range(relative, relative+4))
            if any(source[offset+i] != byte for i, byte in enumerate(raw) if i not in variable):
                rejected["immutable_bytes"] += 1
                if diagnostic_records is not None:
                    diagnostic_records.append({
                        "section_index": index,
                        "section_offset": offset,
                        "member": item["member"],
                        "symbol": item["symbol"],
                        "reason": "immutable_bytes",
                    })
                continue
            candidates.append({
                "index": index,
                "offset": offset,
                "item": item,
                "raw": raw,
                "rels": rels,
                "mode": mode,
                "symbol": symbols[0],
                "fixed_bytes": size-len(variable),
            })

    def mappings():
        names = {name: set(values) for name, values in named_addresses.items()}
        inferred_names = defaultdict(set)
        inferred_placements = defaultdict(set)
        for candidate in candidates:
            if candidate["fixed_bytes"] < _MIN_LINK_PLACEMENT_FIXED_BYTES:
                continue
            item = candidate["item"]
            address = int(source_sections[candidate["index"]]["sh_addr"])+candidate["offset"]
            symbol = candidate["symbol"]
            if symbol["st_info"]["bind"] in {"STB_GLOBAL", "STB_WEAK"}:
                inferred_names[item["symbol"]].add(
                    address | int(candidate["mode"] == "thumb")
                )
            inferred_placements[(item["member"], item["reference_section"])].add(
                address-item["reference_offset"]
            )
        # Repeated template/runtime bodies may legitimately occur at several
        # output addresses.  Keep every robust placement: the concrete linked
        # relocation value below must select one of those exact addresses.
        for name, values in inferred_names.items():
            names.setdefault(name, set()).update(values)
        # A short wrapper may have only one immutable instruction and one
        # branch relocation, so it is too weak to seed a global section
        # placement.  Resolve that concrete relocation in the opposite
        # direction when its target is an exact, relocation-free archive leaf
        # at the encoded linked address.  This remains symbol-specific and is
        # used only by the caller's complete relocation replay.
        for candidate in candidates:
            if candidate["mode"] != "arm":
                continue
            item, raw = candidate["item"], candidate["raw"]
            source = section_bytes[candidate["index"]]
            address = (
                int(source_sections[candidate["index"]]["sh_addr"])
                + candidate["offset"]
            )
            for relative, kind, symbol in candidate["rels"]:
                if kind not in {27, 28, 29}:
                    continue
                original = int.from_bytes(raw[relative:relative+4], "little")
                actual = int.from_bytes(
                    source[
                        candidate["offset"]+relative:
                        candidate["offset"]+relative+4
                    ],
                    "little",
                )
                if (
                    (original >> 25) & 7 != 5
                    or (actual >> 25) & 7 != 5
                    or original >> 28 == 0xF
                    or actual >> 28 == 0xF
                ):
                    continue
                addend = (original & 0xFFFFFF) << 2
                if addend & 0x2000000:
                    addend -= 0x4000000
                linked_delta = (actual & 0xFFFFFF) << 2
                if linked_delta & 0x2000000:
                    linked_delta -= 0x4000000
                target = (address+relative+linked_delta-addend) & 0xFFFFFFFF
                if target % 4:
                    continue
                for mode, definition in leaf_definitions.get(symbol.name, ()):
                    if mode != "arm" or read_loaded(target, len(definition)) != definition:
                        continue
                    names.setdefault(symbol.name, set()).add(target)
                    break
        return names, inferred_placements

    def valid(candidate, names, placements, detail=None):
        item, raw = candidate["item"], candidate["raw"]
        source = section_bytes[candidate["index"]]
        address = int(source_sections[candidate["index"]]["sh_addr"])+candidate["offset"]
        for relative, kind, symbol in candidate["rels"]:
            original = int.from_bytes(raw[relative:relative+4], "little")
            actual = int.from_bytes(source[candidate["offset"]+relative:candidate["offset"]+relative+4], "little")
            place = address+relative
            targets = set(names.get(symbol.name, ()))
            shndx = symbol["st_shndx"]
            if isinstance(shndx, int):
                for base in placements.get((item["member"], shndx), ()):
                    targets.add(base+int(symbol["st_value"]))
            if symbol.name == "_GLOBAL_OFFSET_TABLE_" and got_base is not None:
                targets.add(got_base)
            def fail(reason):
                if detail is not None:
                    detail.update({
                        "relocation_offset": relative,
                        "relocation_type": kind,
                        "relocation_symbol": symbol.name,
                    })
                return reason
            if kind in {27, 28, 29} and candidate["mode"] == "arm":
                if actual & 0xFF000000 != original & 0xFF000000:
                    return fail("branch_opcode")
                addend = (original & 0xFFFFFF) << 2
                if addend & 0x2000000:
                    addend -= 0x4000000
                if not any((actual & 0xFFFFFF) == ((target+addend-place) >> 2) & 0xFFFFFF and target % 4 == 0 for target in targets):
                    return fail("branch_symbol")
            elif kind in {2, 3, 25}:
                expected = {((target+original-(place if kind in {3, 25} else 0)) & 0xFFFFFFFF) for target in targets}
                if actual not in expected:
                    return fail("relative_symbol" if kind in {3, 25} else "absolute_symbol")
            elif kind in {26, 96} and got_base is not None:
                slot = ((got_base if kind == 26 else place)+actual-original) & 0xFFFFFFFF
                relocation = address_relocations.get(slot)
                if relocation is None:
                    return fail("got_slot")
                if relocation.symbol == symbol.name and relocation.symbol:
                    continue
                if relocation.type_name != "R_ARM_RELATIVE" or relocation.addend not in targets:
                    return fail("got_symbol")
            else:
                return fail("unsupported_relocation")
        return None

    def valid_unwind_correspondence(candidate):
        if candidate["fixed_bytes"] < _MIN_LINK_PLACEMENT_FIXED_BYTES:
            return False
        item = candidate["item"]
        signature = object_unwind[item["member"]].get((
            item["reference_section"], item["reference_offset"]
        ))
        address = int(source_sections[candidate["index"]]["sh_addr"])+candidate["offset"]
        linked = final_unwind.get(address)
        if signature is None or linked is None:
            return False
        place, word = linked
        if signature[0] == "cantunwind":
            unwind_matches = word == 1
        elif signature[0] == "inline":
            unwind_matches = word == signature[1]
        elif word != 1 and not word & 0x80000000:
            target = _prel31_target(word, place)
            actual = read_loaded(target, len(signature[1]))
            unwind_matches = actual is not None and all(
                actual[i] == byte
                for i, byte in enumerate(signature[1])
                if i not in signature[2]
            )
        else:
            unwind_matches = False
        if not unwind_matches:
            return False
        source = section_bytes[candidate["index"]]
        for relative, kind, _symbol in candidate["rels"]:
            if kind not in _SUPPORTED_ARM_RUNTIME_RELOCATIONS:
                return False
            if kind in {27, 28, 29}:
                if candidate["mode"] != "arm":
                    return False
                original = int.from_bytes(
                    candidate["raw"][relative:relative+4], "little"
                )
                actual = int.from_bytes(
                    source[
                        candidate["offset"]+relative:
                        candidate["offset"]+relative+4
                    ],
                    "little",
                )
                if (original >> 25) & 7 != 5 or (actual >> 25) & 7 != 5:
                    return False
        return True

    # Link placement and state admission are intentionally separate.  A strong,
    # unambiguous immutable-byte correspondence can name a stripped callee even
    # when that callee has unrelated unresolved relocations.  Every admitted
    # function still has all of *its* relocations replayed below.
    names, placements = mappings()
    active = []
    unwind_active = []
    for candidate in candidates:
        detail = {} if diagnostic_records is not None else None
        reason = valid(candidate, names, placements, detail)
        unwind_correspondence = valid_unwind_correspondence(candidate)
        if diagnostic_records is not None:
            diagnostic_records.append({
                "section_index": candidate["index"],
                "section_offset": candidate["offset"],
                "member": candidate["item"]["member"],
                "symbol": candidate["item"]["symbol"],
                "fixed_bytes": candidate["fixed_bytes"],
                "reason": reason or "admitted",
                "unwind_correspondence": unwind_correspondence,
                **detail,
            })
        if reason is None:
            active.append(candidate)
        else:
            rejected[reason] += 1
        if unwind_correspondence:
            unwind_active.append(candidate)
    by_entry = defaultdict(list)
    for candidate in active:
        by_entry[(candidate["index"], candidate["offset"])].append(candidate)
    unwind_by_entry = defaultdict(list)
    for candidate in unwind_active:
        unwind_by_entry[(candidate["index"], candidate["offset"])].append(candidate)
    proofs = {}

    def runtime_layout(candidate):
        item = candidate["item"]
        start = int(item["reference_offset"])
        size = int(item["size"])
        end = start + size
        markers = object_mappings[item["member"]].get(
            int(item["reference_section"]), ()
        )
        by_offset = defaultdict(set)
        for offset, kind in markers:
            by_offset[int(offset)].add(kind)
        if any(len(kinds) != 1 for kinds in by_offset.values()):
            return ()
        prior = [
            (offset, next(iter(kinds)))
            for offset, kinds in by_offset.items()
            if offset <= start
        ]
        if not prior:
            return ()
        current = max(prior)[1]
        if current != ("t" if candidate["mode"] == "thumb" else "a"):
            return ()
        changes = sorted(
            (offset, next(iter(kinds)))
            for offset, kinds in by_offset.items()
            if start < offset < end
        )
        result = []
        cursor = start
        for offset, kind in (*changes, (end, current)):
            if offset > cursor:
                result.append(
                    RuntimeLayoutRegion(
                        cursor - start,
                        offset - cursor,
                        {"a": "arm", "t": "thumb", "d": "data"}[current],
                    )
                )
            cursor = offset
            current = kind
        return tuple(result)

    for key in sorted(set(by_entry) | set(unwind_by_entry)):
        replayed = by_entry.get(key, ())
        choices = replayed or unwind_by_entry[key]
        if len({c["mode"] for c in choices}) != 1:
            raise ValueError("runtime object ISA-state correspondences disagree")
        candidate = min(choices, key=lambda c: (c["item"]["member"], c["item"]["symbol"]))
        item = candidate["item"]
        method = (
            "runtime_object_link_replay_v1"
            if replayed
            else "runtime_object_unwind_correspondence_v1"
        )
        layouts = {runtime_layout(choice) for choice in choices}
        layout = next(iter(layouts)) if len(layouts) == 1 else ()
        proofs[key] = RuntimeStateProof(
            candidate["mode"],
            *key,
            archive_id,
            item["member"],
            item["reference_section"],
            item["reference_offset"],
            item["symbol"],
            item["size"],
            method,
            layout,
        )
    return proofs, dict(sorted(rejected.items()))
