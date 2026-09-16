"""Backend-neutral resolution of labeled source-to-target maps."""

from __future__ import annotations

import io
from typing import Any

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from .verification_boundary import ByteRange, RegionMapping, VerificationBoundaryError


def resolve_target_maps(
    object_bytes: bytes,
    *,
    symbol: str,
    declarations: object,
    region_id: str,
    source_ids: tuple[str, ...],
    decoded: object,
    error_prefix: str = "TARGET",
) -> tuple[bytes, tuple[RegionMapping, ...]]:
    """Resolve deterministic assembler labels and require exact bidirectional cover."""

    def fail(suffix: str, label: str) -> None:
        raise VerificationBoundaryError(f"{error_prefix}_{suffix}", label)

    if not isinstance(declarations, list) or not declarations:
        fail("MAP_INVALID", "target maps are missing")
    with io.BytesIO(object_bytes) as stream:
        elf = ELFFile(stream)
        symtabs = [item for item in elf.iter_sections() if isinstance(item, SymbolTableSection)]
        functions = [
            item
            for table in symtabs
            for item in table.iter_symbols()
            if item.name == symbol
            and item["st_shndx"] != "SHN_UNDEF"
            and str(item["st_info"]["type"]) == "STT_FUNC"
        ]
        unique = {
            (int(item["st_shndx"]), int(item["st_value"]), int(item["st_size"]))
            for item in functions
            if isinstance(item["st_shndx"], int)
        }
        if len(unique) != 1:
            fail("SYMBOL", "target function symbol is ambiguous")
        section_index, function_start, function_size = next(iter(unique))
        section = elf.get_section(section_index)
        target_bytes = section.data()[function_start : function_start + function_size]
        wanted = {
            str(value)
            for item in declarations
            if isinstance(item, dict)
            for value in (item.get("start_label"), item.get("end_label"))
        }
        definitions: dict[str, set[tuple[int, int]]] = {}
        for table in symtabs:
            for item in table.iter_symbols():
                if item.name in wanted and isinstance(item["st_shndx"], int):
                    definitions.setdefault(item.name, set()).add(
                        (int(item["st_shndx"]), int(item["st_value"]))
                    )
        mappings: list[RegionMapping] = []
        declared_ids: list[str] = []
        labels: set[str] = set()
        cursor = 0
        required = {
            "mapping_id",
            "region_id",
            "source_instruction_ids",
            "start_label",
            "end_label",
            "includes_synthesized_tail",
        }
        for declaration in declarations:
            if not isinstance(declaration, dict) or set(declaration) != required:
                fail("MAP_INVALID", "target map declaration is malformed")
            start_label = declaration["start_label"]
            end_label = declaration["end_label"]
            ids = declaration["source_instruction_ids"]
            if (
                not isinstance(start_label, str)
                or not isinstance(end_label, str)
                or start_label in labels
                or end_label in labels
                or len(definitions.get(start_label, set())) != 1
                or len(definitions.get(end_label, set())) != 1
                or not isinstance(ids, list)
                or not ids
                or not all(isinstance(item, str) for item in ids)
                or type(declaration["includes_synthesized_tail"]) is not bool
                or declaration["region_id"] != region_id
            ):
                fail("MAP_SYMBOL", "map labels or source IDs are invalid")
            labels.update((start_label, end_label))
            start_section, start = next(iter(definitions[start_label]))
            end_section, end = next(iter(definitions[end_label]))
            start -= function_start
            end -= function_start
            if (
                start_section != section_index
                or end_section != section_index
                or start != cursor
                or start < 0
                or end <= start
                or end > function_size
                or start % 4
                or end % 4
            ):
                fail("MAP_RANGE", "map ranges do not exactly cover target")
            cursor = end
            declared_ids.extend(ids)
            mappings.append(
                RegionMapping(str(declaration["mapping_id"]), tuple(ids), ByteRange(start, end))
            )
    if cursor != len(target_bytes) or declared_ids != list(source_ids):
        fail("MAP_COVER", "maps do not cover source and target exactly")
    if (
        not isinstance(decoded, list)
        or not decoded
        or [int(item.get("offset", -1)) for item in decoded]
        != list(range(0, len(target_bytes), 4))
        or any(
            sum(mapping.target_range.contains_offset(int(item["offset"])) for mapping in mappings) != 1
            for item in decoded
        )
    ):
        fail("DECODE_COVER", "decoded target is not covered exactly once")
    return bytes(target_bytes), tuple(mappings)
