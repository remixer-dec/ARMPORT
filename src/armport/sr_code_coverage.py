"""Every function an ARM32 image names must exist in the translation.

Extraction can decline a function and a build can still be linked without it.
The program then stops when it calls the function, which may be hours into a
run. The image itself lists most of its functions: its symbols and the code
pointers its relocations store. The emitter knows the rest: direct branches
that found no translated target.
"""
from bisect import bisect_right
from pathlib import Path
import struct
from typing import Any, Iterable

from elftools.elf.elffile import ELFFile

from .errors import InputError
from .extract_elf import marked_data_ranges

_R_ARM_ABS32, _R_ARM_GLOB_DAT, _R_ARM_JUMP_SLOT, _R_ARM_RELATIVE = 2, 21, 22, 23


def named_code(source: Path) -> dict[int, str]:
    """{address: name} of each function symbol and stored pointer into the code.

    A pointer to what the image marks as data names a table, not a function.
    """

    with source.open("rb") as handle:
        elf = ELFFile(handle)
        if elf["e_machine"] != "EM_ARM" or elf["e_type"] not in ("ET_DYN", "ET_EXEC"):
            return {}
        code = [(int(s["sh_addr"]), int(s["sh_addr"]) + int(s["sh_size"]))
                for s in elf.iter_sections()
                if s["sh_flags"] & 4 and s["sh_type"] == "SHT_PROGBITS" and "plt" not in s.name]
        segments = [(int(s["p_vaddr"]), s.data()) for s in elf.iter_segments("PT_LOAD")]

        def stored(address: int) -> int:
            for base, data in segments:
                if base <= address and address + 4 <= base + len(data):
                    return struct.unpack_from("<I", data, address - base)[0]
            return 0

        found: dict[int, str] = {}
        data = sorted(item for ranges in marked_data_ranges(elf).values() for item in ranges)
        starts = [start for start, _ in data]

        def add_pointer(value: int, name: str) -> None:
            index = bisect_right(starts, value & ~1) - 1
            if index < 0 or data[index][1] <= value & ~1:
                add(value, name)

        def add(value: int, name: str) -> None:
            address = value & ~1
            if any(low <= address < high for low, high in code):
                found.setdefault(address, name)

        for table in elf.iter_sections():
            if table["sh_type"] in ("SHT_SYMTAB", "SHT_DYNSYM"):
                for item in table.iter_symbols():
                    if (item["st_info"]["type"] == "STT_FUNC" and item["st_size"]
                            and item["st_shndx"] != "SHN_UNDEF"):
                        add(int(item["st_value"]), item.name)
        for table in elf.iter_sections():
            if table["sh_type"] != "SHT_REL":
                continue
            symbols = elf.get_section(table["sh_link"])
            for item in table.iter_relocations():
                kind, slot = item["r_info_type"], int(item["r_offset"])
                name = f"code pointer at 0x{slot:x}"
                if kind == _R_ARM_RELATIVE:
                    add_pointer(stored(slot), name)
                elif kind in (_R_ARM_ABS32, _R_ARM_GLOB_DAT, _R_ARM_JUMP_SLOT):
                    target = symbols.get_symbol(item["r_info_sym"])
                    if target["st_shndx"] == "SHN_UNDEF" or target["st_info"]["type"] != "STT_FUNC":
                        continue
                    add_pointer(int(target["st_value"]) + (stored(slot) if kind == _R_ARM_ABS32 else 0), name)
        return found


def packet_entries(packet: dict[str, Any], section_addresses: list[int]) -> set[int]:
    """Addresses at which one extracted function can be entered."""

    evidence = packet["extraction_evidence"]
    boundary = evidence["boundary"]
    start = section_addresses[int(boundary["section_index"])] + int(boundary["section_offset"])
    return {start + int(entry["offset"]) for entry in evidence["ownership"]["entries"]}


def missing_code(source: Path, entries: Iterable[int]) -> dict[int, str]:
    present = set(entries)
    return {address: name for address, name in sorted(named_code(source).items())
            if address not in present}


def is_accepted(address: int | None, name: str, accepted: Iterable[str]) -> bool:
    """True for a gap the project lists, by symbol or by 0x address."""

    accepted = set(accepted)
    return name in accepted or address is not None and f"0x{address:x}" in accepted


def untranslated_jumps(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Direct branches in proved code whose target has no translation.

    Conservatively kept leftover bytes also decode to such branches. They are
    data more often than code, so they do not count.
    """

    return [{"guest_pc": record["guest_pc"], "function": record["function"].rsplit(":", 1)[-1],
             "trap": record["transfer"].removeprefix("trap:")}
            for record in records
            if record["ownership"] == "owned_packet"
            and record["transfer"] in ("trap:SR_UNOWNED", "trap:SR_ISA_MISMATCH")]


def require_resolved_jumps(library: str, jumps: Iterable[dict[str, Any]], *, code: str,
                           accepted: Iterable[str] = ()) -> None:
    """Stop when translated code jumps to a function without a translation."""

    left = [item for item in jumps if not is_accepted(None, item["function"], accepted)]
    if left:
        shown = ", ".join(f"0x{item['guest_pc']:x} in {item['function']}" for item in left[:8])
        raise InputError(f"{code}: {library} has {len(left)} jumps into untranslated code: {shown}")


def require_complete(source: Path, entries: Iterable[int], *, code: str,
                     accepted: Iterable[str] = ()) -> None:
    """Stop when the image names a function that has no translated entry."""

    missing = {address: name for address, name in missing_code(source, entries).items()
               if not is_accepted(address, name, accepted)}
    if missing:
        shown = ", ".join(f"0x{address:x} {name}" for address, name in list(missing.items())[:8])
        raise InputError(
            f"{code}: {source.name} names {len(missing)} functions that are not translated: {shown}"
        )
