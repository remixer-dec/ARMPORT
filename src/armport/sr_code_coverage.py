"""Every function an ARM32 image names must exist in the translation.

Extraction can decline a function and a build can still be linked without it.
The program then stops when it calls the function, which may be hours into a
run. The image itself lists most of its functions: its symbols and the code
pointers its relocations store. The emitter knows the rest: direct branches
that found no translated target, and instructions it cannot translate.
"""
from bisect import bisect_right
from pathlib import Path
import struct
from typing import Any, Container, Iterable

from elftools.elf.elffile import ELFFile

from .errors import InputError
from .extract_elf import marked_data_ranges
from .extract_isa import starts_a32_function
from .sr_address_taken_entries import CORE_REGISTERS, formed_pointers
from .sr_decode_types import Decoded, Mem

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


class FormedPointers:
    """Functions that only an address computed by the program names.

    Such an address may equally name a table, so only one that starts a
    function counts.
    """

    def __init__(self, source: Path) -> None:
        with source.open("rb") as handle:
            elf = ELFFile(handle)
            self.sections = [(int(s["sh_addr"]), s.data() if s["sh_type"] == "SHT_PROGBITS" else b"",
                              bool(s["sh_flags"] & 4)) for s in elf.iter_sections()]
        self.instructions: set[int] = set()
        self.pointers: dict[int, str] = {}

    def word(self, address: int, *, code: bool = False) -> int | None:
        for base, data, executable in self.sections:
            if base and (executable or not code) and 0 <= address - base <= len(data) - 4:
                return struct.unpack_from("<I", data, address - base)[0]
        return None

    def add_packet(self, packet: dict[str, Any]) -> None:
        boundary = packet["extraction_evidence"]["boundary"]
        base, data, _ = self.sections[int(boundary["section_index"])]
        offset = int(boundary["section_offset"])
        addresses = [offset + int(row["offset"]) for row in packet["instructions"]]
        self.instructions.update(base + at for at in addresses)
        if packet["source_isa"] != "arm":
            return
        rows = ((base + at, struct.unpack_from("<I", data, at)[0],
                 [CORE_REGISTERS[name] for name in row.get("registers_written", ()) if name in CORE_REGISTERS])
                for at, row in zip(addresses, packet["instructions"]))
        for pointer, at in formed_pointers(rows, self.word).items():
            self.pointers.setdefault(pointer, f"code pointer formed at 0x{at:x}")

    def missing(self) -> dict[int, str]:
        found = {}
        for address, name in sorted(self.pointers.items()):
            if address % 4 or address in self.instructions:
                continue
            word = self.word(address, code=True)
            if word is not None and starts_a32_function(word):
                found[address] = name
        return found


def is_accepted(address: int | None, name: str, accepted: Iterable[str]) -> bool:
    """True for a gap the project lists, by symbol or by 0x address."""

    accepted = set(accepted)
    return name in accepted or address is not None and f"0x{address:x}" in accepted


_GAP_TRAPS = frozenset({"trap:SR_UNOWNED", "trap:SR_ISA_MISMATCH", "trap:SR_UNSUPPORTED_INSTANCE"})


def loaded_constants(instructions: Iterable[Any]) -> set[int]:
    """Addresses of the words that PC-relative loads among decoded instructions read."""

    found = set()
    for item in instructions:
        if not isinstance(item, Decoded) or "ldr" not in item.mnemonic:
            continue
        memory = item.operands[-1]
        if isinstance(memory, Mem) and memory.base == 15 and memory.reg is None:
            base = item.address + 8 if item.isa == "A32" else item.address + 4 & ~3
            at = base + (memory.imm or 0) * (1 if memory.add else -1) & 0xFFFF_FFFF
            found.update((at, at + 4) if item.mnemonic in ("vldr", "ldrd") else (at,))
    return found


def untranslated_code(records: Iterable[dict[str, Any]], constants: Container[int] = ()) -> list[dict[str, Any]]:
    """Proved code that traps: instructions the translator cannot express, and
    direct branches whose target has no translation.

    Conservatively kept leftover bytes also decode to such instructions. They
    are data more often than code, so they do not count, and neither do the
    ``constants`` that code loads.
    """

    return [{"guest_pc": record["guest_pc"], "function": record["function"].rsplit(":", 1)[-1],
             "trap": record["transfer"].removeprefix("trap:")}
            for record in records
            if record["ownership"] == "owned_packet"
            and record["transfer"] in _GAP_TRAPS and record["guest_pc"] not in constants]


def require_translated_code(library: str, gaps: Iterable[dict[str, Any]], *, code: str,
                           accepted: Iterable[str] = ()) -> None:
    """Stop when translated code would trap instead of running the original's instruction."""

    left = [item for item in gaps if not is_accepted(None, item["function"], accepted)]
    if left:
        shown = ", ".join(f"0x{item['guest_pc']:x} in {item['function']} ({item['trap']})" for item in left[:8])
        raise InputError(f"{code}: {library} has {len(left)} untranslated instructions or jumps: {shown}")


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
