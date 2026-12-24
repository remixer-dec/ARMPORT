"""Turn Mono's ahead-of-time assembly listings into a library the survey can read.

``mono --aot=full,asmonly`` writes one GNU assembler file per C# assembly. They
are linked into a single library whose constructor hands every assembly to the
game's ``libmono.so`` and turns its just-in-time compiler off, so nothing in the
game has to know about them. Two things in a listing do not suit an ordinary
shared library:

* ``method_addresses``, one absolute pointer per method, is placed in ``.text``,
  which would need text relocations. It moves to relocatable read-only data.
* Instructions are written as raw bytes, so the assembler marks compiled C# as
  data. The mapping symbols are rebuilt from what the code does: a word that a
  PC-relative load in the same function reads is a constant, every other word is
  an instruction. Labels that only mark a position stop being functions.
* Before using an object Mono loads its first word into LR and discards it, so
  that a null one faults and the signal handler raises the C# exception. That
  handler cannot resume translated code, and explicit null checks are compiled
  in, so these loads are removed.
* Mono's trampoline tables have one label each, and the runtime works out the
  address of every slot. Each slot becomes a function.
"""

from __future__ import annotations

import bisect
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Iterable

import capstone
from capstone import arm as arm_const
from elftools.elf.elffile import ELFFile

from .errors import InputError

LIBRARY = "libcsharp.so"
MONO_LIBRARY = "libmono.so"
_METHOD_TABLE = "\t.globl method_addresses\n"
_SECTION = re.compile(r"^\.(?:text|data|section)\b.*$", re.M)
_MAPPING = re.compile(r"\$[adtx](?:\.|$)")
# Labels around the code that Mono declares as functions.
_MARKERS = frozenset({"methods", "methods_end", "plt_end"})
_STT_OBJECT = 1
_STT_FUNC = 2
# Slot counts and slot sizes in mono_aot_file_info, in the order of the tables.
_TRAMPOLINES = ("specific_trampolines", "static_rgctx_trampolines", "imt_thunks")
_TRAMPOLINE_COUNTS, _TRAMPOLINE_SIZES = 4, 10
# The word Mono writes where code cannot be reached, and the architecture's own.
_MONO_TRAP, _TRAP = 0xE6000010, 0xE7F000F0
_NOP = 0xE1A00000
# Read by the runtime through the address of the PLT entry before them.
_PLT_SLOT_WORDS = 4


def assembly_tag(assembly: str) -> str:
    """The assembly name as Mono writes it into its own labels."""

    return re.sub(r"[^A-Za-z0-9_]", "_", assembly)


def _label(name: str) -> str:
    return name.partition(".")[0]


def relocatable_listing(listing: str) -> str:
    start = listing.find(_METHOD_TABLE)
    end = _SECTION.search(listing, start) if start >= 0 else None
    if end is None:
        raise InputError("SR_MONO_AOT_LISTING: no method_addresses table")
    return (listing[:start] + '.section ".data.rel.ro","aw",%progbits\n'
            + listing[start:end.start()] + listing[end.start():])


def literal_words(code: bytes, address: int) -> set[int]:
    """Addresses of the words that PC-relative loads in ``code`` read."""

    words = struct.unpack(f"<{len(code) // 4}I", code[:len(code) // 4 * 4])
    end = address + 4 * len(words)
    literals: set[int] = set()
    for index, word in enumerate(words):
        here = address + 4 * index
        if here in literals or word >> 28 == 0xF:
            continue
        sign = 1 if word & (1 << 23) else -1
        if word & 0x0F7F0000 == 0x051F0000:  # LDR{B} rt, [pc, #imm]
            target, count = here + 8 + sign * (word & 0xFFF), 1
        elif word & 0x0F3F0E00 == 0x0D1F0A00:  # VLDR sd/dd, [pc, #imm]
            target, count = here + 8 + sign * 4 * (word & 0xFF), 2 if word & 0x100 else 1
        else:
            continue
        literals.update(item for item in range(target & ~3, (target & ~3) + 4 * count, 4) if address <= item < end)
    return literals


def _regions(functions: Iterable[tuple[int, int]], literals: set[int]) -> list[tuple[int, str]]:
    marks: list[tuple[int, str]] = []
    for start, end in functions:
        for address in range(start, end, 4):
            kind = "$d" if address in literals else "$a"
            if not marks or marks[-1][1] != kind:
                marks.append((address, kind))
        if marks and marks[-1][1] == "$a":
            marks.append((end, "$d"))  # Mono's own tables follow and sit between functions.
    return [mark for index, mark in enumerate(marks)
            if index + 1 == len(marks) or marks[index + 1][0] != mark[0]]


def _trampolines(elf: ELFFile, addresses: dict[str, int]) -> dict[str, list[tuple[int, int]]]:
    """Start and size of each slot of the trampoline tables, by table label."""

    result: dict[str, list[tuple[int, int]]] = {}
    for name, address in addresses.items():
        table, _, tag = name.partition(".")
        if table not in _TRAMPOLINES:
            continue
        header = addresses.get(f"mono_aot_file_info.{tag}")
        section = next((item for item in elf.iter_sections() if header is not None and item["sh_type"] == "SHT_PROGBITS"
                        and item["sh_addr"] <= header < item["sh_addr"] + item["sh_size"]), None)
        if section is None:
            raise InputError(f"SR_MONO_AOT_LIBRARY: {name} has no file information")
        words = struct.unpack_from("<13I", section.data(), header - section["sh_addr"])
        index = _TRAMPOLINES.index(table)
        count, size = words[_TRAMPOLINE_COUNTS + index], words[_TRAMPOLINE_SIZES + index]
        if not count or not size or size % 4:
            raise InputError(f"SR_MONO_AOT_LIBRARY: {name} has {count} slots of {size} bytes")
        result[name] = [(address + size * slot, size) for slot in range(count)]
    return result


def discarded_loads(code: bytes, address: int, literals: set[int]) -> list[int]:
    """Addresses of ``LDR lr, [rN]`` whose result nothing reads before LR is written again."""

    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    decoder.detail = True
    words = struct.unpack(f"<{len(code) // 4}I", code[:len(code) // 4 * 4])

    def discarded(index: int) -> bool:
        while (index := index + 1) < len(words):
            if address + 4 * index in literals:
                return False
            item = next(decoder.disasm(code[4 * index:4 * index + 4], 0), None)
            if item is None:
                return False
            read, written = item.regs_access()
            if arm_const.ARM_REG_LR in read or words[index] & 0x0FFFFFDF == 0x012FFF1E:  # BX, BLX lr
                return False
            # LR carries nothing from one block of compiled C# to another.
            if words[index] >> 28 == 0xE and (
                arm_const.ARM_REG_LR in written or arm_const.ARM_REG_PC in written or words[index] >> 25 & 7 == 5
            ):
                return True
        return False

    # Not through SP or R11, which address a method's own variables.
    return [address + 4 * index for index, word in enumerate(words)
            if word & 0xFFF0FFFF == 0xE590E000 and word >> 16 & 15 not in (11, 13, 14, 15)
            and address + 4 * index not in literals and discarded(index)]


def _code_end(words: tuple[int, ...]) -> int:
    """How many words of a helper are code; Mono leaves unused words behind some."""

    def leaves(index: int) -> bool:
        word = words[index]
        return (
            word & 0xFFFFFFD0 == 0xE12FFF10 or word & 0xFFFFFFF0 == 0xE1A0F000  # BX/BLX, MOV pc
            or word & 0xFE108000 == 0xE8108000 or word & 0xFC10F000 == 0xE410F000  # LDM/LDR pc
            or word >> 24 == 0xEA and 0 <= index + 2 + ((word & 0xFFFFFF ^ 0x800000) - 0x800000) < len(words)
        )

    for index in range(len(words) - 1, -1, -1):
        # A trap is reached only by returning to it, so by a call before it.
        called = index and (words[index - 1] & 0xFFFFFFF0 == 0xE12FFF30 or index > 1 and words[index - 2] == 0xE1A0E00F)
        if leaves(index) or words[index] == _TRAP and (called or not index or not leaves(index - 1)):
            return index + 1
    return len(words)


def mark_code(library: Path) -> dict[str, int]:
    """Replace the ``.text`` mapping symbols in place and return what was marked."""

    with library.open("rb") as stream:
        elf = ELFFile(stream)
        text, table = elf.get_section_by_name(".text"), elf.get_section_by_name(".symtab")
        if text is None or table is None:
            raise InputError("SR_MONO_AOT_LIBRARY: .text or .symtab is missing")
        index = next(i for i, section in enumerate(elf.iter_sections()) if section.name == ".text")
        table_index = next(i for i, section in enumerate(elf.iter_sections()) if section.name == ".symtab")
        base, code = text["sh_addr"], text.data()
        raw, names = table.data(), elf.get_section(table["sh_link"])
        strings = names.data()
        symbols = list(table.iter_symbols())
        dynamic = elf.get_section_by_name(".dynsym")
        dynamic_markers = [dynamic["sh_offset"] + 16 * number for number, symbol in enumerate(dynamic.iter_symbols())
                           if _label(symbol.name) in _MARKERS]
        table_header = elf["e_shoff"] + table_index * elf["e_shentsize"]
        names_header = elf["e_shoff"] + table["sh_link"] * elf["e_shentsize"]
        slots = _trampolines(elf, {symbol.name: symbol["st_value"] for symbol in symbols})
        code_offset = text["sh_offset"]
    limit = base + len(code)
    markers = {symbol.name for symbol in symbols if _label(symbol.name) in _MARKERS} | set(slots)
    starts = sorted({symbol["st_value"] for symbol in symbols
                     if symbol["st_shndx"] == index and symbol["st_info"]["type"] == "STT_FUNC"
                     and symbol.name not in markers} | {start for table in slots.values() for start, _ in table})
    # Mono puts a second label, with the suffix _p, behind each of its own helpers.
    helpers = {symbol.name for symbol in symbols}
    helpers = {symbol["st_value"] for symbol in symbols
               if "{}_p.{}".format(*symbol.name.partition(".")[::2]) in helpers}
    # Mono's tables are objects; a function without a size ends at whichever comes next.
    stops = sorted({symbol["st_value"] for symbol in symbols
                    if symbol["st_shndx"] == index and symbol["st_info"]["type"] in {"STT_FUNC", "STT_OBJECT"}} | {limit})
    if not starts:
        raise InputError("SR_MONO_AOT_LIBRARY: no compiled methods")
    sizes = {symbol["st_value"]: symbol["st_size"] for symbol in symbols
             if symbol["st_shndx"] == index and symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_size"]}
    sizes.update(slot for table in slots.values() for slot in table)
    plt = sorted((symbol["st_value"], _label(symbol.name) == "plt") for symbol in symbols
                 if _label(symbol.name) in {"plt", "plt_end"})
    if [opens for _, opens in plt] != [True, False] * (len(plt) // 2):
        raise InputError("SR_MONO_AOT_LIBRARY: linkage tables are not paired")
    tables = helpers | {start for table in slots.values() for start, _ in table}
    functions, literals, traps, loads = [], set(), [], []
    for start in starts:
        following = stops[bisect.bisect_right(stops, start)] if start < limit else limit
        end = min(start + sizes.get(start, following - start), following)
        functions.append((start, end))
        constants = literal_words(code[start - base:end - base], start)
        words = struct.unpack_from(f"<{(end - start) // 4}I", code, start - base)
        reached = [start + 4 * number for number, word in enumerate(words)
                   if word == _MONO_TRAP and start + 4 * number not in constants]
        traps += reached
        if start in helpers:
            words = tuple(_TRAP if start + 4 * number in reached else word for number, word in enumerate(words))
            constants.update(range(start + 4 * _code_end(words), end, 4))
        if start not in tables:
            loads += discarded_loads(code[start - base:end - base], start, constants)
        literals |= constants
        table = bisect.bisect_right(plt, (start, True)) - 1
        if table >= 0 and plt[table][1]:
            # ldr ip / add / ldr pc / constant, then the word the runtime reads.
            literals.update(range(start + 4 * (_PLT_SLOT_WORDS - 1), end, 4))
    marks = _regions(functions, literals)

    entry = struct.Struct("<IIIBBH")
    kept, moved_strings = [], strings
    offsets = {}
    for name in ("$a", "$d"):
        offsets[name] = len(moved_strings)
        moved_strings += name.encode() + b"\0"
    original = [raw[offset:offset + entry.size] for offset in range(0, len(raw), entry.size)]
    local, other = [], []
    for symbol, record in zip(symbols, original, strict=True):
        if symbol["st_shndx"] == index and _MAPPING.match(symbol.name):
            continue
        if symbol.name in markers:
            record = record[:12] + bytes([record[12] & 0xF0 | _STT_OBJECT]) + record[13:]
        (local if symbol["st_info"]["bind"] == "STB_LOCAL" else other).append(record)
    for name, table in slots.items():
        label, _, tag = name.partition(".")
        for number, (start, size) in enumerate(table):
            local.append(entry.pack(len(moved_strings), start, size, _STT_FUNC, 0, index))
            moved_strings += f"{label}_{number}.{tag}".encode() + b"\0"
    local += [entry.pack(offsets[kind], address, 0, 0, 0, index) for address, kind in marks]
    kept = b"".join(local + other)

    data = bytearray(library.read_bytes())
    for offset in dynamic_markers:
        data[offset + 12] = data[offset + 12] & 0xF0 | _STT_OBJECT
    for address in traps:
        struct.pack_into("<I", data, code_offset + address - base, _TRAP)
    for address in loads:
        struct.pack_into("<I", data, code_offset + address - base, _NOP)
    while len(data) % 4:
        data.append(0)
    table_offset = len(data)
    data += kept
    names_offset = len(data)
    data += moved_strings
    struct.pack_into("<II", data, table_header + 16, table_offset, len(kept))
    struct.pack_into("<I", data, table_header + 28, len(local))
    struct.pack_into("<II", data, names_header + 16, names_offset, len(moved_strings))
    library.write_bytes(data)
    return {"functions": len(functions), "code_bytes": sum(end - start for start, end in functions) - 4 * len(literals),
            "constant_bytes": 4 * len(literals), "implicit_null_checks_removed": len(loads)}


def registration_source(modules: dict[str, list[str]]) -> str:
    """The constructor and the symbol tables ``mono_aot_register_module`` reads.

    A table starts with a pointer to 16-bit hash slots: the bucket count, then
    the 1-based symbol and the next slot of its chain. One bucket holds them all.
    """

    lines = [".arm", ".text", ".align 2", ".type register_csharp,%function", "register_csharp:", "push {r4, lr}"]
    for tag in map(assembly_tag, modules):
        lines += [f"ldr r0, .Loffset_{tag}", f".Lbase_{tag}:", "add r0, pc, r0", "bl mono_aot_register_module(PLT)"]
    lines += ["mov r0, #1", "bl mono_jit_set_aot_only(PLT)", "pop {r4, pc}"]
    lines += [f".Loffset_{tag}: .word .Ltable_{tag} - .Lbase_{tag} - 8" for tag in map(assembly_tag, modules)]
    lines += [".size register_csharp, . - register_csharp",
              '.section .init_array,"aw",%init_array', ".align 2", ".word register_csharp"]
    for assembly, symbols in modules.items():
        tag = assembly_tag(assembly)
        count = len(symbols) + 1
        if count > 0xFFFF:
            raise InputError(f"SR_MONO_AOT_BUILD: {assembly} exports {count} symbols")
        lines += [".section .rodata", ".align 2", f".Lhash_{tag}: .hword 1"]
        lines += [f".hword {index}, {index if index < count else 0}" for index in range(1, count + 1)]
        lines += [f'.Lname_{tag}_{index}: .asciz "{name}"' for index, name in enumerate(symbols)]
        lines += [f'.Lkey_{tag}: .asciz "mono_aot_assembly_name"', f'.Lassembly_{tag}: .asciz "{assembly}"',
                  '.section .data.rel.ro,"aw",%progbits', ".align 2", f".Ltable_{tag}: .word .Lhash_{tag}"]
        lines += [f".word .Lname_{tag}_{index}, {name}.{tag}" for index, name in enumerate(symbols)]
        lines += [f".word .Lkey_{tag}, .Lassembly_{tag}"]
    return "\n".join(lines) + "\n"


def _global_symbols(object_file: Path) -> list[str]:
    with object_file.open("rb") as stream:
        table = ELFFile(stream).get_section_by_name(".symtab")
        return sorted(symbol.name for symbol in table.iter_symbols()
                      if symbol["st_info"]["bind"] == "STB_GLOBAL" and symbol["st_shndx"] != "SHN_UNDEF")


def build_library(listings: dict[str, Path], mono: Path, output: Path, *,
                  tools: str = "arm-linux-gnueabihf-") -> dict[str, int]:
    """Assemble the listing of each assembly, link them and correct the code markings."""

    def run(tool: str, *arguments: str, source: bytes | None = None) -> None:
        result = subprocess.run([tools + tool, *arguments], input=source, capture_output=True, check=False)
        if result.returncode:
            raise InputError(f"SR_MONO_AOT_BUILD: {tool}: {result.stderr.decode(errors='replace')[-2000:]}")

    if not listings or len({assembly_tag(name) for name in listings}) != len(listings):
        raise InputError("SR_MONO_AOT_BUILD: assembly names are missing or not distinct")
    assemble = ("as", "-mfpu=vfpv3", "-mfloat-abi=soft", "-o")
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        objects, modules = [], {}
        for assembly, listing in listings.items():
            tag, item = assembly_tag(assembly), Path(folder, f"{len(objects)}.o")
            run(*assemble, str(item),
                source=relocatable_listing(listing.read_text(encoding="latin-1")).encode("latin-1"))
            modules[assembly] = _global_symbols(item)
            # Every listing uses the same labels; the tag keeps them apart in one library.
            renames = Path(folder, "renames")
            renames.write_text("".join(f"{name} {name}.{tag}\n" for name in modules[assembly]))
            run("objcopy", f"--redefine-syms={renames}", str(item))
            objects.append(str(item))
        registration, exports = Path(folder, "register.o"), Path(folder, "exports")
        run(*assemble, str(registration), source=registration_source(modules).encode())
        exports.write_text("{ local: *; };\n")
        run("ld", "-shared", "-z", "text", "--hash-style=both", "-S", "-soname", output.name, f"--version-script={exports}",
            "--no-undefined", "--allow-shlib-undefined", str(registration), *objects, str(mono), "-o", str(output))
    return mark_code(output)
