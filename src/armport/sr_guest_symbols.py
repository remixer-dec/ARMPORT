"""Optional post-link stage: guest function names in a translated library.

A linked SR library names every translated entry ``sr_f_<guest address>``.
This stage writes a copy whose static symbol table (``.symtab``) also carries
the source names, for profilers, symbolizers and crash backtraces. Builds keep
using the ``sr_f_`` originals; nothing in the default build path calls this.

Only ``.symtab`` names change: each defined function ``sr_f_<guest>`` is
renamed when the ARM32 source names that address, keeping value, size, binding,
visibility and section. A guest function start gets the source name; an entry
inside a guest function, or a name the library already defines, gets
``<name>.sr_f_<guest>`` (demanglers show the suffix as a clone). Hidden source
functions get a best-effort descriptive prefix when the source offers one:
``<caller>.helper.`` for a single named direct caller, ``<vtable>.slot<N>.``
for a named vtable slot, ``<file>:`` for a referenced source-file string;
otherwise they keep ``sr_f_``. Loaded bytes, ``.dynsym`` and every other
section are unchanged, so runtime behaviour is identical.
"""
from __future__ import annotations

import re
import struct
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, arm
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from .errors import InputError

_ENTRY = re.compile(rb'sr_f_([0-9a-f]{8})')
_SHDR = struct.Struct('<IIQQQQIIQQ')
_SYM = struct.Struct('<IBBHQQ')
_SHT_SYMTAB, _SHT_NOBITS, _STT_FUNC = 2, 8, 2
_SHF_ALLOC = 0x2
_BIND_PREFERENCE = {'STB_GLOBAL': 0, 'STB_WEAK': 1, 'STB_LOCAL': 2}
_SOURCE_FILE = re.compile(rb'[\w./\\-]*\.(?:c|cc|cpp|cxx|h|hpp)$')
_R_ARM_RELATIVE = 23


def source_functions(source: Path) -> list[tuple[int, int, str, bool]]:
    """(rva, size, name, thumb) of named ARM32 functions, from .symtab or else .dynsym."""
    with source.open('rb') as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 32 or elf.header['e_machine'] != 'EM_ARM':
            raise InputError('SR_GUEST_SYMBOLS: ARM32 source library required')
        for section in ('.symtab', '.dynsym'):
            table = elf.get_section_by_name(section)
            if table is None:
                continue
            best = {}
            for symbol in table.iter_symbols():
                if (symbol['st_info']['type'] != 'STT_FUNC' or symbol['st_shndx'] == 'SHN_UNDEF'
                        or not symbol.name or symbol.name.startswith('$')):
                    continue
                rva = symbol['st_value'] & ~1
                key = (_BIND_PREFERENCE.get(symbol['st_info']['bind'], 3), symbol.name)
                if rva not in best or key < best[rva][0]:
                    best[rva] = key, symbol['st_size'], bool(symbol['st_value'] & 1)
            if best:
                return sorted((rva, size, key[1], thumb) for rva, (key, size, thumb) in best.items())
    raise InputError('SR_GUEST_SYMBOLS: source library names no functions')


def source_hints(source: Path, functions, candidates) -> dict[int, str]:
    """Best-effort name prefixes for unnamed function starts (rvas in ``candidates``)."""
    data = source.read_bytes()
    with source.open('rb') as stream:
        elf = ELFFile(stream)
        segments = [(s['p_vaddr'], s['p_offset'], s['p_filesz']) for s in elf.iter_segments()
                    if s['p_type'] == 'PT_LOAD']
        dynsym = elf.get_section_by_name('.dynsym')
        vtables = sorted((s['st_value'], s['st_value'] + s['st_size'], s.name)
                         for s in (dynsym.iter_symbols() if dynsym else ())
                         if s.name.startswith('_ZTV') and s['st_size'])
        relative = [r['r_offset'] for section in elf.iter_sections()
                    if isinstance(section, RelocationSection)
                    for r in section.iter_relocations() if r['r_info_type'] == _R_ARM_RELATIVE]

    def window(address, size):
        for vaddr, offset, length in segments:
            if vaddr <= address and address + size <= vaddr + length:
                return data[offset + address - vaddr:offset + address - vaddr + size]
        return None

    def word(address):
        raw = window(address, 4)
        return None if raw is None else int.from_bytes(raw, 'little')

    def string(address):
        for vaddr, offset, length in segments:
            if vaddr <= address < vaddr + length:
                start = offset + address - vaddr
                end = data.find(b'\0', start, start + 256)
                return data[start:end] if end > start else b''
        return b''

    decoders = {False: Cs(CS_ARCH_ARM, CS_MODE_ARM), True: Cs(CS_ARCH_ARM, CS_MODE_THUMB)}
    for decoder in decoders.values():
        decoder.detail = True

    def instructions(start, end, thumb):
        address = start
        while address < end:
            raw = window(address, min(4, end - address))
            item = next(decoders[thumb].disasm(raw, address), None) if raw else None
            if item is not None:
                yield item
            address += item.size if item is not None else (2 if thumb else 4)

    candidates = set(candidates)
    hints = {}
    # A single named direct caller (BL/BLX immediate) from named code.
    callers = defaultdict(set)
    for rva, size, name, thumb in functions:
        for item in instructions(rva, rva + size, thumb):
            if (item.mnemonic in ('bl', 'blx') and item.operands
                    and item.operands[0].type == arm.ARM_OP_IMM):
                callers[item.operands[0].imm & ~1].add(name)
    for rva in candidates:
        if len(callers.get(rva, ())) == 1:
            hints[rva] = next(iter(callers[rva])) + '.helper.'
    # A slot of a named vtable.
    starts = [low for low, _, _ in vtables]
    for offset in sorted(relative):
        position = bisect_right(starts, offset) - 1
        if position >= 0 and offset < vtables[position][1]:
            target = (word(offset) or 0) & ~1
            if target in candidates and target not in hints:
                slot = (offset - vtables[position][0]) // 4 - 2
                hints[target] = f'{vtables[position][2]}.slot{slot}.'
    # A source-file string the function's own code materializes (LDR literal +
    # ADD PC). The extent ends at the next known start; the ISA follows the
    # nearest preceding named function.
    named = [(rva, thumb) for rva, _, _, thumb in functions]
    named_starts = [rva for rva, _ in named]
    boundaries = sorted({*named_starts, *candidates})
    for rva in sorted(candidates - hints.keys()):
        following = bisect_right(boundaries, rva)
        end = min(boundaries[following] if following < len(boundaries) else rva + 0x10000, rva + 0x10000)
        position = bisect_right(named_starts, rva) - 1
        thumb = named[position][1] if position >= 0 else False
        literals, files = {}, Counter()
        for item in instructions(rva, end, thumb):
            ops, here = item.operands, item.address + (4 if thumb else 8)
            if (item.mnemonic.startswith('ldr') and len(ops) == 2 and ops[1].type == arm.ARM_OP_MEM
                    and ops[1].mem.base == arm.ARM_REG_PC and not ops[1].mem.index):
                value = word(((here & ~3) if thumb else here) + ops[1].mem.disp)
                if value is not None:
                    literals[ops[0].reg] = value
            elif item.mnemonic.startswith('add') and len(ops) in (2, 3):
                registers = [op.reg for op in ops if op.type == arm.ARM_OP_REG]
                sources = registers[1:] if len(ops) == 3 else registers
                others = [r for r in sources if r != arm.ARM_REG_PC]
                if len(registers) == len(ops) and arm.ARM_REG_PC in sources and len(others) == 1 \
                        and others[0] in literals:
                    text = string((literals[others[0]] + here) & 0xffffffff)
                    if _SOURCE_FILE.search(text):
                        files[text.replace(b'\\', b'/').rsplit(b'/', 1)[-1].decode(errors='replace')] += 1
        if files:
            hints[rva] = min(files, key=lambda name: (-files[name], name)) + ':'
    return hints


def translated_entries(library: bytes) -> list[int]:
    """Guest addresses of the defined function entries ``sr_f_<guest>``."""
    shoff, = struct.unpack_from('<Q', library, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', library, 0x3a)
    headers = [_SHDR.unpack_from(library, shoff + i * _SHDR.size) for i in range(shnum)]
    symtab = next((h for h in headers if h[1] == _SHT_SYMTAB), None)
    if symtab is None:
        raise InputError('SR_GUEST_SYMBOLS: exactly one .symtab required')
    strtab = headers[symtab[6]]
    names = library[strtab[4]:strtab[4] + strtab[5]]
    found = []
    for i in range(symtab[5] // _SYM.size):
        st_name, info, _, shndx, _, _ = _SYM.unpack_from(library, symtab[4] + i * _SYM.size)
        match = _ENTRY.fullmatch(names[st_name:names.index(b'\0', st_name)])
        if match and shndx and info & 0xf == _STT_FUNC:
            found.append(int(match.group(1), 16))
    return found


def name_guest_symbols(library: bytes, functions: list[tuple[int, int, str, bool]],
                       image_base: int, hints: dict[int, str] | None = None, *,
                       original_names_only: bool = False) -> tuple[bytes, dict[str, int]]:
    """Return the renamed library bytes and compact counts.

    ``original_names_only`` (products without mod support) rebuilds
    ``.symtab`` with only the entries that start a source-named function, under
    that name; every other symbol (mapping, file, runtime, unnamed and inner
    entries) is dropped.
    """
    hints = hints or {}
    if (library[:4] != b'\x7fELF' or library[4] != 2 or library[5] != 1
            or struct.unpack_from('<H', library, 0x12)[0] != 183):
        raise InputError('SR_GUEST_SYMBOLS: little-endian AArch64 ELF64 library required')
    shoff, = struct.unpack_from('<Q', library, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', library, 0x3a)
    if shentsize != _SHDR.size or shoff == 0 or shoff + shnum * _SHDR.size > len(library):
        raise InputError('SR_GUEST_SYMBOLS: unsupported section header table')
    headers = [list(_SHDR.unpack_from(library, shoff + i * _SHDR.size)) for i in range(shnum)]
    symtabs = [i for i, h in enumerate(headers) if h[1] == _SHT_SYMTAB]
    if len(symtabs) != 1:
        raise InputError('SR_GUEST_SYMBOLS: exactly one .symtab required')
    symtab = headers[symtabs[0]]
    strtab_index = symtab[6]
    strtab = headers[strtab_index]
    names = library[strtab[4]:strtab[4] + strtab[5]]

    def name_at(offset):
        return names[offset:names.index(b'\0', offset)]

    count = symtab[5] // _SYM.size
    symbols = [_SYM.unpack_from(library, symtab[4] + i * _SYM.size) for i in range(count)]
    defined = {name_at(s[0]) for s in symbols if s[3]}
    starts = [rva for rva, _, _, _ in functions]
    renamed, appended, used = {}, bytearray(), set()
    counts = {'entries': 0, 'function_starts': 0, 'inner_entries': 0, 'hinted': 0, 'unnamed': 0}
    for index, (st_name, info, _, shndx, _, _) in enumerate(symbols):
        match = _ENTRY.fullmatch(name_at(st_name))
        if not match or not shndx or info & 0xf != _STT_FUNC:
            continue
        counts['entries'] += 1
        rva = int(match.group(1), 16) - image_base
        position = bisect_right(starts, rva) - 1
        start, size, source_name, _ = functions[position] if position >= 0 else (None, 0, '', False)
        if start == rva:
            counts['function_starts'] += 1
            guest = source_name.encode()
        elif start is not None and rva < start + size:
            counts['inner_entries'] += 1
            guest = source_name.encode()
        elif rva in hints:
            counts['hinted'] += 1
            guest = hints[rva].encode() + match.group(0)
        else:
            counts['unnamed'] += 1
            continue
        if original_names_only and start != rva:
            continue
        inner = start is not None and start != rva and rva < start + size
        if inner or (guest in defined and not original_names_only) or guest in used:
            guest += b'.' + match.group(0)
        used.add(guest)
        renamed[index] = len(names) + len(appended)
        appended += guest + b'\0'
    if not counts['function_starts']:
        raise InputError('SR_GUEST_SYMBOLS: no translated entry starts a source function '
                         '(wrong image base or source library)')

    if original_names_only:
        counts['renamed'] = len(renamed)
        return _original_names_only(library, headers, symtabs[0], symbols, renamed,
                                    names + appended), counts
    output = bytearray(library)
    for index, offset in renamed.items():
        struct.pack_into('<I', output, symtab[4] + index * _SYM.size, offset)
    # Rewrite .strtab in place when it is the last section content, otherwise
    # after all content; then the section header table follows it.
    content_end = max([0x40, *(h[4] + h[5] for i, h in enumerate(headers)
                               if i != strtab_index and h[1] != _SHT_NOBITS)])
    phoff, = struct.unpack_from('<Q', library, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', library, 0x36)
    content_end = max(content_end, phoff + phentsize * phnum, *(
        struct.unpack_from('<Q', library, phoff + i * phentsize + 8)[0] +
        struct.unpack_from('<Q', library, phoff + i * phentsize + 32)[0] for i in range(phnum)))
    placed = strtab[4] if strtab[4] >= content_end else max(content_end, strtab[4] + strtab[5])
    table = names + appended
    del output[placed:]
    output += table
    output += b'\0' * (-len(output) % 8)
    strtab[4], strtab[5] = placed, len(table)
    struct.pack_into('<Q', output, 0x28, len(output))
    for header in headers:
        output += _SHDR.pack(*header)
    counts['renamed'] = len(renamed)
    return bytes(output), counts


def _original_names_only(library, headers, symtab_index, symbols, renamed, names) -> bytes:
    """Rebuild .symtab/.strtab with the renamed symbols only and re-lay the
    sections no segment loads after the loaded content, so nothing is left
    behind in the file."""
    symtab = headers[symtab_index]
    strtab_index = symtab[6]
    strings, table = bytearray(b'\0'), bytearray(_SYM.size)
    kept = sorted(renamed, key=lambda index: (symbols[index][1] >> 4 != 0, index))
    for index in kept:
        offset = renamed[index]
        _, info, other, shndx, value, size = symbols[index]
        table += _SYM.pack(len(strings), info, other, shndx, value, size)
        strings += names[offset:names.index(b'\0', offset) + 1]
    contents = {symtab_index: bytes(table), strtab_index: bytes(strings)}
    symtab[7] = 1 + sum(1 for index in kept if symbols[index][1] >> 4 == 0)
    phoff, = struct.unpack_from('<Q', library, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', library, 0x36)
    loaded_end = max(0x40, phoff + phentsize * phnum, *(
        struct.unpack_from('<Q', library, phoff + i * phentsize + 8)[0] +
        struct.unpack_from('<Q', library, phoff + i * phentsize + 32)[0] for i in range(phnum)),
        *(h[4] + h[5] for h in headers if h[2] & _SHF_ALLOC and h[1] != _SHT_NOBITS))
    moved = sorted((i for i, h in enumerate(headers) if i and h[1] != _SHT_NOBITS and not h[2] & _SHF_ALLOC),
                   key=lambda i: headers[i][4])
    if any(headers[i][4] < loaded_end for i in moved):
        raise InputError('SR_GUEST_SYMBOLS: unloaded section inside the loaded image')
    output = bytearray(library[:loaded_end])
    for index in moved:
        header = headers[index]
        data = contents.get(index, library[header[4]:header[4] + header[5]])
        output += b'\0' * (-len(output) % max(1, header[8]))
        header[4], header[5] = len(output), len(data)
        output += data
    output += b'\0' * (-len(output) % 8)
    struct.pack_into('<Q', output, 0x28, len(output))
    for header in headers:
        output += _SHDR.pack(*header)
    return bytes(output)


def write_unnamed_library(library: Path, output: Path) -> None:
    """A copy whose .symtab is empty (products without mod support and
    without source names to keep)."""
    if output.exists():
        raise InputError('SR_GUEST_SYMBOLS: fresh output path required')
    data = library.read_bytes()
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', data, 0x3a)
    if shentsize != _SHDR.size or shoff == 0 or shoff + shnum * _SHDR.size > len(data):
        raise InputError('SR_GUEST_SYMBOLS: unsupported section header table')
    headers = [list(_SHDR.unpack_from(data, shoff + i * _SHDR.size)) for i in range(shnum)]
    symtabs = [i for i, h in enumerate(headers) if h[1] == _SHT_SYMTAB]
    if len(symtabs) != 1:
        raise InputError('SR_GUEST_SYMBOLS: exactly one .symtab required')
    output.write_bytes(_original_names_only(data, headers, symtabs[0], [], {}, b''))


def write_named_library(library: Path, source: Path, output: Path, image_base: int, *,
                        original_names_only: bool = False) -> dict[str, int]:
    if output.exists():
        raise InputError('SR_GUEST_SYMBOLS: fresh output path required')
    data = library.read_bytes()
    functions = source_functions(source)
    if original_names_only:
        data, counts = name_guest_symbols(data, functions, image_base, original_names_only=True)
        output.write_bytes(data)
        return counts
    covered = [rva for rva, size, _, _ in functions]
    unnamed = []
    for guest in translated_entries(data):
        rva = guest - image_base
        position = bisect_right(covered, rva) - 1
        if position < 0 or (rva != functions[position][0] and rva >= functions[position][0] + functions[position][1]):
            unnamed.append(rva)
    data, counts = name_guest_symbols(data, functions, image_base, source_hints(source, functions, unnamed))
    output.write_bytes(data)
    return counts
