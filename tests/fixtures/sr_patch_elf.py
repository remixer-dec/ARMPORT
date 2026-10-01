"""Small real ET_DYN files for patch artifact tests; no assembler is invoked."""

import struct


def elf_bytes(bits, *, symbols=(), writes=(), with_note=False):
    data = bytearray(0x1800)
    is64 = bits == 64
    ident = b"\x7fELF" + bytes((2 if is64 else 1, 1, 1)) + bytes(9)
    sections = [("", 0, 0, 0, 0, 0, 0, 0, 0, 0),
                (".text", 1, 6, 0x200 if is64 else 0x100, 0x200 if is64 else 0x100,
                 0x40 if is64 else 8, 0, 0, 4, 0),
                (".rodata", 1, 2, 0x400, 0x400, 0xc00 if is64 else 0, 0, 0, 8, 0)]
    strings = bytearray(b"\0")
    sym = bytearray(24 if is64 else 16)
    for name, value, size, kind in symbols:
        index = len(strings)
        strings += name.encode() + b"\0"
        section = 1 if value < 0x300 else 2
        if is64:
            sym += struct.pack("<IBBHQQ", index, 0x10 | kind, 0, section, value, size)
        else:
            sym += struct.pack("<IIIBBH", index, value, size, 0x10 | kind, 0, section)
    sections += [(".symtab", 2, 0, 0, 0x1200, len(sym), 4, 1, 8 if is64 else 4, 24 if is64 else 16),
                 (".strtab", 3, 0, 0, 0x1400, len(strings), 0, 0, 1, 0)]
    data[0x1200:0x1200 + len(sym)] = sym
    data[0x1400:0x1400 + len(strings)] = strings
    if with_note:
        note = struct.pack("<III", 4, 20, 3) + b"GNU\0" + bytes(range(20))
        data[0x480:0x480 + len(note)] = note
        sections.append((".note.gnu.build-id", 7, 2, 0x480, 0x480, len(note), 0, 0, 4, 0))
    sections.append((".shstrtab", 3, 0, 0, 0x1700, 0, 0, 0, 1, 0))
    names = bytearray(b"\0")
    name_indexes = []
    for section in sections:
        name_indexes.append(len(names) if section[0] else 0)
        if section[0]:
            names += section[0].encode() + b"\0"
    sections[-1] = (*sections[-1][:5], len(names), *sections[-1][6:])
    data[0x1700:0x1700 + len(names)] = names
    if is64:
        data[:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 183, 1, 0, 64, 0x1000, 0,
                               64, 56, 2, 64, len(sections), len(sections) - 1)
        loads = [(1, 5, 0, 0, 0, 0x300, 0x300, 0x100),
                 (1, 4, 0x400, 0x400, 0x400, 0xc00, 0xc00, 0x100)]
        for index, load in enumerate(loads):
            data[64 + 56 * index:64 + 56 * (index + 1)] = struct.pack("<IIQQQQQQ", *load)
        for index, section in enumerate(sections):
            data[0x1000 + 64 * index:0x1000 + 64 * (index + 1)] = struct.pack("<IIQQQQIIQQ", name_indexes[index], *section[1:])
    else:
        data[:52] = struct.pack("<16sHHIIIIIHHHHHH", ident, 3, 40, 1, 0, 52, 0x1000, 0,
                               52, 32, 1, 40, len(sections), len(sections) - 1)
        data[52:84] = struct.pack("<IIIIIIII", 1, 0, 0, 0, 0x300, 0x300, 5, 0x100)
        for index, section in enumerate(sections):
            data[0x1000 + 40 * index:0x1000 + 40 * (index + 1)] = struct.pack("<IIIIIIIIII", name_indexes[index], *section[1:])
    for offset, value in writes:
        data[offset:offset + len(value)] = value
    return bytes(data)
