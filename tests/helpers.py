from __future__ import annotations

import struct
from pathlib import Path
from typing import Any


def packet(
    *,
    function_id: str = "sample.so:foo",
    symbol: str = "foo",
    instructions: list[dict[str, Any]] | None = None,
    memory_accesses: list[dict[str, Any]] | None = None,
    calls: list[str] | None = None,
    basic_blocks: int = 1,
    indirect: bool = False,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "function_id": function_id,
        "module_id": "sample.so:123456789abc",
        "source_isa": "arm",
        "symbol": symbol,
        "exported": True,
        "assembly": f".syntax unified\n.arm\n{symbol}:\n    bx lr\n",
        "calls": calls or [],
        "global_references": [],
        "basic_blocks": basic_blocks,
        "has_simd": False,
        "has_switch": False,
        "has_indirect_control_flow": indirect,
        "has_variadic_call": False,
        "decode_confidence": 1.0,
        "section": ".text",
        "code_size": 8,
        "instructions": instructions or [],
        "memory_accesses": memory_accesses or [],
        "embedded_data": [],
        "classification": None,
    }


def write_arm_elf(
    path: Path,
    *,
    valid: bool = True,
    text: bytes | None = None,
    thumb: bool = False,
) -> None:
    """Write a minimal ELF32 ARM relocatable containing one function."""

    if text is None:
        text = (
            bytes.fromhex("010080e21eff2fe1")
            if valid
            else bytes.fromhex("0100")
        )
    mapping_symbol = b"$t" if thumb else b"$a"
    string_table = b"\x00" + mapping_symbol + b"\x00add_one\x00"
    section_names = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    name_text = section_names.index(b".text")
    name_symtab = section_names.index(b".symtab")
    name_strtab = section_names.index(b".strtab")
    name_shstrtab = section_names.index(b".shstrtab")

    header_size = 52
    text_offset = _align(header_size, 4)
    symtab_offset = _align(text_offset + len(text), 4)
    symbol_size = 16
    symtab = b"".join(
        [
            b"\x00" * symbol_size,
            struct.pack("<IIIBBH", 1, 0, 0, 0, 0, 1),
            struct.pack(
                "<IIIBBH",
                string_table.index(b"add_one"),
                1 if thumb else 0,
                len(text),
                (1 << 4) | 2,
                0,
                1,
            ),
        ]
    )
    strtab_offset = symtab_offset + len(symtab)
    shstrtab_offset = strtab_offset + len(string_table)
    section_header_offset = _align(shstrtab_offset + len(section_names), 4)

    ident = b"\x7fELF" + bytes([1, 1, 1, 0, 0]) + b"\x00" * 7
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        1,
        40,
        1,
        0,
        0,
        section_header_offset,
        0x05000000,
        header_size,
        0,
        0,
        40,
        5,
        4,
    )
    section_headers = b"".join(
        [
            b"\x00" * 40,
            struct.pack(
                "<IIIIIIIIII",
                name_text,
                1,
                0x6,
                0,
                text_offset,
                len(text),
                0,
                0,
                4,
                0,
            ),
            struct.pack(
                "<IIIIIIIIII",
                name_symtab,
                2,
                0,
                0,
                symtab_offset,
                len(symtab),
                3,
                2,
                4,
                symbol_size,
            ),
            struct.pack(
                "<IIIIIIIIII",
                name_strtab,
                3,
                0,
                0,
                strtab_offset,
                len(string_table),
                0,
                0,
                1,
                0,
            ),
            struct.pack(
                "<IIIIIIIIII",
                name_shstrtab,
                3,
                0,
                0,
                shstrtab_offset,
                len(section_names),
                0,
                0,
                1,
                0,
            ),
        ]
    )
    image = bytearray(section_header_offset + len(section_headers))
    image[: len(header)] = header
    image[text_offset : text_offset + len(text)] = text
    image[symtab_offset : symtab_offset + len(symtab)] = symtab
    image[strtab_offset : strtab_offset + len(string_table)] = string_table
    image[shstrtab_offset : shstrtab_offset + len(section_names)] = section_names
    image[
        section_header_offset : section_header_offset + len(section_headers)
    ] = section_headers
    path.write_bytes(image)


def write_arm_executable(
    path: Path,
    *,
    stdout: bytes = b"armport-mproj-baseline\n",
    exit_code: int = 0,
) -> None:
    """Write a static ELF32 ARM executable using only write and exit syscalls."""

    if not stdout or len(stdout) > 255:
        raise ValueError("stdout must contain between 1 and 255 bytes")
    if not 0 <= exit_code <= 255:
        raise ValueError("exit_code must fit an ARM immediate")

    # The entry sequence is A32 and position-fixed at 0x10000. At the ADR,
    # architectural PC is instruction address + 8, leaving a 20-byte delta to
    # the message after the eight-instruction body.
    code = b"".join(
        [
            bytes.fromhex("0100a0e3"),  # mov r0, #1 (stdout)
            bytes.fromhex("14108fe2"),  # adr r1, message
            struct.pack("<I", 0xE3A02000 | len(stdout)),  # mov r2, #length
            bytes.fromhex("0470a0e3"),  # mov r7, #4 (write)
            bytes.fromhex("000000ef"),  # svc #0
            struct.pack("<I", 0xE3A00000 | exit_code),  # mov r0, #exit_code
            bytes.fromhex("0170a0e3"),  # mov r7, #1 (exit)
            bytes.fromhex("000000ef"),  # svc #0
            stdout,
        ]
    )
    header_size = 52
    program_header_size = 32
    code_offset = 0x1000
    image_address = 0x10000
    code_address = image_address + code_offset
    ident = b"\x7fELF" + bytes([1, 1, 1, 0, 0]) + b"\x00" * 7
    section_names = b"\x00.text\x00.shstrtab\x00"
    section_names_offset = code_offset + len(code)
    section_header_offset = _align(section_names_offset + len(section_names), 4)
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        2,
        40,
        1,
        code_address,
        header_size,
        section_header_offset,
        0x05000200,
        header_size,
        program_header_size,
        1,
        40,
        3,
        2,
    )
    program_header = struct.pack(
        "<IIIIIIII",
        1,
        0,
        image_address,
        image_address,
        code_offset + len(code),
        code_offset + len(code),
        5,
        0x1000,
    )
    section_headers = b"".join(
        [
            b"\x00" * 40,
            struct.pack(
                "<IIIIIIIIII",
                section_names.index(b".text"),
                1,
                0x6,
                code_address,
                code_offset,
                len(code),
                0,
                0,
                4,
                0,
            ),
            struct.pack(
                "<IIIIIIIIII",
                section_names.index(b".shstrtab"),
                3,
                0,
                0,
                section_names_offset,
                len(section_names),
                0,
                0,
                1,
                0,
            ),
        ]
    )
    image = bytearray(section_header_offset + len(section_headers))
    image[:header_size] = header
    image[header_size : header_size + program_header_size] = program_header
    image[code_offset : code_offset + len(code)] = code
    image[section_names_offset : section_names_offset + len(section_names)] = (
        section_names
    )
    image[
        section_header_offset : section_header_offset + len(section_headers)
    ] = section_headers
    path.write_bytes(image)
    path.chmod(0o755)


def write_arm_tail_elf(
    path: Path,
    *,
    stateful: bool = False,
    balanced: bool = False,
) -> None:
    """Write one sized tail thunk followed by an anonymous ARM function."""

    if balanced:
        # push {lr}; pop {lr}; b target; target: add r0, r0, #1; bx lr
        text = bytes.fromhex("00402de90040bde8ffffffea010080e21eff2fe1")
        wrapper_size = 12
    elif stateful:
        # push {lr}; b target; target: add r0, r0, #1; bx lr
        text = bytes.fromhex("00402de9ffffffea010080e21eff2fe1")
        wrapper_size = 8
    else:
        # b target; target: add r0, r0, #1; bx lr
        text = bytes.fromhex("ffffffea010080e21eff2fe1")
        wrapper_size = 4
    write_arm_elf(path, text=text)
    image = bytearray(path.read_bytes())
    # The third ELF32 symbol is the sole STT_FUNC. Its st_size field begins
    # eight bytes into the 16-byte symbol record.
    text_offset = _align(52, 4)
    symtab_offset = _align(text_offset + len(text), 4)
    struct.pack_into("<I", image, symtab_offset + (2 * 16) + 8, wrapper_size)
    path.write_bytes(image)


def write_arm_legacy_call_elf(
    path: Path,
    *,
    link_encoding: str | None = None,
    wrong_link_register: bool = False,
    return_at_owner_boundary: bool = False,
    return_is_literal: bool = False,
) -> None:
    """Write an A32 MOV-LR-PC/B call followed by an anonymous function."""

    producer = link_encoding or ("0fc0a0e1" if wrong_link_register else "0fe0a0e1")
    if return_is_literal:
        text = bytes.fromhex(
            "04009fe5"  # ldr r0, [pc, #4], claiming offset 12 as data
            + producer  # mov lr, pc
            + "000000ea"  # b target at section offset 16
            + "00000000"  # inline helper word, not a return instruction
            + "feffffea"  # target: non-returning loop
        )
    else:
        text = bytes.fromhex(
            "00402de9"  # push {lr}
            + producer  # mov lr, pc (or the one-fact-missing mov ip, pc)
            + "000000ea"  # b target at section offset 16
            + "0080bde8"  # pop {pc}, reached when the callee returns
            + "010080e2"  # target: add r0, r0, #1
            + "1eff2fe1"  # bx lr
        )
    write_arm_elf(path, text=text)
    image = bytearray(path.read_bytes())
    text_offset = _align(52, 4)
    symtab_offset = _align(text_offset + len(text), 4)
    struct.pack_into(
        "<I",
        image,
        symtab_offset + (2 * 16) + 8,
        12 if return_at_owner_boundary else 16,
    )
    path.write_bytes(image)


def write_arm_exidx_elf(path: Path) -> None:
    """Write two exact ARM functions, one known only through exidx and a call."""

    text = bytes.fromhex(
        "000000eb"  # bl hidden target at section offset 8
        "1eff2fe1"  # bx lr
        "010080e2"  # add r0, r0, #1
        "1eff2fe1"  # bx lr
    )
    exidx = b"\x00" * 4 + struct.pack("<I", 1)
    exidx += b"\x00" * 4 + struct.pack("<I", 1)
    string_table = b"\x00$a\x00caller\x00.Lhidden\x00"
    section_names = (
        b"\x00.text\x00.ARM.exidx\x00.rel.ARM.exidx\x00"
        b".symtab\x00.strtab\x00.shstrtab\x00"
    )
    names = {
        name: section_names.index(name.encode())
        for name in (
            ".text",
            ".ARM.exidx",
            ".rel.ARM.exidx",
            ".symtab",
            ".strtab",
            ".shstrtab",
        )
    }
    symtab = b"".join(
        [
            b"\x00" * 16,
            struct.pack("<IIIBBH", 1, 0, 0, 0, 0, 1),
            struct.pack(
                "<IIIBBH",
                string_table.index(b"caller"),
                0,
                8,
                (1 << 4) | 2,
                0,
                1,
            ),
            struct.pack(
                "<IIIBBH",
                string_table.index(b".Lhidden"),
                8,
                0,
                0,
                0,
                1,
            ),
        ]
    )
    # Both first words use R_ARM_PREL31. The second symbol is STT_NOTYPE, so
    # recovery must assign its own stable internal identity.
    exidx_relocations = b"".join(
        [
            struct.pack("<II", 0, (2 << 8) | 42),
            struct.pack("<II", 8, (3 << 8) | 42),
        ]
    )
    payloads = {
        ".text": text,
        ".ARM.exidx": exidx,
        ".rel.ARM.exidx": exidx_relocations,
        ".symtab": symtab,
        ".strtab": string_table,
        ".shstrtab": section_names,
    }
    alignments = {
        ".text": 4,
        ".ARM.exidx": 4,
        ".rel.ARM.exidx": 4,
        ".symtab": 4,
        ".strtab": 1,
        ".shstrtab": 1,
    }
    ordered = list(payloads)
    offsets: dict[str, int] = {}
    cursor = 52
    for name in ordered:
        cursor = _align(cursor, alignments[name])
        offsets[name] = cursor
        cursor += len(payloads[name])
    section_header_offset = _align(cursor, 4)
    ident = b"\x7fELF" + bytes([1, 1, 1, 0, 0]) + b"\x00" * 7
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        1,
        40,
        1,
        0,
        0,
        section_header_offset,
        0x05000000,
        52,
        0,
        0,
        40,
        len(ordered) + 1,
        ordered.index(".shstrtab") + 1,
    )

    def sh(
        name: str,
        section_type: int,
        flags: int,
        *,
        link: int = 0,
        info: int = 0,
        entry_size: int = 0,
    ) -> bytes:
        return struct.pack(
            "<IIIIIIIIII",
            names[name],
            section_type,
            flags,
            0,
            offsets[name],
            len(payloads[name]),
            link,
            info,
            alignments[name],
            entry_size,
        )

    section_headers = b"".join(
        [
            b"\x00" * 40,
            sh(".text", 1, 0x6),
            sh(".ARM.exidx", 0x70000001, 0x82, link=1, entry_size=8),
            sh(".rel.ARM.exidx", 9, 0, link=4, info=2, entry_size=8),
            sh(".symtab", 2, 0, link=5, info=2, entry_size=16),
            sh(".strtab", 3, 0),
            sh(".shstrtab", 3, 0),
        ]
    )
    image = bytearray(section_header_offset + len(section_headers))
    image[: len(header)] = header
    for name, payload in payloads.items():
        start = offsets[name]
        image[start : start + len(payload)] = payload
    image[
        section_header_offset : section_header_offset + len(section_headers)
    ] = section_headers
    path.write_bytes(image)


def write_arm_ehabi_only_elf(path: Path) -> None:
    """Write one exact EHABI boundary with no independent ARM/Thumb state."""

    text = bytes.fromhex(
        "010080e2"  # add r0, r0, #1
        "1eff2fe1"  # bx lr
    )
    exidx = struct.pack("<II", 0, 1)
    section_names = b"\x00.text\x00.ARM.exidx\x00.shstrtab\x00"
    names = {
        name: section_names.index(name.encode())
        for name in (".text", ".ARM.exidx", ".shstrtab")
    }
    text_offset = _align(52, 4)
    exidx_offset = _align(text_offset + len(text), 4)
    shstrtab_offset = exidx_offset + len(exidx)
    section_header_offset = _align(shstrtab_offset + len(section_names), 4)
    ident = b"\x7fELF" + bytes([1, 1, 1, 0, 0]) + b"\x00" * 7
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        1,
        40,
        1,
        0,
        0,
        section_header_offset,
        0x05000000,
        52,
        0,
        0,
        40,
        4,
        3,
    )
    section_headers = b"".join(
        [
            b"\x00" * 40,
            struct.pack(
                "<IIIIIIIIII",
                names[".text"],
                1,
                0x6,
                0,
                text_offset,
                len(text),
                0,
                0,
                4,
                0,
            ),
            struct.pack(
                "<IIIIIIIIII",
                names[".ARM.exidx"],
                0x70000001,
                0x82,
                0,
                exidx_offset,
                len(exidx),
                1,
                0,
                4,
                8,
            ),
            struct.pack(
                "<IIIIIIIIII",
                names[".shstrtab"],
                3,
                0,
                0,
                shstrtab_offset,
                len(section_names),
                0,
                0,
                1,
                0,
            ),
        ]
    )
    image = bytearray(section_header_offset + len(section_headers))
    image[: len(header)] = header
    image[text_offset : text_offset + len(text)] = text
    image[exidx_offset : exidx_offset + len(exidx)] = exidx
    image[shstrtab_offset : shstrtab_offset + len(section_names)] = section_names
    image[
        section_header_offset : section_header_offset + len(section_headers)
    ] = section_headers
    path.write_bytes(image)


def write_arm_call_elf(
    path: Path,
    *,
    caller: str = "caller",
    callee: str = "helper",
    tail: bytes = b"",
) -> None:
    """Write an ARM ET_REL where a BL relocation names an undefined helper."""

    caller_name = caller.encode()
    callee_name = callee.encode()
    text = bytes.fromhex("feffffeb1eff2fe1") + tail
    string_table = b"\x00$a\x00" + caller_name + b"\x00" + callee_name + b"\x00"
    section_names = (
        b"\x00.text\x00.rel.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    )
    names = {
        item: section_names.index(item.encode())
        for item in (".text", ".rel.text", ".symtab", ".strtab", ".shstrtab")
    }
    header_size = 52
    text_offset = _align(header_size, 4)
    relocation_offset = _align(text_offset + len(text), 4)
    relocation = struct.pack("<II", 0, (3 << 8) | 28)
    symtab_offset = _align(relocation_offset + len(relocation), 4)
    symbol_size = 16
    symtab = b"".join(
        [
            b"\x00" * symbol_size,
            struct.pack("<IIIBBH", 1, 0, 0, 0, 0, 1),
            struct.pack(
                "<IIIBBH",
                string_table.index(caller_name),
                0,
                len(text),
                (1 << 4) | 2,
                0,
                1,
            ),
            struct.pack(
                "<IIIBBH",
                string_table.index(callee_name),
                0,
                0,
                (1 << 4) | 0,
                0,
                0,
            ),
        ]
    )
    strtab_offset = symtab_offset + len(symtab)
    shstrtab_offset = strtab_offset + len(string_table)
    section_header_offset = _align(shstrtab_offset + len(section_names), 4)
    ident = b"\x7fELF" + bytes([1, 1, 1, 0, 0]) + b"\x00" * 7
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        1,
        40,
        1,
        0,
        0,
        section_header_offset,
        0x05000000,
        header_size,
        0,
        0,
        40,
        6,
        5,
    )
    section_headers = b"".join(
        [
            b"\x00" * 40,
            struct.pack(
                "<IIIIIIIIII",
                names[".text"],
                1,
                0x6,
                0,
                text_offset,
                len(text),
                0,
                0,
                4,
                0,
            ),
            struct.pack(
                "<IIIIIIIIII",
                names[".rel.text"],
                9,
                0,
                0,
                relocation_offset,
                len(relocation),
                3,
                1,
                4,
                8,
            ),
            struct.pack(
                "<IIIIIIIIII",
                names[".symtab"],
                2,
                0,
                0,
                symtab_offset,
                len(symtab),
                4,
                2,
                4,
                symbol_size,
            ),
            struct.pack(
                "<IIIIIIIIII",
                names[".strtab"],
                3,
                0,
                0,
                strtab_offset,
                len(string_table),
                0,
                0,
                1,
                0,
            ),
            struct.pack(
                "<IIIIIIIIII",
                names[".shstrtab"],
                3,
                0,
                0,
                shstrtab_offset,
                len(section_names),
                0,
                0,
                1,
                0,
            ),
        ]
    )
    image = bytearray(section_header_offset + len(section_headers))
    image[: len(header)] = header
    image[text_offset : text_offset + len(text)] = text
    image[relocation_offset : relocation_offset + len(relocation)] = relocation
    image[symtab_offset : symtab_offset + len(symtab)] = symtab
    image[strtab_offset : strtab_offset + len(string_table)] = string_table
    image[shstrtab_offset : shstrtab_offset + len(section_names)] = section_names
    image[
        section_header_offset : section_header_offset + len(section_headers)
    ] = section_headers
    path.write_bytes(image)


def write_arm_runtime_unwind_elf(
    path: Path,
    *,
    unwind_word: int = 0x80B0B0B0,
    robust: bool = True,
) -> None:
    """Write a relocatable ARM function with code and inline EHABI metadata."""

    tail = bytes.fromhex("0000a0e10000a0e10000a0e1") if robust else b""
    text = bytes.fromhex("feffffeb1eff2fe1") + tail
    exidx = struct.pack("<II", 0, unwind_word)
    rel_text = struct.pack("<II", 0, (3 << 8) | 28)
    rel_exidx = struct.pack("<II", 0, (2 << 8) | 42)
    strings = b"\x00$a\x00caller\x00helper\x00"
    section_names = (
        b"\x00.text\x00.ARM.exidx\x00.rel.text\x00.rel.ARM.exidx\x00"
        b".symtab\x00.strtab\x00.shstrtab\x00"
    )
    names = {
        name: section_names.index(name.encode())
        for name in (
            ".text",
            ".ARM.exidx",
            ".rel.text",
            ".rel.ARM.exidx",
            ".symtab",
            ".strtab",
            ".shstrtab",
        )
    }
    symtab = b"".join(
        [
            b"\x00" * 16,
            struct.pack("<IIIBBH", strings.index(b"$a"), 0, 0, 0, 0, 1),
            struct.pack(
                "<IIIBBH",
                strings.index(b"caller"),
                0,
                len(text),
                (1 << 4) | 2,
                0,
                1,
            ),
            struct.pack(
                "<IIIBBH",
                strings.index(b"helper"),
                0,
                0,
                (1 << 4) | 0,
                0,
                0,
            ),
        ]
    )
    payloads = {
        ".text": text,
        ".ARM.exidx": exidx,
        ".rel.text": rel_text,
        ".rel.ARM.exidx": rel_exidx,
        ".symtab": symtab,
        ".strtab": strings,
        ".shstrtab": section_names,
    }
    alignments = {
        ".text": 4,
        ".ARM.exidx": 4,
        ".rel.text": 4,
        ".rel.ARM.exidx": 4,
        ".symtab": 4,
        ".strtab": 1,
        ".shstrtab": 1,
    }
    ordered = list(payloads)
    offsets: dict[str, int] = {}
    cursor = 52
    for name in ordered:
        cursor = _align(cursor, alignments[name])
        offsets[name] = cursor
        cursor += len(payloads[name])
    section_header_offset = _align(cursor, 4)
    ident = b"\x7fELF" + bytes([1, 1, 1, 0, 0]) + b"\x00" * 7
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        1,
        40,
        1,
        0,
        0,
        section_header_offset,
        0x05000000,
        52,
        0,
        0,
        40,
        len(ordered) + 1,
        ordered.index(".shstrtab") + 1,
    )

    def sh(
        name: str,
        section_type: int,
        flags: int,
        *,
        link: int = 0,
        info: int = 0,
        entry_size: int = 0,
    ) -> bytes:
        return struct.pack(
            "<IIIIIIIIII",
            names[name],
            section_type,
            flags,
            0,
            offsets[name],
            len(payloads[name]),
            link,
            info,
            alignments[name],
            entry_size,
        )

    section_headers = b"".join(
        [
            b"\x00" * 40,
            sh(".text", 1, 0x6),
            sh(".ARM.exidx", 0x70000001, 0x82, link=1, entry_size=8),
            sh(".rel.text", 9, 0, link=5, info=1, entry_size=8),
            sh(".rel.ARM.exidx", 9, 0, link=5, info=2, entry_size=8),
            sh(".symtab", 2, 0, link=6, info=2, entry_size=16),
            sh(".strtab", 3, 0),
            sh(".shstrtab", 3, 0),
        ]
    )
    image = bytearray(section_header_offset + len(section_headers))
    image[: len(header)] = header
    for name, payload in payloads.items():
        start = offsets[name]
        image[start : start + len(payload)] = payload
    image[
        section_header_offset : section_header_offset + len(section_headers)
    ] = section_headers
    path.write_bytes(image)


def write_arm_stateful_elf(path: Path) -> None:
    """Write an ARM ET_REL with module state the code-only builder must reject."""

    text = bytes.fromhex("010080e21eff2fe1")
    init_array = b"\x00" * 4
    tls_data = bytes.fromhex("78563412")
    dynstr = (
        b"\x00imported_fn\x00exported_fn\x00export_alias\x00"
        b"libfixture.so\x00libc.so\x00"
    )
    strtab = b"\x00$a\x00exported_fn\x00"
    dynsym = b"".join(
        [
            b"\x00" * 16,
            struct.pack(
                "<IIIBBH",
                dynstr.index(b"imported_fn"), 0, 0, (1 << 4) | 2, 0, 0
            ),
            struct.pack(
                "<IIIBBH",
                dynstr.index(b"exported_fn"), 0, len(text), (1 << 4) | 2, 0, 1
            ),
            struct.pack(
                "<IIIBBH",
                dynstr.index(b"export_alias"), 0, len(text), (1 << 4) | 2, 0, 1
            ),
        ]
    )
    symtab = b"".join(
        [
            b"\x00" * 16,
            struct.pack("<IIIBBH", strtab.index(b"$a"), 0, 0, 0, 0, 1),
            struct.pack(
                "<IIIBBH",
                strtab.index(b"exported_fn"),
                0,
                len(text),
                (1 << 4) | 2,
                0,
                1,
            ),
        ]
    )
    relocation = struct.pack("<II", 0, (2 << 8) | 2)
    versions = struct.pack("<HHHH", 0, 2, 1, 1)
    dynamic = b"".join(
        [
            struct.pack("<II", 1, dynstr.index(b"libc.so")),
            struct.pack("<II", 14, dynstr.index(b"libfixture.so")),
            struct.pack("<II", 30, 8),
            struct.pack("<II", 0, 0),
        ]
    )

    names_in_order = [
        ".text",
        ".init_array",
        ".tdata",
        ".rel.init_array",
        ".dynsym",
        ".dynstr",
        ".symtab",
        ".strtab",
        ".gnu.version",
        ".dynamic",
        ".shstrtab",
    ]
    section_names = b"\x00" + b"".join(
        name.encode() + b"\x00" for name in names_in_order
    )
    name_offsets = {
        name: section_names.index(name.encode()) for name in names_in_order
    }
    payloads = {
        ".text": text,
        ".init_array": init_array,
        ".tdata": tls_data,
        ".rel.init_array": relocation,
        ".dynsym": dynsym,
        ".dynstr": dynstr,
        ".symtab": symtab,
        ".strtab": strtab,
        ".gnu.version": versions,
        ".dynamic": dynamic,
        ".shstrtab": section_names,
    }
    alignments = {
        ".text": 4,
        ".init_array": 4,
        ".tdata": 4,
        ".rel.init_array": 4,
        ".dynsym": 4,
        ".dynstr": 1,
        ".symtab": 4,
        ".strtab": 1,
        ".gnu.version": 2,
        ".dynamic": 4,
        ".shstrtab": 1,
    }
    offsets: dict[str, int] = {}
    cursor = 52
    for name in names_in_order:
        cursor = _align(cursor, alignments[name])
        offsets[name] = cursor
        cursor += len(payloads[name])
    section_header_offset = _align(cursor, 4)

    ident = b"\x7fELF" + bytes([1, 1, 1, 0, 0]) + b"\x00" * 7
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        1,
        40,
        1,
        0,
        0,
        section_header_offset,
        0x05000200,
        52,
        0,
        0,
        40,
        len(names_in_order) + 1,
        names_in_order.index(".shstrtab") + 1,
    )

    def section_header(
        name: str,
        section_type: int,
        flags: int,
        *,
        link: int = 0,
        info: int = 0,
        entry_size: int = 0,
    ) -> bytes:
        return struct.pack(
            "<IIIIIIIIII",
            name_offsets[name],
            section_type,
            flags,
            0,
            offsets[name],
            len(payloads[name]),
            link,
            info,
            alignments[name],
            entry_size,
        )

    section_headers = b"".join(
        [
            b"\x00" * 40,
            section_header(".text", 1, 0x6),
            section_header(".init_array", 14, 0x3, entry_size=4),
            section_header(".tdata", 1, 0x403),
            section_header(
                ".rel.init_array", 9, 0, link=7, info=2, entry_size=8
            ),
            section_header(".dynsym", 11, 0x2, link=6, info=1, entry_size=16),
            section_header(".dynstr", 3, 0x2),
            section_header(".symtab", 2, 0, link=8, info=2, entry_size=16),
            section_header(".strtab", 3, 0),
            section_header(
                ".gnu.version",
                0x6FFFFFFF,
                0x2,
                link=5,
                entry_size=2,
            ),
            section_header(".dynamic", 6, 0x3, link=6, entry_size=8),
            section_header(".shstrtab", 3, 0),
        ]
    )
    image = bytearray(section_header_offset + len(section_headers))
    image[: len(header)] = header
    for name, payload in payloads.items():
        start = offsets[name]
        image[start : start + len(payload)] = payload
    image[
        section_header_offset : section_header_offset + len(section_headers)
    ] = section_headers
    path.write_bytes(image)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)
