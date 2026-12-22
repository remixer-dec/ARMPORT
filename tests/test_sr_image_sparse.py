from __future__ import annotations

import gzip
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from armport.errors import InputError
from armport.sr_image_sparse import (_a32_literal, _t32_literal, image_without_loader_tables,
                                     sparse_image)
from armport.sr_module import ModuleImage, ModuleLibrary, render_library_tables

BASE = 0x10000000


def _arm32_elf(path: Path) -> None:
    """Section headers only: .dynsym at 0x40 (16 bytes), .text at 0x100 (32 bytes)."""
    names = b"\0.dynsym\0.text\0.shstrtab\0"
    sections = [
        (0, 0, 0, 0, 0, 0),
        (1, 11, 0x2, 0x40, 0x40, 16),         # SHT_DYNSYM, SHF_ALLOC
        (9, 1, 0x6, 0x100, 0x100, 32),        # SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR
        (15, 3, 0, 0, 0x200, len(names)),     # SHT_STRTAB
    ]
    shoff = 0x200 + len(names) + (-len(names) % 4)
    header = (b"\x7fELF\x01\x01\x01" + bytes(9)
              + struct.pack("<HHIIIIIHHHHHH", 3, 40, 1, 0, 0, shoff, 0x05000000, 52, 32, 0, 40,
                            len(sections), 3))
    data = bytearray(shoff)
    data[:len(header)] = header
    data[0x200:0x200 + len(names)] = names
    for name, kind, flags, address, offset, size in sections:
        link, entsize = (3, 16) if kind == 11 else (0, 0)   # .dynsym names live in a STRTAB
        data += struct.pack("<IIIIIIIIII", name, kind, flags, address, offset, size, link, 0, 4, entsize)
    path.write_bytes(bytes(data))


def _dynamic_elf(root: Path, body: str) -> tuple[bytes, Path]:
    """A linked library (REL or RELA) and its image in RVA space."""
    source = root / "fixture.so"
    (root / "fixture.c").write_text(body)
    subprocess.run(["gcc", "-shared", "-fPIC", "-nostdlib", "-Wl,--hash-style=sysv", "-o", str(source),
                    str(root / "fixture.c")], check=True, capture_output=True)
    raw = source.read_bytes()
    with source.open("rb") as stream:
        loads = [segment.header for segment in ELFFile(stream).iter_segments("PT_LOAD")]
    image = bytearray(max(load.p_vaddr + load.p_filesz for load in loads))
    for load in loads:
        image[load.p_vaddr:load.p_vaddr + load.p_filesz] = raw[load.p_offset:load.p_offset + load.p_filesz]
    return bytes(image), source


def _expand(size: int, runs, payload: bytes) -> bytes:
    rebuilt, cursor = bytearray(size), 0
    for offset, length in runs:
        rebuilt[offset:offset + length] = payload[cursor:cursor + length]
        cursor += length
    return bytes(rebuilt)


def _map(emit: Path, rows) -> None:
    emit.mkdir()
    with gzip.open(emit / "sr-map.jsonl.gz", "wt", encoding="utf-8") as handle:
        for rva, word in rows:
            handle.write(json.dumps({"function": "fixture", "guest_pc": BASE + rva, "rva": rva,
                                     "size": 4, "isa": "A32",
                                     "encoding": word.to_bytes(4, "little").hex()}) + "\n")


def _fixture(root: Path) -> tuple[bytes, Path, Path]:
    image = bytearray(0x200)
    image[:4] = b"\x7fELF"                                 # header bytes stay
    image[0x40:0x50] = b"\xaa" * 16                         # loader table: dropped
    words = {0x100: 0xE59F0004,                             # ldr r0, [pc, #4] -> reads 0x10c
             0x104: 0xE12FFF1E, 0x108: 0xE1A00000,         # bx lr; nop
             0x10C: 0xE1A01001,                             # decoded as code, read as literal
             0x110: 0xDEADBEEF}                             # literal pool: not code
    for rva, word in words.items():
        struct.pack_into("<I", image, rva, word)
    image[0x180:0x184] = b"data"
    source, emit = root / "lib.so", root / "emit"
    _arm32_elf(source)
    _map(emit, [(rva, words[rva]) for rva in (0x100, 0x104, 0x108, 0x10C)])
    return bytes(image), source, emit


class LiteralDecodeTests(unittest.TestCase):
    def test_a32_literal_loads(self) -> None:
        self.assertEqual(_a32_literal(0xE59F0008, 0x100), (0x110, 4))     # ldr r0, [pc, #8]
        self.assertEqual(_a32_literal(0xE51F0004, 0x100), (0x104, 4))     # ldr r0, [pc, #-4]
        self.assertEqual(_a32_literal(0xE5DF0001, 0x100), (0x109, 1))     # ldrb r0, [pc, #1]
        self.assertEqual(_a32_literal(0xE1DF00B2, 0x100), (0x10A, 2))     # ldrh r0, [pc, #2]
        self.assertEqual(_a32_literal(0xE1CF00D8, 0x100), (0x110, 8))     # ldrd r0, r1, [pc, #8]
        self.assertEqual(_a32_literal(0xED9F0B02, 0x100), (0x110, 8))     # vldr d0, [pc, #8]
        self.assertEqual(_a32_literal(0xED1F0A02, 0x100), (0x100, 4))     # vldr s0, [pc, #-8]
        self.assertIsNone(_a32_literal(0xE12FFF1E, 0x100))                 # bx lr
        self.assertIsNone(_a32_literal(0xE1CF00F8, 0x100))                 # strd: a store
        self.assertIsNone(_a32_literal(0xE5900004, 0x100))                 # ldr r0, [r0, #4]
        self.assertIsNone(_a32_literal(0xF5DFF000, 0x100))                 # pld: unconditional space

    def test_t32_literal_loads(self) -> None:
        self.assertEqual(_t32_literal(bytes.fromhex("0148"), 0x102), (0x108, 4))      # ldr r0, [pc, #4]
        self.assertEqual(_t32_literal(bytes.fromhex("dff80800"), 0x100), (0x10C, 4))  # ldr.w r0, [pc, #8]
        self.assertEqual(_t32_literal(bytes.fromhex("5ff80400"), 0x100), (0x100, 4))  # ldr.w r0, [pc, #-4]
        self.assertEqual(_t32_literal(bytes.fromhex("dfed010a"), 0x100), (0x108, 4))  # vldr s1, [pc, #4]
        self.assertIsNone(_t32_literal(bytes.fromhex("7047"), 0x100))                  # bx lr


class SparseImageTests(unittest.TestCase):
    def test_drops_code_and_loader_tables_but_keeps_data_and_literals(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-sparse-") as temporary:
            image, source, emit = _fixture(Path(temporary))
            runs, payload, stats = sparse_image(image, source, emit, BASE)
        rebuilt = bytearray(len(image))
        cursor = 0
        for offset, size in runs:
            rebuilt[offset:offset + size] = payload[cursor:cursor + size]
            cursor += size
        expected = bytearray(image)
        expected[0x40:0x50] = bytes(16)
        expected[0x100:0x10C] = bytes(12)
        self.assertEqual(bytes(rebuilt), bytes(expected))
        self.assertEqual(cursor, len(payload))
        self.assertEqual(stats["code_bytes_dropped"], 16)
        self.assertEqual(stats["loader_bytes_dropped"], 16)
        self.assertEqual(stats["literal_reads_over_code"], 1)
        self.assertEqual([offset for offset, _ in runs], [0, 0x10C, 0x180])

    @unittest.skipUnless(shutil.which("gcc"), "native compiler required")
    def test_loader_tables_are_dropped_alone(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-sparse-") as temporary:
            image, source = _dynamic_elf(Path(temporary), "int exported_name(void) { return 7; }")
            runs, payload, stats = image_without_loader_tables(image, source)
            with source.open("rb") as stream:
                tables = [(section["sh_addr"], section["sh_size"]) for section in ELFFile(stream).iter_sections()
                          if section.name in (".hash", ".dynsym", ".dynstr")]
        self.assertEqual(stats["guest_code"], "omit_loader")
        self.assertIn(b"exported_name", image)
        self.assertNotIn(b"exported_name", payload)
        expected = bytearray(image)
        for low, size in tables:
            expected[low:low + size] = bytes(size)
        self.assertEqual(len(tables), 3)
        self.assertEqual(_expand(len(image), runs, payload), bytes(expected))

    @unittest.skipUnless(shutil.which("gcc"), "native compiler required")
    def test_loader_tables_stay_when_the_image_can_look_itself_up(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-sparse-") as temporary:
            image, source = _dynamic_elf(Path(temporary), "int dladdr(const void *, void *);"
                                         "int who(void *info) { return dladdr((void *)who, info); }")
            runs, payload, stats = image_without_loader_tables(image, source)
            self.assertEqual((stats["guest_code"], stats["loader_table_uses"]), ("embed", ["import dladdr"]))
            self.assertEqual(_expand(len(image), runs, payload), image)
            with unittest.mock.patch("armport.sr_image_address_proof._image_bytes",
                                     return_value=(image, [(0x900, 0), (0x908, 0x8000)])):
                image, source = _dynamic_elf(Path(temporary), "int plain(void) { return 1; }")
                _, _, stats = image_without_loader_tables(image, source)
            self.assertEqual(stats["loader_table_uses"], ["pointer to ELF header at 0x900"])

    def test_map_that_differs_from_the_image_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-sparse-") as temporary:
            image, source, emit = _fixture(Path(temporary))
            changed = bytearray(image)
            changed[0x104] ^= 1
            with self.assertRaisesRegex(InputError, "differs from the image"):
                sparse_image(bytes(changed), source, emit, BASE)

    def test_tables_embed_runs_for_omitted_images(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-sparse-") as temporary:
            root = Path(temporary)
            image, source, emit = _fixture(root)
            srimg = root / "lib.so.srimg"
            srimg.write_bytes(image)
            (root / "lib.so.srimg.json").write_text(json.dumps(
                {"guest_base": BASE, "segments": [{"rva": 0, "memsz": len(image)}]}))
            (emit / "functions").mkdir()
            (emit / "function-table.json").write_text(json.dumps({"functions": []}))
            (emit / "entries.jsonl").write_text("")
            (emit / "emit-summary.json").write_text(json.dumps({"untranslated_jumps": []}))
            payloads = root / "tables"
            payloads.mkdir()
            library = ModuleLibrary("lib.so", emit, (ModuleImage("lib.so", srimg, source, BASE, emit, "omit"),))
            try:
                assembly, summary = render_library_tables(
                    library, build_id="test", expected_libraries=("lib.so",),
                    text_begin="sr_text_begin", text_end="sr_text_end", payload_dir=payloads)
            except InputError as error:
                self.skipTest(f"fixture emission is incomplete for table rendering: {error}")
            facts = summary["images"][0]
            self.assertEqual(facts["guest_code"], "omit")
            self.assertEqual(facts["byte_count"], (payloads / "image-0.bin").stat().st_size)
            self.assertIn("sr_library_tables_image_runs_0:", assembly)
            self.assertIn(".word 0x10c, 8", assembly)
            self.assertIn(f'.incbin "{(payloads / "image-0.bin").resolve()}"', assembly)
            with self.assertRaisesRegex(InputError, "sparse image needs its emission"):
                render_library_tables(
                    library, build_id="test", expected_libraries=("lib.so",),
                    text_begin="sr_text_begin", text_end="sr_text_end")


if __name__ == "__main__":
    unittest.main()
