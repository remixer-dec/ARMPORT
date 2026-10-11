from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport.errors import InputError
from armport.io import sha256_file, stable_digest, write_json
from armport.sr_patch_data import DataOwnershipIndex, LiteralBinding, LiteralImage, _Intervals


class Section(dict):
    def __init__(self, name, address, size, flags, kind="SHT_PROGBITS"):
        super().__init__(sh_addr=address, sh_size=size, sh_flags=flags, sh_type=kind)
        self.name = name


class Relocations(dict):
    def __init__(self, offset):
        super().__init__(sh_addr=0, sh_size=0, sh_flags=0, sh_type="SHT_REL", sh_info=0)
        self.offset = offset
        self.name = ".rel.dyn"

    def iter_relocations(self):
        return iter([{"r_info_type": 2, "r_offset": self.offset}])


class SrPatchDataTests(unittest.TestCase):
    def index(self, *, classifications=("proved_instruction_bytes", "proved_embedded_data", "proved_embedded_data"),
              flags=6, kind="SHT_PROGBITS", relocation=None, code=((0x100, 0x104),), sizes=(4, 2, 2)):
        sections = [Section(".text", 0x100, 8, flags, kind)]
        if relocation is not None:
            sections.append(Relocations(relocation))
        regions = []
        offset = 0
        for classification, size in zip(classifications, sizes):
            regions.append({"offset": offset, "size": size, "classification": classification})
            offset += size
        ownership = {"sections": [{"section_index": 0, "section": ".text", "size": 8, "regions": regions}]}
        elf = SimpleNamespace(elf=SimpleNamespace(iter_sections=lambda: iter(sections)))
        with patch("armport.sr_patch_data.RelocationSection", Relocations):
            return DataOwnershipIndex(elf, ownership, code)

    def test_literal_word_can_span_contiguous_proved_data_regions(self):
        self.index().prove(0x104, 4)
        with self.assertRaisesRegex(InputError, "OWNERSHIP_REQUIRED"):
            self.index().prove(0x100, 4)

    def test_padding_ambiguous_unowned_and_partial_data_do_not_prove_a_word(self):
        for other in ("proved_alignment", "ambiguous_bytes", "unowned_bytes", "proved_instruction_bytes"):
            with self.subTest(other=other), self.assertRaisesRegex(InputError, "OWNERSHIP_REQUIRED"):
                self.index(classifications=("proved_instruction_bytes", "proved_embedded_data", other)).prove(0x104, 4)

    def test_instruction_alias_blocks_even_a_data_section(self):
        with self.assertRaisesRegex(InputError, "OWNERSHIP_REQUIRED"):
            self.index(flags=2, code=((0x104, 0x106),)).prove(0x104, 4)

    def test_file_backed_nonexecuting_data_and_nobits_near_miss(self):
        self.index(flags=2).prove(0x104, 4)
        self.index(flags=3).prove(0x104, 4)
        with self.assertRaisesRegex(InputError, "OWNERSHIP_REQUIRED"):
            self.index(flags=3, kind="SHT_NOBITS").prove(0x104, 4)

    def test_relocation_targets_and_two_word_tail_reject(self):
        for offset in (0x100, 0x104, 0x106):
            with self.subTest(offset=offset), self.assertRaisesRegex(InputError, "LITERAL_RELOCATION"):
                self.index(relocation=offset).prove(0x104, 4)
        self.index(relocation=0x108).prove(0x104, 4)

    def test_incomplete_partition_and_unaligned_words_reject(self):
        with self.assertRaisesRegex(InputError, "partition"):
            self.index(sizes=(4, 2, 1))
        for rva, size in ((0x105, 4), (0x104, 2), (True, 4), (-4, 4)):
            with self.subTest(rva=rva, size=size), self.assertRaisesRegex(InputError, "LITERAL_WORD"):
                self.index().prove(rva, size)

    def test_interval_index_handles_nested_intervals_and_adjacent_endpoints(self):
        index = _Intervals([(20, 100), (30, 40), (80, 90)])
        self.assertTrue(index.overlaps(50, 60))
        self.assertTrue(index.overlaps(99, 103))
        self.assertFalse(index.overlaps(10, 20))
        self.assertFalse(index.overlaps(100, 104))

    def test_data_bytes_preserve_ownership_exclusions_without_word_alignment(self):
        self.index().prove_bytes(0x105, 1)
        self.index().prove_bytes(0x105, 3)
        for rva, size in ((0x103, 2), (0x107, 2)):
            with self.subTest(rva=rva), self.assertRaisesRegex(InputError, 'OWNERSHIP_REQUIRED'):
                self.index().prove_bytes(rva, size)
        with self.assertRaisesRegex(InputError, 'RELOCATION'):
            self.index(relocation=0x104).prove_bytes(0x105, 1)
        for rva, size in ((True, 1), (0x105, 0), (0x105, 65537), (-1, 1)):
            with self.subTest(rva=rva, size=size), self.assertRaisesRegex(InputError, 'DATA_SPAN'):
                self.index().prove_bytes(rva, size)


class SrPatchLiteralBindingTests(unittest.TestCase):
    def fixture(self, root, *, trimmed=False):
        library, guest_base, address = "libfixture.so", 0x10000000, 0x3000
        image = bytes(range(1, 17)) if not trimmed else bytes(range(1, 9)) + bytes(8)
        srimg = root / "fixture.srimg"
        srimg.write_bytes(image)
        segment = {"p_vaddr": 0, "p_filesz": 16, "p_memsz": 16, "p_flags": 5, "p_align": 4096}
        source = SimpleNamespace(loads=[segment], elf=SimpleNamespace(iter_sections=lambda: iter([
            Section(".text", 0, 16, 6)])), read=lambda rva, size: image[rva:rva + size])
        segments = [{"rva": 0, "filesz": 16, "memsz": 16, "flags": 5, "align": 4096}]
        identity = stable_digest({"schema": "sr_guest_image_v1", "library": library, "guest_base": guest_base,
                                  "image_sha256": sha256_file(srimg), "relocations": 0})
        write_json(root / "fixture.srimg.json", {"schema_version": 1, "library": library, "guest_base": guest_base,
                   "rva_low": 0, "rva_high": 16, "image_bytes": 16, "segments": segments,
                   "relocations": 0, "artifact_identity": identity})
        ownership = root / "ownership.json"
        body = {"sections": [{"section_index": 0, "section": ".text", "size": 16,
                "regions": [{"offset": 0, "size": 8, "classification": "proved_instruction_bytes"},
                            {"offset": 8, "size": 4, "classification": "proved_embedded_data"},
                            {"offset": 12, "size": 4, "classification": "proved_instruction_bytes"}]}]}
        write_json(ownership, {**body, "ledger_id": stable_digest(body)})
        table = {"library": library, "build_id": "original-build", "images": [{"name": library,
                 "span": 16, "byte_count": len(image.rstrip(b"\0"))}]}
        kit = root / "kit"
        write_json(kit / "manifest.json", {"build_id": "original-build", "artifact_identity": "kit-boundary",
                   "tables": {library: {**table, "artifact_identity": stable_digest(table)}}})
        pointers = {0x3500 + 16: 0x3300, 0x3500 + 80: 0x3400, 0x3400: 0x3200, 0x3408: address}
        table_bytes = bytearray(88)
        table_bytes[:4] = (2).to_bytes(4, "little")
        table_bytes[72:76] = (1).to_bytes(4, "little")
        descriptor = bytearray(64)
        descriptor[16:20] = len(image.rstrip(b"\0")).to_bytes(4, "little")
        descriptor[20:24] = guest_base.to_bytes(4, "little")
        descriptor[24:28] = (16).to_bytes(4, "little")
        blobs = {address: image, 0x3200: library.encode() + b"\0", 0x3300: b"original-build\0",
                 0x3400: bytes(descriptor), 0x3500: bytes(table_bytes)}

        def read(start, size):
            for low, blob in blobs.items():
                if low <= start and start + size <= low + len(blob):
                    return blob[start - low:start - low + size]
            raise AssertionError("fixture read outside declared blob")

        linked = SimpleNamespace(symbols={"sr_library_tables_image_bytes_0": (address, 0),
                                 "sr_library_tables_image_name_0": (0x3200, 0),
                                 "sr_library_tables_build_id": (0x3300, 0),
                                 "sr_library_tables_images": (0x3400, 0), "sr_library_tables": (0x3500, 88)},
                                 loads=[{"p_vaddr": address, "p_filesz": 16, "p_flags": 4}],
                                 read=read, local_pointer=lambda start: pointers[start],
                                 offset=lambda start, size: 40 + start - address)
        kwargs = dict(source=source, linked=linked, library=library, guest_base=guest_base,
                      build_id="original-build", census={"inputs": {"executable_ownership": {"sha256": sha256_file(ownership)}}},
                      instruction_ranges=[(0, 8), (12, 16)])
        return LiteralImage(srimg, ownership, kit), kwargs, image

    def bind(self, image, kwargs):
        # The existing C5 tree-identity implementation has its own suite. All
        # image bytes, table identities and ownership checks below remain real.
        with patch("armport.sr_module._tree_identity", return_value="kit-boundary"):
            return LiteralBinding(image, **kwargs)

    def test_literal_edits_the_actual_embedded_word_with_distinct_file_and_virtual_offsets(self):
        with tempfile.TemporaryDirectory() as tmp:
            image, kwargs, data = self.fixture(Path(tmp))
            bound = self.bind(image, kwargs)
            edit = bound.edit(rva=8, before=data[8:12], after=bytes.fromhex("ffffffff"),
                              source=kwargs["source"], linked=kwargs["linked"])
            self.assertEqual(edit["arm64_offset"], 0x3008)
            self.assertEqual(edit["file_offset"], 48)
            self.assertEqual(edit["replacement"], "ffffffff")

    def test_unaligned_byte_edit_checks_actual_image_extent_and_preimage(self):
        with tempfile.TemporaryDirectory() as tmp:
            image, kwargs, data = self.fixture(Path(tmp))
            bound = self.bind(image, kwargs)
            edit = bound.edit(rva=9, before=data[9:10], after=b'/',
                              source=kwargs['source'], linked=kwargs['linked'])
            self.assertEqual(edit['file_offset'], 49)
            self.assertEqual(edit['expected'], data[9:10].hex())
            self.assertEqual(edit['replacement'], '2f')
            with self.assertRaisesRegex(InputError, 'PREIMAGE'):
                bound.edit(rva=9, before=b'x', after=b'/', source=kwargs['source'], linked=kwargs['linked'])
            with self.assertRaisesRegex(InputError, 'OWNERSHIP_REQUIRED'):
                bound.edit(rva=11, before=data[11:13], after=b'//', source=kwargs['source'], linked=kwargs['linked'])

    def test_other_linked_image_bytes_must_match_even_when_the_requested_word_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            image, kwargs, data = self.fixture(Path(tmp))
            changed = bytes([255]) + data[1:]
            original_read = kwargs["linked"].read
            kwargs["linked"].read = lambda start, size: (changed[start - 0x3000:start - 0x3000 + size]
                                                        if 0x3000 <= start < 0x3010 else original_read(start, size))
            with self.assertRaisesRegex(InputError, "linked image bytes"):
                self.bind(image, kwargs)

    def test_runtime_image_descriptor_cannot_point_to_another_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            image, kwargs, _ = self.fixture(Path(tmp))
            original_pointer = kwargs["linked"].local_pointer
            kwargs["linked"].local_pointer = lambda start: 0x3004 if start == 0x3408 else original_pointer(start)
            with self.assertRaisesRegex(InputError, "image descriptor differs"):
                self.bind(image, kwargs)

    def test_changed_c2_bytes_ownership_build_and_executable_storage_reject(self):
        for mutation in ("c2", "ownership", "build", "executable"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                image, kwargs, _ = self.fixture(Path(tmp))
                if mutation == "c2":
                    image.srimg.write_bytes(bytes(16))
                elif mutation == "ownership":
                    kwargs["census"]["inputs"]["executable_ownership"]["sha256"] = "different"
                elif mutation == "build":
                    kwargs["build_id"] = "different-build"
                else:
                    kwargs["linked"].loads[0]["p_flags"] = 5
                with self.assertRaises(InputError):
                    self.bind(image, kwargs)

    def test_word_beyond_trimmed_copied_prefix_requires_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            image, kwargs, data = self.fixture(Path(tmp), trimmed=True)
            bound = self.bind(image, kwargs)
            with self.assertRaisesRegex(InputError, "LITERAL_REBUILD_REQUIRED"):
                bound.edit(rva=8, before=data[8:12], after=bytes.fromhex("01000000"),
                           source=kwargs["source"], linked=kwargs["linked"])


if __name__ == "__main__":
    unittest.main()
