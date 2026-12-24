"""The image's own list of functions, and the stop when one is not translated."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from armport.errors import InputError
from armport.sr_code_coverage import (FormedPointers, loaded_constants, missing_code, named_code,
                                     require_complete, require_translated_code, untranslated_code)
from armport.sr_decode import decode

SOURCE = """.syntax unified
.arm
.text
.global first
.type first,%function
first: bx lr
.size first,.-first
callback: bx lr
.type table,%object
.word 0
.section .data.rel.ro,"aw",%progbits
.word callback
.word table_data
.data
table_data: .word 1
"""


@unittest.skipUnless(shutil.which("arm-linux-gnueabihf-as"), "ARM binutils required")
class CodeCoverageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / "a.s").write_text(SOURCE)
        self.image = root / "liba.so"
        for command in (["as", "-o", root / "a.o", root / "a.s"],
                        ["ld", "-shared", "-o", self.image, root / "a.o"]):
            subprocess.run([f"arm-linux-gnueabihf-{command[0]}", *map(str, command[1:])],
                           check=True, capture_output=True)

    def test_symbols_and_stored_code_pointers_are_named(self):
        named = named_code(self.image)
        start = next(address for address, name in named.items() if name == "first")
        self.assertEqual(sorted(named), [start, start + 4])
        self.assertIn("code pointer", named[start + 4])

    def test_a_computed_function_address_needs_a_translation(self):
        source = """.syntax unified
.arm
.text
use: ldr r0, literal
add r0, pc, r0
ldr r1, literal+4
add r1, pc, r1
bx lr
literal: .word callback-(use+12)
.word table-(use+20)
callback: push {r4, lr}
pop {r4, pc}
table: .word 7
"""
        root = self.image.parent
        (root / "b.s").write_text(source)
        for command in (["as", "-o", root / "b.o", root / "b.s"],
                        ["ld", "-shared", "-o", root / "libb.so", root / "b.o"]):
            subprocess.run([f"arm-linux-gnueabihf-{command[0]}", *map(str, command[1:])],
                           check=True, capture_output=True)
        formed = FormedPointers(root / "libb.so")
        section = next(i for i, (base, _, code) in enumerate(formed.sections) if code)
        base = formed.sections[section][0]

        def packet(offset, count):
            return {"source_isa": "arm", "instructions": [{"offset": 4 * i} for i in range(count)],
                    "extraction_evidence": {"boundary": {"section_index": section, "section_offset": offset}}}

        formed.add_packet(packet(0, 5))
        self.assertEqual(formed.missing(), {base + 0x1C: f"code pointer formed at 0x{base + 4:x}"})
        formed.add_packet(packet(0x1C, 2))
        self.assertEqual(formed.missing(), {})

    def test_missing_function_stops_with_its_name(self):
        named = sorted(named_code(self.image))
        require_complete(self.image, named, code="GAP")
        self.assertEqual(list(missing_code(self.image, named[:1])), named[1:])
        with self.assertRaisesRegex(InputError, "GAP: liba.so names 1 functions.*first"):
            require_complete(self.image, named[1:], code="GAP")

    def test_a_gap_passes_only_when_the_project_lists_it(self):
        named = sorted(named_code(self.image))
        for accepted in ("first", f"0x{named[0]:x}"):
            require_complete(self.image, named[1:], code="GAP", accepted=(accepted,))
        with self.assertRaises(InputError):
            require_complete(self.image, [], code="GAP", accepted=("first",))

    def test_only_traps_in_proved_code_stop_the_build(self):
        row = {"guest_pc": 0x1000, "function": "liba.so:0:caller", "ownership": "owned_packet",
               "transfer": "trap:SR_UNOWNED"}
        self.assertEqual(untranslated_code([
            {**row, "ownership": "fallback_lookup_qualified"}, {**row, "transfer": "direct"},
            {**row, "transfer": "template"}]), [])
        self.assertEqual(len(untranslated_code([{**row, "transfer": "trap:SR_UNSUPPORTED_INSTANCE"}])), 1)
        jumps = untranslated_code([row])
        # ldr r3, [pc, #0x28] and vldr d0, [pc, #8] read their constants; ldr r3, [r1, #4] does not.
        constants = loaded_constants([*(decode("A32", bytes.fromhex(raw), 0x1000) for raw in
                                        ("28309fe5", "020b9fed", "043091e5")), "not an instruction", None])
        self.assertEqual(constants, {0x1030, 0x1010, 0x1014})
        self.assertEqual(untranslated_code([{**row, "guest_pc": 0x1030}], constants), [])
        with self.assertRaisesRegex(InputError, "GAP: liba.so has 1 untranslated.*0x1000 in caller"):
            require_translated_code("liba.so", jumps, code="GAP")
        require_translated_code("liba.so", jumps, code="GAP", accepted=("caller",))


if __name__ == "__main__":
    unittest.main()
