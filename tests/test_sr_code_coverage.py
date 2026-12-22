"""The image's own list of functions, and the stop when one is not translated."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from armport.errors import InputError
from armport.sr_code_coverage import (missing_code, named_code, require_complete,
                                     require_resolved_jumps, untranslated_jumps)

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

    def test_only_jumps_in_proved_code_stop_the_build(self):
        row = {"guest_pc": 0x1000, "function": "liba.so:0:caller", "ownership": "owned_packet",
               "transfer": "trap:SR_UNOWNED"}
        self.assertEqual(untranslated_jumps([
            {**row, "ownership": "fallback_lookup_qualified"}, {**row, "transfer": "direct"},
            {**row, "transfer": "trap:SR_UNSUPPORTED_INSTANCE"}]), [])
        jumps = untranslated_jumps([row])
        with self.assertRaisesRegex(InputError, "GAP: liba.so has 1 jumps.*0x1000 in caller"):
            require_resolved_jumps("liba.so", jumps, code="GAP")
        require_resolved_jumps("liba.so", jumps, code="GAP", accepted=("caller",))


if __name__ == "__main__":
    unittest.main()
