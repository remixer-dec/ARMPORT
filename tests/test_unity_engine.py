import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.unity_engine import frame_limit_slot

SOURCE = """
    .arm
    .text
    .globl _start
_start:
    ldr r5, 1f
    ldr r4, 2f
0:  add r5, pc, r5
3:  add r4, pc, r4
    bx lr
1:  .word functions - 0b - 8
2:  .word names - 3b - 8
get: b get
set: b set
other: b other
    .data
    .word 0
names: .word a, b, c, 0
functions: .word other, get, set
a:  .asciz "UnityEngine.Application::Quit"
b:  .asciz "UnityEngine.Application::get_targetFrameRate"
c:  .asciz "UnityEngine.Application::set_targetFrameRate"
"""


class UnityEngineTest(unittest.TestCase):
    def build(self, source: str) -> bytes:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "a.s").write_text(source)
            subprocess.run(["arm-linux-gnueabihf-as", "a.s", "-o", "a.o"], cwd=root, check=True)
            subprocess.run(["arm-linux-gnueabihf-ld", "a.o", "-o", "a.so"], cwd=root, check=True)
            return (root / "a.so").read_bytes()

    def test_pairs_the_name_with_the_function(self) -> None:
        found = frame_limit_slot(self.build(SOURCE))
        self.assertIsNotNone(found)
        slot, setter, getter = found
        self.assertEqual(setter - getter, 4)

    def test_other_layouts_are_left_alone(self) -> None:
        self.assertIsNone(frame_limit_slot(self.build(SOURCE.replace("set_targetFrameRate", "set_other"))))
        self.assertIsNone(frame_limit_slot(self.build(SOURCE.replace("functions: .word other, get, set", "functions: .word 1, 2, 3"))))
        self.assertIsNone(frame_limit_slot(b""))
