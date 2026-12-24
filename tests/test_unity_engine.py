import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from armport.unity_engine import TextFunction, TouchDrag, frame_limit_slot, text_functions, touch_drag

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

    def test_finds_how_the_engine_reports_touches(self) -> None:
        names = ("Input::GetTouch", "Time::get_deltaTime", "Time::get_fixedDeltaTime", "Time::get_time")
        source = SOURCE[:SOURCE.index("get: b get")] + "".join(f"f{i}: b f{i}\n" for i in range(4)) + "    .data\n    .word 0\n"
        source += "names: .word n0, n1, n2, n3, 0\nfunctions: .word f0, f1, f2, f3\n"
        engine = self.build(source + "".join(f'n{i}: .asciz "UnityEngine.{name}"\n' for i, name in enumerate(names)))
        fields = ["m_FingerId", "m_Position", "m_RawPosition", "m_PositionDelta", "m_TimeDelta"]
        with patch("armport.unity_engine.type_fields", return_value=fields):
            drag = touch_drag(engine, b"")
            self.assertIsNone(touch_drag(self.build(SOURCE), b""))
        self.assertIsInstance(drag, TouchDrag)
        self.assertEqual([drag.delta_time, drag.fixed_delta_time, drag.time], [drag.get_touch + 4 * i for i in (1, 2, 3)])
        self.assertEqual((drag.position, drag.delta, drag.result_first), (4, 20, True))

    def test_finds_the_functions_that_draw_text(self) -> None:
        methods = [("GUI::INTERNAL_CALL_DoLabel", True, ["word", "GUIContent", "word"]), ("TextMesh::set_text", False, ["string"]),
                   ("TextMesh::get_text", False, []), ("GUI::FocusControl", True, ["string"]),
                   ("GUIStyle::Internal_Draw", True, ["", "string"])]
        source = SOURCE[:SOURCE.index("get: b get")] + "".join(f"f{i}: b f{i}\n" for i in range(5)) + "    .data\n    .word 0\n"
        source += "names: .word n0, n1, n2, n3, n4, 0\nfunctions: .word f0, f1, f2, f3, f4\n"
        engine = self.build(source + "".join(f'n{i}: .asciz "UnityEngine.{item[0]}"\n' for i, item in enumerate(methods)))
        with patch("armport.unity_engine.Metadata") as metadata:
            metadata.return_value.engine_methods.return_value = methods
            found = text_functions(engine, b"")
        self.assertIsInstance(found[0], TextFunction)
        self.assertEqual([(item.name, item.argument, item.words, item.kind) for item in found], [
            ("GUI::INTERNAL_CALL_DoLabel", 1, 3, "CONTENT"), ("TextMesh::set_text", 1, 2, "STRING"),
            ("TextMesh::get_text", 0, 1, "RESULT")])
        self.assertEqual([item.function - found[0].function for item in found], [0, 4, 8])
