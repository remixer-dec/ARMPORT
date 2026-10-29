"""Code entered from translated code publishes the live ARM32 sp (w27) to
ctx->guest_sp before it calls host code. Host code builds guest frames
(callbacks, hook originals, signal handlers) below the published sp, so a
stale value lets them overwrite live guest stack."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from armport.sr_exports import _jni_assembly, _reverse_assembly
from armport.sr_libm_intrinsics import _UNARY, math_thunk
from armport.sr_thunkgen import _HLE_NATIVE_IDS, _assembly, _register_gl_thunk, _reverse_templates
from armport.sr_trace_overlay import TRACE_MACRO


ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ASSEMBLY = ("sr_runtime", "sr_hook", "sr_hle", "sr_guest_support")

# Functions (or macros) whose calls need no publication, and why.
EXEMPT = {
    "sr_enter_guest": "host code enters translated code",
    "sr_resume_from_context": "entered from host code, or from sr_rt_resume after it publishes",
    "sr_hook_original_common": "native hook code calls the original",
    "sr_hook_direct_template": "its target keeps the recompiled contract and calls nothing",
    "SR_REVERSE_THUNK": "native callers enter exported guest code",
    "SR_D5_REVERSE": "native callers enter exported guest code",
}

PUBLISH = re.compile(r"^str\s+w27,\s*\[x15,\s*#SR_CTX_GUEST_SP\]$")
CALL = re.compile(r"^(?:\d+:\s*)?(blr?|b)\s+(\S+)$")
TYPE = re.compile(r"^\.type\s+([^,\s]+),\s*%(?:function|object)$")


def audit(assembly: str) -> tuple[int, list[str]]:
    """Count host calls and list `function: call` for each one, in a function
    body (or the macro emitting it), that precedes the publication. A tail
    branch to another function of the same text is a call."""

    functions = {match.group(1) for line in assembly.splitlines()
                 if (match := TYPE.match(line.split("//")[0].strip()))}
    calls, unpublished = 0, []
    function = macro = None
    published = False
    for line in assembly.splitlines():
        text = line.split("//")[0].strip()
        if text.startswith(".macro "):
            macro = text.split()[1]
        elif text == ".endm":
            macro = None
        elif type_ := TYPE.match(text):
            function = macro or type_.group(1)
            published = False
        elif text.startswith(".size "):
            function = None
        elif function is not None and PUBLISH.match(text):
            published = True
        elif function is not None and (call := CALL.match(text)):
            if call.group(1) == "b" and call.group(2) not in functions:
                continue
            calls += 1
            if not published and function not in EXEMPT:
                unpublished.append(f"{function}: {call.group(1)} {call.group(2)}")
    return calls, unpublished


def generated_shapes() -> dict[str, str]:
    native = next(iter(_HLE_NATIVE_IDS))
    imports = _assembly([
        {"symbol": "marshalled", "boundary_class": "HLE_DIRECT"},
        {"symbol": "direct", "boundary_class": "HLE_DIRECT"},
        {"symbol": native, "boundary_class": "HLE_NATIVE"},
        {"symbol": "trapped", "boundary_class": "UNSUPPORTED"},
    ], stub_mode=False, marshal_symbols=frozenset({"marshalled"}))
    math = [*math_thunk({"symbol": next(iter(_UNARY))}, ("float",)),
            *math_thunk({"symbol": "atan2"}, ("double", "double"))]
    gl = _register_gl_thunk({"symbol": "glUniform1f", "return_class": "void"},
                            ("GLint", "GLfloat"))
    return {
        "imports": imports,
        "math": "\n".join(math),
        "gl": "\n".join(gl),
        "jni": _jni_assembly([{"thunk_symbol": "sr_jni", "slot": 0}]),
        "trace": TRACE_MACRO,
        "reverse": _reverse_templates() + _reverse_assembly([{"symbol": "exported"}]),
    }


class GuestSpPublicationTests(unittest.TestCase):
    def test_runtime_assembly_publishes_before_host_calls(self) -> None:
        sources = sorted(path for folder in RUNTIME_ASSEMBLY
                         for path in (ROOT / "native" / folder).glob("*.S"))
        self.assertIn(ROOT / "native/sr_runtime/sr_entry.S", sources)
        total = 0
        for source in sources:
            calls, unpublished = audit(source.read_text())
            total += calls
            self.assertEqual(unpublished, [], source.relative_to(ROOT))
        self.assertGreater(total, 10)

    def test_every_generated_thunk_shape_publishes_before_host_calls(self) -> None:
        for name, assembly in generated_shapes().items():
            with self.subTest(shape=name):
                calls, unpublished = audit(assembly)
                self.assertGreater(calls, 0)
                self.assertEqual(unpublished, [])

    def test_late_wrong_base_or_inherited_publication_is_rejected(self) -> None:
        late = ".type f, %function\nf:\n    bl host\n    str w27, [x15, #SR_CTX_GUEST_SP]\n.size f, .-f"
        wrong_base = ".type g, %function\ng:\n    str w27, [x16, #SR_CTX_GUEST_SP]\n    blr x16\n.size g, .-g"
        inherited = (".type h, %function\nh:\n    str w27, [x15, #SR_CTX_GUEST_SP]\n    ret\n"
                     ".size h, .-h\n.type k, %function\nk:\n    bl host\n.size k, .-k")
        macro = (".macro M name\n.type \\name, %function\n\\name:\n    bl \\helper\n"
                 ".size \\name, .-\\name\n.endm")
        tail = (".type t, %function\nt:\n    b 1f\n1:  b sr_enter_guest\n.size t, .-t\n"
                ".type sr_enter_guest, %function\nsr_enter_guest:\n    ret\n.size sr_enter_guest, .-sr_enter_guest")
        self.assertEqual(audit(late), (1, ["f: bl host"]))
        self.assertEqual(audit(tail), (1, ["t: b sr_enter_guest"]))
        self.assertEqual(audit(wrong_base), (1, ["g: blr x16"]))
        self.assertEqual(audit(inherited), (1, ["k: bl host"]))
        self.assertEqual(audit(macro), (1, ["M: bl \\helper"]))


if __name__ == "__main__":
    unittest.main()
