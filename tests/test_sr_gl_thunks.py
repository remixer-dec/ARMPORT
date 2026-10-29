"""Execute the emitted guest/host PCS bridge, including hostile native clobbers."""
from __future__ import annotations

import platform
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from armport.sr_boundary import (
    PROTOTYPES, Prototype, _import_entry,
    generate_prototype_proof,
)
from armport.sr_thunkgen import _assembly, _direct_c, _register_gl_arguments
from tests.sr_boundary_fixtures import import_ledger


def gl_entry(symbol):
    prototype = PROTOTYPES[symbol]
    return dict(symbol=symbol, prototype_header=prototype.header,
                boundary_class="HLE_DIRECT", errno="preserve",
                parameters=[dict(**{"class": "f32_softfp" if kind in {"GLfloat", "GLclampf"}
                                    else "int32"}) for kind, _ in prototype.parameters],
                return_class="void" if prototype.return_type == "void" else "int32")


# This cohort is declared before building or executing any fixture. Its complete
# import set must pass; executable results never narrow the accepted category.
GLES_SCALAR_ADDITIONS = (
    "glBlendColor", "glBlendEquationSeparate", "glBlendFuncSeparate", "glClearDepthf",
    "glClearStencil", "glColorMask", "glDepthRangef", "glDisableVertexAttribArray",
    "glFinish", "glFrontFace", "glGetError", "glPolygonOffset", "glStencilFunc",
    "glStencilFuncSeparate", "glStencilMask", "glStencilOp", "glStencilOpSeparate",
)


class SrGlesScalarContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="sr-gles-contract-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.ledger = import_ledger(Path(cls.temporary.name), GLES_SCALAR_ADDITIONS)
        cls.entries = [e for e in cls.ledger["entries"] if e["kind"] == "import"]

    def test_all_imports_construct_and_share_proved_scalar_admission(self):
        self.assertEqual({e["symbol"] for e in self.entries}, set(GLES_SCALAR_ADDITIONS))
        for entry in self.entries:
            self.assertEqual(entry["boundary_class"], "HLE_DIRECT")
            self.assertEqual(entry["errno"], "preserve")
            self.assertIsNotNone(_register_gl_arguments(entry), entry["symbol"])
        proof = generate_prototype_proof(self.ledger)
        self.assertIn("#include <GLES2/gl2.h>", proof)
        for symbol in GLES_SCALAR_ADDITIONS:
            self.assertIn(f"= &{symbol};", proof)
        color = next(e for e in self.entries if e["symbol"] == "glBlendColor")
        self.assertEqual([p["class"] for p in color["parameters"]], ["f32_softfp"]*4)

    def test_alias_types_generalize_and_unsupported_shapes_fail_closed(self):
        # A clamp typedef has the same PCS as GLfloat. Unsupported widths,
        # pointers, stack arguments and FP returns cannot enter this bridge.
        for c_type, result, count, accepted in (
            ("GLclampf", "void", 2, True), ("GLfloat", "void", 4, True),
            ("GLfloat", "void", 5, False), ("GLintptr", "void", 1, False),
            ("GLfloat *", "void", 1, False), ("GLdouble", "void", 1, False),
            ("GLfloat", "GLfloat", 1, False),
        ):
            prototype = Prototype("GLES2/gl2.h", result,
                                  tuple((c_type, f"p{i}") for i in range(count)))
            with patch.dict(PROTOTYPES, {"fixture_gl": prototype}):
                entry = _import_entry("fixture_gl", ["independent.so"], "HLE_DIRECT", prototype)
                self.assertEqual(_register_gl_arguments(entry) is not None, accepted, (c_type, result, count))
        for entry in self.entries:
            for field, bad in (("prototype_header", "GLES2/gl2ext.h"),
                               ("boundary_class", "HLE_MARSHAL"), ("errno", "guest_errno"),
                               ("return_class", "f64_softfp")):
                self.assertIsNone(_register_gl_arguments({**entry, field: bad}))
            if entry["parameters"]:
                changed = {**entry, "parameters": [{"class": "gptr(in,object)"}, *entry["parameters"][1:]]}
                self.assertIsNone(_register_gl_arguments(changed))

    @unittest.skipUnless(platform.machine() == "aarch64", "native AArch64 bridge")
    def test_complete_cohort_executes_against_independent_native_providers(self):
        fixture = Path("native/sr_thunk/tests")
        full = _assembly(self.entries, stub_mode=False,
                         marshal_symbols=frozenset(GLES_SCALAR_ADDITIONS))
        full = full.replace("sr_thunk_", "sr_full_").replace("sr_marshal_hostcall_", "sr_hostcall_")
        with tempfile.TemporaryDirectory(prefix="sr-gles-execute-") as temporary:
            root = Path(temporary)
            for name, source in (("thin.S", _assembly(self.entries, stub_mode=False)),
                                 ("full.S", full), ("calls.c", _direct_c("independent.so", self.entries))):
                (root / name).write_text(source)
            command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                       "-ffunction-sections", "-fdata-sections", "-Inative/sr_runtime",
                       *(str(root / name) for name in ("thin.S", "full.S", "calls.c")),
                       str(fixture / "gles_scalar_invoke.S"), str(fixture / "gles_scalar_contracts.c"),
                       "-Wl,--gc-sections", "-o", str(root / "gate")]
            compiled = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            executed = subprocess.run([str(root / "gate")], capture_output=True, text=True, timeout=30)
            self.assertEqual(executed.returncode, 0, executed.stderr)


class SrRegisterGlThunkTests(unittest.TestCase):
    def test_selection_generalizes_and_rejects_unsafe_near_misses(self):
        for symbol in ("glBindBuffer", "glClearColor", "glUniform1f", "glDrawArrays",
                       "glDepthMask", "glCreateShader", "glCreateProgram"):
            entry = gl_entry(symbol)
            self.assertIsNotNone(_register_gl_arguments(entry), symbol)
            for field, value in (("errno", "guest_errno"), ("boundary_class", "HLE_NATIVE"),
                                 ("prototype_header", "unknown.h")):
                changed = {**entry, field: value}
                self.assertIsNone(_register_gl_arguments(changed), (symbol, field))
        for symbol in ("glDrawElements", "glUniformMatrix4fv", "glFramebufferTexture2D",
                       "glBufferData", "eglSwapBuffers", "sinf"):
            self.assertIsNone(_register_gl_arguments(gl_entry(symbol)), symbol)
        changed = gl_entry("glUniform1f")
        changed["parameters"][1]["class"] = "int32"
        self.assertIsNone(_register_gl_arguments(changed))
        entry = gl_entry("glBindBuffer")
        overlay = _assembly([entry], stub_mode=False, marshal_symbols=frozenset({"glBindBuffer"}))
        self.assertIn("SR_DIRECT_THUNK sr_thunk_glBindBuffer, sr_marshal_hostcall_glBindBuffer", overlay)
        self.assertIn("SR_TRAP_THUNK sr_thunk_glBindBuffer", _assembly([entry], stub_mode=True))

    @unittest.skipUnless(platform.machine() == "aarch64", "native AArch64 bridge")
    def test_emitted_bridge_matches_full_wrapper_and_preserves_guest_registers(self):
        entries = [gl_entry(s) for s in ("glBindBuffer", "glClearColor", "glUniform1f",
                                        "glDrawArrays", "glDepthMask", "glCreateShader")]
        # The reference uses the original frame and generated C hostcall. Keep
        # both versions linked to the same native targets, not an instruction
        # simulator or a separately handwritten optimized implementation.
        thin = _assembly(entries, stub_mode=False)
        full = _assembly(entries, stub_mode=False,
                         marshal_symbols=frozenset(e["symbol"] for e in entries))
        full = full.replace("sr_thunk_", "sr_full_").replace("sr_marshal_hostcall_", "sr_hostcall_")
        wrapper = Path('native/sr_thunk/tests/gles_scalar_invoke.S').read_text()
        harness = r'''
#include "sr_runtime.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>
static uint32_t seen[4], calls;
static void touch(void) {
 ++calls;
 __asm__ volatile("movi v4.16b,#0xa5\nmovi v5.16b,#0xb6\n"
                  "movi v6.16b,#0xc7\nmovi v7.16b,#0xd8\n"
                  "mov x10,#0\nmov x15,#0" ::: "v4","v5","v6","v7","x10","x15");
}
static uint32_t bits(float f) { uint32_t r;memcpy(&r,&f,4);return r; }
void glBindBuffer(uint32_t a,uint32_t b) { seen[0]=a;seen[1]=b;touch(); }
void glClearColor(float a,float b,float c,float d) {
 seen[0]=bits(a);seen[1]=bits(b);seen[2]=bits(c);seen[3]=bits(d);touch();
}
void glUniform1f(uint32_t a,float b) { seen[0]=a;seen[1]=bits(b);touch(); }
void glDrawArrays(uint32_t a,uint32_t b,uint32_t c) {
 seen[0]=a;seen[1]=b;seen[2]=c;touch();
}
void glDepthMask(uint8_t a) { seen[0]=a;touch(); }
uint32_t glCreateShader(uint32_t a) { seen[0]=a;touch();return a^0xabcdef01; }
int sr_rt_window_readable(uint32_t a,uint32_t n) { (void)a;(void)n;assert(0);return 0; }
int sr_rt_window_writable(uint32_t a,uint32_t n) { (void)a;(void)n;assert(0);return 0; }
int sr_rt_capture_host_errno(void) { assert(0);return 0; }
typedef void (*bridge)(void);
struct output { uint32_t result[2],lr,ctx_ok;unsigned char vectors[64];uint32_t sp,window; };
extern void invoke_bridge(bridge,const uint32_t *,struct sr_thread_context *,struct output *);
'''
        for entry in entries:
            symbol = entry["symbol"]
            harness += f"extern void sr_thunk_{symbol}(void),sr_full_{symbol}(void);\n"
        harness += "int main(void) {\nbridge thin[]={" + ",".join("sr_thunk_" + e["symbol"] for e in entries) + "};\n"
        harness += "bridge full[]={" + ",".join("sr_full_" + e["symbol"] for e in entries) + "};\n"
        harness += r'''
 const uint32_t inputs[][4]={{0x8892,0xfedcba98,0,0},{0x80000000,0x7fc12345,0x3f800000,0x3f000000},
 {0xffffffff,0x3e800000,0,0},{4,0xffffffff,123,0},{0xdeadbe81,0,0,0},{0x8b31,0,0,0}};
 for(unsigned i=0;i<6;++i) {
  struct sr_thread_context context={0};struct output a={0},b={0};uint32_t reference[4];
  context.errno_slot_address=UINT64_MAX;
  memset(seen,0,sizeof(seen));invoke_bridge(full[i],inputs[i],&context,&a);memcpy(reference,seen,sizeof(seen));
  memset(seen,0,sizeof(seen));invoke_bridge(thin[i],inputs[i],&context,&b);
  assert(memcmp(reference,seen,sizeof(seen))==0);
  for(unsigned j=0;j<(i==0?2:i==1?4:i==2?2:i==3?3:1);++j)
   assert(seen[j]==(i==4?(inputs[i][j]&255):inputs[i][j]));
  assert(memcmp(&a,&b,sizeof(a))==0 && b.lr==0xabcd && b.ctx_ok==1);
  assert(b.result[0]==(i==5?(inputs[i][0]^0xabcdef01):0) && b.result[1]==0);
  assert(b.sp==0x1230 && b.window==0x5670 && context.guest_sp==0x1230);
  for(unsigned j=0;j<64;++j)assert(b.vectors[j]==(unsigned char)(0x14+(j/16)*0x11));
 }
 assert(calls==12);return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix="sr-register-gl-") as temporary:
            root = Path(temporary)
            for name, source in (("thin.S", thin), ("full.S", full), ("invoke.S", wrapper),
                                 ("calls.c", _direct_c("independent.so", entries)), ("test.c", harness)):
                (root / name).write_text(source)
            result = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                     "-ffunction-sections", "-fdata-sections", "-Inative/sr_runtime",
                                     *(str(root / n) for n in ("thin.S", "full.S", "invoke.S", "calls.c", "test.c")),
                                     "-Wl,--gc-sections", "-o", str(root / "gate")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run([str(root / "gate")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            with (root / "gate").open("rb") as stream:
                table = ELFFile(stream).get_section_by_name(".symtab")
                symbols = {s.name: int(s["st_size"]) for s in table.iter_symbols()}
            for entry in entries:
                symbol = entry["symbol"]
                self.assertLess(symbols["sr_thunk_" + symbol], symbols["sr_full_" + symbol])


if __name__ == "__main__":
    unittest.main()
