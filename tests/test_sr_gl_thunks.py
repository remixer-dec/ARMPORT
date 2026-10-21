"""Execute the emitted guest/host PCS bridge, including hostile native clobbers."""
from __future__ import annotations

import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.sr_boundary import PROTOTYPES
from armport.sr_thunkgen import _assembly, _direct_c, _register_gl_arguments


def gl_entry(symbol):
    prototype = PROTOTYPES[symbol]
    return dict(symbol=symbol, prototype_header=prototype.header,
                boundary_class="HLE_DIRECT", errno="preserve",
                parameters=[dict(**{"class": "f32_softfp" if kind in {"GLfloat", "GLclampf"}
                                    else "int32"}) for kind, _ in prototype.parameters],
                return_class="void" if prototype.return_type == "void" else "int32")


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
        wrapper = r'''
.text
.global invoke_bridge
.type invoke_bridge,%function
invoke_bridge:
 stp x29,x30,[sp,#-208]!
 mov x29,sp
 stp x19,x20,[sp,#16]
 stp x21,x22,[sp,#32]
 stp x23,x24,[sp,#48]
 stp x25,x26,[sp,#64]
 stp x27,x28,[sp,#80]
 stp q4,q5,[sp,#96]
 stp q6,q7,[sp,#128]
 mov x19,x0
 mov x20,x1
 mov x21,x2
 mov x22,x3
 mov x15,x21
 mov w10,#0xabcd
 mov w27,#0x1230
 mov x28,#0x5670
 movi v4.16b,#0x14
 movi v5.16b,#0x25
 movi v6.16b,#0x36
 movi v7.16b,#0x47
 ldp w0,w1,[x20]
 ldp w2,w3,[x20,#8]
 blr x19
 stp w0,w1,[x22]
 str w10,[x22,#8]
 cmp x15,x21
 cset w9,eq
 str w9,[x22,#12]
 stp q4,q5,[x22,#16]
 stp q6,q7,[x22,#48]
 stp w27,w28,[x22,#80]
 ldp q4,q5,[sp,#96]
 ldp q6,q7,[sp,#128]
 ldp x19,x20,[sp,#16]
 ldp x21,x22,[sp,#32]
 ldp x23,x24,[sp,#48]
 ldp x25,x26,[sp,#64]
 ldp x27,x28,[sp,#80]
 ldp x29,x30,[sp],#208
 ret
.size invoke_bridge,.-invoke_bridge
.section .note.GNU-stack,"",%progbits
'''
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
