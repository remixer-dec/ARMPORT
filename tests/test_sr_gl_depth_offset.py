from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).parents[1] / "native/sr_marshal/sr_gl_depth_offset.c"
GL = """typedef int GLint; typedef float GLfloat; typedef unsigned GLenum;
#define GL_DEPTH_BITS 0x0D56
void glGetIntegerv(GLenum, GLint *);
"""
DRIVER = """#include <GLES2/gl2.h>
#include <stdio.h>
#include <stdlib.h>
static int bits;
void glGetIntegerv(GLenum name, GLint *out) { if (name == GL_DEPTH_BITS) *out = bits; }
void glPolygonOffset(GLfloat, GLfloat);
int main(int argc, char **argv) {
    for (int i = 1; i < argc; ++i) { bits = atoi(argv[i]); glPolygonOffset(2, 6.5535f); }
}
"""
REAL = """#include <GLES2/gl2.h>
#include <stdio.h>
void glPolygonOffset(GLfloat factor, GLfloat units) { printf("%g %.1f\\n", factor, units); }
"""


@unittest.skipUnless(shutil.which("gcc"), "needs a C compiler")
class GlDepthOffsetTests(unittest.TestCase):
    def test_units_written_for_16_bits_keep_their_size_in_deeper_buffers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "GLES2").mkdir()
            (root / "GLES2/gl2.h").write_text(GL)
            (root / "main.c").write_text(DRIVER)
            (root / "real.c").write_text(REAL)
            subprocess.run(["gcc", "-Wall", "-Wextra", "-Werror", "-I", temporary, "-DSR_GL_DEPTH_OFFSET_BITS=16",
                            "-Wl,--wrap=glPolygonOffset", str(root / "main.c"), str(root / "real.c"), str(SOURCE),
                            "-o", str(root / "gate")], check=True)
            out = subprocess.run([str(root / "gate"), "0", "16", "24", "32"], capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout.split("\n")[:4], ["2 6.6", "2 6.6", "2 1677.7", "2 1677.7"])


if __name__ == "__main__":
    unittest.main()
