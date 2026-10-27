"""GLES ABI classes and data shapes shared by construction and admission.

Only fixed width GLES scalars belong here. Pointer-sized offsets, pointers,
handles and extension types require their own checked conversion contracts.
"""

from dataclasses import dataclass
from types import MappingProxyType


GL_SCALAR_CLASSES = MappingProxyType({
    "GLenum": "int32",
    "GLuint": "int32",
    "GLint": "int32",
    "GLsizei": "int32",
    "GLbitfield": "int32",
    "GLboolean": "int32",
    "GLfloat": "f32_softfp",
    "GLclampf": "f32_softfp",
})


@dataclass(frozen=True, slots=True)
class UniformArray:
    scalar: str
    components: int
    matrix: bool = False

    @property
    def parameter_types(self) -> tuple[str, ...]:
        return ("GLint", "GLsizei", *(("GLboolean",) if self.matrix else ()),
                f"const {self.scalar} *")

    @property
    def pointer_index(self) -> int:
        return 3 if self.matrix else 2

    @property
    def element_bytes(self) -> int:
        return 4 * self.components


# The complete GLES2 family, including existing imports, shares one span rule.
# The names only select public API signatures; extent is semantic count × shape.
GL_UNIFORM_ARRAYS = MappingProxyType({
    **{f"glUniform{width}{suffix}v": UniformArray(scalar, width)
       for suffix, scalar in (("f", "GLfloat"), ("i", "GLint"))
       for width in range(1, 5)},
    **{f"glUniformMatrix{width}fv": UniformArray("GLfloat", width * width, True)
       for width in range(2, 5)},
})


@dataclass(frozen=True, slots=True)
class PixelReadback:
    parameter_types: tuple[str, ...] = (
        "GLint", "GLint", "GLsizei", "GLsizei", "GLenum", "GLenum", "void *")
    pointer_index: int = 6


GL_PIXEL_READBACKS = MappingProxyType({"glReadPixels": PixelReadback()})

# These APIs return storage owned by GL, never a native address that can be
# narrowed into a guest pointer. D4 owns their process-wide leases.
GL_OWNED_POINTERS = MappingProxyType({
    "glGetString": ("GLES2/gl2.h", "const GLubyte *", ("GLenum",)),
    "glMapBufferOES": ("GLES2/gl2ext.h", "void *", ("GLenum", "GLenum")),
    "glUnmapBufferOES": ("GLES2/gl2ext.h", "GLboolean", ("GLenum",)),
    "glGetBufferPointervOES": ("GLES2/gl2ext.h", "void", ("GLenum", "GLenum", "void **")),
})

# Storage sizes, not a promise that a context accepts a format/type pair.
# The provider retains validation/conversion and implementation read formats.
GL_PIXEL_COMPONENTS = MappingProxyType({
    0x1901: 1,  # STENCIL_INDEX
    0x1902: 1,  # DEPTH_COMPONENT
    0x1903: 1,  # RED
    0x1906: 1,  # ALPHA
    0x1907: 3,  # RGB
    0x1908: 4,  # RGBA
    0x1909: 1,  # LUMINANCE
    0x190A: 2,  # LUMINANCE_ALPHA
    0x8227: 2,  # RG
    0x8228: 2,  # RG_INTEGER
    0x80E1: 4,  # BGRA_EXT
    0x84F9: 1,  # DEPTH_STENCIL (packed types)
    0x8D94: 1,  # RED_INTEGER
    0x8D98: 3,  # RGB_INTEGER
    0x8D99: 4,  # RGBA_INTEGER
})
GL_PIXEL_SCALAR_BYTES = MappingProxyType({
    0x1400: 1, 0x1401: 1,  # BYTE, UNSIGNED_BYTE
    0x1402: 2, 0x1403: 2,  # SHORT, UNSIGNED_SHORT
    0x1404: 4, 0x1405: 4,  # INT, UNSIGNED_INT
    0x1406: 4,             # FLOAT
    0x140B: 2, 0x8D61: 2, # HALF_FLOAT, HALF_FLOAT_OES
})
GL_PIXEL_PACKED_BYTES = MappingProxyType({
    0x8032: 1, 0x8362: 1,  # UNSIGNED_BYTE_3_3_2, _2_3_3_REV
    0x8363: 2, 0x8364: 2,  # UNSIGNED_SHORT_5_6_5, _5_6_5_REV
    0x8033: 2, 0x8365: 2,  # UNSIGNED_SHORT_4_4_4_4, _4_4_4_4_REV_EXT
    0x8034: 2, 0x8366: 2,  # UNSIGNED_SHORT_5_5_5_1, _1_5_5_5_REV_EXT
    0x8035: 4, 0x8367: 4,  # UNSIGNED_INT_8_8_8_8, _8_8_8_8_REV
    0x8036: 4, 0x8368: 4,  # UNSIGNED_INT_10_10_10_2, _2_10_10_10_REV
    0x8C3B: 4, 0x8C3E: 4,  # UNSIGNED_INT_10F_11F_11F_REV, _5_9_9_9_REV
    0x84FA: 4, 0x8DAD: 8,  # UNSIGNED_INT_24_8, FLOAT_32_UNSIGNED_INT_24_8_REV
})
