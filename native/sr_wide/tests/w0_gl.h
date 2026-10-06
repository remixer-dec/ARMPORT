/* SR-W0 shared declarations for the fake GL driver, the mod hook, and the
   runner.  GL scalar types follow the LP64 Khronos definitions. */

#ifndef SR_W0_GL_H
#define SR_W0_GL_H

#include <stdint.h>

typedef unsigned int GLenum;
typedef int GLint;
typedef int GLsizei;
typedef intptr_t GLsizeiptr;

#define SR_W0_GL_ALPHA 0x1906u
#define SR_W0_GL_RGB 0x1907u
#define SR_W0_GL_RGBA 0x1908u
#define SR_W0_GL_LUMINANCE 0x1909u
#define SR_W0_GL_LUMINANCE_ALPHA 0x190Au
#define SR_W0_GL_UNSIGNED_BYTE 0x1401u
#define SR_W0_GL_UNSIGNED_SHORT_4_4_4_4 0x8033u
#define SR_W0_GL_UNSIGNED_SHORT_5_5_5_1 0x8034u
#define SR_W0_GL_UNSIGNED_SHORT_5_6_5 0x8363u
#define SR_W0_GL_TEXTURE_2D 0x0DE1u
#define SR_W0_GL_ARRAY_BUFFER 0x8892u
#define SR_W0_GL_STATIC_DRAW 0x88E4u
#define SR_W0_GL_ETC1_RGB8 0x8D64u
#define SR_W0_GL_INVALID_ENUM 0x0500u
#define SR_W0_GL_INVALID_VALUE 0x0501u

enum sr_w0_gl_entry {
    SR_W0_TEX_IMAGE_2D = 0,
    SR_W0_COMPRESSED_TEX_IMAGE_2D = 1,
    SR_W0_BUFFER_DATA = 2,
    SR_W0_ENTRY_COUNT = 3,
};

/* What the fake driver observed on its most recent call of one entry. */
struct sr_w0_gl_record {
    uint64_t calls;
    const void *data;
    int64_t size;          /* bytes read from data (glBufferData: the argument) */
    int32_t width;
    int32_t height;
    uint32_t error;        /* 0 or the GL error the driver would raise */
    uint32_t reserved;
    uint64_t digest;       /* FNV-1a 64 of every byte read */
};

/* What the mod's hooks observed; slots are counted per entry. */
struct sr_w0_mod_stats {
    uint64_t intercepted[SR_W0_ENTRY_COUNT];
    uint64_t substituted[SR_W0_ENTRY_COUNT];
    const void *last_game_pointer[SR_W0_ENTRY_COUNT];
    int64_t last_game_size[SR_W0_ENTRY_COUNT];
    uint32_t patched_slots[SR_W0_ENTRY_COUNT];
    uint32_t relro_slots;
};

uint64_t sr_w0_fnv1a(const void *data, uint64_t size);

void glTexImage2D(GLenum target, GLint level, GLint internalformat, GLsizei width,
                  GLsizei height, GLint border, GLenum format, GLenum type, const void *pixels);
void glCompressedTexImage2D(GLenum target, GLint level, GLenum internalformat, GLsizei width,
                            GLsizei height, GLint border, GLsizei image_size, const void *data);
void glBufferData(GLenum target, GLsizeiptr size, const void *data, GLenum usage);

#endif
