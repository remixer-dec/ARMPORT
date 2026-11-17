/* SR-W0 fake libGLESv2.so: the three census data-upload entries read every
   byte they are given, exactly as a driver copying client memory would. */

#include "w0_gl.h"

#define SR_W0_EXPORT __attribute__((visibility("default")))

static struct sr_w0_gl_record records[SR_W0_ENTRY_COUNT];

uint64_t sr_w0_fnv1a(const void *data, uint64_t size) {
    const volatile uint8_t *bytes = data;
    uint64_t hash = UINT64_C(0xcbf29ce484222325);
    for (uint64_t index = 0; index < size; ++index) {
        hash ^= bytes[index];
        hash *= UINT64_C(0x100000001b3);
    }
    return hash;
}

SR_W0_EXPORT const unsigned char *glGetString(GLenum name) {
    if (name == 0x1f02) return (const unsigned char *)"OpenGL ES 2.0 W0";
    if (name == 0x1f03) return (const unsigned char *)"";
    return 0;
}

SR_W0_EXPORT void glGetIntegerv(GLenum name, GLint *value) {
    if (name == 0x0cf5) *value = 4; /* GL_UNPACK_ALIGNMENT */
}

static uint32_t pixel_bytes(GLenum format, GLenum type) {
    if (type == SR_W0_GL_UNSIGNED_SHORT_5_6_5)
        return format == SR_W0_GL_RGB ? 2u : 0u;
    if (type == SR_W0_GL_UNSIGNED_SHORT_4_4_4_4 || type == SR_W0_GL_UNSIGNED_SHORT_5_5_5_1)
        return format == SR_W0_GL_RGBA ? 2u : 0u;
    if (type != SR_W0_GL_UNSIGNED_BYTE) return 0;
    switch (format) {
    case SR_W0_GL_ALPHA: case SR_W0_GL_LUMINANCE: return 1;
    case SR_W0_GL_LUMINANCE_ALPHA: return 2;
    case SR_W0_GL_RGB: return 3;
    case SR_W0_GL_RGBA: return 4;
    default: return 0;
    }
}

static void record(enum sr_w0_gl_entry entry, const void *data, int64_t size,
                   int32_t width, int32_t height, uint32_t error) {
    struct sr_w0_gl_record *value = &records[entry];
    value->calls += 1;
    value->data = data;
    value->size = size;
    value->width = width;
    value->height = height;
    value->error = error;
    value->digest = error == 0 && data != 0 ? sr_w0_fnv1a(data, (uint64_t)size) : 0;
}

SR_W0_EXPORT void glTexImage2D(GLenum target, GLint level, GLint internalformat,
                               GLsizei width, GLsizei height, GLint border,
                               GLenum format, GLenum type, const void *pixels) {
    (void)target; (void)level; (void)internalformat;
    const uint32_t bpp = pixel_bytes(format, type);
    if (bpp == 0) { record(SR_W0_TEX_IMAGE_2D, pixels, 0, width, height, SR_W0_GL_INVALID_ENUM); return; }
    if (width < 0 || height < 0 || border != 0) {
        record(SR_W0_TEX_IMAGE_2D, pixels, 0, width, height, SR_W0_GL_INVALID_VALUE);
        return;
    }
    /* GL_UNPACK_ALIGNMENT is the default 4. */
    const int64_t row = (int64_t)width * bpp;
    const int64_t stride = (row + 3) & ~INT64_C(3);
    const int64_t size = height == 0 ? 0 : stride * (height - 1) + row;
    record(SR_W0_TEX_IMAGE_2D, pixels, pixels == 0 ? 0 : size, width, height, 0);
}

SR_W0_EXPORT void glCompressedTexImage2D(GLenum target, GLint level, GLenum internalformat,
                                         GLsizei width, GLsizei height, GLint border,
                                         GLsizei image_size, const void *data) {
    (void)target; (void)level; (void)internalformat;
    if (width < 0 || height < 0 || border != 0 || image_size < 0) {
        record(SR_W0_COMPRESSED_TEX_IMAGE_2D, data, 0, width, height, SR_W0_GL_INVALID_VALUE);
        return;
    }
    record(SR_W0_COMPRESSED_TEX_IMAGE_2D, data, image_size, width, height, 0);
}

SR_W0_EXPORT void glBufferData(GLenum target, GLsizeiptr size, const void *data, GLenum usage) {
    (void)target; (void)usage;
    if (size < 0) { record(SR_W0_BUFFER_DATA, data, size, 0, 0, SR_W0_GL_INVALID_VALUE); return; }
    record(SR_W0_BUFFER_DATA, data, size, 0, 0, 0);
}

SR_W0_EXPORT const struct sr_w0_gl_record *sr_w0_fake_gl_record(int entry) {
    return entry >= 0 && entry < SR_W0_ENTRY_COUNT ? &records[entry] : 0;
}
