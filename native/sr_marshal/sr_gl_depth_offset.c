/* Polygon offset units scaled to the depth buffer, linked only with
 * "gl_depth_offset_bits" in the product profile.
 *
 * One glPolygonOffset unit is the smallest step of the bound depth buffer. An
 * engine that computes units for a 16-bit buffer therefore gets 1/256 of the
 * offset it wants on the 24-bit buffers of current GPUs. Surfaces drawn again
 * after a depth-only pass then fail the depth test and leave holes. The linker
 * redirects this library's calls here (--wrap). */
#include <GLES2/gl2.h>

void __real_glPolygonOffset(GLfloat, GLfloat);

__attribute__((visibility("hidden")))
void __wrap_glPolygonOffset(GLfloat factor, GLfloat units) {
    GLint bits = 0;
    glGetIntegerv(GL_DEPTH_BITS, &bits);
    /* Drivers step a 32-bit float buffer by about 2^-24 near the far plane. */
    if (bits > 24) bits = 24;
    if (bits > SR_GL_DEPTH_OFFSET_BITS) units *= (GLfloat)(1 << (bits - SR_GL_DEPTH_OFFSET_BITS));
    __real_glPolygonOffset(factor, units);
}
