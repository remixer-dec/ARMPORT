/* EGL binding (D-LX-4). SDL owns the display, config, window surface and
 * context; the game's EGL imports are linked to these __wrap_ entries
 * (ld --wrap, importer libraries only) and receive exactly those objects.
 * The game keeps its Android control flow: it enumerates configs, creates
 * a surface and context, makes them current on its render thread and swaps.
 * Destroy/terminate only release the game's claim; SDL destroys at exit. */
#include "sr_platform.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t egl_boolean;
#define EGL_FALSE 0U
#define EGL_TRUE 1U
#define EGL_BAD_MATCH 0x3009
#define EGL_BAD_PARAMETER 0x300C

/* Real EGL, resolved from libEGL by the runtime owner's own link. */
extern egl_boolean eglInitialize(void *, int32_t *, int32_t *);
extern egl_boolean eglGetConfigAttrib(void *, void *, int32_t, int32_t *);
extern egl_boolean eglMakeCurrent(void *, void *, void *, void *);
extern egl_boolean eglQuerySurface(void *, void *, int32_t, int32_t *);
extern egl_boolean eglSwapBuffers(void *, void *);

static struct {
    pthread_mutex_t lock;
    void *display, *config, *surface, *context;
    int surface_claimed, context_claimed;
} egl = {.lock = PTHREAD_MUTEX_INITIALIZER};

void sr_platform_bind_egl(void *display, void *config, void *surface, void *context) {
    pthread_mutex_lock(&egl.lock);
    egl.display = display;
    egl.config = config;
    egl.surface = surface;
    egl.context = context;
    pthread_mutex_unlock(&egl.lock);
}

static void require_bound(const char *name) {
    if (egl.display == NULL || egl.config == NULL || egl.surface == NULL || egl.context == NULL)
        sr_platform_fail("EGL_UNBOUND", name);
}

static void require_display(void *display, const char *name) {
    require_bound(name);
    if (display != egl.display) sr_platform_fail("EGL_FOREIGN_DISPLAY", name);
}

/* Any native display id selects the SDL display. */
SR_PLATFORM_API void *__wrap_eglGetDisplay(void *native_display) {
    (void)native_display;
    require_bound("eglGetDisplay");
    return egl.display;
}

SR_PLATFORM_API egl_boolean __wrap_eglInitialize(void *display, int32_t *major, int32_t *minor) {
    require_display(display, "eglInitialize");
    return eglInitialize(display, major, minor);  /* idempotent on an initialized display */
}

SR_PLATFORM_API egl_boolean __wrap_eglTerminate(void *display) {
    require_display(display, "eglTerminate");
    return EGL_TRUE;
}

/* The game selects among enumerated configs; only SDL's config can back the
 * SDL surface, so it is the single config offered. */
SR_PLATFORM_API egl_boolean __wrap_eglGetConfigs(void *display, void **configs, int32_t size,
                                                 int32_t *count) {
    require_display(display, "eglGetConfigs");
    if (count == NULL) return EGL_FALSE;
    if (configs == NULL) { *count = 1; return EGL_TRUE; }
    if (size < 1) { *count = 0; return EGL_TRUE; }
    configs[0] = egl.config;
    *count = 1;
    return EGL_TRUE;
}

SR_PLATFORM_API egl_boolean __wrap_eglGetConfigAttrib(void *display, void *config,
                                                      int32_t attribute, int32_t *value) {
    require_display(display, "eglGetConfigAttrib");
    if (config != egl.config) sr_platform_fail("EGL_FOREIGN_CONFIG", "eglGetConfigAttrib");
    return eglGetConfigAttrib(display, config, attribute, value);
}

SR_PLATFORM_API void *__wrap_eglCreateWindowSurface(void *display, void *config, void *window,
                                                    const int32_t *attributes) {
    (void)attributes;
    require_display(display, "eglCreateWindowSurface");
    if (config != egl.config) sr_platform_fail("EGL_FOREIGN_CONFIG", "eglCreateWindowSurface");
    if (window != sr_platform_window()) sr_platform_fail("EGL_FOREIGN_WINDOW", "eglCreateWindowSurface");
    pthread_mutex_lock(&egl.lock);
    int claimed = egl.surface_claimed;
    egl.surface_claimed = 1;
    pthread_mutex_unlock(&egl.lock);
    /* Android allows one surface per window at a time. */
    if (claimed) sr_platform_fail("EGL_SURFACE_ALREADY_CLAIMED", "eglCreateWindowSurface");
    return egl.surface;
}

SR_PLATFORM_API egl_boolean __wrap_eglDestroySurface(void *display, void *surface) {
    require_display(display, "eglDestroySurface");
    if (surface != egl.surface) sr_platform_fail("EGL_FOREIGN_SURFACE", "eglDestroySurface");
    pthread_mutex_lock(&egl.lock);
    egl.surface_claimed = 0;
    pthread_mutex_unlock(&egl.lock);
    return EGL_TRUE;
}

SR_PLATFORM_API void *__wrap_eglCreateContext(void *display, void *config, void *share,
                                              const int32_t *attributes) {
    (void)attributes;
    require_display(display, "eglCreateContext");
    if (config != egl.config) sr_platform_fail("EGL_FOREIGN_CONFIG", "eglCreateContext");
    if (share != NULL) sr_platform_fail("EGL_SHARED_CONTEXT", "eglCreateContext");
    pthread_mutex_lock(&egl.lock);
    int claimed = egl.context_claimed;
    egl.context_claimed = 1;
    pthread_mutex_unlock(&egl.lock);
    if (claimed) sr_platform_fail("EGL_CONTEXT_ALREADY_CLAIMED", "eglCreateContext");
    return egl.context;
}

SR_PLATFORM_API egl_boolean __wrap_eglDestroyContext(void *display, void *context) {
    require_display(display, "eglDestroyContext");
    if (context != egl.context) sr_platform_fail("EGL_FOREIGN_CONTEXT", "eglDestroyContext");
    pthread_mutex_lock(&egl.lock);
    egl.context_claimed = 0;
    pthread_mutex_unlock(&egl.lock);
    return EGL_TRUE;
}

SR_PLATFORM_API egl_boolean __wrap_eglMakeCurrent(void *display, void *draw, void *read,
                                                  void *context) {
    require_display(display, "eglMakeCurrent");
    if ((draw != NULL && draw != egl.surface) || (read != NULL && read != egl.surface) ||
        (context != NULL && context != egl.context))
        sr_platform_fail("EGL_FOREIGN_OBJECT", "eglMakeCurrent");
    return eglMakeCurrent(display, draw, read, context);
}

SR_PLATFORM_API egl_boolean __wrap_eglQuerySurface(void *display, void *surface,
                                                   int32_t attribute, int32_t *value) {
    require_display(display, "eglQuerySurface");
    if (surface != egl.surface) sr_platform_fail("EGL_FOREIGN_SURFACE", "eglQuerySurface");
    return eglQuerySurface(display, surface, attribute, value);
}

SR_PLATFORM_API egl_boolean __wrap_eglSwapBuffers(void *display, void *surface) {
    require_display(display, "eglSwapBuffers");
    if (surface != egl.surface) sr_platform_fail("EGL_FOREIGN_SURFACE", "eglSwapBuffers");
    return eglSwapBuffers(display, surface);
}
