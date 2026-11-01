/* A calling-thread EGL provider for the real frontend JNI entry point. No GL
 * storage is used by these lifecycle-only Java tests. Storage/permissions are
 * checked by gl_owned_pointer_tests.c against the actual SR window. */
#include "sr_marshal.h"
#include <jni.h>
#include <errno.h>

static _Thread_local void *display, *context;
void *eglGetCurrentContext(void) { return context; }
void *eglGetCurrentDisplay(void) { return context ? display : NULL; }
JNIEXPORT void JNICALL Java_SrEglFrontendTest_setCurrent(
        JNIEnv *env,jclass cls,jlong d,jlong c) {
    (void)env;(void)cls;display=(void *)(uintptr_t)d;context=(void *)(uintptr_t)c;
}
void *sr_rt_window_base(void) { return NULL; }
int sr_rt_window_readable(uint32_t a,uint32_t n) { (void)a;(void)n;return 0; }
int sr_rt_window_writable(uint32_t a,uint32_t n) { (void)a;(void)n;return 0; }
int sr_rt_window_commit(uint32_t a,uint32_t b,int p) { (void)a;(void)b;(void)p;return EINVAL; }
int sr_rt_window_release(uint32_t a,uint32_t b) { (void)a;(void)b;return EINVAL; }
