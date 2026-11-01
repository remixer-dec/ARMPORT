/* Keep JNI in the frontend's original native owner. The SR runtime service
 * may instead be supplied by a launcher DSO through the existing sr_rt ABI. */
#include "sr_marshal.h"
#include <jni.h>

JNIEXPORT jint JNICALL Java_org_armport_runtime_SrEgl_nativeEvent(
        JNIEnv *env, jclass cls, jint event, jlong display, jlong context, jlong share) {
    (void)env; (void)cls;
    if (display <= 0 || context < 0 || share < 0 ||
            (uint64_t)display > UINTPTR_MAX || (uint64_t)context > UINTPTR_MAX ||
            (uint64_t)share > UINTPTR_MAX) return SR_TRAP_IMPORT_UNIMPLEMENTED;
    return (jint)sr_rt_gl_frontend_event((unsigned)event, (uintptr_t)display,
                                       (uintptr_t)context, (uintptr_t)share);
}
