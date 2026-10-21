/* libthreadbooster.so: per-thread pointer slots in native ELF TLS (sr_tls29.h).
 * Built for API 29 with -fno-emulated-tls by build-android.sh. */
#include "sr_tls29.h"

#define SR_TLS29_EXPORT __attribute__((visibility("default")))

static _Thread_local void *slots[SR_TLS29_SLOTS];

SR_TLS29_EXPORT unsigned sr_tls29_abi(void) {
    return SR_TLS29_ABI;
}

SR_TLS29_EXPORT void **sr_tls29_slots(void) {
    return slots;
}
