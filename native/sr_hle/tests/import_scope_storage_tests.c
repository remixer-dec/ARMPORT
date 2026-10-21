#include "sr_hle_internal.h"
#include "sr_tls29.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SR_SCOPE_REAL_RUNTIME
static _Thread_local void *slots[SR_TLS29_SLOTS];
static _Thread_local int native_enabled;
#else
/* Compile only sr_thread.c with the fixture Android API query. All loader,
 * helper ABI validation and per-thread slot code remain production code. */
extern int sr_thread_initialize(void);
int android_get_device_api_level(void) { return atoi(getenv("TEST_DEVICE_API")); }
#endif
static int mode;
static pthread_barrier_t barrier;
static int outer_target, inner_target, fallback_target;

/* Optional runtime service, with the same per-thread slot lifetime as the
 * real helper. Its first publication can happen inside an open scope. */
#ifndef SR_SCOPE_REAL_RUNTIME
void **sr_rt_native_tls_slots(void) { return native_enabled ? slots : NULL; }
#endif

static void *worker(void *unused) {
    (void)unused;
#ifndef SR_SCOPE_REAL_RUNTIME
    native_enabled = mode == 1;
#endif
    for (unsigned i = 0; i < 128; ++i) {
        void *learned = NULL;
        struct sr_host_import_scope outer = {
            .symbol = "outer", .target = &outer_target, .learned = &learned};
        sr_hle_import_enter(&outer);
#ifndef SR_SCOPE_REAL_RUNTIME
        if (mode == 2) native_enabled = 1;
#endif
        pthread_barrier_wait(&barrier);
        assert(sr_hle_import_target("different", &fallback_target) == &fallback_target);
        /* An unclaimed inner scope must not discard its unclaimed parent. */
        struct sr_host_import_scope inner = {.symbol = "inner", .target = &inner_target};
        sr_hle_import_enter(&inner);
        sr_hle_import_leave(&inner);
        assert(sr_hle_import_target("outer", &fallback_target) == &outer_target);
        assert(learned == &fallback_target);
        assert(sr_hle_import_target("outer", &fallback_target) == &fallback_target);
        inner = (struct sr_host_import_scope){.symbol = "inner", .target = &inner_target};
        sr_hle_import_enter(&inner);
        assert(sr_hle_import_target("inner", &fallback_target) == &inner_target);
        sr_hle_import_leave(&inner);
        assert(sr_hle_import_target("outer", &fallback_target) == &fallback_target);
        sr_hle_import_leave(&outer);
    }
    void **thread_slots = sr_rt_native_tls_slots();
    if (thread_slots != NULL) {
        struct sr_host_import_scope empty = {0}, actual;
        assert(thread_slots[SR_TLS29_SLOT_HLE_IMPORT_READY] == thread_slots);
        memcpy(&actual, thread_slots + SR_TLS29_SLOT_HLE_IMPORT_SCOPE, sizeof(actual));
        assert(actual.symbol == empty.symbol && actual.target == empty.target &&
               actual.claimed == empty.claimed && actual.learned == empty.learned);
        assert(!thread_slots[SR_TLS29_SLOT_THREAD_CONTEXT] && !thread_slots[SR_TLS29_SLOT_MOD_THREAD_STATE]);
    }
    return NULL;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    mode = atoi(argv[1]);
    assert(mode >= 0 && mode <= 2);
#ifdef SR_SCOPE_REAL_RUNTIME
    assert(!sr_thread_initialize());
    assert((sr_rt_native_tls_slots() != NULL) == mode);
#endif
    assert(!pthread_barrier_init(&barrier, NULL, 4));
    /* Reuse the same native threads, then exit and create new ones. The
       slots may never retain an expired native scope's stack address. */
    for (unsigned round = 0; round < 2; ++round) {
        pthread_t threads[4];
        for (unsigned i = 0; i < 4; ++i) assert(!pthread_create(threads + i, NULL, worker, NULL));
        for (unsigned i = 0; i < 4; ++i) assert(!pthread_join(threads[i], NULL));
        assert(!sr_hle_import_scope_open());
    }
    assert(!pthread_barrier_destroy(&barrier));
    puts("scope_storage=PASS threads=8 scopes=3072 nesting=PASS migration=PASS");
    return 0;
}
