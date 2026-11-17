/* Low-frequency product observations. No guest memory or GL state is changed. */
#include "sr_runtime.h"
#include <errno.h>
#include <pthread.h>
#include <time.h>

#if (defined(__ANDROID__) && defined(SR_ENABLE_LIVE_LOG)) || defined(SR_LIVE_TEST)
#define SR_LIVE_SURFACES 32
struct sr_live_surface {
    uint32_t display, surface;
    uint64_t calls, frames, failed;
};
static pthread_mutex_t sr_live_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t sr_live_once = PTHREAD_ONCE_INIT;
static struct sr_live_surface sr_live_surfaces[SR_LIVE_SURFACES];
static unsigned sr_live_count;
static uint64_t sr_live_sequence, sr_live_high_water;
static int sr_live_overflow;

static uint64_t sr_live_monotonic_ns(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

void sr_live_swap(uint32_t display, uint32_t surface, int succeeded) {
    const int saved_errno = errno;
    pthread_mutex_lock(&sr_live_lock);
    unsigned index;
    for (index = 0; index < sr_live_count; ++index)
        if (sr_live_surfaces[index].display == display && sr_live_surfaces[index].surface == surface) break;
    if (index == sr_live_count) {
        if (sr_live_count == SR_LIVE_SURFACES) {
            sr_live_overflow = 1;
            pthread_mutex_unlock(&sr_live_lock);
            errno = saved_errno;
            return;
        }
        ++sr_live_count;
        sr_live_surfaces[index].display = display;
        sr_live_surfaces[index].surface = surface;
    }
    struct sr_live_surface *entry = &sr_live_surfaces[index];
    ++entry->calls;
    if (succeeded) ++entry->frames; else ++entry->failed;
    pthread_mutex_unlock(&sr_live_lock);
    errno = saved_errno;
}

/* Called once per second, independently of swaps so pauses/loading are measured. */
void sr_live_sample(void) {
    const int saved_errno = errno;
    struct sr_heap_stats heap;
    sr_heap_get_stats(&heap);
    pthread_mutex_lock(&sr_live_lock);
    const uint64_t now = sr_live_monotonic_ns();
    if (heap.committed_bytes > sr_live_high_water) sr_live_high_water = heap.committed_bytes;
    sr_log(SR_LOG_INFO, "SR-LIVE sample seq=%llu monotonic_ns=%llu committed_bytes=%llu committed_high_water_bytes=%llu usable_bytes=%llu live_allocations=%llu surfaces=%u overflow=%d",
           (unsigned long long)++sr_live_sequence, (unsigned long long)now,
           (unsigned long long)heap.committed_bytes, (unsigned long long)sr_live_high_water,
           (unsigned long long)heap.usable_bytes, (unsigned long long)heap.live_allocations,
           sr_live_count, sr_live_overflow);
    for (unsigned index = 0; index < sr_live_count; ++index) {
        const struct sr_live_surface *entry = &sr_live_surfaces[index];
        sr_log(SR_LOG_INFO, "SR-LIVE frames seq=%llu monotonic_ns=%llu display=%u surface=%u calls=%llu frames=%llu failed=%llu",
               (unsigned long long)sr_live_sequence, (unsigned long long)now, entry->display, entry->surface,
               (unsigned long long)entry->calls, (unsigned long long)entry->frames,
               (unsigned long long)entry->failed);
    }
    pthread_mutex_unlock(&sr_live_lock);
    errno = saved_errno;
}

static void *sr_live_worker(void *unused) {
    (void)unused;
    for (;;) {
        sr_live_sample();
        struct timespec delay = {.tv_sec = 1, .tv_nsec = 0};
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
    }
    return NULL;
}

static void sr_live_initialize(void) {
    pthread_t worker;
    int result = pthread_create(&worker, NULL, sr_live_worker, NULL);
    if (result == 0) result = pthread_detach(worker);
    if (result != 0) sr_log(SR_LOG_ERROR, "SR-LIVE error reason=WORKER_START_FAILED status=%d", result);
}

void sr_live_start(void) {
    const int saved_errno = errno;
    int result = pthread_once(&sr_live_once, sr_live_initialize);
    if (result != 0) sr_log(SR_LOG_ERROR, "SR-LIVE error reason=ONCE_FAILED status=%d", result);
    errno = saved_errno;
}
#else
void sr_live_start(void) {}
void sr_live_swap(uint32_t display, uint32_t surface, int succeeded) {
    (void)display; (void)surface; (void)succeeded;
}
void sr_live_sample(void) {}
#endif
