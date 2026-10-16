/* Diagnostic-only native OpenSL observation. Preserve every API argument and
 * result; capture bounded PCM bytes and enqueue timing from one probe player. */
#define _GNU_SOURCE
#include <SLES/OpenSLES.h>
#include <SLES/OpenSLES_Android.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static SLresult (*real_create)(SLObjectItf *, SLuint32, const SLEngineOption *,
                              SLuint32, const SLInterfaceID *, const SLboolean *);
static struct SLObjectItf_ engine_object_table, player_object_table;
static struct SLEngineItf_ engine_table;
static struct SLAndroidSimpleBufferQueueItf_ queue_table;
static SLresult (*engine_get)(SLObjectItf, const SLInterfaceID, void *);
static SLresult (*player_get)(SLObjectItf, const SLInterfaceID, void *);
static SLresult (*player_create)(SLEngineItf, SLObjectItf *, SLDataSource *,
                                SLDataSink *, SLuint32, const SLInterfaceID *,
                                const SLboolean *);
static SLresult (*enqueue)(SLAndroidSimpleBufferQueueItf, const void *, SLuint32);
static pthread_mutex_t observation_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned sequence, captured;
static uint64_t previous;
static int pcm_fd = -1;

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000U + t.tv_nsec;
}

static SLresult observe_enqueue(SLAndroidSimpleBufferQueueItf self,
                               const void *buffer, SLuint32 size) {
    const uint64_t now = now_ns();
    pthread_mutex_lock(&observation_lock);
    unsigned nonzero = 0;
    if (size <= 65536) {
        const int16_t *samples = buffer;
        for (unsigned i = 0; i < size / 2; ++i) nonzero += samples[i] != 0;
        if (pcm_fd >= 0 && captured + size <= 2 * 1024 * 1024) {
            const ssize_t written = write(pcm_fd, buffer, size);
            if (written != (ssize_t)size) abort();
            captured += size;
        }
    }
    const unsigned seq = ++sequence;
    const uint64_t gap = previous ? (now - previous) / 1000 : 0;
    previous = now;
    pthread_mutex_unlock(&observation_lock);
    SLresult result = enqueue(self, buffer, size);
    printf("PCM_ENQUEUE seq=%u bytes=%u gap_us=%llu nonzero=%u result=%u\n",
           seq, size, (unsigned long long)gap, nonzero, result);
    return result;
}

static SLresult observe_player_get(SLObjectItf self, const SLInterfaceID iid, void *out) {
    SLresult result = player_get(self, iid, out);
    if (result == SL_RESULT_SUCCESS && !memcmp(iid, SL_IID_ANDROIDSIMPLEBUFFERQUEUE, sizeof(*iid))) {
        SLAndroidSimpleBufferQueueItf host = *(SLAndroidSimpleBufferQueueItf *)out;
        queue_table = **host;
        enqueue = queue_table.Enqueue;
        queue_table.Enqueue = observe_enqueue;
        *(const struct SLAndroidSimpleBufferQueueItf_ **)host = &queue_table;
    }
    return result;
}

static SLresult observe_player_create(SLEngineItf self, SLObjectItf *out,
                                     SLDataSource *source, SLDataSink *sink,
                                     SLuint32 count, const SLInterfaceID *ids,
                                     const SLboolean *required) {
    SLDataFormat_PCM *format = source->pFormat;
    if (format && format->formatType == SL_DATAFORMAT_PCM)
        printf("PCM_FORMAT channels=%u rate_millihz=%u bits=%u container_bits=%u endian=%u\n",
               format->numChannels, format->samplesPerSec, format->bitsPerSample,
               format->containerSize, format->endianness);
    SLresult result = player_create(self, out, source, sink, count, ids, required);
    if (result == SL_RESULT_SUCCESS) {
        player_object_table = ***out;
        player_get = player_object_table.GetInterface;
        player_object_table.GetInterface = observe_player_get;
        *(const struct SLObjectItf_ **)*out = &player_object_table;
    }
    return result;
}

static SLresult observe_engine_get(SLObjectItf self, const SLInterfaceID iid, void *out) {
    SLresult result = engine_get(self, iid, out);
    if (result == SL_RESULT_SUCCESS && !memcmp(iid, SL_IID_ENGINE, sizeof(*iid))) {
        SLEngineItf host = *(SLEngineItf *)out;
        engine_table = **host;
        player_create = engine_table.CreateAudioPlayer;
        engine_table.CreateAudioPlayer = observe_player_create;
        *(const struct SLEngineItf_ **)host = &engine_table;
    }
    return result;
}

static SLresult observe_create(SLObjectItf *out, SLuint32 options_count,
                               const SLEngineOption *options, SLuint32 count,
                               const SLInterfaceID *ids, const SLboolean *required) {
    const char *path = getenv("SR_PROBE_PCM");
    if (path) pcm_fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (path && pcm_fd < 0) abort();
    SLresult result = real_create(out, options_count, options, count, ids, required);
    if (result == SL_RESULT_SUCCESS) {
        engine_object_table = ***out;
        engine_get = engine_object_table.GetInterface;
        engine_object_table.GetInterface = observe_engine_get;
        *(const struct SLObjectItf_ **)*out = &engine_object_table;
    }
    return result;
}

__attribute__((visibility("default")))
void *dlsym(void *handle, const char *name) {
    /* Android publishes dlsym in LIBC; dlvsym resolves the actual loader entry
     * without recursively calling this observer. Android API 24 is required. */
    void *(*next)(void *, const char *) = dlvsym(RTLD_NEXT, "dlsym", "LIBC");
    if (!next) abort();
    void *result = next(handle, name);
    if (!strcmp(name, "slCreateEngine") && result) {
        real_create = result;
        return observe_create;
    }
    return result;
}
