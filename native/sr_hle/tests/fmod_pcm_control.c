/* Bounded native playback control for PCM captured before the OpenSL boundary. */
#include <SLES/OpenSLES.h>
#include <SLES/OpenSLES_Android.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

struct playback {
    uint8_t *bytes;
    size_t size, position;
    unsigned queued, calls;
    uint64_t previous, max_gap;
    pthread_mutex_t lock;
    pthread_cond_t done;
};
static void fill(SLAndroidSimpleBufferQueueItf queue, struct playback *p) {
    if (p->position >= p->size) return;
    size_t size = p->size - p->position;
    if (size > 2048) size = 2048;
    if ((*queue)->Enqueue(queue, p->bytes + p->position, size) != SL_RESULT_SUCCESS) abort();
    p->position += size;
    ++p->queued;
}
static void callback(SLAndroidSimpleBufferQueueItf queue, void *opaque) {
    struct playback *p = opaque;
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    uint64_t now = (uint64_t)t.tv_sec * 1000000000U + t.tv_nsec;
    pthread_mutex_lock(&p->lock);
    if (p->previous && now - p->previous > p->max_gap) p->max_gap = now - p->previous;
    p->previous = now;
    ++p->calls;
    --p->queued;
    fill(queue, p);
    if (!p->queued) pthread_cond_signal(&p->done);
    pthread_mutex_unlock(&p->lock);
}
int main(int argc, char **argv) {
    if (argc != 2) return 64;
    FILE *file = fopen(argv[1], "rb");
    if (!file) return 2;
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    rewind(file);
    if (size <= 0 || size > 2 * 1024 * 1024 || size % 4) return 2;
    struct playback p = {.size = size, .lock = PTHREAD_MUTEX_INITIALIZER,
                         .done = PTHREAD_COND_INITIALIZER};
    p.bytes = malloc(size);
    if (!p.bytes || fread(p.bytes, 1, size, file) != (size_t)size) return 2;
    fclose(file);
    SLObjectItf engine_object, mix, player;
    SLEngineItf engine;
    SLPlayItf play;
    SLAndroidSimpleBufferQueueItf queue;
#define CHECK(call) do { SLresult r = (call); if (r) { printf("CONTROL_ERROR result=%u\n", r); return 3; } } while (0)
    CHECK(slCreateEngine(&engine_object, 0, NULL, 0, NULL, NULL));
    CHECK((*engine_object)->Realize(engine_object, SL_BOOLEAN_FALSE));
    CHECK((*engine_object)->GetInterface(engine_object, SL_IID_ENGINE, &engine));
    CHECK((*engine)->CreateOutputMix(engine, &mix, 0, NULL, NULL));
    CHECK((*mix)->Realize(mix, SL_BOOLEAN_FALSE));
    SLDataLocator_AndroidSimpleBufferQueue source_locator = {SL_DATALOCATOR_ANDROIDSIMPLEBUFFERQUEUE, 4};
    SLDataFormat_PCM format = {SL_DATAFORMAT_PCM, 2, 24000000, 16, 16,
        SL_SPEAKER_FRONT_LEFT | SL_SPEAKER_FRONT_RIGHT, SL_BYTEORDER_LITTLEENDIAN};
    SLDataSource source = {&source_locator, &format};
    SLDataLocator_OutputMix sink_locator = {SL_DATALOCATOR_OUTPUTMIX, mix};
    SLDataSink sink = {&sink_locator, NULL};
    SLInterfaceID iid = SL_IID_ANDROIDSIMPLEBUFFERQUEUE;
    SLboolean required = SL_BOOLEAN_TRUE;
    CHECK((*engine)->CreateAudioPlayer(engine, &player, &source, &sink, 1, &iid, &required));
    CHECK((*player)->Realize(player, SL_BOOLEAN_FALSE));
    CHECK((*player)->GetInterface(player, SL_IID_PLAY, &play));
    CHECK((*player)->GetInterface(player, iid, &queue));
    CHECK((*queue)->RegisterCallback(queue, callback, &p));
    for (unsigned i = 0; i < 4; ++i) fill(queue, &p);
    CHECK((*play)->SetPlayState(play, SL_PLAYSTATE_PLAYING));
    struct timespec limit;
    clock_gettime(CLOCK_REALTIME, &limit);
    limit.tv_sec += 20;
    pthread_mutex_lock(&p.lock);
    while (p.queued) {
        if (pthread_cond_timedwait(&p.done, &p.lock, &limit)) break;
    }
    unsigned remaining = p.queued;
    pthread_mutex_unlock(&p.lock);
    CHECK((*play)->SetPlayState(play, SL_PLAYSTATE_STOPPED));
    (*player)->Destroy(player);
    (*mix)->Destroy(mix);
    (*engine_object)->Destroy(engine_object);
    printf("NATIVE_PCM_CONTROL callbacks=%u max_gap_us=%llu remaining=%u\n",
           p.calls, (unsigned long long)(p.max_gap / 1000), remaining);
    free(p.bytes);
    return remaining ? 4 : 0;
}
