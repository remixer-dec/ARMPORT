#include "sr_marshal.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <netdb.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr, "import check line %d: %s\n", __LINE__, #v); abort(); } } while (0)
typedef void (*import_call)(unsigned, struct sr_marshal_frame *);
static import_call caller_a, caller_b;
static uint8_t *window;
static _Thread_local struct sr_marshal_frame nested;
static _Atomic unsigned shader_calls, clock_a_calls, clock_b_calls, read_calls, lock_calls;
static unsigned once_calls, once_callbacks, free_calls;
static unsigned init_calls;
static FILE *stream;
static struct addrinfo *native_graph;
static int (*previous_lock)(pthread_mutex_t *);
static int (*previous_init)(pthread_mutex_t *, const pthread_mutexattr_t *);
static int (*previous_once)(pthread_once_t *, void (*)(void));
static void (*game_once)(void);

/* Inspect actual loader relocations. No fake route table or mocked resolver. */
static void **slot(void *handle, const char *symbol) {
    struct link_map *map;
    CHECK(dlinfo(handle, RTLD_DI_LINKMAP, &map) == 0);
    const char *strings = NULL;
    Elf64_Sym *symbols = NULL;
    Elf64_Rela *relocations = NULL;
    size_t bytes = 0;
    for (Elf64_Dyn *d = map->l_ld; d->d_tag != DT_NULL; ++d) {
        if (d->d_tag == DT_STRTAB) strings = (void *)d->d_un.d_ptr;
        if (d->d_tag == DT_SYMTAB) symbols = (void *)d->d_un.d_ptr;
        if (d->d_tag == DT_RELA) relocations = (void *)d->d_un.d_ptr;
        if (d->d_tag == DT_RELASZ) bytes = d->d_un.d_val;
    }
    CHECK(strings && symbols && relocations);
    for (size_t i = 0; i < bytes / sizeof(*relocations); ++i) {
        Elf64_Rela *r = &relocations[i];
        if (!strcmp(strings + symbols[ELF64_R_SYM(r->r_info)].st_name, symbol))
            return (void **)(map->l_addr + r->r_offset);
    }
    CHECK(0); return NULL;
}

static void *patch(void *handle, const char *name, void *replacement) {
    void **address = slot(handle, name);
    return __atomic_exchange_n(address, replacement, __ATOMIC_ACQ_REL);
}

static int clock_b(clockid_t id, struct timespec *value) {
    CHECK(id == CLOCK_MONOTONIC && value);
    ++clock_b_calls; value->tv_sec = 123; value->tv_nsec = 456; return 0;
}

static int clock_a(clockid_t id, struct timespec *value) {
    CHECK(id == CLOCK_MONOTONIC && value);
    ++clock_a_calls;
    struct sr_marshal_frame inner = nested;
    caller_b(SR_MARSHAL_OP_CLOCK_GETTIME, &inner);
    CHECK(inner.status == 0);
    value->tv_sec = 789; value->tv_nsec = 12; return 0;
}

static void shader(uint32_t object, int32_t count, const char *const *strings,
                   const int32_t *lengths) {
    CHECK(object == 19 && count == 1 && strings && strings[0]);
    CHECK((uintptr_t)strings < (uintptr_t)window ||
          (uintptr_t)strings >= (uintptr_t)window + 2 * 1024 * 1024);
    CHECK(!strcmp(strings[0], "sky") && (!lengths || lengths[0] == 3));
    ++shader_calls;
    struct sr_marshal_frame inner = nested;
    caller_a(SR_MARSHAL_OP_CLOCK_GETTIME, &inner);
    CHECK(inner.status == 0);
}

static size_t read_hook(void *buffer, size_t size, size_t count, FILE *file) {
    CHECK(buffer == window + 0x5300 && size == 1 && count == 3 && file == stream);
    ++read_calls; return fread(buffer, size, count, file);
}

static int lock_hook(pthread_mutex_t *mutex) {
    CHECK((uintptr_t)mutex < (uintptr_t)window ||
          (uintptr_t)mutex >= (uintptr_t)window + 2 * 1024 * 1024);
    ++lock_calls; return previous_lock(mutex);
}

static int init_hook(pthread_mutex_t *mutex, const pthread_mutexattr_t *attribute) {
    ++init_calls;
    struct sr_marshal_frame f = nested;
    f.core[0] = 0x55a0; f.core[1] = 0;
    caller_b(SR_MARSHAL_OP_PTHREAD_MUTEX_LOCK, &f);
    CHECK(!f.status && !f.result[0]);
    caller_b(SR_MARSHAL_OP_PTHREAD_MUTEX_UNLOCK, &f);
    caller_b(SR_MARSHAL_OP_PTHREAD_MUTEX_DESTROY, &f);
    CHECK(!f.status && !f.result[0]);
    return previous_init(mutex, attribute);
}

static void once_callback(void) { ++once_callbacks; game_once(); }
static int once_hook(pthread_once_t *control, void (*callback)(void)) {
    CHECK(control && callback && (uintptr_t)callback > UINT32_MAX);
    ++once_calls; game_once = callback; return previous_once(control, once_callback);
}

static int address_hook(const char *node, const char *service, const struct addrinfo *hints,
                        struct addrinfo **output) {
    CHECK(!strcmp(node, "127.0.0.1") && !strcmp(service, "80") && !hints);
    int result = getaddrinfo(node, service, hints, output);
    CHECK(result == 0 && *output); native_graph = *output; return result;
}
static void free_hook(struct addrinfo *graph) {
    CHECK(graph == native_graph); ++free_calls; freeaddrinfo(graph);
}

struct worker { struct sr_marshal_frame frame; };
static void *clock_worker(void *opaque) {
    struct worker *worker = opaque;
    nested = worker->frame;
    for (unsigned i = 0; i < 20; ++i) {
        struct sr_marshal_frame f = worker->frame;
        caller_a(SR_MARSHAL_OP_CLOCK_GETTIME, &f);
        CHECK(!f.status && !f.result[0]);
        int32_t seconds; memcpy(&seconds, window + f.core[1], 4);
        CHECK(seconds == 789);
    }
    return NULL;
}

void sr_test_caller_imports(uint8_t *memory, struct sr_thread_context *context) {
    window = memory;
    void *a = dlopen(SR_TEST_IMPORT_DIRECTORY "/caller_a.so", RTLD_NOW | RTLD_LOCAL);
    void *b = dlopen(SR_TEST_IMPORT_DIRECTORY "/caller_b.so", RTLD_NOW | RTLD_LOCAL);
    if (!a || !b) { fprintf(stderr, "dlopen: %s\n", dlerror()); abort(); }
    caller_a = (import_call)dlsym(a, "sr_test_import");
    caller_b = (import_call)dlsym(b, "sr_test_import"); CHECK(caller_a && caller_b);
    unsigned slots = 0;
    /* These two DSOs deliberately retain the original caller cohort. New
     * operation families have independent providers and must not extend it. */
#define CHECK_SLOT(name, symbol) \
    if (SR_MARSHAL_OP_##name <= SR_MARSHAL_OP_GL_SHADER_SOURCE) { \
        CHECK(slot(a, #symbol) && slot(b, #symbol)); ++slots; \
    }
    SR_MARSHAL_IMPORTS(CHECK_SLOT)
#undef CHECK_SLOT
    CHECK(slots == SR_MARSHAL_OP_GL_SHADER_SOURCE);
    struct sr_marshal_frame f = {.window = window, .context = context, .guest_sp = 0x8000};
    f.core[0] = CLOCK_MONOTONIC; f.core[1] = 0x5400; nested = f;
    patch(a, "clock_gettime", clock_a); patch(b, "clock_gettime", clock_b);
    caller_a(SR_MARSHAL_OP_CLOCK_GETTIME, &f);
    CHECK(!f.status && clock_a_calls == 1 && clock_b_calls == 1);
    /* A different symbol and caller nest through independently patched slots. */
    void *old_shader = patch(a, "glShaderSource", shader);
    memcpy(window + 0x5200, "sky", 4);
    uint32_t text = 0x5200; memcpy(window + 0x5100, &text, 4);
    f.core[0] = 19; f.core[1] = 1; f.core[2] = 0x5100; f.core[3] = 0;
    caller_a(SR_MARSHAL_OP_GL_SHADER_SOURCE, &f);
    CHECK(!f.status && shader_calls == 1);
    caller_b(SR_MARSHAL_OP_GL_SHADER_SOURCE, &f); CHECK(shader_calls == 1);
    patch(a, "glShaderSource", NULL); /* unresolved slot uses direct native fallback */
    caller_a(SR_MARSHAL_OP_GL_SHADER_SOURCE, &f); CHECK(!f.status && shader_calls == 1);
    patch(a, "glShaderSource", shader);
    caller_a(SR_MARSHAL_OP_GL_SHADER_SOURCE, &f); CHECK(shader_calls == 2);
    patch(a, "glShaderSource", old_shader);

    stream = tmpfile(); CHECK(stream && fwrite("abc", 1, 3, stream) == 3);
    rewind(stream); uint32_t file = sr_rt_marshal_file_borrow(&f, stream); CHECK(file);
    patch(a, "fread", read_hook);
    f.core[0] = 0x5300; f.core[1] = 1; f.core[2] = 3; f.core[3] = file;
    caller_a(SR_MARSHAL_OP_FREAD, &f);
    CHECK(!f.status && f.result[0] == 3 && read_calls == 1 && !memcmp(window + 0x5300, "abc", 3));
    CHECK(sr_rt_marshal_file_close(stream) == 0);
    previous_lock = (void *)patch(a, "pthread_mutex_lock", lock_hook);
    f.core[0] = 0x5500; memset(window + 0x5500, 0, 4);
    caller_a(SR_MARSHAL_OP_PTHREAD_MUTEX_LOCK, &f);
    CHECK(!f.status && !f.result[0] && lock_calls == 1); /* excludes side-table locks */
    caller_a(SR_MARSHAL_OP_PTHREAD_MUTEX_UNLOCK, &f); CHECK(!f.result[0]);
    caller_a(SR_MARSHAL_OP_PTHREAD_MUTEX_DESTROY, &f); CHECK(!f.result[0]);
    previous_init = (void *)patch(a, "pthread_mutex_init", init_hook);
    f.core[0] = 0x55b0; f.core[1] = 0;
    caller_a(SR_MARSHAL_OP_PTHREAD_MUTEX_INIT, &f);
    CHECK(!f.status && !f.result[0] && init_calls == 1);
    caller_a(SR_MARSHAL_OP_PTHREAD_MUTEX_DESTROY, &f); CHECK(!f.result[0]);
    previous_once = (void *)patch(a, "pthread_once", once_hook);
    f.core[0] = 0x5510; f.core[1] = 0x1000;
    caller_a(SR_MARSHAL_OP_PTHREAD_ONCE, &f);
    caller_a(SR_MARSHAL_OP_PTHREAD_ONCE, &f);
    CHECK(!f.status && !f.result[0] && once_calls == 2 && once_callbacks == 1);
    patch(a, "getaddrinfo", address_hook); patch(a, "freeaddrinfo", free_hook);
    memcpy(window + 0x5520, "127.0.0.1", 10); memcpy(window + 0x5530, "80", 3);
    f.core[0] = 0x5520; f.core[1] = 0x5530; f.core[2] = 0; f.core[3] = 0x5540;
    caller_a(SR_MARSHAL_OP_GETADDRINFO, &f); CHECK(!f.status && !f.result[0]);
    memcpy(&f.core[0], window + 0x5540, 4);
    caller_a(SR_MARSHAL_OP_FREEADDRINFO, &f); CHECK(!f.status && free_calls == 1);
    caller_a(SR_MARSHAL_OP_FREEADDRINFO, &f); CHECK(f.status == SR_TRAP_HANDLE_INVALID && free_calls == 1);

    struct sr_thread_context contexts[2] = {*context, *context};
    struct worker workers[2]; pthread_t threads[2];
    for (unsigned i = 0; i < 2; ++i) {
        contexts[i].errno_slot_address = 0x5600 + i * 16;
        workers[i].frame = (struct sr_marshal_frame){.window = window, .context = &contexts[i],
            .core = {CLOCK_MONOTONIC, 0x5700 + i * 16, 0, 0}};
        CHECK(!pthread_create(&threads[i], NULL, clock_worker, &workers[i]));
    }
    for (unsigned i = 0; i < 2; ++i) CHECK(!pthread_join(threads[i], NULL));
    dlclose(b); dlclose(a);
    printf("caller imports PASS slots=%u importers=2 native_shapes=8 nested=PASS threads=2\n", slots);
}
