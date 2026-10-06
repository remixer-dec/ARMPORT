/* SR-W0 Linux gate: wide asset data at the GL boundary.

   Loads the two original-named proof libraries (real SR-C3 runtime and
   window, generated D2/D4 MBExp thunks), enters the census GL data-upload
   thunks from a synthetic recompiled caller, and lets a per-caller GOT hook
   on libMBExpMobile.so replace the converted game pointer with a file-backed
   asset mapped above 4 GiB. */

#include "sr_runtime.h"
#include "w0_gl.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "SR-W0 check failed at %d: %s\n", __LINE__, #value); exit(1); \
} } while (0)

typedef uint32_t (*guest_call_fn)(uint32_t, const uint32_t[4], uint32_t, void *, void *);
typedef void *(*window_base_fn)(void);
typedef uint32_t (*heap_malloc_fn)(uint64_t);
typedef struct sr_thread_context *(*context_fn)(void);
typedef const struct sr_w0_gl_record *(*record_fn)(int);
typedef int (*install_fn)(const char *);
typedef int (*substitute_fn)(const void *, const void *, int64_t, int32_t, int32_t);
typedef const struct sr_w0_mod_stats *(*stats_fn)(void);
typedef void *(*original_fn)(int);
typedef uintptr_t (*slot_fn)(int);

enum { TEX_EDGE = 4, TEX_BYTES = TEX_EDGE * TEX_EDGE * 4, ETC_BYTES = 8, MESH_BYTES = 48 };
enum { WIDE_EDGE = 256, WIDE_TEX = WIDE_EDGE * WIDE_EDGE * 4,
       WIDE_ETC = (WIDE_EDGE / 4) * (WIDE_EDGE / 4) * 8, WIDE_MESH = 1 << 20 };

static uint8_t *window;
static struct sr_thread_context *context;
static guest_call_fn guest_call_entry;
static record_fn gl_record;

static void *symbol(void *handle, const char *name) {
    void *value = dlsym(handle, name);
    if (value == NULL) { fprintf(stderr, "SR-W0: missing %s\n", name); exit(1); }
    return value;
}

static void fill(uint8_t *bytes, size_t size, uint32_t seed) {
    for (size_t index = 0; index < size; ++index) {
        seed = seed * 1103515245u + 12345u;
        bytes[index] = (uint8_t)(seed >> 16);
    }
}

/* Enter one generated thunk the way translated code does. */
static uint32_t guest_call(uint32_t thunk, const uint32_t core[4], const uint32_t *stack,
                           unsigned count) {
    const uint32_t saved = context->guest_sp;
    const uint32_t sp = (saved - 64u) & ~7u;
    CHECK(sp >= context->stack_low && count <= 8);
    for (unsigned index = 0; index < count; ++index)
        memcpy(window + sp + 4u * index, &stack[index], 4);
    const uint32_t result = guest_call_entry(thunk, core, sp, window, context);
    CHECK(context->guest_sp == sp); /* published before the host call */
    context->guest_sp = saved;
    return result;
}

static void tex_image(uint32_t guest, int32_t edge) {
    const uint32_t core[4] = {SR_W0_GL_TEXTURE_2D, 0, SR_W0_GL_RGBA, (uint32_t)edge};
    const uint32_t stack[5] = {(uint32_t)edge, 0, SR_W0_GL_RGBA, SR_W0_GL_UNSIGNED_BYTE, guest};
    guest_call(SR_W0_TEX_IMAGE_2D, core, stack, 5);
}

static void compressed(uint32_t guest, int32_t edge, int32_t size) {
    const uint32_t core[4] = {SR_W0_GL_TEXTURE_2D, 0, SR_W0_GL_ETC1_RGB8, (uint32_t)edge};
    const uint32_t stack[4] = {(uint32_t)edge, 0, (uint32_t)size, guest};
    guest_call(SR_W0_COMPRESSED_TEX_IMAGE_2D, core, stack, 4);
}

static void buffer_data(uint32_t guest, int32_t size) {
    const uint32_t core[4] = {SR_W0_GL_ARRAY_BUFFER, (uint32_t)size, guest,
                              SR_W0_GL_STATIC_DRAW};
    guest_call(SR_W0_BUFFER_DATA, core, NULL, 0);
}

static const struct sr_w0_gl_record *expect(int entry, const void *data, int64_t size,
                                            uint64_t calls) {
    const struct sr_w0_gl_record *record = gl_record(entry);
    CHECK(record != NULL && record->calls == calls);
    CHECK(record->data == data && record->size == size && record->error == 0);
    CHECK(record->digest == (data == NULL ? 0 : sr_w0_fnv1a(data, (uint64_t)size)));
    return record;
}

static int wide(const void *pointer) {
    const uintptr_t value = (uintptr_t)pointer;
    const uintptr_t low = (uintptr_t)window;
    return value > UINT32_MAX && (value < low || value >= low + (UINT64_C(1) << 32) + SR_WINDOW_HIGH_GUARD);
}

int main(int argc, char **argv) {
    CHECK(argc == 2 && chdir(argv[1]) == 0);
    void *gl = dlopen("./libGLESv2.so", RTLD_NOW | RTLD_NOLOAD);
    CHECK(gl != NULL); /* the runner is itself a direct GL caller */
    void *fmod = dlopen("./libfmodex.so", RTLD_NOW | RTLD_GLOBAL);
    if (fmod == NULL) { fprintf(stderr, "SR-W0: %s\n", dlerror()); return 1; }
    void *mb = dlopen("./libMBExpMobile.so", RTLD_NOW | RTLD_LOCAL);
    if (mb == NULL) { fprintf(stderr, "SR-W0: %s\n", dlerror()); return 1; }
    void *mod = dlopen("./libsr_w0_mod.so", RTLD_NOW | RTLD_LOCAL);
    if (mod == NULL) { fprintf(stderr, "SR-W0: %s\n", dlerror()); return 1; }

    window = ((window_base_fn)symbol(fmod, "sr_rt_window_base"))();
    const heap_malloc_fn heap_malloc = (heap_malloc_fn)symbol(fmod, "sr_rt_heap_malloc");
    context = ((context_fn)symbol(fmod, "sr_rt_thread_context_current"))();
    guest_call_entry = (guest_call_fn)symbol(mb, "sr_w0_guest_call");
    gl_record = (record_fn)symbol(gl, "sr_w0_fake_gl_record");
    const install_fn install = (install_fn)symbol(mod, "sr_w0_mod_install");
    const install_fn uninstall = (install_fn)symbol(mod, "sr_w0_mod_uninstall");
    const substitute_fn substitute = (substitute_fn)symbol(mod, "sr_w0_mod_substitute");
    const struct sr_w0_mod_stats *stats = ((stats_fn)symbol(mod, "sr_w0_mod_stats"))();
    const original_fn original = (original_fn)symbol(mod, "sr_w0_mod_original");
    const slot_fn slot_value = (slot_fn)symbol(mod, "sr_w0_mod_slot_value");
    CHECK(window != NULL && context != NULL && context->errno_slot_address != 0);

    /* Game-side buffers live in the guest heap arena. */
    const uint32_t g_tex = heap_malloc(TEX_BYTES), g_etc = heap_malloc(ETC_BYTES);
    const uint32_t g_mesh = heap_malloc(MESH_BYTES), g_other = heap_malloc(TEX_BYTES);
    CHECK(g_tex >= SR_GUEST_HEAP_LO && g_etc && g_mesh && g_other);
    fill(window + g_tex, TEX_BYTES, 1);
    fill(window + g_etc, ETC_BYTES, 2);
    fill(window + g_mesh, MESH_BYTES, 3);
    fill(window + g_other, TEX_BYTES, 4);
    const uint64_t guest_digest = sr_w0_fnv1a(window + g_tex, TEX_BYTES) ^
        sr_w0_fnv1a(window + g_etc, ETC_BYTES) ^ sr_w0_fnv1a(window + g_mesh, MESH_BYTES);

    /* Mod assets: one file, mapped read-only and private (clean, droppable
       pages), then unlinked; the mapping stays valid. */
    const size_t wide_bytes = WIDE_TEX + WIDE_ETC + WIDE_MESH;
    uint8_t *staging = malloc(wide_bytes);
    CHECK(staging != NULL);
    fill(staging, wide_bytes, 5);
    const int descriptor = open("w0-wide-assets.bin", O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(descriptor >= 0 && write(descriptor, staging, wide_bytes) == (ssize_t)wide_bytes);
    uint8_t *assets = mmap(NULL, wide_bytes, PROT_READ, MAP_PRIVATE, descriptor, 0);
    CHECK(assets != MAP_FAILED && close(descriptor) == 0 && unlink("w0-wide-assets.bin") == 0);
    CHECK(memcmp(assets, staging, wide_bytes) == 0);
    free(staging);
    const uint8_t *wide_tex = assets, *wide_etc = assets + WIDE_TEX;
    const uint8_t *wide_mesh = assets + WIDE_TEX + WIDE_ETC;
    CHECK(wide(wide_tex) && wide(wide_etc) && wide(wide_mesh));
    unsigned cases = 0;

    /* 1. Unhooked: the driver receives the converted game pointers. */
    tex_image(g_tex, TEX_EDGE);
    expect(SR_W0_TEX_IMAGE_2D, window + g_tex, TEX_BYTES, 1);
    compressed(g_etc, TEX_EDGE, ETC_BYTES);
    expect(SR_W0_COMPRESSED_TEX_IMAGE_2D, window + g_etc, ETC_BYTES, 1);
    buffer_data(g_mesh, MESH_BYTES);
    expect(SR_W0_BUFFER_DATA, window + g_mesh, MESH_BYTES, 1);
    ++cases;

    /* 2. A negative guest GLsizeiptr reaches the driver sign-extended. */
    buffer_data(g_mesh, -1);
    CHECK(gl_record(SR_W0_BUFFER_DATA)->size == -1 &&
          gl_record(SR_W0_BUFFER_DATA)->error == SR_W0_GL_INVALID_VALUE);
    ++cases;

    /* 3. Per-caller GOT hook on libMBExpMobile.so (slots already bound). */
    CHECK(install("libMBExpMobile.so") == 0);
    static const char *const names[SR_W0_ENTRY_COUNT] = {
        "glTexImage2D", "glCompressedTexImage2D", "glBufferData"};
    uint32_t patched = 0;
    for (int entry = 0; entry < SR_W0_ENTRY_COUNT; ++entry) {
        CHECK(stats->patched_slots[entry] == 1);
        CHECK(original(entry) == dlsym(gl, names[entry]));
        CHECK(slot_value(entry) != (uintptr_t)original(entry));
        patched += stats->patched_slots[entry];
    }
    CHECK(stats->relro_slots == patched);
    ++cases;

    /* 4. Substitution: the driver reads 64-bit assets, larger than the game's. */
    CHECK(substitute(window + g_tex, wide_tex, 0, WIDE_EDGE, WIDE_EDGE) == 0);
    CHECK(substitute(window + g_etc, wide_etc, WIDE_ETC, WIDE_EDGE, WIDE_EDGE) == 0);
    CHECK(substitute(window + g_mesh, wide_mesh, WIDE_MESH, 0, 0) == 0);
    tex_image(g_tex, TEX_EDGE);
    CHECK(expect(SR_W0_TEX_IMAGE_2D, wide_tex, WIDE_TEX, 2)->width == WIDE_EDGE);
    compressed(g_etc, TEX_EDGE, ETC_BYTES);
    CHECK(expect(SR_W0_COMPRESSED_TEX_IMAGE_2D, wide_etc, WIDE_ETC, 2)->height == WIDE_EDGE);
    buffer_data(g_mesh, MESH_BYTES);
    expect(SR_W0_BUFFER_DATA, wide_mesh, WIDE_MESH, 3);
    CHECK(stats->last_game_pointer[SR_W0_TEX_IMAGE_2D] == window + g_tex);
    CHECK(stats->last_game_pointer[SR_W0_COMPRESSED_TEX_IMAGE_2D] == window + g_etc);
    CHECK(stats->last_game_pointer[SR_W0_BUFFER_DATA] == window + g_mesh);
    for (int entry = 0; entry < SR_W0_ENTRY_COUNT; ++entry)
        CHECK(stats->intercepted[entry] == 1 && stats->substituted[entry] == 1);
    CHECK((sr_w0_fnv1a(window + g_tex, TEX_BYTES) ^ sr_w0_fnv1a(window + g_etc, ETC_BYTES) ^
           sr_w0_fnv1a(window + g_mesh, MESH_BYTES)) == guest_digest);
    ++cases;

    /* 5. Unregistered game data passes through the hook unchanged. */
    tex_image(g_other, TEX_EDGE);
    expect(SR_W0_TEX_IMAGE_2D, window + g_other, TEX_BYTES, 3);
    CHECK(stats->intercepted[SR_W0_TEX_IMAGE_2D] == 2 &&
          stats->substituted[SR_W0_TEX_IMAGE_2D] == 1);
    ++cases;

    /* 6. NULL (allocate-only) uploads stay NULL through thunk and hook. */
    tex_image(0, TEX_EDGE);
    expect(SR_W0_TEX_IMAGE_2D, NULL, 0, 4);
    buffer_data(0, MESH_BYTES);
    expect(SR_W0_BUFFER_DATA, NULL, MESH_BYTES, 4);
    CHECK(stats->last_game_pointer[SR_W0_TEX_IMAGE_2D] == NULL &&
          stats->last_game_pointer[SR_W0_BUFFER_DATA] == NULL);
    ++cases;

    /* 7. The hook sees the sign-extended 64-bit size too. */
    buffer_data(g_other, -1);
    CHECK(stats->last_game_size[SR_W0_BUFFER_DATA] == -1);
    CHECK(gl_record(SR_W0_BUFFER_DATA)->error == SR_W0_GL_INVALID_VALUE);
    ++cases;

    /* 8. Per-caller: another library's own GL import is not intercepted. */
    const uint64_t intercepted = stats->intercepted[SR_W0_TEX_IMAGE_2D];
    glTexImage2D(SR_W0_GL_TEXTURE_2D, 0, SR_W0_GL_RGBA, TEX_EDGE, TEX_EDGE, 0,
                 SR_W0_GL_RGBA, SR_W0_GL_UNSIGNED_BYTE, window + g_tex);
    expect(SR_W0_TEX_IMAGE_2D, window + g_tex, TEX_BYTES, 5);
    CHECK(stats->intercepted[SR_W0_TEX_IMAGE_2D] == intercepted);
    ++cases;

    /* 9. Uninstall restores the bound driver entries. */
    CHECK(uninstall("libMBExpMobile.so") == 0);
    for (int entry = 0; entry < SR_W0_ENTRY_COUNT; ++entry)
        CHECK(slot_value(entry) == (uintptr_t)original(entry));
    tex_image(g_tex, TEX_EDGE);
    expect(SR_W0_TEX_IMAGE_2D, window + g_tex, TEX_BYTES, 6);
    CHECK(stats->intercepted[SR_W0_TEX_IMAGE_2D] == intercepted);
    ++cases;

    CHECK(munmap(assets, wide_bytes) == 0);
    printf("SR-W0 wide GL gate PASS {\"cases\": %u, \"entries\": %d, \"patched_slots\": %" PRIu32
           ", \"relro_slots\": %" PRIu32 ", \"substituted\": 3, \"wide_bytes\": %zu, "
           "\"wide_above_4gib\": true, \"wide_outside_window\": true}\n",
           cases, SR_W0_ENTRY_COUNT, patched, stats->relro_slots, wide_bytes);
    return 0;
}
