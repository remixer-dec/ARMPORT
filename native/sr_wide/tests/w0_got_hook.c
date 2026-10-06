/* SR-W0 reference 64-bit mod: a per-caller GOT hook in the ByteHook style.

   It patches only the named caller's relocated GOT slots, after the caller's
   import thunk has already converted the game pointer to a host pointer.
   Registered game buffers are then replaced by assets in ordinary 64-bit
   memory before the real driver is called. */

#include "w0_gl.h"

#include <elf.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define SR_W0_EXPORT __attribute__((visibility("default")))
#define SR_W0_SUBSTITUTIONS 16

typedef void (*tex_image_fn)(GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum,
                             const void *);
typedef void (*compressed_fn)(GLenum, GLint, GLenum, GLsizei, GLsizei, GLint, GLsizei,
                              const void *);
typedef void (*buffer_data_fn)(GLenum, GLsizeiptr, const void *, GLenum);

struct sr_w0_substitution {
    const void *game;      /* host pointer the caller's thunk produces */
    const void *wide;      /* replacement asset, anywhere in 64-bit memory */
    int64_t size;          /* compressed image size or buffer size */
    int32_t width;         /* texture dimensions, or 0 to keep the game's */
    int32_t height;
};

static const char *const hooked_names[SR_W0_ENTRY_COUNT] = {
    "glTexImage2D", "glCompressedTexImage2D", "glBufferData",
};
static void *originals[SR_W0_ENTRY_COUNT];
static uintptr_t *slots[SR_W0_ENTRY_COUNT][4];
static struct sr_w0_substitution substitutions[SR_W0_SUBSTITUTIONS];
static struct sr_w0_mod_stats stats;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static const struct sr_w0_substitution *lookup(const void *game) {
    if (game == NULL) return NULL;
    for (unsigned index = 0; index < SR_W0_SUBSTITUTIONS; ++index)
        if (substitutions[index].game == game) return &substitutions[index];
    return NULL;
}

static void hook_tex_image(GLenum target, GLint level, GLint internalformat, GLsizei width,
                           GLsizei height, GLint border, GLenum format, GLenum type,
                           const void *pixels) {
    stats.intercepted[SR_W0_TEX_IMAGE_2D] += 1;
    stats.last_game_pointer[SR_W0_TEX_IMAGE_2D] = pixels;
    const struct sr_w0_substitution *entry = lookup(pixels);
    if (entry != NULL) {
        stats.substituted[SR_W0_TEX_IMAGE_2D] += 1;
        pixels = entry->wide;
        if (entry->width != 0) { width = entry->width; height = entry->height; }
    }
    ((tex_image_fn)originals[SR_W0_TEX_IMAGE_2D])(target, level, internalformat, width, height,
                                                  border, format, type, pixels);
}

static void hook_compressed(GLenum target, GLint level, GLenum internalformat, GLsizei width,
                            GLsizei height, GLint border, GLsizei image_size, const void *data) {
    stats.intercepted[SR_W0_COMPRESSED_TEX_IMAGE_2D] += 1;
    stats.last_game_pointer[SR_W0_COMPRESSED_TEX_IMAGE_2D] = data;
    stats.last_game_size[SR_W0_COMPRESSED_TEX_IMAGE_2D] = image_size;
    const struct sr_w0_substitution *entry = lookup(data);
    if (entry != NULL) {
        stats.substituted[SR_W0_COMPRESSED_TEX_IMAGE_2D] += 1;
        data = entry->wide;
        image_size = (GLsizei)entry->size;
        if (entry->width != 0) { width = entry->width; height = entry->height; }
    }
    ((compressed_fn)originals[SR_W0_COMPRESSED_TEX_IMAGE_2D])(
        target, level, internalformat, width, height, border, image_size, data);
}

static void hook_buffer_data(GLenum target, GLsizeiptr size, const void *data, GLenum usage) {
    stats.intercepted[SR_W0_BUFFER_DATA] += 1;
    stats.last_game_pointer[SR_W0_BUFFER_DATA] = data;
    stats.last_game_size[SR_W0_BUFFER_DATA] = size;
    const struct sr_w0_substitution *entry = lookup(data);
    if (entry != NULL) {
        stats.substituted[SR_W0_BUFFER_DATA] += 1;
        data = entry->wide;
        size = entry->size;
    }
    ((buffer_data_fn)originals[SR_W0_BUFFER_DATA])(target, size, data, usage);
}

static void *const hooks[SR_W0_ENTRY_COUNT] = {
    (void *)hook_tex_image, (void *)hook_compressed, (void *)hook_buffer_data,
};

struct find_request {
    const char *soname;
    const struct dl_phdr_info *found;
    struct dl_phdr_info copy;
};

static int find_library(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    struct find_request *request = data;
    const char *name = info->dlpi_name;
    if (name == NULL) return 0;
    const char *base = strrchr(name, '/');
    base = base == NULL ? name : base + 1;
    if (strcmp(base, request->soname) != 0) return 0;
    request->copy = *info;
    request->found = &request->copy;
    return 1;
}

/* glibc relocates d_ptr in place; bionic leaves it as a link-time address. */
static uintptr_t dynamic_address(ElfW(Addr) bias, ElfW(Addr) value) {
    return value >= bias ? (uintptr_t)value : (uintptr_t)(bias + value);
}

static int write_slot(uintptr_t *slot, uintptr_t value, uintptr_t relro_low,
                      uintptr_t relro_high) {
    const uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    const uintptr_t low = (uintptr_t)slot & ~(page - 1);
    const int relro = (uintptr_t)slot >= relro_low && (uintptr_t)slot < relro_high;
    if (relro && mprotect((void *)low, page, PROT_READ | PROT_WRITE) != 0) return errno;
    __atomic_store_n(slot, value, __ATOMIC_RELEASE);
    if (relro && mprotect((void *)low, page, PROT_READ) != 0) return errno;
    return 0;
}

static int visit_relocations(const struct dl_phdr_info *info, int install) {
    const ElfW(Addr) bias = info->dlpi_addr;
    const ElfW(Dyn) *dynamic = NULL;
    uintptr_t relro_low = 0, relro_high = 0;
    for (int index = 0; index < info->dlpi_phnum; ++index) {
        const ElfW(Phdr) *header = &info->dlpi_phdr[index];
        if (header->p_type == PT_DYNAMIC) dynamic = (const ElfW(Dyn) *)(bias + header->p_vaddr);
        if (header->p_type == PT_GNU_RELRO) {
            relro_low = bias + header->p_vaddr;
            relro_high = relro_low + header->p_memsz;
        }
    }
    if (dynamic == NULL) return ENOEXEC;
    const ElfW(Sym) *symbols = NULL;
    const char *strings = NULL;
    const ElfW(Rela) *tables[2] = {NULL, NULL};
    size_t sizes[2] = {0, 0};
    for (const ElfW(Dyn) *entry = dynamic; entry->d_tag != DT_NULL; ++entry) {
        switch (entry->d_tag) {
        case DT_SYMTAB: symbols = (const ElfW(Sym) *)dynamic_address(bias, entry->d_un.d_ptr); break;
        case DT_STRTAB: strings = (const char *)dynamic_address(bias, entry->d_un.d_ptr); break;
        case DT_JMPREL: tables[0] = (const ElfW(Rela) *)dynamic_address(bias, entry->d_un.d_ptr); break;
        case DT_PLTRELSZ: sizes[0] = entry->d_un.d_val; break;
        case DT_RELA: tables[1] = (const ElfW(Rela) *)dynamic_address(bias, entry->d_un.d_ptr); break;
        case DT_RELASZ: sizes[1] = entry->d_un.d_val; break;
        case DT_PLTREL: if (entry->d_un.d_val != DT_RELA) return ENOEXEC; break;
        default: break;
        }
    }
    if (symbols == NULL || strings == NULL) return ENOEXEC;
    for (int table = 0; table < 2; ++table) {
        if (tables[table] == NULL) continue;
        const size_t count = sizes[table] / sizeof(ElfW(Rela));
        for (size_t index = 0; index < count; ++index) {
            const ElfW(Rela) *relocation = &tables[table][index];
            const uint32_t type = (uint32_t)ELF64_R_TYPE(relocation->r_info);
            if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT &&
                type != R_AARCH64_ABS64) continue;
            const uint32_t symbol = (uint32_t)ELF64_R_SYM(relocation->r_info);
            if (symbol == 0) continue;
            const char *name = strings + symbols[symbol].st_name;
            for (int entry = 0; entry < SR_W0_ENTRY_COUNT; ++entry) {
                if (strcmp(name, hooked_names[entry]) != 0) continue;
                uintptr_t *slot = (uintptr_t *)(bias + relocation->r_offset);
                if (install) {
                    const uint32_t used = stats.patched_slots[entry];
                    if (used == 4) return E2BIG;
                    /* Android binds every import at load: the slot already
                       holds the resolved driver entry. */
                    void *bound = (void *)__atomic_load_n(slot, __ATOMIC_ACQUIRE);
                    if (originals[entry] != NULL && originals[entry] != bound) return EINVAL;
                    originals[entry] = bound;
                    slots[entry][used] = slot;
                    stats.patched_slots[entry] = used + 1;
                    stats.relro_slots += (uintptr_t)slot >= relro_low &&
                                         (uintptr_t)slot < relro_high;
                    const int result = write_slot(slot, (uintptr_t)hooks[entry],
                                                  relro_low, relro_high);
                    if (result != 0) return result;
                } else {
                    const int result = write_slot(slot, (uintptr_t)originals[entry],
                                                  relro_low, relro_high);
                    if (result != 0) return result;
                }
            }
        }
    }
    return 0;
}

static int patch(const char *caller_soname, int install) {
    struct find_request request = {.soname = caller_soname};
    dl_iterate_phdr(find_library, &request);
    if (request.found == NULL) return ENOENT;
    return visit_relocations(request.found, install);
}

/* Returns 0 after patching every slot of the three entries in the caller. */
SR_W0_EXPORT int sr_w0_mod_install(const char *caller_soname) {
    pthread_mutex_lock(&lock);
    memset(&stats, 0, sizeof(stats));
    memset(originals, 0, sizeof(originals));
    memset(slots, 0, sizeof(slots));
    int result = patch(caller_soname, 1);
    for (int entry = 0; result == 0 && entry < SR_W0_ENTRY_COUNT; ++entry)
        if (stats.patched_slots[entry] == 0) result = ESRCH;
    pthread_mutex_unlock(&lock);
    return result;
}

SR_W0_EXPORT int sr_w0_mod_uninstall(const char *caller_soname) {
    pthread_mutex_lock(&lock);
    const int result = patch(caller_soname, 0);
    pthread_mutex_unlock(&lock);
    return result;
}

SR_W0_EXPORT int sr_w0_mod_substitute(const void *game, const void *wide, int64_t size,
                                      int32_t width, int32_t height) {
    pthread_mutex_lock(&lock);
    int result = ENOSPC;
    for (unsigned index = 0; index < SR_W0_SUBSTITUTIONS; ++index) {
        if (substitutions[index].game != NULL && substitutions[index].game != game) continue;
        substitutions[index] = (struct sr_w0_substitution){game, wide, size, width, height};
        result = 0;
        break;
    }
    pthread_mutex_unlock(&lock);
    return result;
}

SR_W0_EXPORT const struct sr_w0_mod_stats *sr_w0_mod_stats(void) {
    return &stats;
}

SR_W0_EXPORT void *sr_w0_mod_original(int entry) {
    return entry >= 0 && entry < SR_W0_ENTRY_COUNT ? originals[entry] : NULL;
}

SR_W0_EXPORT uintptr_t sr_w0_mod_slot_value(int entry) {
    if (entry < 0 || entry >= SR_W0_ENTRY_COUNT || slots[entry][0] == NULL) return 0;
    return __atomic_load_n(slots[entry][0], __ATOMIC_ACQUIRE);
}
