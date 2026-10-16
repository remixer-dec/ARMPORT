#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* One immutable runtime binding, independent of the game or individual mods.
   All callbacks refer to the same admitted runtime and reserved guest window. */
struct sr_mod_memory_backend {
    uint32_t struct_size;
    uint32_t granule;
    void* window;
    uint32_t (*allocate)(uint64_t);
    uint32_t (*aligned_allocate)(uint64_t, uint64_t);
    uint32_t (*reallocate)(uint32_t, uint64_t);
    void (*release_allocation)(uint32_t);
    int (*readable)(uint32_t, uint32_t);
    int (*writable)(uint32_t, uint32_t);
    int (*commit)(uint32_t, uint32_t, int);
    int (*release_pages)(uint32_t, uint32_t);
};
int sr_mod_memory_bind(const struct sr_mod_memory_backend* backend);
int sr_mod_memory_ready(void);
void* sr_mod_memory_allocate(size_t size, size_t alignment);
void* sr_mod_memory_reallocate(void* pointer, size_t size);
/* Returns zero for a native pointer outside this window. Guest heap ownership
   is checked by the underlying allocator; an interior/static pointer traps. */
int sr_mod_memory_free(void* pointer);
/* Private loader services for an owned, granule-aligned native object image.
   Protect forbids RWX; release restores cached heap pages before freeing. */
void* sr_mod_image_allocate(size_t size);
int sr_mod_image_protect(void* pointer, size_t size, int protection);
void sr_mod_image_release(void* pointer, size_t size);
int sr_mod_native_run(void (*callback)(void*), void* argument);
void sr_mod_native_execute(void (*callback)(void*), void* argument);
#ifdef __cplusplus
}
#endif
