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
/* Native host adapter only: the entire bound 4 GiB window, not heap bounds. */
uintptr_t sr_mod_memory_window(void);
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
/* Safe-stack runtime for mod code built with -fsanitize=safe-stack
   -mllvm -safestack-use-pointer-address: the calling thread's unsafe stack
   pointer. Its stack lies in the game window once memory is bound. */
void** __safestack_pointer_address(void);
#ifdef __cplusplus
}
#endif
