#ifndef ARMPORT_SR_MARSHAL_VARARGS_H
#define ARMPORT_SR_MARSHAL_VARARGS_H

/* Internal transport for typed scalar arguments, after format analysis.
 * Guest pointers remain uint32_t values until the caller validates and converts
 * them. This header neither infers types nor forwards a guest va_list to libc.
 * AAPCS32 double-word arguments align the absolute va_list address to eight.
 * AAPCS64 permits all arguments to reside in the stack area, with both register
 * save areas exhausted. Building that representation avoids a register-count
 * limit and works equally for integer, floating and positional arguments.
 * There is no state or work on normal guest/mod/thread entry paths. */
#include <errno.h>
#include <float.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error The Android guest argument transport requires a little-endian host
#endif

_Static_assert(CHAR_BIT == 8 && sizeof(double) == 8 && FLT_RADIX == 2 && DBL_MANT_DIG == 53,
               "Android ARM double representation");

enum sr_vararg_type {
    SR_VARARG_I32,
    SR_VARARG_U32,
    SR_VARARG_I64,
    SR_VARARG_U64,
    SR_VARARG_DOUBLE,
    SR_VARARG_LONG_DOUBLE,
    SR_VARARG_POINTER,
};

union sr_vararg_value {
    int32_t i32;
    uint32_t u32;
    int64_t i64;
    uint64_t u64;
    double real;
    long double extended;
    void *pointer;
};

struct sr_va32_cursor {
    const uint8_t *window;
    /* One-past UINT32_MAX is a terminal position, never a register fallback. */
    uint64_t next;
    void *opaque;
    int (*readable)(void *, uint32_t, uint32_t);
};

/* On failure neither the cursor nor the destination changes. memcpy supports
 * guest words whose host window base has no stronger alignment guarantee. */
static inline int sr_va32_next(struct sr_va32_cursor *cursor,
                               enum sr_vararg_type type,
                               union sr_vararg_value *value) {
    if (cursor == NULL || value == NULL || cursor->readable == NULL ||
        cursor->window == NULL) return EINVAL;
    unsigned width;
    switch (type) {
    case SR_VARARG_I32: case SR_VARARG_U32: case SR_VARARG_POINTER:
        width = 4; break;
    case SR_VARARG_I64: case SR_VARARG_U64: case SR_VARARG_DOUBLE:
    case SR_VARARG_LONG_DOUBLE:
        width = 8; break;
    default: return EINVAL;
    }
    if (cursor->next == 0 || cursor->next >= (UINT64_C(1) << 32) ||
        (cursor->next & 3) != 0) return EFAULT;
    const uint64_t at = (cursor->next + width - 1) & ~(uint64_t)(width - 1);
    if (at + width > (UINT64_C(1) << 32) ||
        !cursor->readable(cursor->opaque, (uint32_t)at, width)) return EFAULT;
    union sr_vararg_value next = {0};
    switch (type) {
    case SR_VARARG_I32: memcpy(&next.i32, cursor->window + at, 4); break;
    case SR_VARARG_U32: case SR_VARARG_POINTER:
        memcpy(&next.u32, cursor->window + at, 4); break;
    case SR_VARARG_I64: memcpy(&next.i64, cursor->window + at, 8); break;
    case SR_VARARG_U64: memcpy(&next.u64, cursor->window + at, 8); break;
    case SR_VARARG_DOUBLE: memcpy(&next.real, cursor->window + at, 8); break;
    case SR_VARARG_LONG_DOUBLE: {
        /* Android ARM long double is binary64; native AArch64 is binary128. */
        double real;
        memcpy(&real, cursor->window + at, 8);
        next.extended = (long double)real;
        break;
    }
    default: return EINVAL;
    }
    *value = next;
    cursor->next = at + width;
    return 0;
}

#if defined(__aarch64__) && !defined(__APPLE__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
struct sr_va64_layout {
    void *stack;
    void *gr_top;
    void *vr_top;
    int gr_offs;
    int vr_offs;
};

_Static_assert(CHAR_BIT == 8 && sizeof(void *) == 8 && sizeof(int) == 4,
               "AAPCS64 scalar ABI");
_Static_assert(sizeof(long double) == 16 && LDBL_MANT_DIG == 113,
               "Android/Linux AArch64 floating ABI");
_Static_assert(sizeof(va_list) == sizeof(struct sr_va64_layout), "AAPCS64 va_list size");
_Static_assert(offsetof(va_list, __stack) == offsetof(struct sr_va64_layout, stack),
               "AAPCS64 va_list stack");
_Static_assert(offsetof(va_list, __gr_top) == offsetof(struct sr_va64_layout, gr_top),
               "AAPCS64 va_list GP top");
_Static_assert(offsetof(va_list, __vr_top) == offsetof(struct sr_va64_layout, vr_top),
               "AAPCS64 va_list FP top");
_Static_assert(offsetof(va_list, __gr_offs) == offsetof(struct sr_va64_layout, gr_offs),
               "AAPCS64 va_list GP offset");
_Static_assert(offsetof(va_list, __vr_offs) == offsetof(struct sr_va64_layout, vr_offs),
               "AAPCS64 va_list FP offset");

struct sr_va64_builder {
    uint8_t *bytes;
    size_t capacity;
    size_t used;
};

static inline int sr_va64_init(struct sr_va64_builder *builder, void *bytes, size_t capacity) {
    if (builder == NULL || bytes == NULL || ((uintptr_t)bytes & 15) != 0) return EINVAL;
    *builder = (struct sr_va64_builder){.bytes = bytes, .capacity = capacity};
    return 0;
}

/* Space for one native va_arg is at least eight bytes. Long double additionally
 * aligns the current stack address to sixteen, including after an odd slot. */
static inline int sr_va64_push(struct sr_va64_builder *builder,
                               enum sr_vararg_type type,
                               const union sr_vararg_value *value) {
    if (builder == NULL || value == NULL || builder->bytes == NULL ||
        ((uintptr_t)builder->bytes & 15) != 0 || builder->used > builder->capacity)
        return EINVAL;
    const union sr_vararg_value captured = *value;
    const void *source;
    size_t size, alignment = 8;
    switch (type) {
    case SR_VARARG_I32: source = &captured.i32; size = 4; break;
    case SR_VARARG_U32: source = &captured.u32; size = 4; break;
    case SR_VARARG_I64: source = &captured.i64; size = 8; break;
    case SR_VARARG_U64: source = &captured.u64; size = 8; break;
    case SR_VARARG_DOUBLE: source = &captured.real; size = 8; break;
    case SR_VARARG_LONG_DOUBLE: source = &captured.extended; size = 16; alignment = 16; break;
    case SR_VARARG_POINTER: source = &captured.pointer; size = 8; break;
    default: return EINVAL;
    }
    if (builder->used > SIZE_MAX - (alignment - 1)) return EOVERFLOW;
    const size_t at = (builder->used + alignment - 1) & ~(alignment - 1);
    const size_t slot = size < 8 ? 8 : size;
    if (at > builder->capacity || slot > builder->capacity - at) return EOVERFLOW;
    memset(builder->bytes + builder->used, 0, at + slot - builder->used);
    memcpy(builder->bytes + at, source, size);
    builder->used = at + slot;
    return 0;
}

typedef int (*sr_va64_consumer)(void *, va_list);

/* The consumer may advance or va_copy its list. Every call starts at the first
 * argument, and nested calls own separate lists and backing storage. The caller
 * retains storage until the consumer returns, as with an ordinary va_start. */
static inline int sr_va64_call(const struct sr_va64_builder *builder,
                               sr_va64_consumer consumer, void *opaque) {
    const struct sr_va64_layout layout = {.stack = builder->bytes};
    va_list arguments;
    memcpy(&arguments, &layout, sizeof(arguments));
    int result = consumer(opaque, arguments);
    va_end(arguments);
    return result;
}
#endif
#endif
