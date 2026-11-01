#include "sr_marshal_varargs.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

enum { MAX_ARGUMENTS = 160, IMAGE_BYTES = 4096 };
struct permissions { uint64_t low, high; unsigned reads; };
struct expected { enum sr_vararg_type type; uint64_t bits; };
struct consumer_context { struct expected *expected; unsigned count, nested; };
static unsigned cases, arguments;

static int readable(void *opaque, uint32_t guest, uint32_t size) {
    struct permissions *p = opaque;
    ++p->reads;
    return guest >= p->low && (uint64_t)guest + size <= p->high;
}

static void same_real(double actual, double expected) {
    if (isnan(expected)) assert(isnan(actual));
    else {
        assert(actual == expected);
        if (expected == 0) assert(!!signbit(actual) == !!signbit(expected));
    }
}

static int consume(void *opaque, va_list source) {
    struct consumer_context *context = opaque;
    va_list copy;
    va_copy(copy, source);
    for (unsigned pass = 0; pass < 2; ++pass) {
        va_list working;
        /* Both a copy and the original can independently traverse every slot. */
        va_copy(working, pass ? source : copy);
        for (unsigned i = 0; i < context->count; ++i) {
            const struct expected *e = &context->expected[i];
            double real;
            memcpy(&real, &e->bits, 8);
            switch (e->type) {
            case SR_VARARG_I32: assert(va_arg(working, int) == (int32_t)e->bits); break;
            case SR_VARARG_U32: assert(va_arg(working, unsigned) == (uint32_t)e->bits); break;
            case SR_VARARG_I64: assert(va_arg(working, long long) == (int64_t)e->bits); break;
            case SR_VARARG_U64: assert(va_arg(working, unsigned long long) == e->bits); break;
            case SR_VARARG_DOUBLE: same_real(va_arg(working, double), real); break;
            case SR_VARARG_LONG_DOUBLE: same_real((double)va_arg(working, long double), real); break;
            case SR_VARARG_POINTER:
                assert((uintptr_t)va_arg(working, void *) == (uint32_t)e->bits); break;
            default: assert(0);
            }
        }
        va_end(working);
    }
    va_end(copy);
    if (context->nested) {
        _Alignas(16) uint8_t bytes[32];
        struct sr_va64_builder builder;
        assert(!sr_va64_init(&builder, bytes, sizeof(bytes)));
        const union sr_vararg_value value = {.extended = -12.25L};
        assert(!sr_va64_push(&builder, SR_VARARG_LONG_DOUBLE, &value));
        double real = -12.25;
        struct expected expected = {.type = SR_VARARG_LONG_DOUBLE};
        memcpy(&expected.bits, &real, 8);
        struct consumer_context nested = {.expected = &expected, .count = 1};
        assert(sr_va64_call(&builder, consume, &nested) == 17);
    }
    return 17;
}

static uint32_t word(FILE *file) {
    uint32_t result;
    assert(fread(&result, sizeof(result), 1, file) == 1);
    return result;
}

static void source_cases(const char *path) {
    FILE *input = fopen(path, "rb");
    assert(input && word(input) == UINT32_C(0x53525641));
    unsigned count = word(input);
    assert(count > 0 && count < 10000);
    for (unsigned c = 0; c < count; ++c) {
        unsigned n = word(input), start = word(input);
        assert(n <= MAX_ARGUMENTS && start < IMAGE_BYTES);
        uint8_t image[IMAGE_BYTES];
        assert(fread(image, sizeof(image), 1, input) == 1);
        struct expected expected[MAX_ARGUMENTS];
        for (unsigned i = 0; i < n; ++i) {
            expected[i].type = (enum sr_vararg_type)word(input);
            expected[i].bits = word(input);
            expected[i].bits |= (uint64_t)word(input) << 32;
        }
        struct permissions p = {.low = start, .high = IMAGE_BYTES};
        struct sr_va32_cursor cursor = {.window = image, .next = start,
                                        .opaque = &p, .readable = readable};
        _Alignas(16) uint8_t bytes[MAX_ARGUMENTS * 32];
        struct sr_va64_builder builder;
        assert(!sr_va64_init(&builder, bytes, sizeof(bytes)));
        for (unsigned i = 0; i < n; ++i) {
            union sr_vararg_value value;
            enum sr_vararg_type type = expected[i].type;
            assert(!sr_va32_next(&cursor, type, &value));
            switch (type) {
            case SR_VARARG_I32: assert(value.i32 == (int32_t)expected[i].bits); break;
            case SR_VARARG_U32: assert(value.u32 == (uint32_t)expected[i].bits); break;
            case SR_VARARG_I64: assert(value.i64 == (int64_t)expected[i].bits); break;
            case SR_VARARG_U64: assert(value.u64 == expected[i].bits); break;
            case SR_VARARG_DOUBLE: {
                uint64_t bits;
                memcpy(&bits, &value.real, 8);
                assert(bits == expected[i].bits);
                break;
            }
            case SR_VARARG_LONG_DOUBLE: {
                double real;
                memcpy(&real, &expected[i].bits, 8);
                same_real((double)value.extended, real);
                break;
            }
            case SR_VARARG_POINTER:
                assert(value.u32 == (uint32_t)expected[i].bits);
                /* The transport deliberately does not guess pointer roles. */
                value.pointer = (void *)(uintptr_t)value.u32;
                break;
            default: assert(0);
            }
            assert(!sr_va64_push(&builder, type, &value));
        }
        assert(p.reads == n);
        struct consumer_context context = {.expected = expected, .count = n, .nested = 1};
        assert(sr_va64_call(&builder, consume, &context) == 17);
        assert(sr_va64_call(&builder, consume, &context) == 17);
        ++cases;
        arguments += n;
    }
    assert(fgetc(input) == EOF);
    assert(!fclose(input));
}

static void boundary_cases(void) {
    const size_t size = (size_t)UINT64_C(1) << 32;
    uint8_t *window = mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    assert(window != MAP_FAILED);
    assert(!mprotect(window + size - 4096, 4096, PROT_READ | PROT_WRITE));
    const uint64_t bits = UINT64_C(0xfedcba9876543210);
    memcpy(window + size - 8, &bits, 8);
    struct permissions p = {.low = size - 8, .high = size};
    struct sr_va32_cursor cursor = {.window = window, .next = size - 8,
                                    .opaque = &p, .readable = readable};
    union sr_vararg_value value = {.u64 = 0xabc};
    assert(!sr_va32_next(&cursor, SR_VARARG_U64, &value));
    assert(value.u64 == bits && cursor.next == size);
    assert(sr_va32_next(&cursor, SR_VARARG_U32, &value) == EFAULT);
    assert(value.u64 == bits && cursor.next == size && p.reads == 1);
    cursor.next = size - 4;
    assert(sr_va32_next(&cursor, SR_VARARG_U64, &value) == EFAULT);
    assert(cursor.next == size - 4 && value.u64 == bits && p.reads == 1);
    assert(!sr_va32_next(&cursor, SR_VARARG_U32, &value));
    assert(value.u32 == (uint32_t)(bits >> 32) && cursor.next == size);
    for (uint64_t bad = 0; bad < 4; ++bad) {
        cursor.next = bad;
        value.u64 = bits;
        assert(sr_va32_next(&cursor, SR_VARARG_U32, &value) == EFAULT);
        assert(cursor.next == bad && value.u64 == bits);
    }
    cursor.next = size - 8;
    p.high = size - 1;
    value.u64 = bits;
    assert(sr_va32_next(&cursor, SR_VARARG_U64, &value) == EFAULT);
    assert(cursor.next == size - 8 && value.u64 == bits);
    p.high = size;
    assert(!sr_va32_next(&cursor, SR_VARARG_U64, &value)); /* no cached rejection */
    assert(munmap(window, size) == 0);

    uint8_t image[16] = {0};
    struct sr_va32_cursor invalid = {.window = image, .next = 4, .readable = readable, .opaque = &p};
    assert(sr_va32_next(&invalid, (enum sr_vararg_type)99, &value) == EINVAL);
    invalid.window = NULL;
    assert(sr_va32_next(&invalid, SR_VARARG_U32, &value) == EINVAL);
    invalid.window = image;
    invalid.readable = NULL;
    assert(sr_va32_next(&invalid, SR_VARARG_U32, &value) == EINVAL);
    assert(sr_va32_next(NULL, SR_VARARG_U32, &value) == EINVAL);
    assert(sr_va32_next(&invalid, SR_VARARG_U32, NULL) == EINVAL);

    _Alignas(16) uint8_t bytes[64], before[64];
    memset(bytes, 0xa5, sizeof(bytes));
    struct sr_va64_builder builder = {0};
    assert(sr_va64_init(&builder, bytes + 1, 63) == EINVAL);
    assert(sr_va64_init(NULL, bytes, sizeof(bytes)) == EINVAL);
    assert(sr_va64_init(&builder, NULL, 0) == EINVAL);
    assert(!sr_va64_init(&builder, bytes, 24));
    value.i32 = -3;
    assert(!sr_va64_push(&builder, SR_VARARG_I32, &value) && builder.used == 8);
    memcpy(before, bytes, sizeof(bytes));
    value.extended = 3.25L;
    assert(sr_va64_push(&builder, SR_VARARG_LONG_DOUBLE, &value) == EOVERFLOW);
    assert(builder.used == 8 && !memcmp(bytes, before, sizeof(bytes)));
    builder.capacity = sizeof(bytes);
    assert(!sr_va64_push(&builder, SR_VARARG_LONG_DOUBLE, &value) && builder.used == 32);
    for (unsigned i = 4; i < 16; ++i) assert(bytes[i] == 0);
    for (unsigned i = 32; i < 64; ++i) assert(bytes[i] == 0xa5);
    memcpy(before, bytes, sizeof(bytes));
    assert(sr_va64_push(&builder, (enum sr_vararg_type)99, &value) == EINVAL);
    assert(sr_va64_push(&builder, SR_VARARG_I32, NULL) == EINVAL);
    assert(sr_va64_push(NULL, SR_VARARG_I32, &value) == EINVAL);
    assert(builder.used == 32 && !memcmp(bytes, before, sizeof(bytes)));
    assert(!sr_va64_init(&builder, bytes, sizeof(bytes)));
    union sr_vararg_value *aliased = (union sr_vararg_value *)(void *)bytes;
    aliased->u64 = UINT64_C(0x8877665544332211);
    assert(!sr_va64_push(&builder, SR_VARARG_U64, aliased));
    uint64_t captured;
    memcpy(&captured, bytes, sizeof(captured));
    assert(captured == UINT64_C(0x8877665544332211));
    builder.used = SIZE_MAX - 1;
    builder.capacity = SIZE_MAX;
    assert(sr_va64_push(&builder, SR_VARARG_LONG_DOUBLE, &value) == EOVERFLOW);
    ++cases;
}

static int render(void *opaque, va_list arguments) {
    return vsnprintf(opaque, 512, "%d:%#llx:%.3f:%.5Lf:%p:%ls:%u", arguments);
}

struct scan_context { FILE *file; const char *format; };
static int scan(void *opaque, va_list arguments) {
    struct scan_context *context = opaque;
    return vfscanf(context->file, context->format, arguments);
}

static void scanner_case(void) {
    _Alignas(16) uint8_t bytes[1024];
    struct sr_va64_builder builder;
    assert(!sr_va64_init(&builder, bytes, sizeof(bytes)));
    char format[512] = "", input[512] = "";
    unsigned format_used = 0, input_used = 0;
    int integers[40];
    for (unsigned i = 0; i < 40; ++i) {
        integers[i] = -1;
        format_used += (unsigned)snprintf(format + format_used, sizeof(format) - format_used, "%%d,");
        input_used += (unsigned)snprintf(input + input_used, sizeof(input) - input_used, "%u,", i*i);
        union sr_vararg_value value = {.pointer = &integers[i]};
        assert(!sr_va64_push(&builder, SR_VARARG_POINTER, &value));
    }
    long long integer = 0;
    double real = 0;
    long double extended = 0;
    void *pointer = NULL;
    int consumed = -1;
    union sr_vararg_value values[] = {{.pointer = &integer}, {.pointer = &real},
        {.pointer = &extended}, {.pointer = &pointer}, {.pointer = &consumed}};
    for (unsigned i = 0; i < sizeof(values)/sizeof(values[0]); ++i)
        assert(!sr_va64_push(&builder, SR_VARARG_POINTER, &values[i]));
    assert(snprintf(format + format_used, sizeof(format) - format_used, "%%lld %%lf %%Lf %%p%%n") > 0);
    int extra = snprintf(input + input_used, sizeof(input) - input_used, "-123456789012345 1.25 -2.0625 0xcafe");
    assert(extra > 0);
    input_used += (unsigned)extra;
    FILE *file = fmemopen(input, input_used, "r");
    assert(file);
    struct scan_context context = {.file = file, .format = format};
    assert(sr_va64_call(&builder, scan, &context) == 44);
    for (unsigned i = 0; i < 40; ++i) assert(integers[i] == (int)(i*i));
    assert(integer == -123456789012345LL && real == 1.25 && extended == -2.0625L);
    assert((uintptr_t)pointer == 0xcafe && consumed == (int)input_used);
    assert(!fclose(file));
    ++cases;
}

static void libc_cases(void) {
    _Alignas(16) uint8_t bytes[160];
    struct sr_va64_builder builder;
    assert(!sr_va64_init(&builder, bytes, sizeof(bytes)));
    enum sr_vararg_type types[] = {SR_VARARG_I32, SR_VARARG_U64, SR_VARARG_DOUBLE,
        SR_VARARG_LONG_DOUBLE, SR_VARARG_POINTER, SR_VARARG_POINTER, SR_VARARG_U32};
    wchar_t wide[] = L"transport";
    union sr_vararg_value values[] = {{.i32 = -47}, {.u64 = UINT64_C(0xfedcba9876543210)},
        {.real = -0.125}, {.extended = 1.0625L}, {.pointer = (void *)(uintptr_t)0xcafe},
        {.pointer = wide}, {.u32 = UINT32_MAX}};
    for (unsigned i = 0; i < sizeof(types)/sizeof(types[0]); ++i)
        assert(!sr_va64_push(&builder, types[i], &values[i]));
    char actual[512], expected[512];
    int count = snprintf(expected, sizeof(expected), "%d:%#llx:%.3f:%.5Lf:%p:%ls:%u",
        -47, (unsigned long long)UINT64_C(0xfedcba9876543210), -0.125, 1.0625L, (void *)(uintptr_t)0xcafe,
        wide, UINT32_MAX);
    assert(count == sr_va64_call(&builder, render, actual));
    assert(!strcmp(actual, expected));
    ++cases;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    source_cases(argv[1]);
    boundary_cases();
    libc_cases();
    scanner_case();
    printf("VARARGS_TRANSPORT decision=PASS cases=%u arm_source_arguments=%u native_va_copy=PASS libc=PASS boundaries=PASS\n",
           cases, arguments);
    return 0;
}
