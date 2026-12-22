#include "contract_fixture.h"
#include "import_fixture.h"
#include <errno.h>
#include <float.h>
#include <locale.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <wchar.h>

CONTRACT_DECL(vfprintf);
static const struct contract_call call = CONTRACT_CALL(VFPRINTF, vfprintf);
static uint8_t *memory;
static struct sr_thread_context *context;
static unsigned cases, controls, hooks;
static uint32_t next;
static const uint32_t format_at = 0x60000, string_at = 0x61000, wide_at = 0x62000;

static void put32(uint32_t value) { contract_put(memory + next, value); next += 4; }
static void put64(uint64_t value) {
    next = (next + 7) & ~7U;
    memcpy(memory + next, &value, 8); next += 8;
}
static void put_real(double real) { uint64_t bits; memcpy(&bits, &real, 8); put64(bits); }
static uint32_t token(FILE *file, unsigned view) {
    uint32_t result;
    if (view) {
        struct sr_marshal_frame f = {.window = memory};
        result = sr_rt_marshal_file_create(&f, file);
        assert(!f.status);
    } else result = sr_marshal_handle_create(file, SR_HANDLE_FILE, SR_LIFETIME_OWNED);
    assert(result); return result;
}
static struct sr_marshal_frame frame(uint32_t t, unsigned phase) {
    next = 0x50000 + phase*4;
    return (struct sr_marshal_frame){.window = memory, .context = context, .guest_sp = 0x1230,
        .core = {t, format_at, next, 0xdeadbeef}, .result = {0xabcdef01, 0x76543210}};
}
static void seed(void) {
    contract_put(memory + context->errno_slot_address, EDOM); errno = EBUSY;
}
static void same_output(FILE *actual, FILE *expected) {
    assert(!fflush(actual) && !fflush(expected));
    assert(ftell(actual) == ftell(expected));
    rewind(actual); rewind(expected);
    for (;;) {
        int a = fgetc(actual), b = fgetc(expected);
        assert(a == b);
        if (a == EOF) break;
    }
}
static void format_cases(void) {
    for (unsigned route = 0; route < 3; ++route) for (unsigned phase = 0; phase < 2; ++phase)
    for (unsigned scenario = 0; scenario < 12; ++scenario) {
        FILE *a = tmpfile(), *b = tmpfile(); assert(a && b);
        uint32_t t = token(a, phase);
        struct sr_marshal_frame f = frame(t, phase);
        int expected;
        errno = EDOM;
        switch (scenario) {
        case 0:
            strcpy((char *)memory + format_at, "%hhd|%hd|%d|%ld|%lld|%jd|%zd|%td");
            put32(0x1234); put32(0x123456); put32(0x80000000); put32(0xffffffff);
            put64(UINT64_C(0x8000000000000000)); put64(UINT64_MAX); put32(0x80000000); put32(0x7fffffff);
            expected = fprintf(b, "%hhd|%hd|%d|%d|%lld|%lld|%d|%d",
                0x1234, 0x123456, INT32_MIN, -1, (-9223372036854775807LL - 1), -1LL, INT32_MIN, INT32_MAX);
            break;
        case 1:
            strcpy((char *)memory + format_at, "%hhu|%hu|%u|%lu|%llu|%ju|%zu|%tx");
            put32(0x1234); put32(0x123456); put32(UINT32_MAX); put32(UINT32_MAX);
            put64(UINT64_MAX); put64(UINT64_C(0xfedcba9876543210)); put32(UINT32_MAX); put32(0x87654321);
            expected = fprintf(b, "%hhu|%hu|%u|%u|%llu|%llu|%u|%x", 0x1234, 0x123456,
                UINT32_MAX, UINT32_MAX, ~0ULL, 0xfedcba9876543210ULL, UINT32_MAX, 0x87654321U);
            break;
        case 2:
            strcpy((char *)memory + format_at, "%f|%lf|%Lf|%a|%.17g|%+.4e|%A");
            put_real(-0.0); put_real(1.0625); put_real(-0.125); put_real(0x1.8p-1022);
            put_real(DBL_MAX); put_real(1.25e-200); put_real(1.0/0.0);
            expected = fprintf(b, "%f|%f|%f|%a|%.17g|%+.4e|%A", -0.0, 1.0625, -0.125,
                0x1.8p-1022, DBL_MAX, 1.25e-200, 1.0/0.0);
            break;
        case 3: {
            strcpy((char *)memory + format_at, "%*.*s|%lc|%ls|%p|%%");
            memcpy(memory + string_at, "abc!", 4);
            const wchar_t wide[] = L"wide-\u03a9";
            memcpy(memory + wide_at, wide, sizeof(wide));
            put32((uint32_t)-8); put32(3); put32(string_at); put32(0x03a9); put32(wide_at); put32(0xfff00010);
            expected = fprintf(b, "%*.*s|%lc|%ls|%p|%%", -8, 3, "abc!", (wint_t)0x03a9,
                wide, (void *)(uintptr_t)0xfff00010);
            break;
        }
        case 4:
            strcpy((char *)memory + format_at, "%1$.*2$s|%1$p|%3$*4$.*5$Lf|%6$ld");
            memcpy(memory + string_at, "xy!", 3);
            put32(string_at); put32(2); put_real(-1.25); put32(10); put32(3); put32((uint32_t)-123);
            expected = fprintf(b, "%.*s|%p|%*.*f|%d", 2, "xy!", (void *)(uintptr_t)string_at, 10, 3, -1.25, -123);
            break;
        case 5:
            strcpy((char *)memory + format_at, "%D|%O|%U");
            put32((uint32_t)-12345); put32(UINT32_MAX); put32(UINT32_MAX);
            expected = fprintf(b, "%d|%o|%u", -12345, UINT32_MAX, UINT32_MAX);
            break;
        case 6:
            strcpy((char *)memory + format_at, "%3$llx %1$d %2$Lf %1$hhd!");
            put32((uint32_t)-129); put_real(1.75); put64(UINT64_C(0xfedcba9876543210));
            expected = fprintf(b, "%llx %d %f %hhd!", 0xfedcba9876543210ULL, -129, 1.75, -129);
            break;
        case 7:
            strcpy((char *)memory + format_at, "%1$*1$d"); put32((uint32_t)-7);
            expected = fprintf(b, "%*d", -7, -7); break;
        case 8:
            strcpy((char *)memory + format_at, "%.*s|%.*ls");
            put32(0); put32(UINT32_MAX); put32(0); put32(UINT32_MAX);
            expected = fprintf(b, "|"); break;
        case 9:
            strcpy((char *)memory + format_at, "literal %% text\n"); f.core[2] = 0;
            expected = fprintf(b, "literal %% text\n"); break;
        case 10:
            memory[format_at] = 0; f.core[2] = 0;
            expected = fprintf(b, "%s", ""); break;
        default:
            strcpy((char *)memory + format_at, "%c|%.0s|%.0ls|%.1ls");
            contract_put(memory + wide_at, 0x03a9);
            put32(0); put32(UINT32_MAX); put32(UINT32_MAX); put32(wide_at);
            expected = fprintf(b, "%c|||", 0); break;
        }
        int expected_errno = errno; ++controls;
        seed();
        contract_invoke(call, route, &f);
        assert(!f.status && f.result[0] == (uint32_t)expected && !f.result[1]);
        assert(errno == EBUSY && contract_word(memory + context->errno_slot_address) == (uint32_t)expected_errno);
        same_output(a, b);
        assert(!sr_rt_marshal_file_close(a) && !fclose(b));
        ++cases;
    }
}

static void large_argument_case(void) {
    for (unsigned route = 0; route < 3; ++route) {
        FILE *a = tmpfile(), *b = tmpfile(); assert(a && b);
        uint32_t t = token(a, 0); struct sr_marshal_frame f = frame(t, 1);
        char *format = (char *)memory + format_at;
        int expected = 0; errno = EDOM;
        for (unsigned i = 0; i < 100; ++i) {
            memcpy(format + i*3, "%d,", 3); put32(i*i);
            expected += fprintf(b, "%d,", (int)(i*i));
        }
        format[300] = 0; ++controls;
        seed(); contract_invoke(call, route, &f);
        assert(!f.status && f.result[0] == (uint32_t)expected); same_output(a, b);
        assert(!sr_rt_marshal_file_close(a) && !fclose(b)); ++cases;
    }
}

static void rejected_cases(void) {
    const char *formats[] = {"%1$d %d", "%2$d!", "%0$d", "%1$s%1$d", "%lls", "%",
        "%999999999999999999d", "%*2$d", "%*0$d", "%n", "%hn", "%ln", "%lln", "%Ls", "%hf"};
    for (unsigned route = 0; route < 2; ++route) for (unsigned i = 0; i < sizeof(formats)/sizeof(formats[0]); ++i) {
        FILE *a = tmpfile(); assert(a); uint32_t t = token(a, 0);
        struct sr_marshal_frame f = frame(t, 0); put64(1); put64(2);
        strcpy((char *)memory + format_at, formats[i]); seed(); contract_invoke(call, route, &f);
        assert(f.status == SR_TRAP_IMPORT_UNIMPLEMENTED && ftell(a) == 0);
        assert(f.result[0] == 0xabcdef01 && f.result[1] == 0x76543210);
        assert(errno == EBUSY && contract_word(memory + context->errno_slot_address) == EDOM);
        assert(!sr_rt_marshal_file_close(a)); ++cases;
    }
    for (unsigned i = 0; i < 8; ++i) {
        FILE *a = tmpfile(); assert(a); uint32_t t = token(a, 0);
        struct sr_marshal_frame f = frame(t, 0); put32(string_at);
        strcpy((char *)memory + format_at, "%.3s"); memcpy(memory + string_at, "abc", 3);
        if (i == 0) f.window = NULL;
        if (i == 1) f.window = memory + 1;
        if (i == 2) f.core[1] = 0;
        if (i == 3) f.core[2] = 0;
        if (i == 4) f.core[2] += 1;
        if (i == 5) { sr_test_read_low = string_at + 2; sr_test_read_high = string_at + 3; }
        if (i == 6) { sr_test_read_low = f.core[2]; sr_test_read_high = f.core[2] + 4; }
        if (i == 7) { sr_test_write_low = context->errno_slot_address; sr_test_write_high = sr_test_write_low + 4; }
        seed(); contract_invoke(call, 0, &f);
        assert(f.status == SR_TRAP_WINDOW_RANGE && ftell(a) == 0 && errno == EBUSY);
        sr_test_read_low = sr_test_read_high = sr_test_write_low = sr_test_write_high = 0;
        assert(!sr_rt_marshal_file_close(a)); ++cases;
    }
    FILE *a = tmpfile(); assert(a); uint32_t t = token(a, 0);
    struct sr_marshal_frame f = frame(t, 0); put32(string_at);
    strcpy((char *)memory + format_at, "%.3s"); memcpy(memory + string_at, "abc", 3);
    sr_test_read_low = string_at + 3; sr_test_read_high = string_at + 4;
    seed(); contract_invoke(call, 0, &f);
    assert(!f.status && f.result[0] == 3); /* no NUL read past precision */
    sr_test_read_low = sr_test_read_high = 0;
    assert(!sr_rt_marshal_file_close(a)); ++cases;
}

static struct sr_marshal_frame nested_frame;
static unsigned hook_mode;
static int hook(FILE *file, const char *format, va_list arguments) {
    ++hooks;
    assert(strchr(format, '$') == NULL);
    if (hook_mode == 1) {
        memset(memory + string_at, '!', 3);
        memory[format_at] = 0;
        memset(memory + 0x50000, 0, 64);
    }
    if (hook_mode == 2) {
        sr_rt_marshal_dispatch(&nested_frame, SR_MARSHAL_OP_VFPRINTF);
        assert(!nested_frame.status && nested_frame.result[0] == 6);
    }
    int result = vfprintf(file, format, arguments);
    if (hook_mode == 3) {
        sr_test_write_low = context->errno_slot_address; sr_test_write_high = sr_test_write_low + 4;
    }
    errno = ERANGE;
    return result;
}

static void importer_cases(void) {
    void *a = dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so", RTLD_NOW | RTLD_LOCAL);
    void *b = dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so", RTLD_NOW | RTLD_LOCAL); assert(a && b);
    void (*import_a)(unsigned, struct sr_marshal_frame *) = dlsym(a, "sr_test_contract_import");
    void (*import_b)(unsigned, struct sr_marshal_frame *) = dlsym(b, "sr_test_contract_import");
    assert(import_a && import_b);
    void *old = contract_import_patch(a, "vfprintf", (void *)hook);
    for (hook_mode = 0; hook_mode < 4; ++hook_mode) {
        FILE *out = tmpfile(), *nested = tmpfile(); assert(out && nested);
        uint32_t t = token(out, 0), nt = token(nested, 0);
        nested_frame = frame(nt, 0); nested_frame.core[1] = 0x63000; nested_frame.core[2] = 0;
        strcpy((char *)memory + 0x63000, "nested");
        struct sr_marshal_frame f = frame(t, 0);
        strcpy((char *)memory + format_at, "%1$.3s:%1$p"); memcpy(memory + string_at, "abc", 3); put32(string_at);
        unsigned before = hooks; seed(); import_a(call.operation, &f);
        assert(hooks == before + 1 && errno == EBUSY);
        if (hook_mode == 3) {
            assert(f.status == SR_TRAP_WINDOW_RANGE && f.result[0] == 0xabcdef01);
            assert(contract_word(memory + context->errno_slot_address) == EDOM);
            sr_test_write_low = sr_test_write_high = 0;
        } else {
            assert(!f.status && contract_word(memory + context->errno_slot_address) == ERANGE);
            rewind(out); char prefix[4] = {0}; assert(fread(prefix, 1, 3, out) == 3 && !strcmp(prefix, "abc"));
        }
        f = frame(t, 0); strcpy((char *)memory + format_at, "other"); f.core[2] = 0;
        seed(); import_b(call.operation, &f); assert(!f.status && hooks == before + 1);
        assert(contract_word(memory + context->errno_slot_address) == EDOM);
        contract_import_patch(a, "vfprintf", NULL);
        f = frame(t, 0); f.core[2] = 0; seed(); import_a(call.operation, &f);
        assert(!f.status && hooks == before + 1 && f.result[0] == 5);
        contract_import_patch(a, "vfprintf", (void *)hook);
        assert(!sr_rt_marshal_file_close(out) && !sr_rt_marshal_file_close(nested)); ++cases;
    }
    contract_import_patch(a, "vfprintf", old);
    assert(!dlclose(a) && !dlclose(b));
    puts("VARIADIC_PRINTF_IMPORTS decision=PASS importers=2 slots=2 mutation=PASS nested=PASS null_fallback=PASS snapshots=PASS");
}

static void error_case(void) {
    FILE *a = fopen("/dev/null", "r"), *b = fopen("/dev/null", "r"); assert(a && b);
    uint32_t t = token(a, 1); struct sr_marshal_frame f = frame(t, 0); f.core[2] = 0;
    strcpy((char *)memory + format_at, "write");
    errno = EDOM; int expected = fprintf(b, "write"), expected_errno = errno; ++controls;
    seed(); contract_invoke(call, 1, &f);
    assert(!f.status && f.result[0] == (uint32_t)expected && ferror(a) == ferror(b));
    assert(contract_word(memory + context->errno_slot_address) == (uint32_t)expected_errno && errno == EBUSY);
    (void)sr_rt_marshal_file_close(a); (void)fclose(b); ++cases;
}

static void wide_precision_boundary(void) {
    const wchar_t values[] = {0x3a9, 0x1f642};
    for (unsigned k = 0; k < 2; ++k) for (unsigned precision = 1; precision <= (k ? 4U : 2U); ++precision)
        for (unsigned route = 0; route < 3; ++route) {
            FILE *a = tmpfile(), *b = tmpfile(); assert(a && b);
            struct sr_marshal_frame f = frame(token(a, 0), 0);
            strcpy((char *)memory + format_at, "%.*ls"); put32(precision); put32(wide_at);
            memcpy(memory + wide_at, &values[k], 4);
            sr_test_read_low = wide_at + 4; sr_test_read_high = wide_at + 8;
            wchar_t safe[] = {values[k], 0};
            int expected = fprintf(b, "%.*ls", (int)precision, safe); ++controls;
            seed(); contract_invoke(call, route, &f);
            assert(!f.status && f.result[0] == (uint32_t)expected); same_output(a, b);
            sr_test_read_low = sr_test_read_high = 0;
            assert(!sr_rt_marshal_file_close(a) && !fclose(b)); ++cases;
        }
}

int sr_test_extra_contracts(uint8_t *window, size_t bytes, struct sr_thread_context *ctx) {
    assert(bytes >= 2U*1024U*1024U); memory = window; context = ctx;
    assert(setlocale(LC_ALL, "C.UTF-8")); alarm(55);
    rejected_cases(); format_cases(); large_argument_case(); importer_cases(); error_case(); wide_precision_boundary();
    alarm(0);
    printf("VARIADIC_PRINTF decision=PASS cases=%u native_controls=%u guest_pointer_format=PASS precision=PASS positional=PASS widths=PASS errno=PASS\n", cases, controls);
    return 0;
}
