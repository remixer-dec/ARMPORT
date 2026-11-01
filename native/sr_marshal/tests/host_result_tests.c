#include "contract_fixture.h"
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

CONTRACT_DECL(strdup); CONTRACT_DECL(realpath); CONTRACT_DECL(getenv);
CONTRACT_DECL(setlocale); CONTRACT_DECL(inet_ntoa); CONTRACT_DECL(basename);
static const struct contract_call calls[] = {
    CONTRACT_CALL(STRDUP, strdup), CONTRACT_CALL(REALPATH, realpath),
    CONTRACT_CALL(GETENV, getenv), CONTRACT_CALL(SETLOCALE, setlocale),
    CONTRACT_CALL(INET_NTOA, inet_ntoa), CONTRACT_CALL(BASENAME, basename),
};
enum { STRDUP, REALPATH, GETENV, SETLOCALE, INET_NTOA, BASENAME };
static unsigned cases;
static const uint32_t input = 0x60001, output = 0x80003;
static uint32_t freed;

void sr_test_extra_heap_free(uint32_t guest) { freed = guest; }
static int deny_heap;
int sr_test_extra_heap_deny(uint64_t size) { (void)size; return deny_heap; }

static struct sr_marshal_frame frame(uint8_t *memory, struct sr_thread_context *context,
                                     uint32_t a, uint32_t b) {
    return (struct sr_marshal_frame){.context=context,.window=memory,
        .core={a,b,0xdeadbeef,0x87654321},.guest_sp=0x1230};
}
static void seed(uint8_t *memory, struct sr_thread_context *context) {
    contract_put(memory+context->errno_slot_address, EDOM); errno=EBUSY;
}
static void assert_errno(uint8_t *memory, struct sr_thread_context *context, int expected) {
    assert(contract_word(memory+context->errno_slot_address) == (uint32_t)expected);
    assert(errno == EBUSY);
}
/* Every non-null result is a guest address inside the window, never a native one. */
static const char *guest_text(uint8_t *memory, uint32_t guest) {
    assert(guest != 0 && guest < 2U*1024U*1024U);
    return (const char *)memory + guest;
}
static uint32_t run(unsigned op, unsigned route, uint8_t *memory, struct sr_thread_context *context,
                    uint32_t a, uint32_t b, int expected_errno) {
    seed(memory, context);
    struct sr_marshal_frame f = frame(memory, context, a, b);
    contract_invoke(calls[op], route, &f);
    if (f.status || contract_word(memory+context->errno_slot_address) != (uint32_t)expected_errno)
        fprintf(stderr, "HOST_RESULT op=%u route=%u status=%u errno=%u expected=%d\n", op, route,
                f.status, contract_word(memory+context->errno_slot_address), expected_errno);
    assert(!f.status && !f.result[1]);
    assert_errno(memory, context, expected_errno);
    ++cases;
    return f.result[0];
}
static void trap(unsigned op, uint8_t *memory, struct sr_thread_context *context, uint32_t a, uint32_t b) {
    struct sr_marshal_frame f = frame(memory, context, a, b);
    contract_invoke(calls[op], 0, &f);
    assert(f.status == SR_TRAP_WINDOW_RANGE); ++cases;
}

static void test_basename(unsigned route, uint8_t *memory, struct sr_thread_context *context) {
    static const char *const paths[][2] = {
        {"/usr/lib/", "lib"}, {"/usr/lib", "lib"}, {"/", "/"}, {"///", "/"}, {"", "."},
        {"a", "a"}, {"a/b//", "b"}, {"//a", "a"}, {"dir/file.txt", "file.txt"},
    };
    uint32_t first = 0;
    for (unsigned i = 0; i < sizeof(paths)/sizeof(*paths); ++i) {
        strcpy((char *)memory+input, paths[i][0]);
        uint32_t result = run(BASENAME, route, memory, context, input, 0, EDOM);
        assert(strcmp(guest_text(memory, result), paths[i][1]) == 0);
        assert(strcmp((char *)memory+input, paths[i][0]) == 0);   /* input is const */
        if (!first) first = result;
        assert(result == first);                 /* one fixed per-thread buffer */
    }
    uint32_t result = run(BASENAME, route, memory, context, 0, 0, EDOM);
    assert(strcmp(guest_text(memory, result), ".") == 0 && result == first);
}

int sr_test_extra_contracts(uint8_t *memory, size_t capacity, struct sr_thread_context *context) {
    assert(capacity >= 0x90000);
    char directory[] = "/tmp/sr-host-result-XXXXXX";
    assert(mkdtemp(directory));
    char resolved[PATH_MAX], dotted[PATH_MAX], missing[PATH_MAX];
    assert(realpath(directory, resolved));
    assert(snprintf(dotted, sizeof(dotted), "%s/./../%s", directory, strrchr(directory, '/')+1) > 0);
    assert(snprintf(missing, sizeof(missing), "%s/missing", directory) > 0);
    assert(setenv("SR_HOST_RESULT_TEST", "value-one", 1) == 0);
    unsetenv("SR_HOST_RESULT_ABSENT");
    for (unsigned route = 0; route < 3; ++route) {
        /* strdup: a guest-heap copy the guest's free releases. */
        strcpy((char *)memory+input, "multiplayer server name");
        uint32_t copy = run(STRDUP, route, memory, context, input, 0, EDOM);
        assert(copy != input && strcmp(guest_text(memory, copy), "multiplayer server name") == 0);
        strcpy((char *)memory+input, "");
        copy = run(STRDUP, route, memory, context, input, 0, EDOM);
        assert(copy != input && *guest_text(memory, copy) == 0);
        deny_heap = 1;
        strcpy((char *)memory+input, "no memory");
        assert(run(STRDUP, route, memory, context, input, 0, ENOMEM) == 0);
        deny_heap = 0;

        /* realpath: caller buffer is filled in place; NULL gets a guest-heap copy.
         * A successful provider may still change errno; the guest sees it. */
        char native_path[PATH_MAX]; errno = EDOM;
        assert(realpath(dotted, native_path)); int resolved_errno = errno;
        strcpy((char *)memory+input, dotted);
        memset(memory+output, 0xa5, PATH_MAX);
        assert(run(REALPATH, route, memory, context, input, output, resolved_errno) == output);
        assert(strcmp((char *)memory+output, resolved) == 0);
        copy = run(REALPATH, route, memory, context, input, 0, resolved_errno);
        assert(copy != output && strcmp(guest_text(memory, copy), resolved) == 0);
        strcpy((char *)memory+input, missing);
        assert(run(REALPATH, route, memory, context, input, 0, ENOENT) == 0);

        /* getenv/setlocale: one stable interned copy per distinct value. */
        strcpy((char *)memory+input, "SR_HOST_RESULT_TEST");
        uint32_t value = run(GETENV, route, memory, context, input, 0, EDOM);
        assert(strcmp(guest_text(memory, value), "value-one") == 0);
        assert(run(GETENV, route, memory, context, input, 0, EDOM) == value);
        assert(setenv("SR_HOST_RESULT_TEST", "value-two", 1) == 0);
        uint32_t changed = run(GETENV, route, memory, context, input, 0, EDOM);
        assert(changed != value && strcmp(guest_text(memory, changed), "value-two") == 0);
        assert(strcmp(guest_text(memory, value), "value-one") == 0);   /* earlier result intact */
        assert(setenv("SR_HOST_RESULT_TEST", "value-one", 1) == 0);
        strcpy((char *)memory+input, "SR_HOST_RESULT_ABSENT");
        assert(run(GETENV, route, memory, context, input, 0, EDOM) == 0);
        const char *native_locale = setlocale(LC_ALL, NULL);
        char expected_locale[256]; snprintf(expected_locale, sizeof(expected_locale), "%s", native_locale);
        uint32_t locale = run(SETLOCALE, route, memory, context, (uint32_t)LC_ALL, 0, EDOM);
        assert(strcmp(guest_text(memory, locale), expected_locale) == 0);
        strcpy((char *)memory+input, "C");
        assert(run(SETLOCALE, route, memory, context, (uint32_t)LC_ALL, input, EDOM) == locale);

        /* inet_ntoa: in_addr travels by value in r0; one fixed buffer. */
        uint32_t text = run(INET_NTOA, route, memory, context, 0x0100007fU, 0, EDOM);
        assert(strcmp(guest_text(memory, text), "127.0.0.1") == 0);
        assert(run(INET_NTOA, route, memory, context, 0xffffffffU, 0, EDOM) == text);
        assert(strcmp(guest_text(memory, text), "255.255.255.255") == 0);

        test_basename(route, memory, context);
    }
    /* Bionic faults on a null string; the window boundary traps instead. */
    trap(STRDUP, memory, context, 0, 0);
    trap(GETENV, memory, context, 0, 0);
    sr_test_read_low = input; sr_test_read_high = input + 1;
    trap(STRDUP, memory, context, input, 0);
    sr_test_read_low = sr_test_read_high = 0;
    strcpy((char *)memory+input, dotted);
    sr_test_write_low = output; sr_test_write_high = output + 1;
    trap(REALPATH, memory, context, input, output);
    sr_test_write_low = sr_test_write_high = 0;
    assert(rmdir(directory) == 0);
    printf("HOST_RESULT_LIBC decision=PASS cases=%u routes=3 strdup=guest_heap "
           "realpath=guest_heap getenv=interned setlocale=interned inet_ntoa=thread_buffer "
           "basename=posix_thread_buffer\n", cases);
    return 0;
}
