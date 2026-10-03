/*
 * Host harness for the SR-C1 shims (tests/test_sr_support.py).
 *
 * shims.c is compiled natively with SR_GUEST_SUPPORT_HOST_TEST and every
 * exported symbol renamed (sr_test_*), so this checks the shim logic against
 * the test's independent model of bionic before any device time.  The device
 * equivalence gate remains the only reference.
 *
 * stdin protocol:
 *   atexit                          then scenarios:
 *     S <ops> <actions>             followed by <actions> "A k v h t a" lines
 *                                   and <ops> "O k v h t a" lines
 *     -> "L <count> <event>..." per scenario (hex events)
 *   exidx                           then:
 *     T <n> + n "start end exidx count" lines, Q <n> + n "pc" lines
 *     -> "R <result> <count>" per query (hex)
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sr_guest_support_abi.h"

int sr_test_cxa_atexit(void (*func)(void *), void *arg, void *dso);
int sr_test_aeabi_atexit(void *object, void (*destructor)(void *), void *dso);
void sr_test_cxa_finalize(void *dso);
uintptr_t sr_test_find_exidx(uintptr_t pc, int *pcount);
extern volatile struct sr_support_image_table sr_support_image_table;

int __android_log_write(int priority, const char *tag, const char *message) {
    (void)priority;
    (void)tag;
    (void)message;
    return 0;
}

enum { kMaxActions = 16, kMaxOps = 12, kMaxEvents = 4096, kMaxDepth = 8 };

struct action {
    unsigned kind, via, handler, token, argument;
};

static struct action g_actions[kMaxActions];
static unsigned g_action_count;
static uint32_t g_events[kMaxEvents];
static unsigned g_event_count;
static unsigned g_depth;
static char g_tokens[4];

static void log_event(uint32_t event) {
    if (g_event_count < kMaxEvents) g_events[g_event_count++] = event;
}

static void execute(const struct action *action);

static void on_handler(unsigned handler, void *argument) {
    const unsigned index = (unsigned)(uintptr_t)argument;
    log_event(0x20000000u | (handler << 20) | (index & 0xfffffu));
    if (index < g_action_count && g_depth < kMaxDepth) {
        ++g_depth;
        execute(&g_actions[index]);
        --g_depth;
    }
}

#define HANDLER(n) static void handler_##n(void *argument) { on_handler(n, argument); }
HANDLER(0) HANDLER(1) HANDLER(2) HANDLER(3) HANDLER(4) HANDLER(5) HANDLER(6) HANDLER(7)
static void (*const g_handlers[8])(void *) = {
    handler_0, handler_1, handler_2, handler_3, handler_4, handler_5, handler_6, handler_7,
};

static void *token_address(unsigned token) {
    return token >= 4u ? NULL : &g_tokens[token];
}

static void execute(const struct action *action) {
    if (action->kind == 1u) {
        void (*handler)(void *) = action->handler >= 8u ? NULL : g_handlers[action->handler];
        void *argument = (void *)(uintptr_t)action->argument;
        const int result = action->via
            ? sr_test_aeabi_atexit(argument, handler, token_address(action->token))
            : sr_test_cxa_atexit(handler, argument, token_address(action->token));
        log_event(0x10000000u | (action->via << 20) | ((uint32_t)result & 0xfffffu));
    } else {
        sr_test_cxa_finalize(token_address(action->token));
        log_event(0x30000000u | (action->token << 20));
    }
}

static int read_action(char expected, struct action *action) {
    char tag = 0;
    return scanf(" %c %u %u %u %u %u", &tag, &action->kind, &action->via, &action->handler,
                 &action->token, &action->argument) == 6 && tag == expected &&
        (action->kind == 1u || action->kind == 2u);
}

static int run_atexit(void) {
    unsigned ops = 0;
    unsigned actions = 0;
    char tag = 0;
    while (scanf(" %c %u %u", &tag, &ops, &actions) == 3) {
        struct action top[kMaxOps];
        if (tag != 'S' || ops > kMaxOps || actions > kMaxActions) return 2;
        for (unsigned index = 0; index < actions; ++index) {
            if (!read_action('A', &g_actions[index])) return 2;
        }
        g_action_count = actions;
        for (unsigned index = 0; index < ops; ++index) {
            if (!read_action('O', &top[index])) return 2;
        }
        g_event_count = 0;
        g_depth = 0;
        for (unsigned index = 0; index < ops; ++index) execute(&top[index]);
        printf("L %u", g_event_count);
        for (unsigned index = 0; index < g_event_count; ++index) printf(" %x", g_events[index]);
        printf("\n");
    }
    return 0;
}

static int run_exidx(void) {
    unsigned count = 0;
    char tag = 0;
    if (scanf(" %c %u", &tag, &count) != 2 || tag != 'T' || count > SR_SUPPORT_IMAGE_TABLE_CAPACITY) {
        return 2;
    }
    for (unsigned index = 0; index < count; ++index) {
        unsigned start, end, exidx, exidx_count;
        if (scanf(" %x %x %x %x", &start, &end, &exidx, &exidx_count) != 4) return 2;
        sr_support_image_table.ranges[index].start = start;
        sr_support_image_table.ranges[index].end = end;
        sr_support_image_table.ranges[index].exidx = exidx;
        sr_support_image_table.ranges[index].exidx_count = exidx_count;
    }
    sr_support_image_table.count = count;
    unsigned queries = 0;
    if (scanf(" %c %u", &tag, &queries) != 2 || tag != 'Q') return 2;
    for (unsigned index = 0; index < queries; ++index) {
        unsigned pc = 0;
        if (scanf(" %x", &pc) != 1) return 2;
        int result_count = (int)0xa5a5a5a5u;
        const uintptr_t result = sr_test_find_exidx(pc, &result_count);
        printf("R %x %x\n", (unsigned)result, (unsigned)result_count);
    }
    return 0;
}

int main(void) {
    char mode[16] = {0};
    if (scanf("%15s", mode) != 1) return 2;
    if (strcmp(mode, "atexit") == 0) return run_atexit();
    if (strcmp(mode, "exidx") == 0) return run_exidx();
    return 2;
}
