#include "sr_e2_trace.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t window[4096];
static unsigned live_calls, after_calls;
static int replay_mode, reject_mode;
static const struct sr_e2_meta pid_meta = {0, "getpid", 0, 1, 1};
static const struct sr_e2_meta observe_meta = {1, "observe", 1, 1, 0};
static const struct sr_e2_meta stack_meta = {2, "stack", 6, 2, 0};

int sr_rt_window_readable(uint32_t guest, uint32_t bytes) {
    return guest >= 4 && guest <= sizeof(window) && bytes <= sizeof(window) - guest;
}
int sr_rt_window_writable(uint32_t guest, uint32_t bytes) {
    return sr_rt_window_readable(guest, bytes);
}

static void finish(struct sr_e2_frame *f, uint32_t result, int guest_errno) {
    f->result[0] = result;
    f->result[1] = 0xfedcba98; /* Must be ignored for one-word returns. */
    memcpy(window + 64, &guest_errno, 4);
    errno = EACCES;
}
static void live_pid(struct sr_e2_frame *f) { ++live_calls; finish(f, 123, 7); }
static void live_observe(struct sr_e2_frame *f) {
    ++live_calls; finish(f, f->core[0] + 1, 0);
    /* Deliberately clobber guest SIMD state under the normal host ABI. */
    __asm__ volatile("movi v4.16b, #0\n movi v5.16b, #0\n movi v6.16b, #0\n movi v7.16b, #0"
                     ::: "v4", "v5", "v6", "v7");
}
static void live_stack(struct sr_e2_frame *f) {
    ++live_calls; finish(f, 0x12345678, 9);
    f->result[1] = 0xfedcba98;
}

static enum sr_e2_action before(const struct sr_e2_call *call, struct sr_e2_replacement *out, void *opaque) {
    (void)opaque;
    errno = EDOM; /* Hook must restore host errno around its backend. */
    if (reject_mode) {
        out->result[0] = 999; out->guest_errno = 999;
        return SR_E2_REPLAY;
    }
    if (call->meta == &stack_meta) {
        if (call->words[4] != 0x76543210 || call->words[5] != 0x89abcdef) return SR_E2_ERROR;
        return SR_E2_LIVE;
    }
    if (call->meta == &observe_meta && call->words[0] == 99) return SR_E2_IGNORE;
    if (call->thread != 17 || call->sequence != after_calls || call->host_call_pc == 0) return SR_E2_ERROR;
    if (call->meta == &observe_meta && (call->guest_return != 0x11000004 || !call->caller_fp || call->words[0] != 41)) return SR_E2_ERROR;
    if (call->meta == &pid_meta && replay_mode) {
        out->result[0] = 123; out->result[1] = 888; out->guest_errno = 7;
        return SR_E2_REPLAY;
    }
    return SR_E2_LIVE;
}
static int after(const struct sr_e2_call *call, void *opaque) {
    (void)opaque;
    ++after_calls;
    if (call->meta != &stack_meta)
        printf("call %s %u %llu %u %u %d %u\n", call->meta->symbol, call->thread,
               (unsigned long long)call->sequence, call->result[0], call->result[1], call->guest_errno, call->words[0]);
    errno = ERANGE;
    return 1;
}

void sr_e2_fixture_observe(struct sr_e2_frame *f, uint64_t host_return, uint32_t guest_return, uint64_t caller_fp) {
    sr_rt_trace_invoke(f, &observe_meta, host_return, guest_return, caller_fp, live_observe);
}
extern uint32_t sr_e2_fixture_enter(struct sr_thread_context *, uint8_t *);

#define CHECK(expression) do { if (!(expression)) { fprintf(stderr, "e2-check line=%d\n", __LINE__); return 1; } } while (0)
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    replay_mode = !strcmp(argv[1], "replay");
    struct sr_thread_context context = {.thread_ordinal = 17, .errno_slot_address = 64};
    struct sr_e2_frame f = {.context = &context, .window = window, .guest_sp = 1024};
    const struct sr_e2_backend backend = {before, after, NULL};
    CHECK(sr_rt_trace_bind(&backend) == 0);
    CHECK(sr_rt_trace_bind(&backend) == -1);
    sr_rt_trace_invoke(&f, &pid_meta, 0x1004, 0, 0, live_pid);
    CHECK(f.status == 0 && f.result[0] == 123 && after_calls == 1);
    CHECK(live_calls == (replay_mode ? 0u : 1u));
    int guest_errno; memcpy(&guest_errno, window + 64, 4);
    CHECK(guest_errno == 7 && errno == (replay_mode ? 0 : EACCES));
    CHECK(sr_e2_fixture_enter(&context, window) == 42);
    CHECK(after_calls == 2 && errno == EACCES);
    f.core[0] = 99;
    sr_rt_trace_invoke(&f, &observe_meta, 0x1004, 0, 0, live_observe);
    CHECK(after_calls == 2 && f.result[0] == 100);
    uint32_t stack[] = {0x76543210, 0x89abcdef}; memcpy(window + f.guest_sp, stack, sizeof(stack));
    sr_rt_trace_invoke(&f, &stack_meta, 0x1004, 0, 0, live_stack);
    CHECK(!f.status && f.result[1] == 0xfedcba98);
    unsigned calls = live_calls;
    f.guest_sp = UINT32_MAX - 4;
    sr_rt_trace_invoke(&f, &stack_meta, 0x1004, 0, 0, live_stack);
    CHECK(f.status == SR_TRAP_WINDOW_RANGE && live_calls == calls);
    f.status = 0; f.guest_sp = 1024; reject_mode = 1;
    memcpy(&guest_errno, window + 64, 4);
    sr_rt_trace_invoke(&f, &observe_meta, 0x1004, 0, 0, live_observe);
    int after_errno; memcpy(&after_errno, window + 64, 4);
    CHECK(f.status == SR_TRAP_IMPORT_UNIMPLEMENTED && live_calls == calls && after_errno == guest_errno);
    f.status = 0; context.errno_slot_address = UINT64_MAX;
    sr_rt_trace_invoke(&f, &pid_meta, 0x1004, 0, 0, live_pid);
    CHECK(f.status == SR_TRAP_WINDOW_RANGE && live_calls == calls);
    puts("native-e2 PASS register_frame vector_preservation errno scalar_replay stack_bounds unsafe_replay immutable_backend");
    return 0;
}
