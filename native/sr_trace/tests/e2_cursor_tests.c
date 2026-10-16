#include "sr_e2_cursor.h"
#include "sr_e2_memory_effects.h"
#include "sr_e1_trace_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "cursor-check line=%d mode=%s\n", __LINE__, mode); return 1; } } while (0)
static uint8_t window[4096];
static const uint8_t bytes[] = "abcdef";
static const char *mode;
static unsigned completed, events, entered, live_calls, successful_finish;
static unsigned context_maps;
uint32_t sr_rt_host_to_guest(const void *p) { ++context_maps; return (uintptr_t)p == 0x100 ? 0x1010 : 0; }
static struct sr_e2_cursor *session;
static const struct sr_e2_cursor_import imports[] = {
    {{0, "caller_supplied_copy", 3, 1, 0}, 4, SR_E1_TRACE_ALWAYS, 0, 1},
    {{1, "caller_supplied_observe", 1, 1, 0}, 1, SR_E1_TRACE_SAMPLE, 1, 0},
};
int sr_rt_window_readable(uint32_t a, uint32_t n) { return a >= 4 && a <= sizeof(window) && n <= sizeof(window) - a; }
int sr_rt_window_writable(uint32_t a, uint32_t n) { return sr_rt_window_readable(a, n); }
static int admit(const struct sr_e2_cursor_import *m, void *opaque) {
    (void)opaque; return strcmp(mode, "unadmitted") || m->meta.index != 0;
}
static int enter(const struct sr_e2_call *c, const struct sr_e2_memory_view *memory, void *opaque) {
    (void)c; (void)memory; (void)opaque; ++entered; return 1;
}
static int prepare(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
                   const struct sr_e2_memory_view *memory, struct sr_e2_adapter_replacement *out, void *opaque) {
    (void)opaque;
    if (!strcmp(mode, "reentry")) { (void)sr_rt_trace_cursor_event(session, c->thread, 0xfffffffc, 1); return 1; }
    if (c->meta->index) return 1;
    out->value.result[0] = c->words[0]; out->value.guest_errno = r->call->guest_errno;
    out->write_count = 1; out->writes[0] = (struct sr_e2_write){c->words[0], 6, bytes};
    return sr_rt_trace_memory_effect_validate(SR_E2_MEMCPY, c, memory, out);
}
static int complete(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
                    const struct sr_e2_memory_view *memory, void *opaque) {
    (void)opaque;
    ++completed;
    if (c->context.guest_pc != 0x1010 || c->context.count != 1 || c->context.frames[0] != 0x1010) return 0;
    if (!c->meta->index) return c->result[0] == c->words[0] && !c->result[1] &&
        c->guest_errno == 37 && !memcmp(memory->window + c->words[0], bytes, 6);
    return c->result[0] == c->words[0] + 1 && (!r || c->result[0] == r->call->result[0]);
}
static int event(uint32_t thread, uint64_t seq, uint32_t kind, uint32_t value, void *opaque) {
    (void)thread; (void)seq; (void)kind; (void)value; (void)opaque; ++events; return 1;
}
static int finish(int success, void *opaque) { (void)opaque; successful_finish = success; return 1; }
static const struct sr_e2_cursor_hooks hooks = {admit, enter, prepare, complete, event, finish, NULL};
static void live(struct sr_e2_frame *f) {
    ++live_calls;
    /* Each invocation's guest pointer is explicitly supplied, never a host fd. */
    if (f->core[2] == 6) { memcpy(window + f->core[0], window + f->core[1], 6); f->result[0] = f->core[0]; }
    else f->result[0] = f->core[0] + 1;
    int32_t error = 37; memcpy(window + f->context->errno_slot_address, &error, 4);
}
static struct sr_e2_frame invoke(uint32_t thread, unsigned index, uint32_t value) {
    struct sr_thread_context context = {.thread_ordinal = thread, .errno_slot_address = 64};
    struct sr_e2_frame f = {.core = {value, 256, index ? 0 : 6, 0}, .context = &context, .window = window};
    sr_rt_trace_invoke(&f, &imports[index].meta, 0x104, 0x1004, 0, live);
    f.context = NULL; return f;
}
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    mode = argv[1];
    struct sr_e2_call calls[] = {
        {.meta = &imports[1].meta, .thread = 17, .sequence = 1, .words = {10}, .result = {11}, .guest_errno = 37},
        {.meta = &imports[1].meta, .thread = 17, .sequence = 3, .words = {20}, .result = {21}, .guest_errno = 37},
        {.meta = &imports[0].meta, .thread = 17, .sequence = 4, .words = {128, 256, 6}, .result = {128}, .guest_errno = 37},
        {.meta = &imports[0].meta, .thread = 23, .sequence = 0, .words = {128, 256, 6}, .result = {128}, .guest_errno = 37},
    };
    struct sr_e2_reference_row rows[] = {
        {17, 0xffffffff, 0, 0, NULL, NULL}, {17, 0, 0, 1, &calls[0], NULL},
        {17, 0xfffffffc, 1, 2, NULL, NULL}, {17, 0, 0, 3, &calls[1], NULL},
        {17, 0, 0, 4, &calls[2], bytes}, {17, 0xfffffffe, 0, 5, NULL, NULL},
        {23, 0, 0, 0, &calls[3], bytes},
    };
    struct sr_e2_thread_map map[] = {{23, 3}, {17, 2}};
    int scoped = !strcmp(mode, "activity-scope") || !strcmp(mode, "activity-wrong-event");
    int recording = !strcmp(mode, "record") || !strcmp(mode, "freeze-record") || scoped;
    if (!strcmp(mode, "duplicate-map")) map[0].guest = 2;
    if (!strcmp(mode, "bad-sequence")) rows[3].sequence = 99;
    if (!strcmp(mode, "partial-map")) map[0].reference = 24;
    struct sr_e2_meta bad_meta = imports[1].meta;
    if (!strcmp(mode, "metadata")) { bad_meta.word_count = 3; calls[0].meta = &bad_meta; }
    session = sr_rt_trace_cursor_open(imports, 2, recording ? NULL : rows, recording ? 0 : 7, map, 2, &hooks);
    int rejected = !strcmp(mode, "unadmitted") || !strcmp(mode, "duplicate-map") ||
        !strcmp(mode, "bad-sequence") || !strcmp(mode, "partial-map") || !strcmp(mode, "metadata");
    if (rejected) { CHECK(!session && !sr_rt_trace_ready()); puts("native-cursor rejected PASS"); return 0; }
    CHECK(session && !sr_rt_trace_ready());
    if (!strcmp(mode, "unbound")) {
        CHECK(invoke(2, 0, 512).status && !live_calls);
        CHECK(sr_rt_trace_cursor_finish(session) == -1 && !successful_finish);
        puts("native-cursor unbound PASS"); return 0;
    }
    CHECK(sr_rt_trace_cursor_bind(session) == 0 && sr_rt_trace_ready());
    if (!strcmp(mode, "runtime-metadata")) {
        struct sr_e2_meta wrong = imports[1].meta;
        wrong.result_words = 0;
        struct sr_thread_context context = {.thread_ordinal = 2, .errno_slot_address = 64};
        struct sr_e2_frame invalid = {.core = {10}, .context = &context, .window = window};
        sr_rt_trace_invoke(&invalid, &wrong, 0x104, 0x1004, 0, live);
        struct sr_e2_divergence failure;
        CHECK(invalid.status && !live_calls && context_maps == 1);
        CHECK(sr_rt_trace_cursor_divergence(session, &failure) == 1);
        CHECK(!strcmp(failure.reason, "metadata_or_binding") && failure.has_candidate);
        CHECK(failure.candidate.context.guest_pc == 0x1010 && failure.candidate.context.count == 1);
        puts("native-cursor runtime-metadata context PASS"); return 0;
    }
    if (!strcmp(mode, "activity-replay")) {
        CHECK(sr_e2_cursor_arm_activity(session) == -1);
        CHECK(invoke(2, 1, 10).status && !live_calls);
        puts("native-cursor activity-replay rejected PASS"); return 0;
    }
    if (scoped) {
        CHECK(!sr_e2_cursor_arm_activity(session));
        CHECK(!invoke(2, 1, 90).status && !invoke(3, 0, 512).status);
        CHECK(!context_maps && !completed && !entered);
        if (!strcmp(mode, "activity-wrong-event")) {
            CHECK(sr_rt_trace_cursor_event(session, 2, 0xfffffffe, 0) == -1);
            CHECK(invoke(2, 1, 10).status);
            puts("native-cursor activity-event rejected PASS"); return 0;
        }
    }
    if (!strcmp(mode, "freeze-replay")) CHECK(sr_rt_trace_cursor_freeze_recording(session, 100) == -1);
    CHECK(sr_rt_trace_cursor_event(session, 2, 0xffffffff, 0) == 0);
    if (!strcmp(mode, "missing")) {
        CHECK(sr_rt_trace_cursor_finish(session) == -1 && !successful_finish);
        CHECK(invoke(3, 0, 512).status && !live_calls);
        puts("native-cursor incomplete PASS"); return 0;
    }
    struct sr_e2_frame f = invoke(2, 1, !strcmp(mode, "arguments") ? 11 : 10);
    if (!strcmp(mode, "arguments") || !strcmp(mode, "reentry")) {
        CHECK(f.status && !live_calls);
        CHECK(invoke(3, 0, 512).status && !live_calls);
        CHECK(sr_rt_trace_cursor_finish(session) == -1 && !successful_finish);
        puts("native-cursor terminal PASS"); return 0;
    }
    CHECK(!f.status && completed == 1);
    CHECK(context_maps == 1);
    CHECK(!invoke(2, 1, 99).status && completed == 1); /* sample cap */
    CHECK(context_maps == 1); /* no unwind for ignored calls */
    if (!strcmp(mode, "phase")) {
        CHECK(sr_rt_trace_cursor_event(session, 2, 0xfffffffc, 2) == -1);
        CHECK(sr_rt_trace_cursor_finish(session) == -1 && !successful_finish);
        puts("native-cursor phase PASS"); return 0;
    }
    CHECK(sr_rt_trace_cursor_event(session, 2, 0xfffffffc, 1) == 0);
    CHECK(!invoke(2, 1, 20).status && completed == 2); /* reset parity */
    CHECK(context_maps == 2);
    memcpy(window + 256, bytes, 6);
    if (!strcmp(mode, "input")) window[256] ^= 1;
    f = invoke(2, 0, 512);
    if (!strcmp(mode, "input")) {
        CHECK(f.status && window[512] == 0 && completed == 2);
        CHECK(sr_rt_trace_cursor_finish(session) == -1 && !successful_finish);
        puts("native-cursor input PASS"); return 0;
    }
    CHECK(!f.status && f.result[0] == 512 && completed == 3);
    CHECK(sr_rt_trace_cursor_event(session, 2, 0xfffffffe, 0) == 0);
    CHECK(!invoke(3, 0, 768).status && completed == 4);
    if (!strcmp(mode, "freeze-record")) {
        CHECK(!sr_rt_trace_cursor_freeze_recording(session, 100) && successful_finish);
        CHECK(!invoke(3, 0, 768).status && completed == 4);
        CHECK(context_maps == 4); /* frozen calls stay live without collection */
        CHECK(sr_rt_trace_cursor_freeze_recording(session, 100) == -1);
        puts("native-cursor frozen-record PASS"); return 0;
    }
    CHECK(sr_rt_trace_cursor_finish(session) == 0 && successful_finish && events == 3);
    CHECK(entered == (recording ? 4u : 0u));
    CHECK(sr_rt_trace_cursor_finish(session) == -1);
    CHECK(invoke(3, 0, 768).status);
    puts("native-cursor PASS"); return 0;
}
