#define _GNU_SOURCE 1
#include "sr_e2_recorder.h"
#include "sr_e1_extent.h"
#include "sr_e2_api_bytes.h"
#include "sr_e2_reference.h"
#include "sr_trace_digest.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "recorder-check line=%d mode=%s\n", __LINE__, mode); return 1; } } while (0)
static const char *mode;
static uint8_t window[4096];
static unsigned live_calls, completed;
static const struct sr_e2_cursor_import imports[] = {
    {{0, "supplied_copy", 3, 1, 0}, 4, SR_E1_TRACE_ALWAYS, 0, 1},
    {{1, "supplied_sample", 1, 1, 0}, 1, SR_E1_TRACE_SAMPLE, 1, 0},
};
int sr_rt_window_readable(uint32_t a, uint32_t n) { return a >= 4 && a <= sizeof(window) && n <= sizeof(window) - a; }
int sr_rt_window_writable(uint32_t a, uint32_t n) { return sr_rt_window_readable(a, n); }
/* Independent canonical map fixture, not return-target guessing. */
uint32_t sr_rt_host_to_guest(const void *pc) {
    if ((uintptr_t)pc == 0x100) return 0x1010;
    if ((uintptr_t)pc == 0x200) return 0x2020;
    return 0;
}
static int admit(const struct sr_e2_cursor_import *m, void *opaque) { (void)m; (void)opaque; return strcmp(mode, "unadmitted") != 0; }
static int prepare(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *m, struct sr_e2_adapter_replacement *out, void *opaque) {
    (void)opaque;
    if (strcmp(mode, "null-source") && memcmp(m->window + c->words[1], "abc", 3)) return 0;
    if (!strcmp(mode, "prepare-mismatch")) return 0;
    if (!strcmp(mode, "replay")) {
        out->value.result[0] = c->words[0]; out->value.guest_errno = r->call->guest_errno;
        out->write_count = 1; out->writes[0] = (struct sr_e2_write){c->words[0], 3, (const uint8_t *)"abc"};
    }
    return 1;
}
static int complete(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *m, void *opaque) {
    (void)opaque; ++completed;
    return c->result[0] == c->words[0] && c->guest_errno == r->call->guest_errno &&
        !memcmp(m->window + c->words[0], "abc", 3) && strcmp(mode, "complete-mismatch");
}
static void live(struct sr_e2_frame *f) {
    ++live_calls;
    if (f->core[2]) { memcpy(window + f->core[0], window + f->core[1], f->core[2]); f->result[0] = f->core[0]; }
    else f->result[0] = f->core[0] + 1;
    int32_t guest_errno = 37; memcpy(window + 64, &guest_errno, 4);
}
static struct sr_e2_frame invoke(unsigned index, uint32_t value) {
    struct sr_thread_context ctx = {.thread_ordinal = 7, .errno_slot_address = 64};
    struct sr_e2_frame f = {.core = {value, 256, index ? 0 : 3}, .context = &ctx, .window = window};
    if (!strcmp(mode, "null-source")) f.core[1] = 0;
    uintptr_t chain[4] __attribute__((aligned(16))) = {(uintptr_t)&chain[2], 0x204, 0, 0};
    errno = 19;
    sr_rt_trace_invoke(&f, &imports[index].meta, !strcmp(mode, "unknown-context") ? 0x404 : 0x104,
                       0xbad00001, (uintptr_t)chain, live);
    f.context = NULL;
    if (errno != 19) f.status = 999;
    return f;
}
int main(int argc, char **argv) {
    if (argc != 6) return 1;
    mode = argv[1];
    struct sr_e2_record_contract contracts[2] = {
        {.capture = {.symbol = "supplied_copy", .argument_count = 3, .buffer_count = 2,
          .trace_policy = SR_E1_TRACE_ALWAYS, .result_words = 1,
          .argument_word = {0,1,2}, .argument_width = {1,1,1},
          .buffers = {{1,SR_E1_PHASE_PRE,SR_E1_LEN_ARG,2,0,1}, {0,SR_E1_PHASE_POST,SR_E1_LEN_ARG,2,0,1}}},
          .result_type = SR_E1_RESULT_UNKNOWN, .api = {admit,prepare,complete,NULL,1}},
        {.capture = {.symbol = "supplied_sample", .argument_count = 1, .trace_policy = SR_E1_TRACE_SAMPLE,
          .sample_limit = 1, .result_words = 1, .argument_word = {0}, .argument_width = {1}}, .result_type = SR_E1_RESULT_SIGNED},
    };
    if (!strcmp(mode, "replay")) contracts[0].api.verify_live = 0;
    if (!strcmp(mode, "invalid-contract")) contracts[0].capture.buffers[0].a = 99;
    const uint8_t id[32] = {0};
    struct sr_e2_recorder *rec = sr_rt_trace_recorder_open(argv[2], argv[3], id, contracts, 2);
    if (!strcmp(mode, "invalid-contract")) { CHECK(!rec); puts("native-recorder rejected PASS"); return 0; }
    CHECK(rec);
    CHECK(sr_rt_trace_recorder_context(rec, argv[5]) == 0);
    CHECK(sr_rt_trace_recorder_context(rec, argv[5]) == -1);
    struct sr_e2_call reference = {.meta = &imports[0].meta, .thread = 17, .sequence = 1,
                                  .words = {128,256,3}, .result = {128}, .guest_errno = 37};
    struct sr_e2_reference_buffer buffers[2] = {{.argument=1,.phase=1,.length=3},
                                               {.argument=0,.phase=2,.length=3,.bytes=(const uint8_t *)"abc"}};
    for (unsigned i = 0; i < 2; ++i) {
        struct sr_e1_sha256 hash;
        sr_e1_sha_init(&hash); sr_e1_sha_update(&hash, "abc", 3); sr_e1_sha_final(&hash, buffers[i].digest);
    }
    struct sr_e2_reference_payload payload = {2,buffers};
    struct sr_e2_reference_row rows[] = {{17,0xffffffff,0,0,NULL,NULL}, {17,0,0,1,&reference,NULL},
                                        {17,0xfffffffe,0,2,NULL,NULL}};
    struct sr_e2_byte_provider provider = {.operation=SR_E2_API_COPY, .capture=&contracts[0].capture,
                                          .addresses=sr_rt_trace_address_map_open(16)};
    if (!strcmp(mode, "byte-binding")) {
        contracts[0].api = sr_rt_trace_byte_binding(&provider);
        rows[1].payload = &payload;
    }
    const struct sr_e2_thread_map map = {17,7};
    int record_mode = !strcmp(mode, "record") || !strcmp(mode, "null-source") || !strcmp(mode, "missing");
    struct sr_e2_cursor *s = sr_rt_trace_recorder_cursor(rec, imports, 2, record_mode ? NULL : rows,
                                                       record_mode ? 0 : 3, &map, 1);
    if (!strcmp(mode, "unadmitted")) { CHECK(!s && !sr_rt_trace_ready()); puts("native-recorder unadmitted PASS"); return 0; }
    CHECK(s && !sr_rt_trace_ready());
    CHECK(sr_rt_trace_cursor_bind(s) == 0);
    CHECK(sr_rt_trace_cursor_event(s, 7, 0xffffffff, 0) == 0);
    if (!strcmp(mode, "missing")) {
        /* Explicitly unfinished nested call is tested through a failed enter. */
        CHECK(sr_rt_trace_cursor_event(s, 7, 0xfffffffc, 1) == 0);
    }
    memcpy(window + 256, "abc", 3);
    if (!strcmp(mode, "byte-binding")) { int32_t incoming = 37; memcpy(window + 64, &incoming, 4); }
    if (!strcmp(mode, "arguments")) reference.words[2] = 4;
    struct sr_e2_frame f = invoke(0, 512);
    int negative = !strcmp(mode, "prepare-mismatch") || !strcmp(mode, "complete-mismatch") ||
                   !strcmp(mode, "null-source") || !strcmp(mode, "arguments");
    if (negative) {
        CHECK(f.status && f.status != 999);
        if (strcmp(mode, "null-source")) {
            struct sr_e2_divergence d;
            CHECK(sr_rt_trace_cursor_divergence(s, &d) == 1 && d.has_candidate && d.has_reference);
            CHECK(d.candidate.context.guest_pc == 0x1010 && d.candidate.context.count == 2);
            CHECK(d.candidate.context.frames[1] == 0x2020 && d.candidate.guest_return == 0xbad00001);
            CHECK(sr_rt_trace_cursor_write_divergence(s, argv[4]) == 0);
            CHECK(sr_rt_trace_cursor_write_divergence(s, argv[4]) == -1);
            CHECK(invoke(0, 768).status);
            struct sr_e2_divergence again;
            CHECK(sr_rt_trace_cursor_divergence(s, &again) == 1 && again.candidate.words[0] == 512);
        }
        CHECK(sr_rt_trace_cursor_finish(s) == -1);
        puts("native-recorder terminal PASS"); return 0;
    }
    CHECK(!f.status && f.result[0] == 512 && !memcmp(window + 512, "abc", 3));
    if (record_mode) {
        CHECK(!invoke(1, 10).status && !invoke(1, 11).status);
        CHECK(sr_rt_trace_cursor_event(s, 7, 0xfffffffc, 1) == 0);
        CHECK(!invoke(1, 20).status);
    }
    CHECK(sr_rt_trace_cursor_event(s, 7, 0xfffffffe, 0) == 0);
    CHECK(sr_rt_trace_cursor_finish(s) == 0);
    CHECK(completed == (record_mode || !strcmp(mode, "byte-binding") ? 0u : 1u));
    CHECK(live_calls == (record_mode ? 4u : !strcmp(mode, "replay") || !strcmp(mode, "byte-binding") ? 0u : 1u));
    puts("native-recorder PASS"); return 0;
}
