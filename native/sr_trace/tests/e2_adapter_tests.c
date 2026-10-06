#include "sr_e2_memory_effects.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t window[4096];
static const uint8_t payload[] = "abcdef";
static const uint8_t conflicting[] = "XXXXXX";
static const struct sr_e2_meta meta = {7, "supplied_copy_api", 3, 1, 0};
static unsigned after_calls, live_calls;
static const char *mode;
static struct sr_e2_frame *active;
int sr_rt_window_readable(uint32_t address, uint32_t length) {
    return address >= 4 && address <= sizeof(window) && length <= sizeof(window) - address;
}
int sr_rt_window_writable(uint32_t address, uint32_t length) {
    return sr_rt_window_readable(address, length);
}
static void live(struct sr_e2_frame *frame) { (void)frame; ++live_calls; }
static int admitted(const struct sr_e2_meta *metadata, void *opaque) {
    (void)opaque;
    return metadata == &meta && strcmp(mode, "unadmitted");
}
static enum sr_e2_action before(const struct sr_e2_call *call, const struct sr_e2_memory_view *memory,
                                struct sr_e2_adapter_replacement *out, void *opaque) {
    (void)opaque;
    errno = EDOM;
    out->value.result[0] = call->words[0]; out->value.guest_errno = 19;
    out->write_count = 1;
    out->writes[0] = (struct sr_e2_write){call->words[0], 6, payload};
    if (!strcmp(mode, "reentry")) {
        struct sr_e2_frame nested = *active;
        sr_rt_trace_invoke(&nested, &meta, 0, 0, 0, live);
        /* Deliberately swallow the inner trap: the outer call must still fail. */
        return SR_E2_IGNORE;
    }
    if (!strcmp(mode, "source-alias")) out->writes[0].bytes = window + 256;
    if (!strcmp(mode, "bounds")) out->writes[0].address = sizeof(window) - 2;
    if (!strcmp(mode, "errno-alias")) out->writes[0].address = 62;
    if (!strcmp(mode, "alias") || !strcmp(mode, "conflict")) {
        out->write_count = 2;
        out->writes[1] = (struct sr_e2_write){call->words[0] + 2, 4,
            !strcmp(mode, "conflict") ? conflicting : payload + 2};
    }
    if (!strcmp(mode, "scalar-bypass")) return SR_E2_REPLAY;
    if (!strcmp(mode, "success") && !sr_rt_trace_memory_effect_validate(SR_E2_MEMCPY, call, memory, out)) return SR_E2_ERROR;
    return SR_E2_ADAPTED_REPLAY;
}
static int after(const struct sr_e2_call *call, const struct sr_e2_memory_view *memory, void *opaque) {
    (void)opaque;
    ++after_calls; errno = ERANGE;
    return call->guest_errno == 19 && call->result[0] == 128 &&
           !memcmp(memory->window + 128, payload, 6);
}
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "adapter-check line=%d mode=%s\n", __LINE__, mode); return 1; } } while (0)
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    mode = argv[1];
    struct sr_thread_context context = {.thread_ordinal = 2, .errno_slot_address = 64};
    struct sr_e2_frame frame = {.core = {128, 256, 6, 0}, .context = &context, .window = window};
    active = &frame;
    memcpy(window + 256, payload, 6);
    const struct sr_e2_adapter_backend backend = {admitted, before, after, NULL};
    CHECK(sr_rt_trace_bind_adapters(&backend) == 0);
    CHECK(sr_rt_trace_bind_adapters(&backend) == -1);
    const struct sr_e2_backend legacy = {NULL, NULL, NULL};
    CHECK(sr_rt_trace_bind(&legacy) == -1);
    errno = EACCES;
    sr_rt_trace_invoke(&frame, &meta, 0x104, 0, 0, live);
    int success = !strcmp(mode, "success") || !strcmp(mode, "alias");
    CHECK(live_calls == 0 && errno == EACCES);
    if (success) {
        CHECK(!frame.status && frame.result[0] == 128 && after_calls == 1);
        CHECK(!memcmp(window + 128, payload, 6));
        /* Independent semantic near-misses: no guessed/mismatching output. */
        struct sr_e2_call call = {.meta = &meta, .words = {128, 128, 6}};
        const struct sr_e2_memory_view memory = {window, sr_rt_window_readable};
        struct sr_e2_adapter_replacement out = {.value = {{128, 0}, 0}, .write_count = 1,
            .writes = {{128, 6, payload}}};
        CHECK(!sr_rt_trace_memory_effect_validate(SR_E2_MEMCPY, &call, &memory, &out));
        CHECK(sr_rt_trace_memory_effect_validate(SR_E2_MEMMOVE, &call, &memory, &out));
        CHECK(!sr_rt_trace_memory_effect_validate(SR_E2_MEMSET, &call, &memory, &out));
        call.words[1] = 'X'; out.writes[0].bytes = conflicting;
        CHECK(sr_rt_trace_memory_effect_validate(SR_E2_MEMSET, &call, &memory, &out));
    } else {
        CHECK(frame.status && !after_calls && !frame.result[0]);
        CHECK(window[128] == 0 && window[64] == 0);
        frame.status = 0; mode = "success";
        sr_rt_trace_invoke(&frame, &meta, 0x104, 0, 0, live);
        CHECK(frame.status && !after_calls && window[128] == 0); /* Terminal failure. */
    }
    puts("native-adapter PASS");
    return 0;
}
