#define _POSIX_C_SOURCE 200809L
#include "sr_e2_api_effects.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

int sr_rt_trace_effect_fread_admit(const struct sr_e2_api_provider *p) {
    if (p->capture->result_words != 1 || p->scalar_mask != 6 || p->address_mask != 1 ||
        p->result_mode != SR_E2_RESULT_SCALAR || p->resource_count != 1 ||
        p->resources[0].argument != 3 || strcmp(p->resources[0].kind, "FILE") ||
        p->capture->argument_count != 4 || p->capture->buffer_count != 2) return 0;
    for (unsigned i = 0; i < 4; ++i)
        if (p->capture->argument_word[i] != i || p->capture->argument_width[i] != 1) return 0;
    for (unsigned i = 0; i < 2; ++i) {
        const struct sr_e1_buffer_rule *b = &p->capture->buffers[i];
        if (b->argument || b->phase != i + 1 || b->length_kind != SR_E1_LEN_ARG_MUL_ARG ||
            b->a != 1 || b->b != 2 || b->unit != 1) return 0;
    }
    return 1;
}
int sr_rt_trace_effect_fread(struct sr_e2_effect_call *c, void *opaque) {
    (void)opaque;
    FILE *file = c->resources[3];
    struct stat status;
    if (!file || c->input_count != 1 || c->output_count != 1 ||
        c->inputs[0].argument || c->outputs[0].argument ||
        c->inputs[0].length != c->outputs[0].length ||
        fstat(fileno(file), &status) || !S_ISREG(status.st_mode)) return 0;
    /* Owned snapshots preserve partial-element bytes and unchanged tails.
       Real fread supplies position, buffering, EOF and error state; there is
       no scalar-only replay or guessed number of bytes consumed. */
    memcpy(c->outputs[0].bytes, c->inputs[0].bytes, c->inputs[0].length);
    errno = c->call->guest_errno;
    size_t result = fread(c->outputs[0].bytes, c->call->words[1], c->call->words[2], file);
    int error = errno;
    if (result > UINT32_MAX) return 0;
    c->actual = (struct sr_e2_replacement){{(uint32_t)result, 0}, error};
    return 1;
}
int sr_rt_trace_effect_i32_query_admit(const struct sr_e2_api_provider *p) {
    if (p->capture->result_words != 1 || p->scalar_mask != 4 || p->address_mask != 8 ||
        p->result_mode != SR_E2_RESULT_SCALAR || p->resource_count != 2 ||
        p->resources[0].argument != 0 || p->resources[1].argument != 1 || !p->effect_context ||
        !*(sr_e2_i32_query_fn *)p->effect_context || p->capture->argument_count != 4 || p->capture->buffer_count != 2) return 0;
    for (unsigned i = 0; i < 4; ++i)
        if (p->capture->argument_word[i] != i || p->capture->argument_width[i] != 1) return 0;
    for (unsigned i = 0; i < 2; ++i) {
        const struct sr_e1_buffer_rule *b = &p->capture->buffers[i];
        if (b->argument != 3 || b->phase != i + 1 || b->length_kind != SR_E1_LEN_FIXED ||
            b->a != 4 || b->b || b->unit != 1) return 0;
    }
    return 1;
}
int sr_rt_trace_effect_i32_query(struct sr_e2_effect_call *c, void *opaque) {
    if (!opaque || c->input_count != 1 || c->output_count != 1 || c->inputs[0].argument != 3 ||
        c->outputs[0].argument != 3 || c->inputs[0].length != 4 || c->outputs[0].length != 4) return 0;
    int32_t value;
    memcpy(&value, c->inputs[0].bytes, 4);
    sr_e2_i32_query_fn fn = *(sr_e2_i32_query_fn *)opaque;
    if (!fn) return 0;
    errno = c->call->guest_errno;
    uint32_t result = fn(c->resources[0], c->resources[1], (int32_t)c->call->words[2], &value);
    int error = errno;
    memcpy(c->outputs[0].bytes, &value, 4);
    c->actual = (struct sr_e2_replacement){{result, 0}, error};
    return 1;
}
int sr_rt_trace_effect_bytes_query_admit(const struct sr_e2_api_provider *p) {
    const struct sr_e2_bytes_query_effect *query = p->effect_context;
    if (!query || !query->invoke || !query->byte_count || query->byte_count > SR_E2_MAX_OUTPUT_BYTES ||
        p->verify_live || p->capture->result_words || p->scalar_mask || p->address_mask != 2 ||
        p->result_mode != SR_E2_RESULT_SCALAR || p->resource_count != 1 || p->resources[0].argument ||
        p->capture->argument_count != 2 || p->capture->buffer_count != 1) return 0;
    for (unsigned i = 0; i < 2; ++i)
        if (p->capture->argument_word[i] != i || p->capture->argument_width[i] != 1) return 0;
    const struct sr_e1_buffer_rule *b = &p->capture->buffers[0];
    return b->argument == 1 && b->phase == SR_E1_PHASE_POST && b->length_kind == SR_E1_LEN_FIXED &&
        b->a == query->byte_count && !b->b && b->unit == 1;
}

int sr_rt_trace_effect_bytes_query(struct sr_e2_effect_call *c, void *opaque) {
    const struct sr_e2_bytes_query_effect *query = opaque;
    if (!query || !query->invoke || !c->resources[0] || c->input_count || c->output_count != 1 ||
        c->outputs[0].argument != 1 || c->outputs[0].length != query->byte_count) return 0;
    errno = c->call->guest_errno;
    query->invoke(c->resources[0], (char *)c->outputs[0].bytes);
    c->actual = (struct sr_e2_replacement){{0, 0}, errno};
    return 1;
}

int sr_rt_trace_effect_f64_admit(const struct sr_e2_api_provider *p) {
    const struct sr_e2_f64_effect *fn = p->effect_context;
    if (!fn || (!!fn->unary + !!fn->binary + !!fn->integer) != 1 || p->verify_live ||
        p->capture->result_words != 2 || p->result_type || p->address_mask || p->resource_count ||
        p->result_mode != SR_E2_RESULT_SCALAR || p->capture->buffer_count ||
        p->capture->argument_word[0] || p->capture->argument_width[0] != 2) return 0;
    if (fn->unary) return p->capture->argument_count == 1 && p->scalar_mask == 3;
    return p->capture->argument_count == 2 && p->capture->argument_word[1] == 2 &&
        p->capture->argument_width[1] == (fn->binary ? 2 : 1) &&
        p->scalar_mask == (fn->binary ? 15u : 7u);
}
int sr_rt_trace_effect_f64(struct sr_e2_effect_call *c, void *opaque) {
    const struct sr_e2_f64_effect *fn = opaque;
    if (!fn || c->input_count || c->output_count) return 0;
    uint64_t bits = (uint64_t)c->call->words[0] | (uint64_t)c->call->words[1] << 32;
    double first, value; memcpy(&first, &bits, sizeof(first));
    errno = c->call->guest_errno;
    if (fn->unary) value = fn->unary(first);
    else if (fn->binary) {
        bits = (uint64_t)c->call->words[2] | (uint64_t)c->call->words[3] << 32;
        double second; memcpy(&second, &bits, sizeof(second));
        value = fn->binary(first, second);
    } else if (fn->integer) value = fn->integer(first, (int32_t)c->call->words[2]);
    else return 0;
    int error = errno; memcpy(&bits, &value, sizeof(bits));
    c->actual = (struct sr_e2_replacement){{(uint32_t)bits, (uint32_t)(bits >> 32)}, error};
    return 1;
}
