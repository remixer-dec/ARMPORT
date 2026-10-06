#include "sr_e2_api_bytes.h"
#include "sr_e2_verify.h"
#include "sr_e2_file_effects.h"
#include "sr_e1_observe.h"
#include "sr_trace_digest.h"
#include <stdlib.h>
#include <string.h>

struct pair { uint32_t reference, guest; };
struct sr_e2_address_map { size_t count, capacity; struct pair *forward, *reverse; };
static size_t hash(uint32_t n, size_t capacity) { return ((uint64_t)n * 2654435761u) & (capacity - 1); }
struct sr_e2_address_map *sr_rt_trace_address_map_open(size_t capacity) {
    if (!capacity || capacity > 1048576) return NULL;
    size_t slots = 1;
    while (slots < capacity * 2) slots *= 2;
    struct sr_e2_address_map *m = calloc(1, sizeof(*m));
    if (!m) return NULL;
    m->forward = calloc(slots, sizeof(struct pair)); m->reverse = calloc(slots, sizeof(struct pair));
    if (!m->forward || !m->reverse) { free(m->forward); free(m->reverse); free(m); return NULL; }
    m->capacity = slots; return m;
}
int sr_rt_trace_address_equal(struct sr_e2_address_map *m, uint32_t reference, uint32_t guest) {
    if (!m) return 0;
    if (!reference || !guest) return reference == guest;
    size_t a = hash(reference, m->capacity), b = hash(guest, m->capacity);
    while (m->forward[a].reference && m->forward[a].reference != reference) a = (a + 1) & (m->capacity - 1);
    while (m->reverse[b].guest && m->reverse[b].guest != guest) b = (b + 1) & (m->capacity - 1);
    if (m->forward[a].reference || m->reverse[b].guest)
        return m->forward[a].reference == reference && m->forward[a].guest == guest &&
            m->reverse[b].reference == reference && m->reverse[b].guest == guest;
    if (m->count == m->capacity / 2) return 0;
    m->forward[a] = m->reverse[b] = (struct pair){reference, guest}; ++m->count; return 1;
}
static int rule(const struct sr_e1_buffer_rule *r, unsigned argument, unsigned phase, unsigned kind) {
    return r->argument == argument && r->phase == phase && r->length_kind == kind && r->a == 2 && !r->b && r->unit == 1;
}
static int admit(const struct sr_e2_cursor_import *m, void *opaque) {
    struct sr_e2_byte_provider *p = opaque;
    if (!p || !p->capture || !p->addresses || p->operation < SR_E2_API_COPY || p->operation > SR_E2_API_WRITE ||
        m->meta.word_count != 3 || m->meta.result_words != 1 || !m->replay ||
        p->capture->argument_count != 3 || p->capture->result_words != 1) return 0;
    for (unsigned i = 0; i < 3; ++i)
        if (p->capture->argument_word[i] != i || p->capture->argument_width[i] != 1) return 0;
    unsigned mask = p->operation == SR_E2_API_MEMCHR || p->operation == SR_E2_API_SET ? 6 : p->operation == SR_E2_API_WRITE ? 5 : 4;
    if (m->argument_mask != mask) return 0;
    unsigned input = p->operation == SR_E2_API_MEMCHR ? 0 : 1;
    if (p->operation == SR_E2_API_SET)
        return p->capture->buffer_count == 1 && rule(&p->capture->buffers[0], 0, 2, SR_E1_LEN_ARG);
    unsigned kind = p->operation == SR_E2_API_STRNCPY ? SR_E1_LEN_CSTRING_ARG : SR_E1_LEN_ARG;
    if (!p->capture->buffer_count || !rule(&p->capture->buffers[0], input, 1, kind)) return 0;
    if (p->operation == SR_E2_API_MEMCHR || p->operation == SR_E2_API_WRITE)
        return p->capture->buffer_count == 1 && (p->operation != SR_E2_API_WRITE || p->file_descriptor);
    return p->capture->buffer_count == 2 && rule(&p->capture->buffers[1], 0, 2, SR_E1_LEN_ARG);
}
static int result(const struct sr_e2_byte_provider *p, const struct sr_e2_call *c,
    const struct sr_e2_reference_row *r, const struct sr_e2_memory_view *m, uint32_t *value) {
    if (r->call->result[1]) return 0;
    if (p->operation <= SR_E2_API_STRNCPY) {
        if (r->call->result[0] != r->call->words[0]) return 0;
        *value = c->words[0]; return 1;
    }
    if (p->operation == SR_E2_API_WRITE) { *value = r->call->result[0]; return 1; }
    uint32_t n = c->words[2], address = c->words[0];
    /* The complete input digest is checked before scanning. Checked local
       reads preserve errno; no unsafe pointer dereference on a mapping race. */
    uint32_t offset = 0;
    uint8_t bytes[4096];
    int found = 0;
    while (offset < n && !found) {
        uint32_t amount = n - offset;
        if (amount > sizeof(bytes)) amount = sizeof(bytes);
        if (!sr_e1_observe_copy(bytes, m->window + address + offset, amount)) return 0;
        unsigned i;
        for (i = 0; i < amount; ++i) if (bytes[i] == (uint8_t)c->words[1]) { found = 1; break; }
        offset += i;
    }
    uint32_t reference = r->call->result[0];
    if (!found) { if (reference) return 0; *value = 0; return 1; }
    if ((uint64_t)r->call->words[0] + offset > UINT32_MAX || reference != r->call->words[0] + offset) return 0;
    *value = address + offset;
    return sr_rt_trace_address_equal(p->addresses, reference, *value);
}
static int prepare(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *m, struct sr_e2_adapter_replacement *out, void *opaque) {
    struct sr_e2_byte_provider *p = opaque;
    if (!p || !c || !r || !r->call || !m || !m->window || !m->readable || !out || c->words[2] > SR_E2_MAX_OUTPUT_BYTES) return 0;
    const struct sr_e2_reference_payload *payload = r->payload;
    if (!payload || payload->buffer_count != p->capture->buffer_count) return 0;
    unsigned input = p->operation == SR_E2_API_MEMCHR ? 0 : 1;
    for (unsigned i = 0; i < 2; ++i) {
        int pointer = p->operation <= SR_E2_API_STRNCPY ? (i == 0 || p->operation != SR_E2_API_SET) : i == input;
        if (pointer && !sr_rt_trace_address_equal(p->addresses, r->call->words[i], c->words[i])) return 0;
    }
    if (p->operation != SR_E2_API_SET) {
        const struct sr_e2_reference_buffer *b = sr_e2_buffer(r, input, 1);
        if (!b || b->length > c->words[2] || (p->operation != SR_E2_API_STRNCPY && b->length != c->words[2]) ||
            !sr_e2_digest_memory(m, c->words[input], b->length, b->digest)) return 0;
        if (p->operation == SR_E2_API_STRNCPY) {
            uint32_t length;
            if (!sr_e1_observe_string(c->words[1] ? m->window + c->words[1] : NULL, 1, c->words[2], false, &length) || length != b->length) return 0;
        }
    }
    if (!result(p, c, r, m, &out->value.result[0])) return 0;
    out->value.result[1] = 0; out->value.guest_errno = r->call->guest_errno;
    if (p->operation == SR_E2_API_WRITE) return sr_rt_trace_file_write(c, m, out, p->file_descriptor(c->words[0], p->opaque));
    if (r->call->guest_errno != c->guest_errno) return 0;
    out->value.guest_errno = c->guest_errno;
    if (p->operation == SR_E2_API_MEMCHR) return 1;
    const struct sr_e2_reference_buffer *post = sr_e2_buffer(r, 0, 2);
    if (!post || post->length != c->words[2] || (post->length && !post->bytes)) return 0;
    out->write_count = 1; out->writes[0] = (struct sr_e2_write){c->words[0], post->length, post->bytes};
    enum sr_e2_memory_effect effect = p->operation == SR_E2_API_COPY ? SR_E2_MEMCPY :
        p->operation == SR_E2_API_MOVE ? SR_E2_MEMMOVE : p->operation == SR_E2_API_SET ? SR_E2_MEMSET : SR_E2_STRNCPY;
    return sr_rt_trace_memory_effect_validate(effect, c, m, out);
}
static int complete(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *m, void *opaque) {
    struct sr_e2_byte_provider *p = opaque;
    uint32_t expected;
    if (!result(p, c, r, m, &expected) || c->result[0] != expected || c->result[1] || c->guest_errno != r->call->guest_errno) return 0;
    if (p->operation <= SR_E2_API_STRNCPY) {
        const struct sr_e2_reference_buffer *post = sr_e2_buffer(r, 0, 2);
        return post && sr_e2_digest_memory(m, c->words[0], post->length, post->digest);
    }
    return 1;
}
struct sr_e2_api_binding sr_rt_trace_byte_binding(struct sr_e2_byte_provider *provider) {
    return (struct sr_e2_api_binding){admit, prepare, complete, provider, 0};
}
