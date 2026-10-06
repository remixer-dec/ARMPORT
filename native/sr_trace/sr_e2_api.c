#include "sr_e2_api.h"
#include "sr_e2_verify.h"
#include "sr_e1_extent.h"
#include "sr_e1_variadic.h"
#include <errno.h>
#include <stdlib.h>

struct resource_pair { const char *kind; uint32_t reference, guest; void *host; };
struct sr_e2_resource_map {
    size_t count, capacity;
    void *(*current)(const char *, uint32_t, void *);
    void *opaque;
    struct resource_pair pairs[];
};
/* One sorted reference index. Reverse injectivity is checked only on lifetime
   changes, never by scanning every call or interpreting a word as a pointer. */
static size_t resource_slot(const struct sr_e2_resource_map *map, const char *kind, uint32_t reference) {
    size_t lo = 0, hi = map->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int order = strcmp(map->pairs[mid].kind, kind);
        if (order < 0 || (!order && map->pairs[mid].reference < reference)) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}
struct sr_e2_resource_map *sr_rt_trace_resource_map_open(size_t capacity,
    void *(*current)(const char *, uint32_t, void *), void *opaque) {
    if (!capacity || capacity > 65536 || !current) return NULL;
    struct sr_e2_resource_map *map = calloc(1, sizeof(*map) + capacity * sizeof(map->pairs[0]));
    if (map) { map->capacity = capacity; map->current = current; map->opaque = opaque; }
    return map;
}
int sr_rt_trace_resource_map_bind(struct sr_e2_resource_map *map, const char *kind,
    uint32_t reference, uint32_t guest, void *host) {
    if (!map || !kind || !*kind || !reference || !guest || !host || map->count == map->capacity) return 0;
    int saved = errno, ok = map->current(kind, guest, map->opaque) == host;
    errno = saved;
    if (!ok) return 0;
    size_t index = resource_slot(map, kind, reference);
    if (index < map->count && !strcmp(map->pairs[index].kind, kind) && map->pairs[index].reference == reference) return 0;
    for (size_t i = 0; i < map->count; ++i)
        if (!strcmp(map->pairs[i].kind, kind) && map->pairs[i].guest == guest) return 0;
    memmove(map->pairs + index + 1, map->pairs + index, (map->count - index) * sizeof(map->pairs[0]));
    map->pairs[index] = (struct resource_pair){kind, reference, guest, host}; ++map->count;
    return 1;
}
int sr_rt_trace_resource_map_resolve(const char *kind, uint32_t reference,
    uint32_t guest, void **host, void *opaque) {
    struct sr_e2_resource_map *map = opaque;
    if (!map || !kind || !*kind || !host) return 0;
    *host = NULL;
    if (!reference || !guest) return reference == guest;
    size_t i = resource_slot(map, kind, reference);
    if (i == map->count || strcmp(map->pairs[i].kind, kind) || map->pairs[i].reference != reference ||
        map->pairs[i].guest != guest) return 0;
    int saved = errno, ok = map->current(kind, guest, map->opaque) == map->pairs[i].host;
    errno = saved;
    if (ok) *host = map->pairs[i].host;
    return ok;
}
int sr_rt_trace_resource_map_release(struct sr_e2_resource_map *map, const char *kind,
    uint32_t reference, uint32_t guest) {
    if (!map || !kind || !*kind || !reference || !guest) return 0;
    size_t i = resource_slot(map, kind, reference);
    if (i == map->count || strcmp(map->pairs[i].kind, kind) || map->pairs[i].reference != reference ||
        map->pairs[i].guest != guest) return 0;
    memmove(map->pairs + i, map->pairs + i + 1, (map->count - i - 1) * sizeof(map->pairs[0]));
    --map->count; return 1;
}

static int admit(const struct sr_e2_cursor_import *m, void *opaque) {
    const struct sr_e2_api_provider *p = opaque;
    if (!p || !m || !m->replay || !p->capture || !p->admit_effect || p->verify_live > 1 ||
        (p->verify_live ? (!p->verify_effect || p->apply) : !p->apply) ||
        m->meta.word_count > 24 || m->meta.result_words > 2 || p->result_type > SR_E1_RESULT_UNSIGNED ||
        m->argument_mask != p->scalar_mask || p->capture->result_words != m->meta.result_words ||
        p->capture->argument_count > SR_E1_MAX_ARGS || p->capture->buffer_count > SR_E1_MAX_BUFFERS ||
        p->resource_count > SR_E1_MAX_ARGS || (p->resource_count && (!p->resources || !p->resolve)) ||
        p->output_resource_count > SR_E1_MAX_BUFFERS ||
        (p->output_resource_count && (!p->verify_live || !p->output_resources || !p->resolve)) ||
        (p->address_mask && !p->addresses)) return 0;
    const struct sr_e1_meta *c = p->capture;
    if (c->variadic_mode && (c->variadic_mode > 2 || !p->verify_live || !p->addresses ||
        c->format_argument >= c->argument_count || c->argument_width[c->format_argument] != 1 ||
        c->variadic_word >= 24 || c->argument_word[c->format_argument] >= c->variadic_word ||
        m->meta.word_count != 24 || c->result_words != 1 || p->result_type != SR_E1_RESULT_SIGNED ||
        p->result_mode != SR_E2_RESULT_SCALAR || p->output_resource_count)) return 0;
    uint32_t declared = 0, resource_mask = 0;
    unsigned words = 0;
    if (p->scalar_mask & p->address_mask) return 0;
    for (unsigned i = 0; i < c->argument_count; ++i) {
        unsigned word = c->argument_word[i], width = c->argument_width[i];
        if (!width || width > 2 || word + width > m->meta.word_count) return 0;
        uint32_t bits = ((1u << width) - 1) << word;
        if (declared & bits) return 0;
        declared |= bits;
        if (words < word + width) words = word + width;
    }
    if (words != m->meta.word_count) return 0;
    for (size_t i = 0; i < p->resource_count; ++i) {
        unsigned a = p->resources[i].argument;
        if (a >= c->argument_count || c->argument_width[a] != 1 || !p->resources[i].kind || !p->resources[i].kind[0]) return 0;
        uint32_t bit = 1u << c->argument_word[a];
        if (resource_mask & bit) return 0;
        resource_mask |= bit;
    }
    uint32_t prefix = c->variadic_mode ? (1u << c->variadic_word) - 1 : UINT32_MAX;
    if (c->variadic_mode) {
        for (unsigned word = c->variadic_word; word < 24; ++word) {
            unsigned argument;
            if (!sr_e1_variadic_argument(c, word, &argument)) return 0;
        }
        if ((p->scalar_mask | p->address_mask | resource_mask) & ~prefix) return 0;
        declared &= prefix;
    }
    if ((resource_mask & (p->scalar_mask | p->address_mask)) ||
        (resource_mask | p->scalar_mask | p->address_mask) != declared) return 0;
    if (p->result_mode == SR_E2_RESULT_ARGUMENT) {
        if (c->result_words != 1 || p->result_argument >= c->argument_count ||
            c->argument_width[p->result_argument] != 1 || !(p->address_mask & (1u << c->argument_word[p->result_argument]))) return 0;
    } else if (p->result_mode == SR_E2_RESULT_RESOURCE) {
        if (c->result_words != 1 || !p->resolve || !p->result_kind || !p->result_kind[0]) return 0;
    } else if (p->result_mode != SR_E2_RESULT_SCALAR) return 0;
    for (unsigned i = 0; i < c->buffer_count; ++i) {
        const struct sr_e1_buffer_rule *b = &c->buffers[i];
        if (b->argument >= c->argument_count || c->argument_width[b->argument] != 1 || !b->unit ||
            !(p->address_mask & (1u << c->argument_word[b->argument])) ||
            (b->phase != 1 && b->phase != 2) || b->length_kind < 1 || b->length_kind > SR_E1_LEN_I32_PAIRS ||
            (b->length_kind == SR_E1_LEN_I32_PAIRS && (b->unit != 4 || b->phase != 1)) ||
            ((b->length_kind == SR_E1_LEN_RESULT_NUL || b->length_kind == SR_E1_LEN_RESULT_NUL_MIN_ARG) && b->unit != 1)) return 0;
        if (c->variadic_mode && c->argument_word[b->argument] >= c->variadic_word) return 0;
        int uses_a = sr_e1_extent_uses_argument(b->length_kind);
        if ((uses_a && (b->a >= c->argument_count || c->argument_width[b->a] != 1)) ||
            (b->length_kind == SR_E1_LEN_ARG_MUL_ARG && (b->b >= c->argument_count || c->argument_width[b->b] != 1))) return 0;
        if (sr_e1_extent_uses_result(b->length_kind) &&
            (b->phase != 2 || !c->result_words || !p->result_type)) return 0;
        /* Output string length cannot be measured from the old destination.
           Its provider needs a separately declared numeric output bound. */
        if (b->phase == 2 && (b->length_kind == SR_E1_LEN_CSTRING || b->length_kind == SR_E1_LEN_WSTRING ||
                             b->length_kind == SR_E1_LEN_CSTRING_ARG)) return 0;
        for (unsigned j = 0; j < i; ++j)
            if (c->buffers[j].argument == b->argument && c->buffers[j].phase == b->phase) return 0;
    }
    for (size_t i = 0; i < p->output_resource_count; ++i) {
        const struct sr_e2_resource_output *o = &p->output_resources[i];
        if (!o->kind || !*o->kind || o->argument >= c->argument_count || o->offset > SR_E2_MAX_OUTPUT_BYTES - 4) return 0;
        unsigned found = 0;
        for (unsigned j = 0; j < c->buffer_count; ++j)
            found += c->buffers[j].argument == o->argument && c->buffers[j].phase == 2;
        if (found != 1) return 0;
        for (size_t j = 0; j < i; ++j)
            if (p->output_resources[j].argument == o->argument &&
                (uint64_t)o->offset < (uint64_t)p->output_resources[j].offset + 4 &&
                (uint64_t)p->output_resources[j].offset < (uint64_t)o->offset + 4) return 0;
    }
    int saved = errno, ok = p->admit_effect(p) == 1;
    errno = saved; return ok;
}
static int result_equal(const struct sr_e2_api_provider *p, const struct sr_e2_call *c,
    const struct sr_e2_call *ref, const struct sr_e2_replacement *actual) {
    if (actual->guest_errno != ref->guest_errno || (p->capture->result_words < 2 && (actual->result[1] || ref->result[1])) ||
        (!p->capture->result_words && actual->result[0])) return 0;
    if (p->result_mode == SR_E2_RESULT_ARGUMENT) {
        unsigned word = p->capture->argument_word[p->result_argument];
        return ref->result[0] == ref->words[word] && actual->result[0] == c->words[word];
    }
    if (p->result_mode == SR_E2_RESULT_RESOURCE) {
        void *host = NULL;
        if (!ref->result[0] || !actual->result[0]) return ref->result[0] == actual->result[0];
        return p->resolve(p->result_kind, ref->result[0], actual->result[0], &host, p->resource_context) == 1;
    }
    return actual->result[0] == ref->result[0] && actual->result[1] == ref->result[1];
}
static int extent(const struct sr_e2_api_provider *p, const struct sr_e1_buffer_rule *b,
    const struct sr_e2_call *c, const struct sr_e2_call *ref, const struct sr_e2_memory_view *m, uint32_t *length) {
    const struct sr_e1_meta *meta = p->capture;
    uint32_t address = c->words[meta->argument_word[b->argument]];
    if (b->length_kind == SR_E1_LEN_CSTRING || b->length_kind == SR_E1_LEN_WSTRING || b->length_kind == SR_E1_LEN_CSTRING_ARG) {
        uint32_t limit = b->length_kind == SR_E1_LEN_CSTRING_ARG ? c->words[meta->argument_word[b->a]] : SR_E1_MAX_BUFFER_BYTES;
        return sr_e1_observe_string(address ? m->window + address : NULL, b->length_kind == SR_E1_LEN_WSTRING ? 4 : 1,
                                   limit, b->length_kind != SR_E1_LEN_CSTRING_ARG, length);
    }
    if (b->length_kind == SR_E1_LEN_I32_PAIRS)
        return b->unit == 4 && sr_e1_observe_i32_pairs(address ? m->window + address : NULL,
            (uint32_t)b->a | (uint32_t)b->b << 8, SR_E1_MAX_BUFFER_BYTES, length);
    uint32_t a = b->length_kind == SR_E1_LEN_FIXED ? b->a :
        sr_e1_extent_uses_argument(b->length_kind) ? c->words[meta->argument_word[b->a]] : 0;
    uint32_t second = b->length_kind == SR_E1_LEN_ARG_MUL_ARG ? c->words[meta->argument_word[b->b]] : 0;
    return sr_e1_numeric_extent(b->length_kind, a, second, b->unit,
        (uint64_t)ref->result[0] | (uint64_t)ref->result[1] << 32, p->capture->result_words, p->result_type, length);
}
static int api_read_word(void *opaque, unsigned word, uint32_t *value) {
    const struct sr_e2_call *c = opaque;
    if (word >= c->meta->word_count) return 0;
    *value = c->words[word]; return 1;
}
static int layout(const struct sr_e2_api_provider *p, const struct sr_e2_call *c,
    const struct sr_e2_memory_view *m, struct sr_e1_variadic_layout *out) {
    memset(out, 0, sizeof(*out));
    if (!p->capture->variadic_mode) return 1;
    uint32_t canonical[24];
    return sr_e1_variadic_collect(p->capture, api_read_word, (void *)c, m->window, canonical, out) &&
        !memcmp(canonical, c->words, sizeof(canonical));
}
static int buffer_extent(const struct sr_e2_api_provider *p, unsigned index,
    const struct sr_e1_variadic_layout *dynamic, const struct sr_e2_call *c,
    const struct sr_e2_call *ref, const struct sr_e2_reference_row *before, const struct sr_e2_memory_view *m,
    unsigned *argument, unsigned *phase, uint32_t *length) {
    if (index < p->capture->buffer_count) {
        const struct sr_e1_buffer_rule *b = &p->capture->buffers[index];
        *argument = b->argument; *phase = b->phase;
        return extent(p, b, c, ref, m, length);
    }
    const struct sr_e1_variadic_buffer *b = &dynamic->buffers[index - p->capture->buffer_count];
    uint32_t address = c->words[b->word]; *phase = b->phase;
    if (!sr_e1_variadic_argument(p->capture, b->word, argument)) return 0;
    if (before && b->phase == 2 && b->string) {
        /* An output string is not initialized input. Check the immutable
           expected extent/terminator before effects; measure ACTUAL bytes
           only on completion. Failed assignments never dereference it. */
        const struct sr_e2_reference_buffer *expected = sr_e2_buffer(before, *argument, 2);
        if (!expected) return 0;
        *length = expected->length;
        if ((int32_t)ref->result[0] < 0 || ref->result[0] < b->ordinal) return !*length;
        return *length && *length <= (uint64_t)b->limit + 1 && expected->bytes &&
            !expected->bytes[*length - 1] && !memchr(expected->bytes, 0, *length - 1);
    }
    return sr_e1_variadic_extent(b, address ? m->window + address : NULL, (int32_t)ref->result[0], length);
}
static int prepare(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *m, struct sr_e2_adapter_replacement *out, void *opaque) {
    const struct sr_e2_api_provider *p = opaque;
    if (!p || !c || !c->meta || c->meta->word_count > 24 || !r || !r->call || !out || !m || !m->window || !m->readable) return 0;
    struct sr_e2_effect_call call = {.call=c, .reference=r->call};
    const struct sr_e2_reference_payload *payload = r->payload;
    int saved = errno;
    struct sr_e1_variadic_layout dynamic;
    int valid_layout = layout(p, c, m, &dynamic);
    errno = saved;
    if (!valid_layout) return 0;
    unsigned buffer_count = p->capture->buffer_count + dynamic.count;
    if (buffer_count && (!payload || payload->buffer_count != buffer_count)) return 0;
    if (!buffer_count && payload && payload->buffer_count) return 0;
    int ok = 0;
    out->write_count = 0;
    for (unsigned word = 0; word < c->meta->word_count; ++word) {
        if ((p->scalar_mask & (1u << word)) && c->words[word] != r->call->words[word]) goto done;
        if ((p->address_mask & (1u << word)) && !sr_rt_trace_address_equal(p->addresses, r->call->words[word], c->words[word])) goto done;
        if (p->capture->variadic_mode && word >= p->capture->variadic_word) {
            if (!(dynamic.used_mask & (1u << word))) { if (r->call->words[word]) goto done; }
            else if (dynamic.pointer_mask & (1u << word)) {
                if (!sr_rt_trace_address_equal(p->addresses, r->call->words[word], c->words[word])) goto done;
            } else if (r->call->words[word] != c->words[word]) goto done;
        }
    }
    for (size_t i = 0; i < p->resource_count; ++i) {
        const struct sr_e2_resource_argument *a = &p->resources[i];
        unsigned word = p->capture->argument_word[a->argument];
        if ((!r->call->words[word] != !c->words[word]) ||
            p->resolve(a->kind, r->call->words[word], c->words[word], &call.resources[a->argument], p->resource_context) != 1) goto done;
    }
    uint64_t snapshot_bytes = 0;
    for (unsigned i = 0; i < buffer_count; ++i) {
        unsigned argument, phase; uint32_t length;
        if (!buffer_extent(p, i, &dynamic, c, r->call, r, m, &argument, &phase, &length)) goto done;
        const struct sr_e2_reference_buffer *b = sr_e2_buffer(r, argument, phase);
        uint32_t address = c->words[p->capture->argument_word[argument]];
        if (!b || length != b->length || length > SR_E2_MAX_OUTPUT_BYTES ||
            (length && (!address || (uint64_t)address + length > (UINT64_C(1) << 32) || !m->readable(address, length) ||
                (phase == 2 && !sr_rt_window_writable(address, length))))) goto done;
        if (p->verify_live) {
            /* Reject bad reference outputs BEFORE invoking the live effect.
               Zero lengths do not dereference the guest or payload. */
            if (phase == 1 && !sr_e2_digest_memory(m, address, length, b->digest)) goto done;
            if (phase == 2 && !sr_e2_digest_equal(b->bytes, length, b->digest)) goto done;
            for (size_t j = 0; j < p->output_resource_count; ++j)
                if (phase == 2 && p->output_resources[j].argument == argument &&
                    (uint64_t)p->output_resources[j].offset + 4 > length) goto done;
            continue;
        }
        snapshot_bytes += length;
        if (snapshot_bytes > SR_E2_MAX_OUTPUT_BYTES) goto done;
        struct sr_e2_effect_buffer *snapshot = phase == 1 ? &call.inputs[call.input_count++] : &call.outputs[call.output_count++];
        *snapshot = (struct sr_e2_effect_buffer){argument, length, malloc(length ? length : 1)};
        if (!snapshot->bytes || !sr_e1_observe_copy(snapshot->bytes, length ? m->window + address : NULL, length)) goto done;
        if (phase == 1 && !sr_e2_digest_equal(snapshot->bytes, length, b->digest)) goto done;
        if (phase == 2 && !sr_e2_digest_equal(b->bytes, length, b->digest)) goto done;
    }
    if (p->verify_live) { ok = 1; goto done; }
    if (p->apply(&call, p->effect_context) != 1 || !result_equal(p, c, r->call, &call.actual)) goto done;
    for (unsigned i = 0; i < call.output_count; ++i) {
        const struct sr_e2_effect_buffer *b = &call.outputs[i];
        const struct sr_e2_reference_buffer *expected = sr_e2_buffer(r, b->argument, 2);
        if (!expected || !sr_e2_digest_equal(b->bytes, b->length, expected->digest)) goto done;
        out->writes[i] = (struct sr_e2_write){c->words[p->capture->argument_word[b->argument]], b->length, expected->bytes};
    }
    out->value = call.actual; out->write_count = call.output_count; ok = 1;
done:
    for (unsigned i = 0; i < call.input_count; ++i) free(call.inputs[i].bytes);
    for (unsigned i = 0; i < call.output_count; ++i) free(call.outputs[i].bytes);
    errno = saved; return ok;
}
static uint32_t read_u32(const uint8_t *bytes) {
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}
static int output_equal(const struct sr_e2_api_provider *p, const struct sr_e2_reference_buffer *b,
    const struct sr_e2_memory_view *m, uint32_t address, uint32_t length) {
    unsigned fields = 0;
    for (size_t i = 0; i < p->output_resource_count; ++i) fields += p->output_resources[i].argument == b->argument;
    if (!fields) return sr_e2_digest_memory(m, address, length, b->digest);
    if (!b->bytes || !address || (uint64_t)address + length > (UINT64_C(1) << 32) || !m->readable(address, length)) return 0;
    uint8_t *actual = malloc(length ? length : 1);
    if (!actual) return 0;
    int ok = sr_e1_observe_copy(actual, m->window + address, length);
    for (size_t i = 0; ok && i < p->output_resource_count; ++i) {
        const struct sr_e2_resource_output *o = &p->output_resources[i];
        if (o->argument != b->argument) continue;
        void *host = NULL;
        ok = (uint64_t)o->offset + 4 <= length &&
            p->resolve(o->kind, read_u32(b->bytes + o->offset), read_u32(actual + o->offset), &host, p->resource_context) == 1;
        if (ok) memcpy(actual + o->offset, b->bytes + o->offset, 4);
    }
    if (ok) ok = sr_e2_digest_equal(actual, length, b->digest);
    free(actual); return ok;
}
static int complete(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *m, void *opaque) {
    const struct sr_e2_api_provider *p = opaque;
    if (!p || !c || !r || !r->call) return 0;
    int saved = errno;
    struct sr_e2_replacement actual = {{c->result[0], c->result[1]}, c->guest_errno};
    /* The live state hook can validate/bind a newly created object in the
       existing registry. Numeric outcomes/errno must match before that hook;
       typed result/output correspondence is checked immediately afterward. */
    int ok = c->guest_errno == r->call->guest_errno &&
        (p->capture->result_words == 2 || (!actual.result[1] && !r->call->result[1])) &&
        (p->capture->result_words || (!actual.result[0] && !r->call->result[0]));
    if (ok && p->result_mode == SR_E2_RESULT_RESOURCE)
        ok = !!actual.result[0] == !!r->call->result[0];
    if (ok && p->result_mode != SR_E2_RESULT_RESOURCE) ok = result_equal(p, c, r->call, &actual);
    if (ok && p->verify_live) ok = p->verify_effect(c, r, m, p->effect_context) == 1;
    if (ok) ok = result_equal(p, c, r->call, &actual);
    struct sr_e1_variadic_layout dynamic = {0};
    if (ok) ok = layout(p, c, m, &dynamic);
    for (unsigned i = 0; ok && i < p->capture->buffer_count + dynamic.count; ++i) {
        unsigned argument, phase; uint32_t length;
        ok = buffer_extent(p, i, &dynamic, c, c, NULL, m, &argument, &phase, &length);
        if (!ok || phase != 2) continue;
        const struct sr_e2_reference_buffer *b = sr_e2_buffer(r, argument, 2);
        ok = b && length == b->length &&
            output_equal(p, b, m, c->words[p->capture->argument_word[argument]], length);
    }
    errno = saved; return ok;
}
struct sr_e2_api_binding sr_rt_trace_api_binding(struct sr_e2_api_provider *p) {
    return (struct sr_e2_api_binding){admit, prepare, complete, p, p ? p->verify_live : 0};
}
