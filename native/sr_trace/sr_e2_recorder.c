#define _GNU_SOURCE 1
#include "sr_e2_recorder.h"
#include "sr_e1_extent.h"
#include "sr_e1_observe.h"
#include "sr_e1_variadic.h"
#include "sr_e2_payload_capture.h"
#include "sr_trace_digest.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define BUCKETS 1024u
#define MAX_PENDING 16384u
#ifndef SR_E2_RECORD_FILE_LIMIT
#define SR_E2_RECORD_FILE_LIMIT SR_E1_MAX_TRACE_BYTES
#endif
struct buffer_record { uint8_t argument, phase; uint32_t length; uint8_t digest[32]; };
struct pending {
    struct pending *next;
    struct sr_e2_call call;
    unsigned count;
    struct buffer_record pre[SR_E1_MAX_BUFFERS];
    uint8_t *pre_snapshots[SR_E1_MAX_BUFFERS];
    struct sr_e1_variadic_layout variadic;
};
extern const uint32_t sr_e2_record_format_payloads __attribute__((weak, visibility("hidden")));
static void free_pending(struct pending *p) {
    for (unsigned i = 0; i < SR_E1_MAX_BUFFERS; ++i) free(p->pre_snapshots[i]);
    free(p);
}
struct sr_e2_recorder {
    int fd, context_fd, finished, cursor_opened;
    const char *error;
    uint64_t bytes, emitted, context_bytes;
    unsigned pending_count;
    struct pending *pending[BUCKETS];
    struct sr_e2_payload_capture payload;
    uint8_t ledger[32];
    struct sr_e1_sha256 trace_digest;
    const struct sr_e2_record_contract *contracts;
    size_t count;
    struct sr_e2_cursor_hooks hooks;
};
static void put16(uint8_t *p, uint16_t n) { p[0] = n; p[1] = n >> 8; }
static void put32(uint8_t *p, uint32_t n) { for (unsigned i = 0; i < 4; ++i) p[i] = n >> (i * 8); }
static void put64(uint8_t *p, uint64_t n) { for (unsigned i = 0; i < 8; ++i) p[i] = n >> (i * 8); }
static int fail(struct sr_e2_recorder *s, const char *reason) { if (!s->error) s->error = reason; return 0; }
static int emit(struct sr_e2_recorder *s, const void *data, size_t n) {
    const uint8_t *p = data;
    if (n > SR_E2_RECORD_FILE_LIMIT || s->bytes > SR_E2_RECORD_FILE_LIMIT - n) return fail(s, "trace_limit");
    while (n) {
        ssize_t written = write(s->fd, p, n);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return fail(s, "trace_write");
        sr_e1_sha_update(&s->trace_digest, p, (uint32_t)written);
        p += written; n -= written; s->bytes += written;
    }
    return 1;
}
static int emit_context(struct sr_e2_recorder *s, const void *data, size_t n) {
    const uint8_t *p = data;
    if (n > SR_E2_RECORD_FILE_LIMIT || s->context_bytes > SR_E2_RECORD_FILE_LIMIT - n)
        return fail(s, "context_limit");
    while (n) {
        ssize_t written = write(s->context_fd, p, n);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return fail(s, "context_write");
        p += written; n -= written; s->context_bytes += written;
    }
    return 1;
}
static int context_call(struct sr_e2_recorder *s, const struct sr_e2_call *c) {
    if (s->context_fd < 0) return 1;
    uint8_t bytes[28 + SR_E2_BACKTRACE_LIMIT * 4] = {0};
    put32(bytes, c->thread); put64(bytes + 4, c->sequence); put32(bytes + 12, c->context.guest_pc);
    put32(bytes + 16, c->context.count); put32(bytes + 20, c->context.truncated); put32(bytes + 24, 0x31585443);
    for (unsigned i = 0; i < c->context.count; ++i) put32(bytes + 28 + i * 4, c->context.frames[i]);
    return emit_context(s, bytes, sizeof(bytes));
}
static uint64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + t.tv_nsec;
}
static struct pending **slot(struct sr_e2_recorder *s, uint32_t thread, uint64_t sequence) {
    size_t index = ((uint64_t)thread * 2654435761u ^ sequence) & (BUCKETS - 1);
    struct pending **p = &s->pending[index];
    while (*p && ((*p)->call.thread != thread || (*p)->call.sequence != sequence)) p = &(*p)->next;
    return p;
}
static uint32_t arg(const struct sr_e1_meta *m, const struct sr_e2_call *c, unsigned a) {
    return c->words[m->argument_word[a]];
}
static int capture_span(const struct sr_e1_meta *m, const struct sr_e2_call *c,
    const struct sr_e2_memory_view *memory, unsigned argument, unsigned phase, uint32_t length,
    struct buffer_record *out, uint8_t **snapshot) {
    uint32_t address = arg(m, c, argument);
    const void *pointer = address ? memory->window + address : NULL;
    if (length && (!address || (uint64_t)address + length > (UINT64_C(1) << 32) ||
                   !memory->readable(address, length))) return 0;
    out->argument = argument; out->phase = phase; out->length = length;
    struct sr_e1_sha256 hash; sr_e1_sha_init(&hash);
    if (snapshot && length) {
        if (length > 32u * 1024u * 1024u) return 0;
        *snapshot = malloc(length);
        if (!*snapshot || !sr_e1_observe_copy(*snapshot, pointer, length)) return 0;
        sr_e1_sha_update(&hash, *snapshot, length);
    } else {
        uint8_t bytes[4096];
        for (uint32_t off = 0; off < length;) {
            uint32_t n = length - off;
            if (n > sizeof(bytes)) n = sizeof(bytes);
            if (!sr_e1_observe_copy(bytes, (const uint8_t *)pointer + off, n)) return 0;
            sr_e1_sha_update(&hash, bytes, n); off += n;
        }
    }
    sr_e1_sha_final(&hash, out->digest); return 1;
}
static int capture(const struct sr_e2_record_contract *contract, const struct sr_e2_call *c,
    const struct sr_e2_memory_view *memory, const struct sr_e1_buffer_rule *r,
    struct buffer_record *out, uint8_t **snapshot) {
    const struct sr_e1_meta *m = &contract->capture;
    uint32_t address = arg(m, c, r->argument), length;
    const void *pointer = address ? memory->window + address : NULL;
    if (r->length_kind == SR_E1_LEN_CSTRING || r->length_kind == SR_E1_LEN_WSTRING ||
        r->length_kind == SR_E1_LEN_CSTRING_ARG) {
        unsigned unit = r->length_kind == SR_E1_LEN_WSTRING ? 4 : 1;
        unsigned limit = r->length_kind == SR_E1_LEN_CSTRING_ARG ? arg(m, c, r->a) : SR_E1_MAX_BUFFER_BYTES;
        if (!sr_e1_observe_string(pointer, unit, limit, r->length_kind != SR_E1_LEN_CSTRING_ARG, &length)) return 0;
    } else if (r->length_kind == SR_E1_LEN_I32_PAIRS) {
        if (r->unit != 4 || !sr_e1_observe_i32_pairs(pointer,
                (uint32_t)r->a | (uint32_t)r->b << 8, SR_E1_MAX_BUFFER_BYTES, &length)) return 0;
    } else {
        uint32_t a = r->length_kind == SR_E1_LEN_FIXED ? r->a :
            sr_e1_extent_uses_argument(r->length_kind) ? arg(m, c, r->a) : 0;
        uint32_t b = r->length_kind == SR_E1_LEN_ARG_MUL_ARG ? arg(m, c, r->b) : 0;
        uint64_t result = (uint64_t)c->result[0] | (uint64_t)c->result[1] << 32;
        if (!sr_e1_numeric_extent(r->length_kind, a, b, r->unit, result,
                                 c->meta->result_words, contract->result_type, &length)) return 0;
    }
    return capture_span(m, c, memory, r->argument, r->phase, length, out, snapshot);
}
static int read_call_word(void *opaque, unsigned word, uint32_t *value) {
    const struct sr_e2_call *c = opaque;
    if (word >= c->meta->word_count) return 0;
    *value = c->words[word]; return 1;
}
static int capture_variadic(const struct sr_e1_meta *m, const struct sr_e2_call *c,
    const struct sr_e2_memory_view *memory, const struct sr_e1_variadic_buffer *b,
    struct buffer_record *out, uint8_t **snapshot) {
    unsigned argument; uint32_t length, address = c->words[b->word];
    const void *pointer = address ? memory->window + address : NULL;
    return sr_e1_variadic_argument(m, b->word, &argument) &&
        sr_e1_variadic_extent(b, pointer, (int32_t)c->result[0], &length) &&
        capture_span(m, c, memory, argument, b->phase, length, out, snapshot);
}
static int admit(const struct sr_e2_cursor_import *m, void *opaque) {
    struct sr_e2_recorder *s = opaque;
    if (s->error || m->meta.index >= s->count) return 0;
    const struct sr_e2_record_contract *r = &s->contracts[m->meta.index];
    const struct sr_e1_meta *c = &r->capture;
    unsigned words = 0;
    for (unsigned i = 0; i < c->argument_count; ++i)
        if (words < c->argument_word[i] + c->argument_width[i]) words = c->argument_word[i] + c->argument_width[i];
    if (strcmp(c->symbol, m->meta.symbol) || words != m->meta.word_count || c->result_words != m->meta.result_words ||
        c->trace_policy != m->policy || c->sample_limit != m->sample_limit) return 0;
    if (!m->replay) return !r->api.verify_live;
    int saved = errno;
    int ok = r->api.admit && r->api.prepare && r->api.complete && r->api.admit(m, r->api.opaque) == 1;
    errno = saved; return ok;
}
static int enter_impl(const struct sr_e2_call *c, const struct sr_e2_memory_view *memory, struct sr_e2_recorder *s) {
    if (s->error || s->finished || !memory || !memory->window || !memory->readable || c->meta->index >= s->count ||
        s->pending_count == MAX_PENDING) return fail(s, "record_enter_state");
    struct pending **p = slot(s, c->thread, c->sequence);
    if (*p) return fail(s, "duplicate_enter");
    struct pending *entry = calloc(1, sizeof(*entry));
    if (!entry) return fail(s, "allocation");
    entry->call = *c;
    const struct sr_e2_record_contract *contract = &s->contracts[c->meta->index];
    if (contract->capture.variadic_mode) {
        uint32_t canonical[24];
        if (!sr_e1_variadic_collect(&contract->capture, read_call_word, (void *)c, memory->window,
                                   canonical, &entry->variadic) || memcmp(canonical, c->words, sizeof(canonical))) {
            free_pending(entry); return fail(s, "record_variadic_layout");
        }
    }
    for (unsigned i = 0; i < contract->capture.buffer_count; ++i) {
        const struct sr_e1_buffer_rule *r = &contract->capture.buffers[i];
        if (r->phase != SR_E1_PHASE_PRE) continue;
        int format_payload = &sr_e2_record_format_payloads && sr_e2_record_format_payloads == 1u &&
            contract->capture.variadic_mode && r->argument == contract->capture.format_argument;
        if (!capture(contract, c, memory, r, &entry->pre[entry->count],
                format_payload ? &entry->pre_snapshots[entry->count] : NULL)) {
            free_pending(entry); return fail(s, "record_pre_buffer");
        }
        ++entry->count;
    }
    for (unsigned i = 0; i < entry->variadic.count; ++i) {
        const struct sr_e1_variadic_buffer *b = &entry->variadic.buffers[i];
        if (b->phase == SR_E1_PHASE_PRE &&
            !capture_variadic(&contract->capture, c, memory, b, &entry->pre[entry->count++], NULL)) {
            free_pending(entry); return fail(s, "record_variadic_input");
        }
    }
    *p = entry; ++s->pending_count; return 1;
}
static int enter(const struct sr_e2_call *c, const struct sr_e2_memory_view *memory, void *opaque) {
    int saved = errno; int ok = enter_impl(c, memory, opaque); errno = saved; return ok;
}
static int prepare(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *memory, struct sr_e2_adapter_replacement *out, void *opaque) {
    struct sr_e2_recorder *s = opaque;
    int saved = errno;
    int ok = enter_impl(c, memory, s);
    const struct sr_e2_api_binding *api = &s->contracts[c->meta->index].api;
    /* Nonselected calls run live and are recorded. Their semantics are never
       silently admitted to replay by the recording transport. */
    if (ok && api->prepare) ok = api->prepare(c, r, memory, out, api->opaque);
    if (!ok) fail(s, "api_prepare");
    errno = saved; return ok;
}
static int emit_call(struct sr_e2_recorder *s, const struct sr_e2_call *c, const struct pending *p,
    const struct buffer_record *post, unsigned count) {
    uint8_t bytes[48 + 24 * 4 + SR_E1_MAX_BUFFERS * 40 + 4] = {0};
    unsigned buffers = p->count + count, words = c->meta->word_count;
    unsigned size = 48 + words * 4 + buffers * 40 + 4;
    put32(bytes, 0x31524553); put16(bytes + 4, size);
    put32(bytes + 8, c->thread); put64(bytes + 12, c->sequence); put32(bytes + 20, c->meta->index);
    bytes[24] = words; bytes[25] = buffers;
    put32(bytes + 28, c->result[0]); put32(bytes + 32, c->result[1]); put32(bytes + 36, c->guest_errno);
    if (s->contracts[c->meta->index].capture.timestamp) put64(bytes + 40, now());
    for (unsigned i = 0; i < words; ++i) put32(bytes + 48 + i * 4, c->words[i]);
    for (unsigned i = 0; i < buffers; ++i) {
        const struct buffer_record *b = i < p->count ? &p->pre[i] : &post[i - p->count];
        uint8_t *dest = bytes + 48 + words * 4 + i * 40;
        dest[0] = b->argument; dest[1] = b->phase; put32(dest + 4, b->length); memcpy(dest + 8, b->digest, 32);
    }
    put32(bytes + size - 4, 0x444e4531);
    if (!emit(s, bytes, size)) return 0;
    ++s->emitted; return 1;
}
static int complete_impl(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *memory, struct sr_e2_recorder *s) {
    struct pending **p = slot(s, c->thread, c->sequence);
    if (s->error || s->finished || !*p) return fail(s, "record_completion_state");
    const struct sr_e2_record_contract *contract = &s->contracts[c->meta->index];
    if (r && contract->api.complete && !contract->api.complete(c, r, memory, contract->api.opaque))
        return fail(s, "api_complete");
    struct buffer_record post[SR_E1_MAX_BUFFERS];
    uint8_t *snapshots[SR_E1_MAX_BUFFERS] = {0};
    unsigned count = 0;
    int ok = 1;
    for (unsigned i = 0; i < contract->capture.buffer_count; ++i) {
        const struct sr_e1_buffer_rule *b = &contract->capture.buffers[i];
        if (b->phase == SR_E1_PHASE_POST) {
            if (!capture(contract, c, memory, b, &post[count], &snapshots[count])) {
                fail(s, "record_post_buffer"); ok = 0; break;
            }
            ++count;
        }
    }
    for (unsigned i = 0; ok && i < (*p)->variadic.count; ++i) {
        const struct sr_e1_variadic_buffer *b = &(*p)->variadic.buffers[i];
        if (b->phase != SR_E1_PHASE_POST) continue;
        if (!capture_variadic(&contract->capture, c, memory, b, &post[count], &snapshots[count])) {
            fail(s, "record_variadic_output"); ok = 0; break;
        }
        ++count;
    }
    if (ok) ok = emit_call(s, c, *p, post, count);
    for (unsigned i = 0; ok && i < (*p)->count; ++i)
        if (&sr_e2_record_format_payloads && sr_e2_record_format_payloads == 1u &&
                contract->capture.variadic_mode && (*p)->pre[i].argument == contract->capture.format_argument &&
                !sr_e2_payload_append_phase(&s->payload, c->thread, c->sequence,
                (*p)->pre[i].argument, 1, (*p)->pre_snapshots[i], (*p)->pre[i].length))
            ok = fail(s, "format_payload_append");
    for (unsigned i = 0; ok && i < count; ++i)
        if (!sr_e2_payload_append(&s->payload, c->thread, c->sequence, post[i].argument, snapshots[i], post[i].length))
            ok = fail(s, "payload_append");
    if (ok) ok = context_call(s, c);
    for (unsigned i = 0; i < SR_E1_MAX_BUFFERS; ++i) free(snapshots[i]);
    if (ok) { struct pending *done = *p; *p = done->next; free_pending(done); --s->pending_count; }
    return ok;
}
static int complete(const struct sr_e2_call *c, const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *memory, void *opaque) {
    int saved = errno; int ok = complete_impl(c, r, memory, opaque); errno = saved; return ok;
}
static int event(uint32_t thread, uint64_t seq, uint32_t kind, uint32_t value, void *opaque) {
    struct sr_e2_recorder *s = opaque;
    int saved = errno;
    uint8_t bytes[52] = {0};
    put32(bytes, 0x31524553); put16(bytes + 4, sizeof(bytes)); bytes[6] = 1;
    put32(bytes + 8, thread); put64(bytes + 12, seq); put32(bytes + 20, kind);
    put32(bytes + 28, value); put64(bytes + 40, now()); put32(bytes + 48, 0x444e4531);
    int ok = !s->finished && emit(s, bytes, sizeof(bytes));
    if (ok) ++s->emitted;
    errno = saved; return ok;
}
static int finish(int success, void *opaque) {
    struct sr_e2_recorder *s = opaque;
    int saved = errno;
    if (!success || s->pending_count || !s->emitted) fail(s, "incomplete_capture");
    if (!s->error && fsync(s->fd)) fail(s, "trace_sync");
    if (!s->error && s->context_fd >= 0) {
        uint8_t end[28 + SR_E2_BACKTRACE_LIMIT * 4 + 32] = {0};
        put32(end + 24, 0x444e4543);
        sr_e1_sha_final(&s->trace_digest, end + 28 + SR_E2_BACKTRACE_LIMIT * 4);
        if (!emit_context(s, end, sizeof(end)) || fsync(s->context_fd)) fail(s, "context_finish");
    }
    if (!s->error && !sr_e2_payload_finish(&s->payload)) fail(s, "payload_finish");
    /* Rejected E1 prefixes get an explicit error event, never a reusable
       success marker. The payload stream remains unfinalized. */
    if (s->error) {
        (void)event(UINT32_MAX, 0, UINT32_C(0xfffffffd), 1, s);
        (void)fsync(s->fd);
    }
    if (close(s->fd)) fail(s, "trace_close");
    if (close(s->payload.fd)) fail(s, "payload_close");
    if (s->context_fd >= 0 && close(s->context_fd)) fail(s, "context_close");
    s->finished = 1;
    for (unsigned i = 0; i < BUCKETS; ++i) {
        struct pending *p = s->pending[i];
        while (p) { struct pending *next = p->next; free(p); p = next; }
        s->pending[i] = NULL;
    }
    errno = saved; return !s->error;
}
static int contract_valid(const struct sr_e2_record_contract *r) {
    const struct sr_e1_meta *m = &r->capture;
    if (!m->symbol || m->argument_count > SR_E1_MAX_ARGS || m->buffer_count > SR_E1_MAX_BUFFERS ||
        m->result_words > 2 || r->result_type > SR_E1_RESULT_UNSIGNED || r->api.verify_live > 1) return 0;
    if (m->variadic_mode && (m->variadic_mode > 2 || m->format_argument >= m->argument_count ||
        m->argument_width[m->format_argument] != 1 || m->variadic_word >= 24 ||
        m->argument_word[m->format_argument] >= m->variadic_word || m->result_words != 1)) return 0;
    for (unsigned i = 0; i < m->argument_count; ++i)
        if ((m->argument_width[i] != 1 && m->argument_width[i] != 2) ||
            m->argument_word[i] + m->argument_width[i] > 24 ||
            (i && m->argument_word[i] < m->argument_word[i-1] + m->argument_width[i-1])) return 0;
    for (unsigned i = 0; i < m->buffer_count; ++i) {
        const struct sr_e1_buffer_rule *b = &m->buffers[i];
        if (b->argument >= m->argument_count || m->argument_width[b->argument] != 1 || !b->unit ||
            (b->phase != SR_E1_PHASE_PRE && b->phase != SR_E1_PHASE_POST) ||
            b->length_kind < SR_E1_LEN_CSTRING || b->length_kind > SR_E1_LEN_I32_PAIRS ||
            (b->length_kind == SR_E1_LEN_I32_PAIRS && (b->unit != 4 || b->phase != 1)) ||
            ((b->length_kind == SR_E1_LEN_RESULT_NUL || b->length_kind == SR_E1_LEN_RESULT_NUL_MIN_ARG) && b->unit != 1)) return 0;
        int uses_a = sr_e1_extent_uses_argument(b->length_kind);
        if ((uses_a && (b->a >= m->argument_count || m->argument_width[b->a] != 1)) ||
            (b->length_kind == SR_E1_LEN_ARG_MUL_ARG && (b->b >= m->argument_count || m->argument_width[b->b] != 1)) ||
            (b->phase == SR_E1_PHASE_PRE && sr_e1_extent_uses_result(b->length_kind))) return 0;
        if (sr_e1_extent_uses_result(b->length_kind) &&
            (!m->result_words || !r->result_type)) return 0;
        for (unsigned j = 0; j < i; ++j)
            if (m->buffers[j].argument == b->argument && m->buffers[j].phase == b->phase) return 0;
    }
    return 1;
}
struct sr_e2_recorder *sr_rt_trace_recorder_open(const char *trace, const char *payload,
    const uint8_t id[32], const struct sr_e2_record_contract *contracts, size_t count) {
    if (!trace || !payload || !strcmp(trace, payload) || !id || !contracts || !count || count > 65536) return NULL;
    for (size_t i = 0; i < count; ++i) if (!contract_valid(&contracts[i])) return NULL;
    struct sr_e2_recorder *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->context_fd = -1;
    memcpy(s->ledger, id, 32);
    sr_e1_sha_init(&s->trace_digest);
    s->fd = open(trace, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (s->fd < 0) { free(s); return NULL; }
    if (!sr_e2_payload_open(&s->payload, payload, id)) {
        close(s->fd); if (s->payload.fd >= 0) close(s->payload.fd); free(s); return NULL;
    }
    s->contracts = contracts; s->count = count;
    s->hooks = (struct sr_e2_cursor_hooks){admit, enter, prepare, complete, event, finish, s};
    uint8_t header[64] = {0};
    memcpy(header, "SRE1TRC", 7); put16(header + 8, 1); put16(header + 10, 64);
    memcpy(header + 16, id, 32); put64(header + 48, now()); put32(header + 56, count);
    if (!emit(s, header, sizeof(header))) {
        close(s->fd); close(s->payload.fd); free(s); return NULL;
    }
    return s;
}
int sr_rt_trace_recorder_context(struct sr_e2_recorder *s, const char *path) {
    if (!s || !path || s->error || s->finished || s->cursor_opened || s->context_fd >= 0) return -1;
    int saved = errno;
    s->context_fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (s->context_fd < 0) { fail(s, "context_open"); errno = saved; return -1; }
    uint8_t header[48] = {0};
    memcpy(header, "SRE2CTX1", 8); memcpy(header + 8, s->ledger, 32); put32(header + 40, 1);
    int ok = emit_context(s, header, sizeof(header));
    errno = saved; return ok ? 0 : -1;
}
struct sr_e2_cursor *sr_rt_trace_recorder_cursor(struct sr_e2_recorder *s,
    const struct sr_e2_cursor_import *imports, size_t count, const struct sr_e2_reference_row *rows, size_t row_count,
    const struct sr_e2_thread_map *map, size_t threads) {
    if (!s || s->finished || s->error || s->cursor_opened || count != s->count) return NULL;
    struct sr_e2_cursor *cursor = sr_rt_trace_cursor_open(imports, count, rows, row_count, map, threads, &s->hooks);
    if (!cursor) { fail(s, "whole_table_admission"); (void)finish(0, s); return NULL; }
    s->cursor_opened = 1;
    uint8_t *live = calloc(count, 1);
    if (!live) { fail(s, "allocation"); (void)sr_rt_trace_cursor_finish(cursor); return NULL; }
    for (size_t i = 0; i < count; ++i) live[i] = s->contracts[i].api.verify_live;
    int ok = sr_rt_trace_cursor_set_live(cursor, live, count);
    free(live);
    if (ok) { (void)sr_rt_trace_cursor_finish(cursor); return NULL; }
    return cursor;
}
const char *sr_rt_trace_recorder_error(const struct sr_e2_recorder *s) { return s && s->error ? s->error : "none"; }
struct sr_e2_cursor *sr_rt_trace_recorder_bind(const char *trace, const char *payload,
    const char *context, const uint8_t ledger[32], const struct sr_e2_record_contract *contracts,
    const struct sr_e2_cursor_import *imports, size_t count,
    const struct sr_e2_reference_row *rows, size_t row_count,
    const struct sr_e2_thread_map *map, size_t threads) {
    if (sr_rt_trace_ready() || !contracts || !imports || !count || count > 65536 ||
        (context && (!trace || !payload || !strcmp(context, trace) || !strcmp(context, payload)))) return NULL;
    /* Unobserved imports are checked exactly like observed imports. Neither
       a missing provider nor a malformed capture creates output artifacts. */
    struct sr_e2_recorder preflight = {.contracts=contracts, .count=count};
    for (size_t i = 0; i < count; ++i)
        if (imports[i].meta.index != i || !imports[i].meta.symbol ||
            !contract_valid(&contracts[i]) || !admit(&imports[i], &preflight)) return NULL;
    struct sr_e2_recorder *recorder = sr_rt_trace_recorder_open(trace, payload, ledger, contracts, count);
    if (!recorder) return NULL;
    if (context && sr_rt_trace_recorder_context(recorder, context)) {
        (void)finish(0, recorder); return NULL;
    }
    struct sr_e2_cursor *cursor = sr_rt_trace_recorder_cursor(recorder, imports, count, rows, row_count, map, threads);
    if (!cursor) return NULL;
    if (sr_rt_trace_cursor_bind(cursor)) { (void)sr_rt_trace_cursor_finish(cursor); return NULL; }
    return cursor;
}
