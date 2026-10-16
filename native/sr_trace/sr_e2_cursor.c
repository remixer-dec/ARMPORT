#include "sr_e2_cursor.h"
#include "sr_e1_trace_internal.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#define CURSOR_MAX_DEPTH 128u
#define CURSOR_MAX_ROWS 1000000u
#define EVENT_ENTER UINT32_C(0xffffffff)
#define EVENT_EXIT UINT32_C(0xfffffffe)
#define EVENT_MARK UINT32_C(0xfffffffc)

struct cursor_thread {
    uint32_t reference, guest;
    size_t start, count, next, depth;
    uint64_t sequence;
    pthread_t owner;
    int owned;
    struct sr_e2_call pending[CURSOR_MAX_DEPTH];
    uint64_t native_sequences[CURSOR_MAX_DEPTH];
    const struct sr_e2_reference_row *rows[CURSOR_MAX_DEPTH];
};
struct sr_e2_cursor {
    struct sr_e2_adapter_backend backend;
    pthread_mutex_t lock;
    pthread_cond_t drained;
    const struct sr_e2_cursor_import *imports;
    const struct sr_e2_reference_row *reference;
    const struct sr_e2_cursor_hooks *hooks;
    struct cursor_thread *threads;
    uint32_t *samples;
    uint8_t *verify_live;
    struct sr_e2_divergence divergence;
    size_t import_count, row_count, thread_count, emitted;
    _Atomic int bound, failed;
    int finished;
    int draining, frozen;
    int activity_scope; /* 0 unrestricted, 1 awaiting real entry, 2 entered */
    uint32_t activity_entry_value;
    _Atomic(const char *) error;
};
static _Thread_local struct sr_e2_cursor *active;
static int fail(struct sr_e2_cursor *s, const char *reason) {
    s->failed = 1;
    const char *empty = NULL;
    (void)atomic_compare_exchange_strong(&s->error, &empty, reason);
    return 0;
}
static int fail_call(struct sr_e2_cursor *s, const char *reason, const struct sr_e2_call *c,
                     const struct sr_e2_reference_row *r) {
    if (!s->divergence.reason) {
        s->divergence.reason = s->error ? s->error : reason;
        if (c) {
            s->divergence.candidate = *c;
            if (!c->context.count) sr_e2_capture_context(&s->divergence.candidate);
            s->divergence.has_candidate = 1;
        }
        if (r && r->call) { s->divergence.reference = *r->call; s->divergence.has_reference = 1; }
    }
    return fail(s, reason);
}
static int lock_mode(struct sr_e2_cursor *s, int allow_frozen) {
    if (!s) return 0;
    if (active) { fail(active, "callback_reentry"); return fail(s, "callback_reentry"); }
    pthread_mutex_lock(&s->lock);
    active = s;
    if (s->failed || (s->finished && !(allow_frozen && s->frozen))) {
        fail(s, "terminal_session"); active = NULL; pthread_mutex_unlock(&s->lock); return 0;
    }
    return 1;
}
static int lock(struct sr_e2_cursor *s) { return lock_mode(s, 0); }
static void unlock(struct sr_e2_cursor *s) { active = NULL; pthread_mutex_unlock(&s->lock); }
static struct cursor_thread *thread(struct sr_e2_cursor *s, uint32_t guest) {
    /* One small sorted index, built once; no rescanning reference rows. */
    size_t lo = 0, hi = s->thread_count;
    while (lo < hi) { size_t mid = lo + (hi - lo) / 2;
        if (s->threads[mid].guest < guest) lo = mid + 1; else hi = mid; }
    if (lo == s->thread_count || s->threads[lo].guest != guest) { fail(s, "unexpected_thread"); return NULL; }
    return &s->threads[lo];
}
static int metadata(const struct sr_e2_cursor *s, const struct sr_e2_meta *m) {
    if (!m || m->index >= s->import_count || !m->symbol) return 0;
    const struct sr_e2_meta *expected = &s->imports[m->index].meta;
    return !strcmp(m->symbol, expected->symbol) && m->word_count == expected->word_count &&
        m->result_words == expected->result_words && m->scalar_replay_safe == expected->scalar_replay_safe;
}
static int admitted(const struct sr_e2_meta *m, void *opaque) {
    struct sr_e2_cursor *s = opaque;
    return s->bound && !s->failed && metadata(s, m) && s->imports[m->index].replay;
}
static enum sr_e2_action before(const struct sr_e2_call *incoming, const struct sr_e2_memory_view *memory,
                               struct sr_e2_adapter_replacement *out, void *opaque) {
    struct sr_e2_cursor *s = opaque;
    if (!lock_mode(s, 1)) return SR_E2_ERROR;
    enum sr_e2_action action = SR_E2_ERROR;
    if (!s->bound || !metadata(s, incoming->meta)) { fail_call(s, "metadata_or_binding", incoming, NULL); goto done; }
    if (s->draining || s->frozen || s->activity_scope == 1) { action = SR_E2_IGNORE; goto done; }
    const struct sr_e2_cursor_import *m = &s->imports[incoming->meta->index];
    if (m->policy == SR_E1_TRACE_PASSTHROUGH ||
        (m->policy == SR_E1_TRACE_SAMPLE && s->samples[m->meta.index] >= m->sample_limit)) {
        action = SR_E2_IGNORE; goto done;
    }
    if (m->policy == SR_E1_TRACE_SAMPLE) ++s->samples[m->meta.index];
    struct cursor_thread *t = thread(s, incoming->thread);
    if (!t) { fail_call(s, "unexpected_thread", incoming, NULL); goto done; }
    if (t->owned && !pthread_equal(t->owner, pthread_self())) { fail_call(s, "thread_ordinal_reused", incoming, NULL); goto done; }
    t->owned = 1; t->owner = pthread_self();
    if (t->depth == CURSOR_MAX_DEPTH || t->sequence == UINT64_MAX) { fail_call(s, "depth_or_sequence", incoming, NULL); goto done; }
    struct sr_e2_call call = *incoming;
    call.sequence = t->sequence;
    sr_e2_capture_context(&call);
    const struct sr_e2_reference_row *r = NULL;
    if (s->reference) {
        if (t->next == t->count) { fail_call(s, "extra_call", &call, NULL); goto done; }
        r = &s->reference[t->start + t->next];
        if (!r->call || r->sequence != call.sequence || r->call->meta->index != call.meta->index) {
            fail_call(s, "call_or_phase_order", &call, r); goto done;
        }
        for (unsigned i = 0; i < m->meta.word_count; ++i)
            if ((m->argument_mask & (1u << i)) && r->call->words[i] != call.words[i]) {
                fail_call(s, "scalar_arguments", &call, r); goto done;
            }
        if (!s->hooks->prepare(&call, r, memory, out, s->hooks->opaque)) {
            fail_call(s, "semantic_prepare", &call, r); goto done;
        }
        if (s->verify_live[m->meta.index] && out->write_count) {
            fail_call(s, "live_policy_writes", &call, r); goto done;
        }
    } else if (!s->hooks->enter(&call, memory, s->hooks->opaque)) {
        fail_call(s, "record_enter", &call, NULL); goto done;
    }
    if (s->failed) goto done;
    t->pending[t->depth] = call; t->rows[t->depth++] = r;
    t->native_sequences[t->depth - 1] = incoming->sequence;
    ++t->sequence; ++t->next;
    action = s->reference && m->replay && !s->verify_live[m->meta.index] ? SR_E2_ADAPTED_REPLAY : SR_E2_LIVE;
done:
    unlock(s); return action;
}
static int after(const struct sr_e2_call *incoming, const struct sr_e2_memory_view *memory, void *opaque) {
    struct sr_e2_cursor *s = opaque;
    if (!lock(s)) return 0;
    int ok = 0;
    struct cursor_thread *t = thread(s, incoming->thread);
    if (!t || !t->depth) { fail_call(s, "completion_without_enter", incoming, NULL); goto done; }
    struct sr_e2_call call = *incoming;
    const struct sr_e2_call *pending = &t->pending[t->depth - 1];
    if (pending->meta != call.meta || pending->sequence >= t->sequence ||
        t->native_sequences[t->depth - 1] != incoming->sequence) {
        fail_call(s, "completion_order", &call, t->rows[t->depth - 1]); goto done;
    }
    call.sequence = pending->sequence;
    call.context = pending->context;
    /* Input words cannot silently change across completion. */
    if (memcmp(call.words, pending->words, sizeof(call.words))) { fail_call(s, "completion_arguments", &call, t->rows[t->depth - 1]); goto done; }
    if (s->emitted == CURSOR_MAX_ROWS) { fail_call(s, "record_limit", &call, t->rows[t->depth - 1]); goto done; }
    ok = s->hooks->complete(&call, t->rows[t->depth - 1], memory, s->hooks->opaque);
    if (!ok || s->failed) { fail_call(s, "semantic_complete_or_record", &call,
                                   t->rows[t->depth - 1]); ok = 0; goto done; }
    --t->depth; ++s->emitted;
done:
    pthread_cond_broadcast(&s->drained);
    unlock(s); return ok;
}
static int thread_compare(const void *a, const void *b) {
    uint32_t x = ((const struct cursor_thread *)a)->guest, y = ((const struct cursor_thread *)b)->guest;
    return (x > y) - (x < y);
}
struct sr_e2_cursor *sr_rt_trace_cursor_open(const struct sr_e2_cursor_import *imports, size_t count,
    const struct sr_e2_reference_row *rows, size_t row_count, const struct sr_e2_thread_map *map,
    size_t threads, const struct sr_e2_cursor_hooks *hooks) {
    if (!imports || !count || count > 65536 || !map || !threads || threads > 4096 ||
        row_count > CURSOR_MAX_ROWS || (!!rows != !!row_count) || !hooks || !hooks->admit ||
        !hooks->enter || !hooks->prepare || !hooks->complete || !hooks->event || !hooks->finish) return NULL;
    for (size_t i = 0; i < count; ++i) {
        const struct sr_e2_cursor_import *m = &imports[i];
        if (m->meta.index != i || !m->meta.symbol || m->meta.word_count > 24 || m->meta.result_words > 2 ||
            (m->argument_mask >> m->meta.word_count) || m->replay > 1 ||
            (m->policy != SR_E1_TRACE_ALWAYS && m->policy != SR_E1_TRACE_SAMPLE && m->policy != SR_E1_TRACE_PASSTHROUGH) ||
            (m->policy == SR_E1_TRACE_SAMPLE && !m->sample_limit) ||
            (m->replay && m->policy != SR_E1_TRACE_ALWAYS) || !hooks->admit(m, hooks->opaque)) return NULL;
    }
    for (size_t i = 0; i < row_count; ++i) {
        const struct sr_e2_reference_row *r = &rows[i];
        if (!r->thread || (i && r->thread < rows[i - 1].thread) ||
            r->sequence != ((i && r->thread == rows[i - 1].thread) ? rows[i - 1].sequence + 1 : 0)) return NULL;
        if (r->call) {
            const struct sr_e2_call *c = r->call;
            if (!c->meta || c->meta->index >= count || c->thread != r->thread || c->sequence != r->sequence ||
                r->event || r->value || !c->meta->symbol) return NULL;
            const struct sr_e2_meta *m = &imports[c->meta->index].meta;
            if (strcmp(c->meta->symbol, m->symbol) || c->meta->word_count != m->word_count ||
                c->meta->result_words != m->result_words || c->meta->scalar_replay_safe != m->scalar_replay_safe ||
                (m->result_words < 2 && c->result[1]) || (!m->result_words && c->result[0])) return NULL;
        } else if (r->event != EVENT_ENTER && r->event != EVENT_EXIT && r->event != EVENT_MARK) return NULL;
    }
    struct sr_e2_cursor *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->threads = calloc(threads, sizeof(*s->threads)); s->samples = calloc(count, sizeof(*s->samples));
    s->verify_live = calloc(count, 1);
    if (!s->threads || !s->samples || !s->verify_live) goto rejected;
    for (size_t i = 0; i < threads; ++i) {
        if (!map[i].reference || !map[i].guest) goto rejected;
        for (size_t j = 0; j < i; ++j)
            if (map[j].reference == map[i].reference || map[j].guest == map[i].guest) goto rejected;
        struct cursor_thread *t = &s->threads[i]; t->reference = map[i].reference; t->guest = map[i].guest;
        if (rows) {
            size_t lo = 0, hi = row_count;
            while (lo < hi) { size_t mid = lo + (hi - lo) / 2;
                if (rows[mid].thread < t->reference) lo = mid + 1; else hi = mid; }
            t->start = lo;
            while (lo < row_count && rows[lo].thread == t->reference) ++lo;
            t->count = lo - t->start;
            if (!t->count) goto rejected;
        }
    }
    if (rows) {
        size_t covered = 0;
        for (size_t i = 0; i < threads; ++i) covered += s->threads[i].count;
        if (covered != row_count) goto rejected;
    }
    qsort(s->threads, threads, sizeof(*s->threads), thread_compare);
    if (pthread_mutex_init(&s->lock, NULL)) goto rejected;
    if (pthread_cond_init(&s->drained, NULL)) { pthread_mutex_destroy(&s->lock); goto rejected; }
    s->imports = imports; s->import_count = count; s->reference = rows; s->row_count = row_count;
    s->thread_count = threads; s->hooks = hooks;
    s->backend = (struct sr_e2_adapter_backend){admitted, before, after, s};
    return s;
rejected:
    free(s->verify_live); free(s->samples); free(s->threads); free(s); return NULL;
}
int sr_rt_trace_cursor_set_live(struct sr_e2_cursor *s, const uint8_t *mask, size_t count) {
    if (!lock(s)) return -1;
    int result = -1;
    if (s->bound || !mask || count != s->import_count) fail(s, "live_policy_binding");
    else {
        size_t i;
        for (i = 0; i < count; ++i)
            if (mask[i] > 1 || (mask[i] && !s->imports[i].replay)) break;
        if (i != count) fail(s, "live_policy_contract");
        else { memcpy(s->verify_live, mask, count); result = 0; }
    }
    unlock(s); return result;
}
int sr_rt_trace_cursor_divergence(struct sr_e2_cursor *s, struct sr_e2_divergence *out) {
    if (!s || !out || active) return -1;
    pthread_mutex_lock(&s->lock);
    *out = s->divergence;
    int result = out->reason ? 1 : 0;
    pthread_mutex_unlock(&s->lock);
    return result;
}
int sr_rt_trace_cursor_bind(struct sr_e2_cursor *s) {
    if (!lock(s)) return -1;
    int result = -1;
    if (s->bound) fail(s, "binding");
    else {
        s->bound = 1;
        if (sr_e2_bind_deferred_adapters(&s->backend)) { s->bound = 0; fail(s, "binding"); }
        else result = 0;
    }
    unlock(s); return result;
}
int sr_e2_cursor_arm_activity(struct sr_e2_cursor *s) {
    return sr_e2_cursor_arm_activity_value(s, 0);
}
int sr_e2_cursor_arm_activity_value(struct sr_e2_cursor *s, uint32_t value) {
    if (!lock(s)) return -1;
    int result = -1;
    size_t pending = 0;
    for (size_t i = 0; i < s->thread_count; ++i) pending += s->threads[i].depth;
    if (s->reference || s->emitted || pending || s->activity_scope || s->draining)
        fail(s, "activity_scope_binding");
    else { s->activity_scope = 1; s->activity_entry_value = value; result = 0; }
    unlock(s); return result;
}
int sr_rt_trace_cursor_event(struct sr_e2_cursor *s, uint32_t guest, uint32_t event, uint32_t value) {
    if (!lock(s)) return -1;
    int result = -1;
    if ((s->activity_scope == 1 && (event != EVENT_ENTER || value != s->activity_entry_value)) ||
        (s->activity_scope == 2 && event == EVENT_ENTER)) {
        fail(s, "activity_scope_event"); goto done;
    }
    struct cursor_thread *t = thread(s, guest);
    if (!s->bound || !t || t->depth || t->sequence == UINT64_MAX || s->emitted == CURSOR_MAX_ROWS ||
        (event != EVENT_ENTER && event != EVENT_EXIT && event != EVENT_MARK)) {
        fail(s, "event_state"); goto done;
    }
    if (s->reference) {
        if (t->next == t->count) { fail(s, "extra_event"); goto done; }
        const struct sr_e2_reference_row *r = &s->reference[t->start + t->next];
        if (r->call || r->sequence != t->sequence || r->event != event || r->value != value) {
            fail(s, "event_or_phase_order"); goto done;
        }
    }
    if (!s->hooks->event(guest, t->sequence, event, value, s->hooks->opaque) || s->failed) {
        fail(s, "record_event"); goto done;
    }
    ++t->sequence; ++t->next; ++s->emitted;
    if (s->activity_scope == 1) s->activity_scope = 2;
    if (event == EVENT_MARK) memset(s->samples, 0, s->import_count * sizeof(*s->samples));
    result = 0;
done:
    unlock(s); return result;
}
static int finish_locked(struct sr_e2_cursor *s) {
    if (s->finished) return -1;
    if (!s->bound || !s->emitted) fail(s, "unbound_or_empty");
    for (size_t i = 0; i < s->thread_count; ++i)
        if (s->threads[i].depth || (s->reference && s->threads[i].next != s->threads[i].count)) fail(s, "incomplete_reference");
    if (!s->hooks->finish(!s->failed, s->hooks->opaque)) fail(s, "record_finish");
    s->finished = 1;
    return s->failed ? -1 : 0;
}
int sr_rt_trace_cursor_finish(struct sr_e2_cursor *s) {
    if (!s) return -1;
    if (active) { fail(active, "callback_reentry"); fail(s, "callback_reentry"); return -1; }
    pthread_mutex_lock(&s->lock); active = s;
    int result = finish_locked(s);
    unlock(s); return result;
}
int sr_rt_trace_cursor_freeze_recording(struct sr_e2_cursor *s, uint32_t timeout_ms) {
    if (!s || active || !timeout_ms || timeout_ms > 60000) return -1;
    struct timespec deadline;
    if (clock_gettime(CLOCK_REALTIME, &deadline)) return -1;
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) { ++deadline.tv_sec; deadline.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&s->lock);
    if (s->reference || !s->bound || s->finished || s->draining || s->failed) {
        pthread_mutex_unlock(&s->lock); return -1;
    }
    s->draining = 1;
    for (;;) {
        size_t pending = 0;
        for (size_t i = 0; i < s->thread_count; ++i) pending += s->threads[i].depth;
        if (!pending || s->failed) break;
        int error = pthread_cond_timedwait(&s->drained, &s->lock, &deadline);
        if (error) { fail(s, error == ETIMEDOUT ? "record_freeze_timeout" : "record_freeze_wait"); break; }
    }
    active = s;
    int result = finish_locked(s);
    s->frozen = result == 0;
    unlock(s); return result;
}
const char *sr_rt_trace_cursor_error(const struct sr_e2_cursor *s) { return s && s->error ? s->error : "none"; }
