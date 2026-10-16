#define _GNU_SOURCE 1
#include "sr_e2_trace.h"

#include <errno.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

/* Standalone ABI fixtures have no runtime map. Production kits resolve this
   to the existing runtime's canonical mapping, without synthetic PCs. */
extern uint32_t sr_rt_host_to_guest(const void *) __attribute__((weak));
void sr_e2_capture_context(struct sr_e2_call *call) {
    if (!sr_rt_host_to_guest) return;
    int saved_errno = errno;
    struct sr_e2_context *out = &call->context;
    out->guest_pc = sr_rt_host_to_guest((const void *)(uintptr_t)call->host_call_pc);
    if (out->guest_pc) out->frames[out->count++] = out->guest_pc;
    uintptr_t fp = (uintptr_t)call->caller_fp;
    uintptr_t low = (uintptr_t)&saved_errno;
    const uintptr_t limit = 8u * 1024u * 1024u;
    while (fp && out->count < SR_E2_BACKTRACE_LIMIT) {
        if ((fp & 15u) || fp < low || fp - low > limit || fp > UINTPTR_MAX - 16) {
            out->truncated = 1; break;
        }
        uintptr_t frame[2];
        struct iovec local = {frame, sizeof(frame)}, remote = {(void *)fp, sizeof(frame)};
        ssize_t n;
        do { n = process_vm_readv(getpid(), &local, 1, &remote, 1, 0); } while (n < 0 && errno == EINTR);
        if (n != sizeof(frame)) { out->truncated = 1; break; }
        uint32_t guest = frame[1] >= 4 ? sr_rt_host_to_guest((const void *)(frame[1] - 4)) : 0;
        /* The first non-generated frame is the natural host entry boundary. */
        if (!guest) break;
        out->frames[out->count++] = guest;
        if (frame[0] && frame[0] <= fp) { out->truncated = 1; break; }
        fp = frame[0];
    }
    if (fp && out->count == SR_E2_BACKTRACE_LIMIT) out->truncated = 1;
    errno = saved_errno;
}

/* One winner across both ABIs; release publication exposes immutable pointers. */
static _Atomic unsigned sr_e2_binding;
static const struct sr_e2_backend *sr_e2_backend;
static const struct sr_e2_adapter_backend *sr_e2_adapters;
static unsigned sr_e2_deferred_context;
static _Thread_local uint64_t sr_e2_sequence;
static _Thread_local unsigned sr_e2_in_callback;
static _Thread_local unsigned sr_e2_adapter_failed;

int sr_rt_trace_ready(void) {
    return atomic_load_explicit(&sr_e2_binding, memory_order_acquire) == 2;
}

int sr_rt_trace_bind(const struct sr_e2_backend *backend) {
    if (!backend || !backend->before || !backend->after) return -1;
    unsigned empty = 0;
    if (!atomic_compare_exchange_strong(&sr_e2_binding, &empty, 1)) return -1;
    sr_e2_backend = backend;
    atomic_store_explicit(&sr_e2_binding, 2, memory_order_release);
    return 0;
}

static int bind_adapters(const struct sr_e2_adapter_backend *backend, unsigned deferred) {
    if (!backend || !backend->admitted || !backend->before || !backend->after) return -1;
    unsigned empty = 0;
    if (!atomic_compare_exchange_strong(&sr_e2_binding, &empty, 1)) return -1;
    sr_e2_adapters = backend;
    sr_e2_deferred_context = deferred;
    atomic_store_explicit(&sr_e2_binding, 2, memory_order_release);
    return 0;
}

int sr_rt_trace_bind_adapters(const struct sr_e2_adapter_backend *backend) {
    return bind_adapters(backend, 0);
}
int sr_e2_bind_deferred_adapters(const struct sr_e2_adapter_backend *backend) {
    return bind_adapters(backend, 1);
}

static int sr_e2_validate_writes(const struct sr_e2_adapter_replacement *out,
                                const uint8_t *window, uint32_t slot) {
    if (out->write_count > SR_E2_MAX_WRITES) return 0;
    uint64_t total = 0;
    uintptr_t base = (uintptr_t)window;
    for (unsigned i = 0; i < out->write_count; ++i) {
        const struct sr_e2_write *a = &out->writes[i];
        uint64_t end = (uint64_t)a->address + a->length;
        total += a->length;
        if (!a->length) continue;
        uintptr_t source = (uintptr_t)a->bytes;
        if (!a->address || !a->bytes || end > (UINT64_C(1) << 32) ||
            total > SR_E2_MAX_OUTPUT_BYTES || !sr_rt_window_writable(a->address, a->length) ||
            (a->address < (uint64_t)slot + 4 && end > slot) ||
            source > UINTPTR_MAX - a->length ||
            (source < base + (UINT64_C(1) << 32) && source + a->length > base)) return 0;
        for (unsigned j = 0; j < i; ++j) {
            const struct sr_e2_write *b = &out->writes[j];
            uint64_t start = a->address > b->address ? a->address : b->address;
            uint64_t stop = end < (uint64_t)b->address + b->length ? end : (uint64_t)b->address + b->length;
            if (stop > start && memcmp(a->bytes + start - a->address,
                                      b->bytes + start - b->address, (size_t)(stop - start))) return 0;
        }
    }
    return 1;
}

__attribute__((visibility("hidden"))) void sr_e2_invoke_words(struct sr_e2_frame *f,
                       const struct sr_e2_meta *meta, const uint32_t *canonical,
                       uint64_t host_return, uint32_t guest_return, uint64_t caller_fp,
                       void (*live)(struct sr_e2_frame *)) {
    unsigned binding = atomic_load_explicit(&sr_e2_binding, memory_order_acquire);
    if (!f) return;
    if (!binding) {
#ifdef SR_E2_TRACE_REQUIRED
        f->status = SR_TRAP_IMPORT_UNIMPLEMENTED;
#else
        if (live) live(f); else f->status = SR_TRAP_IMPORT_UNIMPLEMENTED;
#endif
        return;
    }
    if (binding != 2) { f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; return; }
    const struct sr_e2_backend *backend = sr_e2_backend;
    const struct sr_e2_adapter_backend *adapters = sr_e2_adapters;
    if (adapters && (sr_e2_adapter_failed || sr_e2_in_callback)) {
        sr_e2_adapter_failed = 1; f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; return;
    }
    if (!f->context || !f->window || !meta || !live || meta->word_count > 24 || meta->result_words > 2 ||
        !f->context->thread_ordinal || sr_e2_in_callback || sr_e2_sequence == UINT64_MAX) {
        if (adapters) sr_e2_adapter_failed = 1;
        f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; return;
    }
    int incoming_errno = errno;
    struct sr_e2_call call = { .meta = meta, .thread = f->context->thread_ordinal,
        .guest_return = guest_return, .guest_sp = f->guest_sp,
        .sequence = sr_e2_sequence, .host_call_pc = host_return >= 4 ? host_return - 4 : 0,
        .caller_fp = caller_fp };
    /* Providers need the actual incoming guest errno, not an invented zero
       or the reference's POST errno. Validate before executing any effect. */
    uint64_t incoming_slot = f->context->errno_slot_address;
    if (incoming_slot > UINT32_MAX || !sr_rt_window_readable((uint32_t)incoming_slot, 4)) {
        if (adapters) sr_e2_adapter_failed = 1;
        f->status = SR_TRAP_WINDOW_RANGE; return;
    }
    memcpy(&call.guest_errno, f->window + incoming_slot, 4);
    if (!sr_e2_deferred_context) sr_e2_capture_context(&call);
    if (canonical) memcpy(call.words, canonical, sizeof(call.words));
    else {
    unsigned core = meta->word_count < 4 ? meta->word_count : 4;
    memcpy(call.words, f->core, core * sizeof(uint32_t));
    if (meta->word_count > 4) {
        uint32_t bytes = (meta->word_count - 4u) * sizeof(uint32_t);
        if (f->guest_sp > UINT32_MAX - bytes || !sr_rt_window_readable(f->guest_sp, bytes)) {
            if (adapters) sr_e2_adapter_failed = 1;
            f->status = SR_TRAP_WINDOW_RANGE; return;
        }
        memcpy(call.words + 4, f->window + f->guest_sp, bytes);
    }
    }
    struct sr_e2_adapter_replacement adapted = {0};
    struct sr_e2_replacement *replacement = &adapted.value;
    const struct sr_e2_memory_view memory = {f->window, sr_rt_window_readable};
    sr_e2_in_callback = 1;
    int admitted = adapters ? adapters->admitted(meta, adapters->opaque) : 0;
    enum sr_e2_action action = adapters ? adapters->before(&call, &memory, &adapted, adapters->opaque) :
                                         backend->before(&call, replacement, backend->opaque);
    sr_e2_in_callback = 0;
    errno = incoming_errno;
    if (action == SR_E2_IGNORE && !(adapters && sr_e2_adapter_failed)) { live(f); return; }
    if ((adapters && sr_e2_adapter_failed) || (action != SR_E2_LIVE && action != SR_E2_REPLAY &&
        !(action == SR_E2_ADAPTED_REPLAY && adapters && admitted == 1))) {
        if (adapters) sr_e2_adapter_failed = 1;
        f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; return;
    }
    ++sr_e2_sequence;
    if (action == SR_E2_REPLAY || action == SR_E2_ADAPTED_REPLAY) {
        if (action == SR_E2_REPLAY && (!meta->scalar_replay_safe || adapted.write_count)) {
            if (adapters) sr_e2_adapter_failed = 1;
            f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; return;
        }
        uint64_t slot = f->context->errno_slot_address;
        if (slot > UINT32_MAX || !sr_rt_window_writable((uint32_t)slot, 4)) {
            if (adapters) sr_e2_adapter_failed = 1;
            f->status = SR_TRAP_WINDOW_RANGE; return;
        }
        if (action == SR_E2_ADAPTED_REPLAY && !sr_e2_validate_writes(&adapted, f->window, (uint32_t)slot)) {
            sr_e2_adapter_failed = 1; f->status = SR_TRAP_WINDOW_RANGE; return;
        }
        for (unsigned i = 0; i < adapted.write_count; ++i)
            if (adapted.writes[i].length)
                memcpy(f->window + adapted.writes[i].address, adapted.writes[i].bytes, adapted.writes[i].length);
        f->result[0] = meta->result_words ? replacement->result[0] : 0;
        f->result[1] = meta->result_words == 2 ? replacement->result[1] : 0;
        memcpy(f->window + slot, &replacement->guest_errno, 4);
    } else {
        live(f);
    }
    if (f->status) { if (adapters) sr_e2_adapter_failed = 1; return; }
    int target_errno = errno;
    uint64_t slot = f->context->errno_slot_address;
    if (slot > UINT32_MAX || !sr_rt_window_readable((uint32_t)slot, 4)) {
        if (adapters) sr_e2_adapter_failed = 1;
        f->status = SR_TRAP_WINDOW_RANGE; return;
    }
    memcpy(call.result, f->result, sizeof(call.result));
    if (meta->result_words == 0) call.result[0] = call.result[1] = 0;
    else if (meta->result_words == 1) call.result[1] = 0;
    memcpy(&call.guest_errno, f->window + slot, 4);
    sr_e2_in_callback = 1;
    int ok = adapters ? adapters->after(&call, &memory, adapters->opaque) : backend->after(&call, backend->opaque);
    sr_e2_in_callback = 0;
    errno = target_errno;
    if (!ok || (adapters && sr_e2_adapter_failed)) {
        if (adapters) sr_e2_adapter_failed = 1;
        f->status = SR_TRAP_IMPORT_UNIMPLEMENTED;
    }
}
void sr_rt_trace_invoke(struct sr_e2_frame *f, const struct sr_e2_meta *m,
    uint64_t host, uint32_t guest, uint64_t fp, void (*live)(struct sr_e2_frame *)) {
    sr_e2_invoke_words(f, m, NULL, host, guest, fp, live);
}
