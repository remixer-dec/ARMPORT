#ifndef ARMPORT_SR_E2_CURSOR_H
#define ARMPORT_SR_E2_CURSOR_H

#include "sr_e2_trace.h"
#include <stddef.h>

/* Prepared, identity-validated reference rows, sorted by thread/sequence.
   The host owns their immutable lifetime and typed payload interpretation.
   Structural events share the same sequence namespace as completed calls. */
struct sr_e2_reference_row {
    uint32_t thread, event, value;
    uint64_t sequence;
    const struct sr_e2_call *call; /* NULL for an E1 event. */
    const void *payload;
};
struct sr_e2_cursor_import {
    struct sr_e2_meta meta;
    uint32_t argument_mask;
    uint8_t policy, sample_limit, replay;
};
struct sr_e2_thread_map { uint32_t reference, guest; };

/* Semantic hooks are explicit implementations, not inferred from symbols.
   prepare verifies non-scalar inputs and produces a checked replacement;
   complete checks actual outputs/results/effects and writes the E1 record and
   output-byte stream. enter captures record-mode pre-call state. The hooks
   must preserve per-call state by thread/sequence for nested live calls.
   finish must finalize the recorder only when success=1; failed prefixes stay
   rejected. All hooks run serialized and may not reenter this session/guest. */
struct sr_e2_cursor_hooks {
    int (*admit)(const struct sr_e2_cursor_import *, void *);
    int (*enter)(const struct sr_e2_call *, const struct sr_e2_memory_view *, void *);
    int (*prepare)(const struct sr_e2_call *, const struct sr_e2_reference_row *,
                   const struct sr_e2_memory_view *, struct sr_e2_adapter_replacement *, void *);
    int (*complete)(const struct sr_e2_call *, const struct sr_e2_reference_row *,
                    const struct sr_e2_memory_view *, void *);
    int (*event)(uint32_t thread, uint64_t sequence, uint32_t event, uint32_t value, void *);
    int (*finish)(int success, void *);
    void *opaque;
};
struct sr_e2_cursor;
SR_API struct sr_e2_cursor *sr_rt_trace_cursor_open(
    const struct sr_e2_cursor_import *, size_t import_count,
    const struct sr_e2_reference_row *, size_t row_count,
    const struct sr_e2_thread_map *, size_t thread_count,
    const struct sr_e2_cursor_hooks *);
/* Validates the ENTIRE predeclared table before publishing a backend. */
SR_API int sr_rt_trace_cursor_bind(struct sr_e2_cursor *);
/* Record-only activity scope, armed before any guest execution. Constructors
   execute live without consuming samples; only a real ENTER starts recording.
   Reference replay cannot use this scope to evade any required rows. */
__attribute__((visibility("hidden"))) int sr_e2_cursor_arm_activity(struct sr_e2_cursor *);
__attribute__((visibility("hidden"))) int sr_e2_cursor_arm_activity_value(struct sr_e2_cursor *, uint32_t);
/* Whole-table static execution policy, installed before bind. Selected APIs
   with real callbacks/blocking/resource effects may execute the original live
   thunk and MUST verify their actual completion in hooks->complete. A bit is
   never inferred from a name, a passing call, or an observed reference subset. */
SR_API int sr_rt_trace_cursor_set_live(struct sr_e2_cursor *, const uint8_t *, size_t);
struct sr_e2_divergence {
    const char *reason;
    uint32_t has_candidate, has_reference;
    struct sr_e2_call candidate, reference;
};
/* Copies the FIRST call mismatch under the session lock. No hashes or payload
   dumps. All meta pointers retain the immutable session/table lifetime. */
SR_API int sr_rt_trace_cursor_divergence(struct sr_e2_cursor *, struct sr_e2_divergence *);
/* Exclusive structured first-mismatch handoff. Missing exact context is an
   explicit CONTEXT_INCOMPLETE report, never a fabricated PC/backtrace. */
SR_API int sr_rt_trace_cursor_write_divergence(struct sr_e2_cursor *, const char *path);
/* The host inserts real phase marks/lifecycle events, never manufactures them
   from missing reference calls. E1 MARK resets all import sample windows. */
SR_API int sr_rt_trace_cursor_event(struct sr_e2_cursor *, uint32_t guest_thread,
                                   uint32_t event, uint32_t value);
/* Guest threads must be quiescent. Backend storage outlives the process. */
SR_API int sr_rt_trace_cursor_finish(struct sr_e2_cursor *);
/* Record-only cutoff: new calls pass through; already recorded calls drain
   before finalization. Timeout/failure preserves a rejected capture. Replay
   sessions cannot use this API to evade missing-call or completion checks. */
SR_API int sr_rt_trace_cursor_freeze_recording(struct sr_e2_cursor *, uint32_t timeout_ms);
SR_API const char *sr_rt_trace_cursor_error(const struct sr_e2_cursor *);
#endif
