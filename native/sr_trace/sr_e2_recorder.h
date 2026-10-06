#ifndef ARMPORT_SR_E2_RECORDER_H
#define ARMPORT_SR_E2_RECORDER_H
#include "sr_e2_cursor.h"
#include "sr_e1_trace_internal.h"

/* Explicit semantic bindings supplied by the application controller. prepare
   validates reference inputs/resources; complete validates actual results,
   object correspondence and effects. Neither callback executes guest code.
   verify_live executes the existing thunk OUTSIDE the cursor lock, so real
   blocking and guest callbacks are not replaced by recorded scalar results. */
struct sr_e2_api_binding {
    int (*admit)(const struct sr_e2_cursor_import *, void *);
    int (*prepare)(const struct sr_e2_call *, const struct sr_e2_reference_row *,
                   const struct sr_e2_memory_view *, struct sr_e2_adapter_replacement *, void *);
    int (*complete)(const struct sr_e2_call *, const struct sr_e2_reference_row *,
                    const struct sr_e2_memory_view *, void *);
    void *opaque;
    uint8_t verify_live;
};
struct sr_e2_record_contract {
    struct sr_e1_meta capture;
    uint8_t result_type;
    struct sr_e2_api_binding api;
};
struct sr_e2_recorder;
/* Creates exclusive E1 and payload files. Rejected prefixes are preserved;
   final payload marker is written only after successful cursor finish. The
   contracts and provider objects are immutable and outlive the session. */
SR_API struct sr_e2_recorder *sr_rt_trace_recorder_open(const char *trace, const char *payloads,
    const uint8_t ledger[32], const struct sr_e2_record_contract *, size_t count);
/* Optional for diagnostic fixtures, required by production strict-context
   comparison. Exclusive file, configured before cursor construction. One
   completed-artifact E1 digest binds the context stream, not per-row hashes. */
SR_API int sr_rt_trace_recorder_context(struct sr_e2_recorder *, const char *path);
/* Admission/open BEFORE backend binding. Whole-table policy; no
   automatically inferred or passing-only subset. The session is process-long. */
SR_API struct sr_e2_cursor *sr_rt_trace_recorder_cursor(struct sr_e2_recorder *,
    const struct sr_e2_cursor_import *, size_t count, const struct sr_e2_reference_row *, size_t rows,
    const struct sr_e2_thread_map *, size_t threads);
/* Loader setup: qualify the whole table before creating output files, then
   open the recorder/context, construct its cursor and publish the backend.
   Failure finalizes REJECTED prefixes; no partial backend is published. All
   configuration data is process-lived. Guest execution starts only on a
   non-NULL return. context may be NULL for component diagnostics only. */
SR_API struct sr_e2_cursor *sr_rt_trace_recorder_bind(const char *trace, const char *payloads,
    const char *context, const uint8_t ledger[32], const struct sr_e2_record_contract *,
    const struct sr_e2_cursor_import *, size_t count,
    const struct sr_e2_reference_row *, size_t rows,
    const struct sr_e2_thread_map *, size_t threads);
SR_API const char *sr_rt_trace_recorder_error(const struct sr_e2_recorder *);
#endif
