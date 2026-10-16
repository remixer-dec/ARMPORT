#ifndef ARMPORT_SR_E2_TRACE_H
#define ARMPORT_SR_E2_TRACE_H

#include "sr_runtime.h"

/* Opt-in diagnostic ABI. Does not change the stable 48-byte D2 frame. */
struct sr_e2_frame {
    uint32_t core[4], guest_sp, result[2], status;
    struct sr_thread_context *context;
    uint8_t *window;
};
_Static_assert(sizeof(struct sr_e2_frame) == 48, "D2 frame ABI");

struct sr_e2_meta {
    uint32_t index;
    const char *symbol;
    uint8_t word_count, result_words, scalar_replay_safe;
};

#define SR_E2_BACKTRACE_LIMIT 32u
/* Only canonical host-map hits count as guest PCs. An absent/partial map is
   reported explicitly; guest_return is never used as a substitute call PC. */
struct sr_e2_context {
    uint32_t guest_pc, count, truncated;
    uint32_t frames[SR_E2_BACKTRACE_LIMIT];
};

struct sr_e2_call {
    const struct sr_e2_meta *meta;
    uint32_t thread, guest_return, guest_sp;
    uint64_t sequence, host_call_pc, caller_fp;
    uint32_t words[24], result[2];
    int32_t guest_errno;
    struct sr_e2_context context;
};

enum sr_e2_action { SR_E2_LIVE = 0, SR_E2_REPLAY = 1, SR_E2_IGNORE = 2, SR_E2_ERROR = 3,
                    SR_E2_ADAPTED_REPLAY = 4 };
struct sr_e2_replacement { uint32_t result[2]; int32_t guest_errno; };

/* The immutable backend must outlive all calls. Register once BEFORE guest
   execution. Callbacks must not execute guest code or change host errno. They
   implement wire-format recording / validated reference cursors and policies.
   Output-memory and object replay are deliberately unavailable in this ABI. */
struct sr_e2_backend {
    enum sr_e2_action (*before)(const struct sr_e2_call *, struct sr_e2_replacement *, void *);
    int (*after)(const struct sr_e2_call *, void *);
    void *opaque;
};

/* Separate ABI: scalar callback signatures/call prefixes and D2 frame are
   unchanged. Fresh diagnostic builds add context at the END of sr_e2_call.
   Admission is an explicit API contract, not inferred from symbol names.
   Bytes must remain immutable through after(), must not alias the guest window,
   and must contain guest-layout data (never host structs or pointers).
   Providers execute/validate effects in before(); the kernel only commits the
   already-validated output batch. No callback may reenter guest execution. */
#define SR_E2_MAX_WRITES 16u
#define SR_E2_MAX_OUTPUT_BYTES (64u * 1024u * 1024u)
struct sr_e2_memory_view {
    const uint8_t *window;
    int (*readable)(uint32_t, uint32_t);
};
struct sr_e2_write { uint32_t address, length; const uint8_t *bytes; };
struct sr_e2_adapter_replacement {
    struct sr_e2_replacement value;
    uint32_t write_count;
    struct sr_e2_write writes[SR_E2_MAX_WRITES];
};
struct sr_e2_adapter_backend {
    int (*admitted)(const struct sr_e2_meta *, void *);
    enum sr_e2_action (*before)(const struct sr_e2_call *, const struct sr_e2_memory_view *,
                                struct sr_e2_adapter_replacement *, void *);
    int (*after)(const struct sr_e2_call *, const struct sr_e2_memory_view *, void *);
    void *opaque;
};

SR_API int sr_rt_trace_bind(const struct sr_e2_backend *backend);
SR_API int sr_rt_trace_bind_adapters(const struct sr_e2_adapter_backend *backend);
/* Internal cursor binding: selection and context capture share its lock.
   Existing external backends retain eager context and their stable ABI. */
__attribute__((visibility("hidden"))) int sr_e2_bind_deferred_adapters(
    const struct sr_e2_adapter_backend *backend);
__attribute__((visibility("hidden"))) void sr_e2_capture_context(struct sr_e2_call *call);
SR_API int sr_rt_trace_ready(void);
SR_API void sr_rt_trace_invoke(struct sr_e2_frame *frame, const struct sr_e2_meta *meta,
                               uint64_t host_return, uint32_t guest_return, uint64_t caller_fp,
                               void (*live)(struct sr_e2_frame *));
struct sr_e1_meta;
/* Fresh variadic profiles use the same kernel and immutable capture metadata.
   Read only format-consumed stack words; never sample arbitrary caller storage. */
SR_API void sr_rt_trace_invoke_capture(struct sr_e2_frame *, const struct sr_e2_meta *,
    const struct sr_e1_meta *, uint64_t, uint32_t, uint64_t, void (*)(struct sr_e2_frame *));
#endif
