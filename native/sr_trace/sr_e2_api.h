#ifndef ARMPORT_SR_E2_API_H
#define ARMPORT_SR_E2_API_H
#include "sr_e2_api_bytes.h"

/* One binding mechanism. Contracts are immutable data; effects are small
   implementations, not per-API facades. The controller owns typed resource
   correspondence, current lifetimes and isolation. No symbol-name inference. */
struct sr_e2_resource_argument { uint8_t argument; const char *kind; };
struct sr_e2_resource_output { uint8_t argument; uint32_t offset; const char *kind; };
enum sr_e2_result_mode { SR_E2_RESULT_SCALAR, SR_E2_RESULT_ARGUMENT, SR_E2_RESULT_RESOURCE };
struct sr_e2_effect_buffer { uint8_t argument; uint32_t length; uint8_t *bytes; };
struct sr_e2_effect_call {
    const struct sr_e2_call *call, *reference;
    void *resources[SR_E1_MAX_ARGS];
    unsigned input_count, output_count;
    struct sr_e2_effect_buffer inputs[SR_E1_MAX_BUFFERS], outputs[SR_E1_MAX_BUFFERS];
    struct sr_e2_replacement actual;
};
struct sr_e2_api_provider {
    const struct sr_e1_meta *capture;
    uint8_t result_type;
    uint32_t scalar_mask, address_mask;
    struct sr_e2_address_map *addresses;
    const struct sr_e2_resource_argument *resources;
    size_t resource_count;
    enum sr_e2_result_mode result_mode;
    uint8_t result_argument;
    const char *result_kind;
    int (*resolve)(const char *kind, uint32_t reference, uint32_t guest, void **host, void *);
    void *resource_context;
    /* Mandatory semantic qualification at whole-table admission, before any
       effects. apply executes the real operation on owned output snapshots and
       writes its ACTUAL result/errno. It must not reenter guest execution.
       All snapshots/resources are borrowed for this callback only. apply may
       modify output CONTENTS and actual, never coordinates/counts/ownership;
       input contents and all contract data remain immutable. */
    int (*admit_effect)(const struct sr_e2_api_provider *);
    int (*apply)(struct sr_e2_effect_call *, void *);
    void *effect_context;
    /* Live thunks execute outside the cursor lock. They share the input,
       resource, result and output verifier above; no effect is executed or
       output committed during prepare. Mandatory verify_effect checks the
       real API state/lifetime after completion and may not reenter guest code.
       admit_effect must qualify the ENTIRE live contract before binding. */
    uint8_t verify_live;
    int (*verify_effect)(const struct sr_e2_call *, const struct sr_e2_reference_row *,
                         const struct sr_e2_memory_view *, void *);
    /* Declared guest-layout u32 identities in output buffers (e.g. a created
       thread token). Other bytes still compare exactly. Live completion only;
       reference integers are never copied over actual guest object tokens. */
    const struct sr_e2_resource_output *output_resources;
    size_t output_resource_count;
};
SR_API struct sr_e2_api_binding sr_rt_trace_api_binding(struct sr_e2_api_provider *);
/* Reference correspondence only. The existing runtime/host registry remains
   the authority for host objects and current lifetimes. Configure while the
   session is quiescent, or from its serialized semantic hooks. */
struct sr_e2_resource_map;
SR_API struct sr_e2_resource_map *sr_rt_trace_resource_map_open(size_t capacity,
    void *(*current)(const char *kind, uint32_t guest, void *), void *opaque);
SR_API int sr_rt_trace_resource_map_bind(struct sr_e2_resource_map *, const char *kind,
    uint32_t reference, uint32_t guest, void *host);
/* Matches sr_e2_api_provider.resolve; rejects expired/rebound host identities. */
SR_API int sr_rt_trace_resource_map_resolve(const char *kind, uint32_t reference,
    uint32_t guest, void **host, void *map);
SR_API int sr_rt_trace_resource_map_release(struct sr_e2_resource_map *, const char *kind,
    uint32_t reference, uint32_t guest);
#endif
