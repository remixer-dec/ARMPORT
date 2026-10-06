#ifndef ARMPORT_SR_E2_API_EFFECTS_H
#define ARMPORT_SR_E2_API_EFFECTS_H
#include "sr_e2_api.h"

/* Effects plugged into the same shared binding. No per-library/type factory. */
SR_API int sr_rt_trace_effect_fread_admit(const struct sr_e2_api_provider *);
SR_API int sr_rt_trace_effect_fread(struct sr_e2_effect_call *, void *);
typedef uint32_t (*sr_e2_i32_query_fn)(void *, void *, int32_t, int32_t *);
/* effect_context points to a process-lived actual native query function.
   The two typed resources are supplied by the contract/controller. */
SR_API int sr_rt_trace_effect_i32_query_admit(const struct sr_e2_api_provider *);
SR_API int sr_rt_trace_effect_i32_query(struct sr_e2_effect_call *, void *);
/* Fixed-size bytes from one actual typed resource (for example configuration
   locale fields). The implementation and extent are supplied explicitly. */
struct sr_e2_bytes_query_effect {
    uint32_t byte_count;
    void (*invoke)(void *resource, char *output);
};
SR_API int sr_rt_trace_effect_bytes_query_admit(const struct sr_e2_api_provider *);
SR_API int sr_rt_trace_effect_bytes_query(struct sr_e2_effect_call *, void *);
/* Actual softfp math functions, selected by an explicit ABI shape. Exactly
   one function is supplied; the binding never selects a function by symbol. */
struct sr_e2_f64_effect {
    double (*unary)(double);
    double (*binary)(double, double);
    double (*integer)(double, int);
};
SR_API int sr_rt_trace_effect_f64_admit(const struct sr_e2_api_provider *);
SR_API int sr_rt_trace_effect_f64(struct sr_e2_effect_call *, void *);
#endif
