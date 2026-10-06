#ifndef ARMPORT_SR_E2_API_BYTES_H
#define ARMPORT_SR_E2_API_BYTES_H
#include "sr_e2_recorder.h"
#include "sr_e2_memory_effects.h"

/* Controller-scoped correspondence, serialized by the cursor. No process
   globals, library-name dispatch, inferred fd ownership or fixture addresses. */
struct sr_e2_address_map;
SR_API struct sr_e2_address_map *sr_rt_trace_address_map_open(size_t capacity);
SR_API int sr_rt_trace_address_equal(struct sr_e2_address_map *, uint32_t reference, uint32_t guest);
enum sr_e2_byte_api { SR_E2_API_COPY = 1, SR_E2_API_MOVE, SR_E2_API_SET,
                     SR_E2_API_STRNCPY, SR_E2_API_MEMCHR, SR_E2_API_WRITE };
struct sr_e2_byte_provider {
    enum sr_e2_byte_api operation;
    const struct sr_e1_meta *capture;
    struct sr_e2_address_map *addresses;
    /* For WRITE only. Returns a caller-owned, isolated regular-file fd.
       Never reinterpret a reference/guest word as a host descriptor. */
    int (*file_descriptor)(uint32_t guest, void *);
    void *opaque;
};
SR_API struct sr_e2_api_binding sr_rt_trace_byte_binding(struct sr_e2_byte_provider *);
#endif
