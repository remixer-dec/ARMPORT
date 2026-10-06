#ifndef ARMPORT_SR_E2_SCALAR_BACKEND_H
#define ARMPORT_SR_E2_SCALAR_BACKEND_H
#include "sr_e2_trace.h"
#include <stddef.h>

/* Diagnostic, all-calls scalar contract. Prepared from a validated trace plan.
   No buffers, pointers, objects, sampling, or structural events are admitted.
   Metadata and reference rows must remain immutable for the session lifetime.
   ABI padding is explicitly masked; it is not a semantic argument. */
struct sr_e2_scalar_import {
    struct sr_e2_meta meta;
    uint32_t argument_mask;
    uint8_t replay;
};
struct sr_e2_scalar_record {
    uint32_t thread, index;
    uint64_t sequence;
    uint32_t words[24], result[2];
    int32_t guest_errno;
};
struct sr_e2_scalar_session;

/* Output is exclusive-create; failed bytes are retained, never overwritten.
   reference=NULL selects recording. Replay rows are sorted by thread/sequence.
   Validate the complete reference artifact/plan before preparing native rows.
   max_threads is a resource bound, not a selected successful cohort. */
struct sr_e2_scalar_session *sr_e2_scalar_open(
    const char *output, const uint8_t ledger_id[32],
    const struct sr_e2_scalar_import *imports, size_t import_count,
    const struct sr_e2_scalar_record *reference, size_t record_count,
    size_t max_threads);
const struct sr_e2_backend *sr_e2_scalar_callbacks(struct sr_e2_scalar_session *);
/* Quiesce guest threads before finish. Nonzero means incomplete/failed capture.
   The once-bound backend/session must outlive the process: finish closes only
   the file, not the immutable callback object or its terminal state. */
int sr_e2_scalar_finish(struct sr_e2_scalar_session *);
const char *sr_e2_scalar_error(const struct sr_e2_scalar_session *);
#endif
