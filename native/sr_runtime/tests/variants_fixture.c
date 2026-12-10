/* A stand-in libflagbooster.so for the runtime's binding path. Each lookup
   is reported on stderr; the table never fits (text_size 4), so the runtime
   rejects it after a successful bind. FIXTURE_ABI selects the reported ABI. */
#include "sr_variants.h"

#include <stdio.h>

#ifndef FIXTURE_ABI
#define FIXTURE_ABI SR_FV_ABI
#endif

static const struct sr_fv_edit edit = {.offset = 0, .words = 1};
static const struct sr_fv_table table = {SR_FV_ABI, SR_FV_FEATURE_IDENTITY, 4, 1, &edit};

__attribute__((visibility("default"))) unsigned sr_fv_abi(void) { return FIXTURE_ABI; }

__attribute__((visibility("default"))) const struct sr_fv_table *sr_fv_table(const char *library) {
    fprintf(stderr, "fixture lookup %s\n", library);
    return &table;
}
