#ifndef ARMPORT_SR_VARIANTS_H
#define ARMPORT_SR_VARIANTS_H

/* Contract between the runtime and libflagbooster.so, the optional
 * feature-variant patch list (docs/SR_EXTERNAL_IDEAS_PLAN_20261211.md §4).
 *
 * The sublib holds data only: for each translated library, a list of
 * in-place edits of its translated text. Every edit is local to one guest
 * PC's host range, never its first word, and leaves the same architectural
 * state as the baseline words at every PC boundary (src/armport/sr_feature_variants.py
 * finds the instances; tests/test_sr_feature_variants.py proves each rule). Like libthreadbooster it is never a DT_NEEDED: the runtime
 * dlopens it when a library registers, and keeps the baseline unless the CPU
 * has the feature, the setting ARMPORT_SR_FEATURE_VARIANTS is not "off", the
 * table describes this exact text size, and every expected word matches.
 * One mismatch rejects that library's whole table. Raise the ABI when a
 * structure or function changes. */
#include <stdint.h>

#define SR_FV_LIBRARY "libflagbooster.so"
#define SR_FV_ABI 1U
#define SR_FV_MAX_WORDS 4U
#define SR_FV_SETTING "ARMPORT_SR_FEATURE_VARIANTS"

/* Features. IDENTITY tables carry variant words equal to the expected words:
 * they exercise the whole apply path on any CPU and change nothing. */
#define SR_FV_FEATURE_FLAGM 1U
#define SR_FV_FEATURE_IDENTITY 0x80000000U

struct sr_fv_edit {
    uint32_t offset;   /* bytes from the library's translated text start */
    uint32_t words;    /* 1..SR_FV_MAX_WORDS */
    uint32_t expected[SR_FV_MAX_WORDS];
    uint32_t variant[SR_FV_MAX_WORDS];
};

struct sr_fv_table {
    uint32_t abi;        /* SR_FV_ABI */
    uint32_t feature;    /* SR_FV_FEATURE_* */
    uint32_t text_size;  /* the library's translated text size */
    uint32_t edit_count;
    const struct sr_fv_edit *edits;  /* sorted by offset, disjoint */
};

/* unsigned sr_fv_abi(void);                          returns SR_FV_ABI
 * const struct sr_fv_table *sr_fv_table(const char *library);  NULL if none */
#define SR_FV_ABI_SYMBOL "sr_fv_abi"
#define SR_FV_TABLE_SYMBOL "sr_fv_table"

#endif
