#ifndef ARMPORT_SR_E1_TRACE_INTERNAL_H
#define ARMPORT_SR_E1_TRACE_INTERNAL_H

#include <stdint.h>

#define SR_E1_MAX_ARGS 24u
#define SR_E1_MAX_BUFFERS 16u
#define SR_E1_MAX_DEPTH 64u
#define SR_E1_MAX_BUFFER_BYTES (64u * 1024u * 1024u)
#define SR_E1_MAX_TRACE_BYTES (512u * 1024u * 1024u)
#define SR_E1_TRACE_ALWAYS 1u
#define SR_E1_TRACE_SAMPLE 2u
#define SR_E1_TRACE_PASSTHROUGH 3u

#define SR_E1_PHASE_PRE 1u
#define SR_E1_PHASE_POST 2u
#define SR_E1_LEN_CSTRING 1u
#define SR_E1_LEN_WSTRING 2u
#define SR_E1_LEN_ARG 3u
#define SR_E1_LEN_ARG_MUL_ARG 4u
#define SR_E1_LEN_RESULT_MIN_ARG 5u
#define SR_E1_LEN_RESULT_MUL_ARG 6u
#define SR_E1_LEN_FIXED 7u
#define SR_E1_LEN_CSTRING_ARG 8u
#define SR_E1_LEN_RESULT_NUL 9u
#define SR_E1_LEN_RESULT_NUL_MIN_ARG 10u
#define SR_E1_LEN_I32_PAIRS 11u

struct sr_e1_buffer_rule {
    uint8_t argument;
    uint8_t phase;
    uint8_t length_kind;
    uint8_t a;
    uint8_t b;
    uint8_t unit;
};

struct sr_e1_meta {
    const char *symbol;
    uint8_t image_mask;
    uint8_t argument_count;
    uint8_t buffer_count;
    uint8_t timestamp;
    uint8_t trace_policy;
    uint8_t sample_limit;
    uint8_t result_words;
    uint8_t argument_word[SR_E1_MAX_ARGS];
    uint8_t argument_width[SR_E1_MAX_ARGS];
    struct sr_e1_buffer_rule buffers[SR_E1_MAX_BUFFERS];
    void *wrapper;
    /* Private capture metadata. The E1 wire schema and old plans are unchanged.
       Fresh complete profiles flatten a bounded variadic tail into word slots.
       Only format-consumed words are read; unused/alignment slots are zero. */
    uint8_t variadic_mode; /* 0 fixed, 1 printf, 2 scanf */
    uint8_t format_argument;
    uint8_t variadic_word;
};

#if defined(__GNUC__)
#define CHECK_WRAPPER(name) _Static_assert(__builtin_types_compatible_p(__typeof__(&name), void (*)(void)), "wrapper ABI")
#else
#define CHECK_WRAPPER(name)
#endif

extern const struct sr_e1_meta sr_e1_metas[];
extern const uint32_t sr_e1_meta_count;
extern const uint32_t sr_e1_expected_memberships;
extern const uint32_t sr_e1_expected_relocations;
extern const uint32_t sr_e1_expected_interposed_relocations;
extern const uint8_t sr_e1_ledger_id[32];

void *sr_e1_before(uint32_t index, const uint32_t *saved, const uint32_t *incoming_sp);
uintptr_t sr_e1_after(uint32_t index, const uint32_t *saved);

#endif
