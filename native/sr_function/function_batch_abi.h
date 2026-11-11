#ifndef ARMPORT_SR_FUNCTION_BATCH_ABI_H
#define ARMPORT_SR_FUNCTION_BATCH_ABI_H

#include <stdint.h>

#include "../sr_form_exec/sr_exec_abi.h"
#include "../sr_vectors/sr_vectors.h"

#define SR_FUNCTION_ABI_VERSION UINT32_C(1)
/* v6 evaluates owned A32 SVC predicates from captured pre-state, independently
 * of whether a CPU honors predicate bits on an undefined-instruction trap. */
#define SR_FUNCTION_EXECUTION_SEMANTICS_VERSION UINT32_C(6)
#define SR_FUNCTION_INPUT_MAGIC UINT32_C(0x31465253)  /* SRF1 */
#define SR_FUNCTION_OUTPUT_MAGIC UINT32_C(0x31524653) /* SFR1 */
#define SR_FUNCTION_GENERATED_CONTENT UINT32_C(0xffffffff)
#define SR_FUNCTION_GUARD_CONTENT UINT32_C(0xfffffffe)
#define SR_FUNCTION_MAX_ADDRESS_RESERVATION_ATTEMPTS UINT32_C(3)

enum sr_function_status_v1 {
    SR_FUNCTION_OK = 0,
    SR_FUNCTION_INPUT_INVALID = 1,
    SR_FUNCTION_ADDRESS_BUSY = 2,
    SR_FUNCTION_MAPPING_FAILED = 3,
    SR_FUNCTION_SIGNAL_SETUP_FAILED = 4,
    SR_FUNCTION_OUTPUT_LIMIT = 5,
    SR_FUNCTION_EVENT_LIMIT = 6,
    SR_FUNCTION_INTERNAL_ERROR = 7,
    /* Local coverage guidance only: no vector or source result is promoted. */
    SR_FUNCTION_COVERAGE_CPU_BUDGET = 8,
    /* Local coverage search only; never source evidence or a completed vector. */
    SR_FUNCTION_COVERAGE_STACK_BUDGET = 9,
    /* Deterministic coverage-only block-visit limit, never source evidence. */
    SR_FUNCTION_COVERAGE_BLOCK_BUDGET = 10,
};

enum sr_function_page_permissions_v1 {
    SR_FUNCTION_PAGE_READ = 1,
    SR_FUNCTION_PAGE_WRITE = 2,
    SR_FUNCTION_PAGE_EXECUTE = 4,
};

enum sr_function_intercept_kind_v1 {
    SR_FUNCTION_INTERCEPT_FUNCTION = 1,
    SR_FUNCTION_INTERCEPT_IMPORT = 2,
    SR_FUNCTION_INTERCEPT_SVC = 3,
    SR_FUNCTION_INTERCEPT_SENTINEL = 4,
    /* Optional opaque noreturn contract: emit the normal boundary event with
       resume_address=0, final outcome CALL at the actual execution entry,
       and no abstract-callee effects, RETURN, or exception unwinding. Kinds
       1..4 and their wire bytes/semantics remain unchanged. */
    SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN = 5,
    SR_FUNCTION_INTERCEPT_IMPORT_NORETURN = 6,
};

struct sr_function_input_header_v1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t total_size;
    uint32_t flags;
    uint32_t vector_generator_version;
    uint32_t execution_semantics_version;
    uint32_t function_id;
    uint32_t function_entry;
    uint32_t function_low;
    uint32_t function_high;
    uint32_t return_sentinel;
    uint32_t vector_count;
    uint32_t page_count;
    uint32_t intercept_count;
    uint32_t call_return_count;
    uint64_t vector_seed;
    uint64_t first_vector_index;
    uint32_t pages_offset;
    uint32_t intercepts_offset;
    uint32_t call_returns_offset;
    uint32_t data_offset;
    uint32_t stack_low;
    uint32_t stack_high;
    uint32_t heap_low;
    uint32_t heap_high;
    uint32_t max_events_per_vector;
    uint32_t max_output_bytes;
    /* Optional source-only observation canary. Zero preserves legacy input. */
    uint32_t entry_nzcv_xor;
    uint32_t entry_fpscr_xor;
};

struct sr_function_page_v1 {
    uint32_t guest_address;
    uint32_t size;
    uint32_t permissions;
    uint32_t content_offset;
};

struct sr_function_intercept_v1 {
    uint32_t guest_address;
    uint32_t isa;
    uint32_t kind;
    uint32_t target;
};

struct sr_function_output_header_v1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t total_size;
    uint32_t status;
    uint32_t result_count;
    uint32_t event_count;
    uint32_t memory_change_count;
    uint32_t vector_runs;
    uint32_t results_offset;
    uint32_t events_offset;
    uint32_t memory_changes_offset;
    uint32_t failure_vector_index_low;
    uint32_t failure_vector_index_high;
    uint32_t reserved0[2];
    uint64_t elapsed_nanoseconds;
    uint32_t reserved1[6];
};

struct sr_function_result_v1 {
    uint64_t vector_index;
    uint32_t status;
    uint32_t event_offset;
    uint32_t event_count;
    uint32_t final_memory_change_offset;
    struct sr_exec_observation_v1 final_observation;
};

struct sr_function_event_v1 {
    uint64_t vector_index;
    uint32_t event_index;
    uint32_t kind;
    uint32_t target;
    uint32_t resume_address;
    uint32_t arguments[4];
    uint32_t sp;
    uint32_t nzcv;
    uint8_t stack[64];
    uint32_t memory_change_offset;
    uint32_t memory_change_count;
};

#if defined(__cplusplus)
static_assert(sizeof(sr_function_input_header_v1) == 128, "function input header ABI drift");
static_assert(sizeof(sr_function_page_v1) == 16, "function page ABI drift");
static_assert(sizeof(sr_function_intercept_v1) == 16, "function intercept ABI drift");
static_assert(sizeof(sr_function_output_header_v1) == 96, "function output header ABI drift");
static_assert(sizeof(sr_function_result_v1) == 400, "function result ABI drift");
static_assert(sizeof(sr_function_event_v1) == 120, "function event ABI drift");
#else
_Static_assert(sizeof(struct sr_function_input_header_v1) == 128, "function input header ABI drift");
_Static_assert(sizeof(struct sr_function_page_v1) == 16, "function page ABI drift");
_Static_assert(sizeof(struct sr_function_intercept_v1) == 16, "function intercept ABI drift");
_Static_assert(sizeof(struct sr_function_output_header_v1) == 96, "function output header ABI drift");
_Static_assert(sizeof(struct sr_function_result_v1) == 400, "function result ABI drift");
_Static_assert(sizeof(struct sr_function_event_v1) == 120, "function event ABI drift");
#endif

#endif
