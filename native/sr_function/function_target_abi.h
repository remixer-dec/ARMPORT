#ifndef ARMPORT_SR_FUNCTION_TARGET_ABI_H
#define ARMPORT_SR_FUNCTION_TARGET_ABI_H

#include <stddef.h>
#include <stdint.h>

#include "function_batch_abi.h"

#define SR_FUNCTION_TARGET_ABI_VERSION UINT32_C(1)
#define SR_FUNCTION_TARGET_BRK_IMMEDIATE UINT32_C(0x8b30)
#define SR_FUNCTION_COVERAGE_BLOCK_BUDGET_BRK UINT32_C(0x8b31)

enum sr_function_target_intercept_flags_v1 {
    /* The translated dispatcher carries its guest interworking target in w16. */
    SR_FUNCTION_TARGET_FROM_W16 = 1,
    SR_FUNCTION_TARGET_IMPORT_VENEER_R12 = 2,
    /* A direct sr_fc_ boundary runs inside a retained 32-byte SR frame. */
    SR_FUNCTION_TARGET_CONTINUATION_FRAME = 4,
    /* A resolved G2G thunk forwards to an exact predeclared native owner. */
    SR_FUNCTION_TARGET_NATIVE_THUNK = 8,
};

/* Local pointer-bearing binding between linked product code and the portable
   function-batch contract.  It never crosses a process or cache boundary. */
struct sr_function_target_intercept_v1 {
    uintptr_t host_address;
    uintptr_t caller_return_address;
    uint32_t guest_address;
    uint32_t kind;
    uint32_t target;
    uint32_t resume_address;
    uint32_t flags;
    uint32_t reserved;
};

struct sr_function_target_pc_range_v1 {
    uintptr_t host_start;
    uintptr_t host_end;
    uint32_t guest_pc;
    uint32_t fault_alignment;
};

struct sr_function_target_native_entry_v1 {
    uintptr_t host_address;
    uint32_t guest_address;
    uint32_t isa;
};

int sr_function_target_set_native_entries_v1(
    const struct sr_function_target_native_entry_v1* entries, size_t count);

#if defined(__cplusplus)
extern "C" {
#endif

/* Emergency coverage watchdog. Expiry is a failed gate, never input admission.
   Zero disables coverage-only limits for ordinary product execution. */
int sr_function_target_set_coverage_cpu_budget_v1(uint32_t microseconds);
/* Guest VFP layout of the executed library: 0 packed, 1 scalar lanes. */
int sr_function_target_set_vfp_layout_v1(uint32_t layout);
uint32_t sr_function_target_vfp_layout_version_v1(void);
/* Coverage mode reserves the final 4 KiB of generated stack for search limits. */
uint32_t sr_function_target_coverage_stack_budget_version_v1(void);
uint32_t sr_function_target_coverage_block_budget_version_v1(void);

/* Execute one portable function batch against linked AArch64 product bytes.
   The output uses sr_function_output_header_v1 and is byte-compatible with
   the ARM32 source child. */
int sr_function_target_batch_v1(
    const uint8_t* input,
    size_t input_size,
    const void* function_entry,
    const struct sr_function_target_intercept_v1* intercepts,
    size_t intercept_count,
    uint8_t* output,
    size_t output_capacity,
    size_t* output_size);

/* Switch reserved product entry NOPs between native recursion (active=1)
   and interception BRKs (active=0). Addresses must be unique and ordered. */
int sr_function_target_patch_entries_v1(
    const uintptr_t* addresses,
    const uint8_t* active,
    size_t count);

/* Local-only continuation boundaries have no reserved NOP. Preserve their
   exact original words; reject unexpected bytes before changing any page.
   active=1 restores the original, active=0 installs the interception BRK. */
int sr_function_target_patch_continuations_v1(
    const uintptr_t* addresses,
    const uint32_t* originals,
    const uint8_t* active,
    size_t count);

/* Install one active-function host-to-guest map for the next execution. */
int sr_function_target_set_pc_map_v1(
    const struct sr_function_target_pc_range_v1* ranges,
    size_t count);

/* Optional local-only failure metadata; three uint32 values, never wire data.
   Reasons: 1 unbound entry, 2 event stack, 3 link, 4 dynamic target,
   5 intercept kind, 6 abstract state, 7 return stack, 8 continuation frame;
   zero means no context. */
int sr_function_target_failure_context_v1(uint32_t* values, size_t count);
int sr_function_target_fp_failure_context_v1(uint64_t* values, size_t count);

#if defined(__cplusplus)
}
static_assert(sizeof(sr_function_target_intercept_v1) == 40,
              "function target intercept ABI drift");
#else
_Static_assert(sizeof(struct sr_function_target_intercept_v1) == 40,
               "function target intercept ABI drift");
_Static_assert(sizeof(struct sr_function_target_pc_range_v1) == 24,
               "function target PC map ABI drift");
#endif

#endif
