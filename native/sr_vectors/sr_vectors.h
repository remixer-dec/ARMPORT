#ifndef ARMPORT_SR_VECTORS_H
#define ARMPORT_SR_VECTORS_H

#include <stdint.h>

#include "../sr_form_exec/sr_exec_abi.h"

#define SR_VECTOR_GENERATOR_VERSION UINT32_C(7)
#define SR_MEMORY_PROFILE_INDEX_AXIS UINT32_C(7)
#define SR_FUNCTION_VECTOR_GENERATOR_VERSION UINT32_C(2)

/* Additive input fixture, not a new callee or execution oracle. Flags-zero
   batches retain the byte-identical v2 generator and cache contract. */
#define SR_FUNCTION_INPUT_BOUNDED_OBJECT UINT32_C(1)
#define SR_FUNCTION_INPUT_BOUNDED_ARGUMENTS UINT32_C(2)

/* Register-target control forms land on this guest page.  Every word of the
   page is the dual-ISA UDF 0xe7f0def0, which traps in ARM state (UDF #0xde0)
   and in Thumb state (UDF #0xf0) at the same 4-aligned address. */
#define SR_VECTOR_CONTROL_LANDING_BASE UINT32_C(0x2bfff000)
#define SR_VECTOR_CONTROL_LANDING_SLOTS UINT32_C(16)
#define SR_VECTOR_CONTROL_INDEX_VALUES UINT32_C(8)

enum sr_control_vector_profile_v1 {
    SR_CONTROL_PROFILE_REGISTER_TARGET = 4,
    SR_CONTROL_PROFILE_TABLE_INDEX = 5,
    SR_CONTROL_PROFILE_SUM_TARGET = 6,
};

enum sr_control_isa_policy_v1 {
    SR_CONTROL_ISA_ARM = 0,
    SR_CONTROL_ISA_THUMB = 1,
    SR_CONTROL_ISA_MIXED = 2,
};

enum sr_vector_isa_v1 {
    SR_VECTOR_ISA_A32 = 1,
    SR_VECTOR_ISA_T16 = 2,
    SR_VECTOR_ISA_T32 = 3,
};

enum sr_function_event_kind_v1 {
    SR_FUNCTION_EVENT_CALL = 1,
    SR_FUNCTION_EVENT_TAIL_CALL = 2,
    SR_FUNCTION_EVENT_IMPORT = 3,
    SR_FUNCTION_EVENT_SVC = 4,
    SR_FUNCTION_EVENT_RETURN = 5,
};

struct sr_vector_instance_v1 {
    uint32_t isa;
    uint32_t encoding_size;
    uint8_t encoding[4];
    uint8_t it_condition;
    uint8_t reserved[3];
};

#if defined(__cplusplus)
extern "C" {
#endif

int sr_generate_vector_v1(
    const struct sr_vector_instance_v1* instance,
    uint64_t seed,
    uint64_t index,
    struct sr_exec_state_v1* output);

int sr_generate_vector_batch_v1(
    const struct sr_vector_instance_v1* instance,
    uint64_t seed,
    uint64_t first_index,
    uint32_t count,
    struct sr_exec_state_v1* output);

int sr_apply_memory_vector_profile_v1(
    uint32_t profile_kind,
    uint32_t base_register,
    uint32_t index_register,
    uint32_t index_value,
    uint32_t minimum_alignment,
    uint64_t vector_index,
    struct sr_exec_state_v1* state);

/* Apply one memory profile to an already-generated contiguous state batch.
   This is semantically identical to calling the scalar entry for each
   first_index + offset, but avoids one FFI crossing per vector on the host. */
int sr_apply_memory_vector_profile_batch_v1(
    uint32_t profile_kind,
    uint32_t base_register,
    uint32_t index_register,
    uint32_t index_value,
    uint32_t minimum_alignment,
    uint64_t first_index,
    uint32_t count,
    struct sr_exec_state_v1* states);

/* Constrain the registers that form a register-derived control target so the
   target is always a declared landing.  register_b is UINT32_MAX when unused. */
int sr_apply_control_vector_profile_v1(
    uint32_t profile_kind,
    uint32_t register_a,
    uint32_t register_b,
    uint32_t isa_policy,
    uint64_t vector_index,
    struct sr_exec_state_v1* state);

/* Build a deterministic whole-function entry state.  The stack and heap
   ranges are supplied by the harness so the same generator can be used in
   the 32-bit source child and the AArch64 target runner. */
int sr_generate_function_vector_v1(
    uint32_t function_entry,
    uint64_t seed,
    uint64_t vector_index,
    uint32_t stack_low,
    uint32_t stack_high,
    uint32_t heap_low,
    uint32_t heap_high,
    uint32_t return_sentinel,
    struct sr_exec_state_v1* output);

int sr_generate_function_vector_profile_v1(
    uint32_t profile, uint32_t function_entry, uint64_t seed, uint64_t vector_index,
    uint32_t stack_low, uint32_t stack_high, uint32_t heap_low, uint32_t heap_high,
    uint32_t return_sentinel, struct sr_exec_state_v1* output);

int sr_fill_function_memory_profile_v1(
    uint32_t profile, uint64_t seed, uint64_t vector_index, uint32_t guest_address,
    uint8_t* output, uint32_t size, uint32_t heap_low, uint32_t heap_high);

/* Opt-in bounded incoming AAPCS arguments above the generated entry SP.
   Locals, saved registers and all other seeded stack bytes stay unchanged. */
int sr_bound_function_stack_arguments_v1(
    uint32_t profile, uint64_t vector_index, uint32_t initial_sp,
    uint32_t guest_address, uint8_t* output, uint32_t size);

/* Fill mapped stack/heap bytes without transferring them in each vector. */
int sr_fill_function_memory_v1(
    uint64_t seed,
    uint64_t vector_index,
    uint32_t guest_address,
    uint8_t* output,
    uint32_t size);

/* Apply the one shared abstract callee.  Callee-saved core/vector registers,
   SP, FPSCR, Q, and GE are preserved. Generator v2 mixes scalar result edges
   and random 64-bit r0/r1 results over eight-event cycles, with a seeded
   phase independent of function PCs/shapes. Results and every architecturally
   caller-saved value named by SR-B3 are deterministically replaced. */
int sr_apply_abstract_callee_v1(
    uint64_t seed,
    uint64_t vector_index,
    uint32_t event_index,
    uint32_t event_kind,
    uint32_t target,
    struct sr_exec_state_v1* state);

#if defined(__cplusplus)
}
#endif

#endif
