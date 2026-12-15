#ifndef ARMPORT_SR_EXEC_ABI_H
#define ARMPORT_SR_EXEC_ABI_H

#include <stddef.h>
#include <stdint.h>

#define SR_EXEC_ABI_VERSION UINT32_C(1)
#define SR_EXEC_VECTOR_BYTES UINT32_C(256)
#define SR_EXEC_WINDOW_BYTES UINT64_C(0x100010000)
#define SR_EXEC_INVALID_GUEST_ADDRESS UINT32_C(0xffffffff)

enum sr_exec_outcome {
    SR_EXEC_OUTCOME_NONE = 0,
    SR_EXEC_OUTCOME_FALLTHROUGH = 1,
    SR_EXEC_OUTCOME_TRAP = 2,
    SR_EXEC_OUTCOME_SIGNAL = 3,
    SR_EXEC_OUTCOME_BRANCH = 4,
    SR_EXEC_OUTCOME_CALL = 5,
    SR_EXEC_OUTCOME_RETURN = 6,
    SR_EXEC_OUTCOME_DISPATCH = 7,
};

#define SR_EXEC_LANDING_BRK_BASE UINT32_C(0x8000)
/* A dynamic landing reports the guest interworking target held in w16
   (bit 0 set for Thumb) instead of a static data word. */
#define SR_EXEC_DYNAMIC_LANDING_BRK_BASE UINT32_C(0x8010)
/* A translated architectural alignment fault. x12 is the effective host
   address; the next word identifies the faulting guest instruction. */
#define SR_EXEC_ALIGNMENT_BRK UINT32_C(0x8020)
/* Architectural guest undefined instruction; next word is its guest PC. */
#define SR_EXEC_UNDEFINED_BRK UINT32_C(0x8021)
/* SR_EXEC_ALIGNMENT_BRK without the word: the PC map names the guest PC. */
#define SR_EXEC_MAPPED_ALIGNMENT_BRK UINT32_C(0x8022)

enum sr_exec_page_permissions {
    SR_EXEC_PAGE_READ = 1,
    SR_EXEC_PAGE_WRITE = 2,
};

/* Fixed-width and pointer-free: this layout is shared with the ARM32 oracle. */
struct sr_exec_state_v1 {
    uint32_t core[15];
    uint32_t nzcv;
    uint32_t fpscr;
    uint32_t q_flag;
    uint32_t ge_bits;
    uint32_t reserved;
    uint8_t vectors[SR_EXEC_VECTOR_BYTES];
    uint64_t tpidruro;
    uint64_t exclusive_address;
    uint64_t exclusive_value;
    uint64_t errno_slot_address;
    uint64_t shadow_stack_pointer;
    uint32_t exclusive_width;
    uint32_t exclusive_valid;
};

struct sr_exec_observation_v1 {
    uint32_t core[16];
    uint32_t nzcv;
    uint32_t fpscr;
    uint32_t q_flag;
    uint32_t ge_bits;
    uint8_t vectors[SR_EXEC_VECTOR_BYTES];
    uint32_t outcome;
    uint32_t signal_number;
    uint32_t trap_code;
    uint32_t instance_id;
    uint32_t fault_guest_address;
    uint32_t guest_pc;
    uint32_t memory_change_offset;
    uint32_t memory_change_count;
    uint32_t control_target;
    uint32_t control_aux;
};

struct sr_exec_context_v1 {
    uint32_t fpscr_image;
    uint32_t q_flag;
    uint32_t ge_bits;
    uint32_t reserved;
    uint64_t tpidruro;
    uint64_t exclusive_address;
    uint64_t exclusive_value;
    uint64_t errno_slot_address;
    uint64_t shadow_stack_pointer;
    uint32_t exclusive_width;
    uint32_t exclusive_valid;
};

struct sr_exec_page_v1 {
    uint32_t guest_address;
    uint32_t size;
    uint32_t permissions;
    uint32_t reserved;
    const uint8_t* bytes;
};

struct sr_exec_memory_change_v1 {
    uint32_t guest_address;
    uint8_t value;
    uint8_t reserved[3];
};

#if defined(__cplusplus)
extern "C" {
#endif

int sr_exec_batch_v1(
    const uint8_t* code,
    size_t code_size,
    uint32_t template_size,
    uint32_t guest_pc,
    uint32_t guest_instruction_size,
    const struct sr_exec_state_v1* states,
    struct sr_exec_observation_v1* observations,
    size_t state_count,
    const struct sr_exec_page_v1* pages,
    size_t page_count,
    struct sr_exec_memory_change_v1* memory_changes,
    size_t memory_change_capacity,
    size_t* memory_change_count);

void sr_exec_invoke_v1(
    const uint8_t* code,
    const struct sr_exec_state_v1* state,
    uintptr_t window,
    struct sr_exec_context_v1* context,
    struct sr_exec_observation_v1* observation);

#if defined(__cplusplus)
}
#endif

#endif
