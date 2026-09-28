#ifndef ARMPORT_SR_VECTORS_H
#define ARMPORT_SR_VECTORS_H

#include <stdint.h>

#include "../sr_form_exec/sr_exec_abi.h"

#define SR_VECTOR_GENERATOR_VERSION UINT32_C(6)

enum sr_vector_isa_v1 {
    SR_VECTOR_ISA_A32 = 1,
    SR_VECTOR_ISA_T16 = 2,
    SR_VECTOR_ISA_T32 = 3,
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

#if defined(__cplusplus)
}
#endif

#endif
