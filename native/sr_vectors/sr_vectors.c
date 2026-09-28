#include "sr_vectors.h"

#include <stddef.h>
#include <string.h>

static uint64_t mix64(uint64_t value) {
    value += UINT64_C(0x9e3779b97f4a7c15);
    value = (value ^ (value >> 30U)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27U)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31U);
}

static uint32_t next32(uint64_t* counter) {
    *counter = mix64(*counter);
    return (uint32_t)(*counter ^ (*counter >> 32U));
}

static uint64_t instance_word(const struct sr_vector_instance_v1* instance) {
    uint64_t result = (uint64_t)instance->isa << 56U;
    result ^= (uint64_t)instance->encoding_size << 48U;
    result ^= (uint64_t)instance->it_condition << 40U;
    for (uint32_t index = 0; index < instance->encoding_size; ++index) {
        result ^= (uint64_t)instance->encoding[index] << (index * 8U);
    }
    return result;
}

static uint32_t passing_nzcv(const struct sr_vector_instance_v1* instance) {
    uint32_t condition = UINT32_C(14);
    if (instance->it_condition != UINT8_C(0xff)) {
        condition = instance->it_condition;
    } else if (instance->isa == SR_VECTOR_ISA_A32) {
        uint32_t word = 0U;
        memcpy(&word, instance->encoding, sizeof(word));
        condition = word >> 28U;
    }
    static const uint8_t values[16] = {
        4U, 0U, 2U, 0U, 8U, 0U, 1U, 0U,
        2U, 4U, 0U, 8U, 0U, 4U, 0U, 0U,
    };
    return values[condition & 15U];
}

int sr_generate_vector_v1(
    const struct sr_vector_instance_v1* instance,
    uint64_t seed,
    uint64_t index,
    struct sr_exec_state_v1* output) {
    static const uint32_t integer_edges[] = {
        UINT32_C(0), UINT32_C(1), UINT32_C(0xffffffff),
        UINT32_C(0x7fffffff), UINT32_C(0x80000000),
        UINT32_C(0x0000ffff), UINT32_C(0x00010000),
        UINT32_C(31), UINT32_C(32), UINT32_C(33), UINT32_C(255),
    };
    static const uint32_t fp32_edges[] = {
        UINT32_C(0x00000000), UINT32_C(0x80000000),
        UINT32_C(0x7f800000), UINT32_C(0xff800000),
        UINT32_C(0x7fc12345), UINT32_C(0x7f812345),
        UINT32_C(0x00000001), UINT32_C(0x007fffff),
        UINT32_C(0x00800000), UINT32_C(0x7f7fffff),
        UINT32_C(0x3f000000), UINT32_C(0x3fc00000),
    };
    static const uint64_t fp64_edges[] = {
        UINT64_C(0x0000000000000000), UINT64_C(0x8000000000000000),
        UINT64_C(0x7ff0000000000000), UINT64_C(0xfff0000000000000),
        UINT64_C(0x7ff8123456789abc), UINT64_C(0x7ff0123456789abc),
        UINT64_C(0x0000000000000001), UINT64_C(0x000fffffffffffff),
        UINT64_C(0x0010000000000000), UINT64_C(0x7fefffffffffffff),
        UINT64_C(0x3fe0000000000000), UINT64_C(0x3ff8000000000000),
    };
    static const uint32_t fpscr_modes[] = {
        UINT32_C(0x00000000), UINT32_C(0x00400000),
        UINT32_C(0x00800000), UINT32_C(0x00c00000),
        UINT32_C(0x01000000), UINT32_C(0x01400000),
        UINT32_C(0x01800000), UINT32_C(0x01c00000),
        UINT32_C(0x02000000), UINT32_C(0x02400000),
        UINT32_C(0x02800000), UINT32_C(0x02c00000),
        UINT32_C(0x03000000), UINT32_C(0x03400000),
        UINT32_C(0x03800000), UINT32_C(0x03c00000),
    };
    static const uint32_t memory_edges[] = {
        UINT32_C(0x28001000), UINT32_C(0x28001001),
        UINT32_C(0x28001002), UINT32_C(0x28001003),
        UINT32_C(0x28001fff), UINT32_C(0x28002000),
        UINT32_C(0x28002ffc), UINT32_C(0x01000000),
    };
    if (instance == NULL || output == NULL ||
        instance->isa < SR_VECTOR_ISA_A32 || instance->isa > SR_VECTOR_ISA_T32 ||
        instance->encoding_size != (instance->isa == SR_VECTOR_ISA_T16 ? 2U : 4U) ||
        (instance->it_condition != UINT8_C(0xff) && instance->it_condition > 13U)) return -1;
    memset(output, 0, sizeof(*output));
    uint64_t counter = seed ^ mix64(index) ^ instance_word(instance);
    for (size_t register_index = 0; register_index < 15U; ++register_index) {
        output->core[register_index] = next32(&counter);
    }
    for (size_t offset = 0; offset < sizeof(output->vectors); offset += 4U) {
        const uint32_t value = next32(&counter);
        memcpy(output->vectors + offset, &value, sizeof(value));
    }
    /* Deterministic edge injection keeps random coverage without depending on
       a host-language PRNG or transferring vector payloads to the device. */
    if (index < sizeof(integer_edges) / sizeof(integer_edges[0])) {
        for (size_t register_index = 0; register_index < 15U; ++register_index) {
            output->core[register_index] =
                integer_edges[(index + register_index) %
                    (sizeof(integer_edges) / sizeof(integer_edges[0]))];
        }
    }
    if (index >= 16U && index < 32U) {
        for (size_t lane = 0; lane < sizeof(output->vectors) / sizeof(uint32_t); ++lane) {
            const uint32_t value = fp32_edges[(index - 16U + lane) %
                (sizeof(fp32_edges) / sizeof(fp32_edges[0]))];
            memcpy(output->vectors + lane * sizeof(value), &value, sizeof(value));
        }
    } else if (index >= 32U && index < 48U) {
        for (size_t lane = 0; lane < sizeof(output->vectors) / sizeof(uint64_t); ++lane) {
            const uint64_t value = fp64_edges[(index - 32U + lane) %
                (sizeof(fp64_edges) / sizeof(fp64_edges[0]))];
            memcpy(output->vectors + lane * sizeof(value), &value, sizeof(value));
        }
    } else if (index >= 48U && index < 64U) {
        for (size_t register_index = 0; register_index < 15U; ++register_index) {
            output->core[register_index] = memory_edges[(index - 48U + register_index) %
                (sizeof(memory_edges) / sizeof(memory_edges[0]))];
        }
    } else if (index >= 64U && index < 79U) {
        /* One successful, condition-passing mapped-memory vector per possible
           AArch32 base register. Other core registers remain zero, so register
           offsets exercise the mapped access rather than becoming a second
           unrelated address. The same state seeds a valid word monitor for
           census STREX forms; nonexclusive instructions simply ignore it. */
        output->core[index - 64U] = UINT32_C(0x28002000);
        output->exclusive_address = UINT64_C(0x28002000);
        output->exclusive_value = UINT64_C(0x714c2702);
        output->exclusive_width = UINT32_C(4);
        output->exclusive_valid = UINT32_C(1);
    }
    output->nzcv = (uint32_t)(index & UINT64_C(0xf));
    if (index >= 64U && index < 79U) output->nzcv = passing_nzcv(instance);
    output->fpscr = UINT32_C(0x60000000) |
        fpscr_modes[index % (sizeof(fpscr_modes) / sizeof(fpscr_modes[0]))];
    output->q_flag = (uint32_t)((index >> 4U) & UINT64_C(1));
    output->ge_bits = (uint32_t)((index >> 5U) & UINT64_C(0xf));
    return 0;
}

int sr_generate_vector_batch_v1(
    const struct sr_vector_instance_v1* instance,
    uint64_t seed,
    uint64_t first_index,
    uint32_t count,
    struct sr_exec_state_v1* output) {
    if (count != 0U && output == NULL) return -1;
    if (count != 0U && UINT64_MAX - first_index < (uint64_t)count - 1U) return -1;
    for (uint32_t offset = 0; offset < count; ++offset) {
        if (sr_generate_vector_v1(instance, seed, first_index + offset,
                                  &output[offset]) != 0) return -1;
    }
    return 0;
}

int sr_apply_memory_vector_profile_v1(
    uint32_t profile_kind,
    uint32_t base_register,
    uint32_t index_register,
    uint32_t index_value,
    uint32_t minimum_alignment,
    uint64_t vector_index,
    struct sr_exec_state_v1* state) {
    static const uint32_t mapped_bases[] = {
        UINT32_C(0x28002000), UINT32_C(0x28002001),
        UINT32_C(0x28002002), UINT32_C(0x28002003),
        UINT32_C(0x28002ff8), UINT32_C(0x28002ffc),
    };
    if (state == NULL || (profile_kind < 1U || profile_kind > 3U) ||
        (profile_kind == 3U ? base_register != UINT32_MAX : base_register >= 15U) ||
        (index_register != UINT32_MAX && index_register >= 15U) ||
        index_value > UINT32_C(0x0000ffff) ||
        (minimum_alignment != 1U && minimum_alignment != 2U &&
         minimum_alignment != 4U && minimum_alignment != 8U &&
         minimum_alignment != 16U)) return -1;

    if (profile_kind == 3U) {
        if (index_register == UINT32_MAX) return -1;
        state->core[index_register] = index_value;
        return 0;
    }

    /* An aliased base/index cannot be independently constrained.  Zero makes
       every supported addressing transform stay in the protected null area,
       yielding the same deliberate fault in every fresh process. */
    if (profile_kind == 2U) {
        if (index_register != base_register) return -1;
        state->core[base_register] = 0U;
        return 0;
    }

    /* Keep immediate offsets, multi-register extents, and small register
       offsets within the three contiguous qualification data pages.  Every
       eighth vector is an explicit unmapped-fault case. */
    if (vector_index % UINT64_C(8) == UINT64_C(7)) {
        state->core[base_register] = UINT32_C(0x01000000);
    } else {
        const size_t count = sizeof(mapped_bases) / sizeof(mapped_bases[0]);
        size_t selected = (size_t)(vector_index % count);
        while (mapped_bases[selected] % minimum_alignment != 0U) {
            selected = (selected + 1U) % count;
        }
        state->core[base_register] = mapped_bases[selected];
    }
    if (index_register != UINT32_MAX) state->core[index_register] = index_value;
    if (state->exclusive_valid != 0U) {
        const uint32_t address = state->core[base_register];
        const uint32_t offset = address & UINT32_C(0x0fff);
        const uint32_t page_seed = address >> 12U;
        uint32_t value = 0U;
        for (uint32_t byte = 0U; byte < 4U; ++byte) {
            const uint32_t item = (offset + byte) * UINT32_C(37) + page_seed;
            value |= (item & UINT32_C(0xff)) << (byte * 8U);
        }
        state->exclusive_address = address;
        state->exclusive_value = value;
        state->exclusive_width = UINT32_C(4);
    }
    return 0;
}
