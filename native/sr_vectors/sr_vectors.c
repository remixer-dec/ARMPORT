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

/* Index axis word: shift kind [2:0], amount [8:3], subtract [9], post-index [10]. */
static int sr_index_axis_offset(uint32_t spec, uint32_t index, uint32_t *offset) {
    const uint32_t kind = spec & 7U;
    const uint32_t amount = (spec >> 3) & 63U;
    if (spec > UINT32_C(0x7ff) || kind > 4U ||
        (kind == 0U && amount != 0U) ||
        ((kind == 1U || kind == 4U) && amount >= 32U) ||
        ((kind == 2U || kind == 3U) && (amount == 0U || amount > 32U))) return -1;
    uint32_t result = index;
    if (kind == 1U) result = index << amount;
    else if (kind == 2U) result = amount == 32U ? 0U : index >> amount;
    else if (kind == 3U) {
        const uint32_t sign = 0U - (index >> 31);
        result = amount == 32U ? sign : (index >> amount) | (sign << (32U - amount));
    } else if (kind == 4U && amount != 0U) {
        result = (index >> amount) | (index << (32U - amount));
    }
    *offset = (spec & UINT32_C(0x200)) ? 0U - result : result;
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
    static const uint32_t index_axis[] = {
        1U, UINT32_MAX, UINT32_C(0x80000000), UINT32_C(0x7fffffff),
        0U, UINT32_C(0x80000001), UINT32_C(0x55555555), UINT32_MAX,
    };
    const int indexed = profile_kind == SR_MEMORY_PROFILE_INDEX_AXIS;
    if (state == NULL || (!indexed && (profile_kind < 1U || profile_kind > 3U)) ||
        (profile_kind == 3U ? base_register != UINT32_MAX : base_register >= 15U) ||
        (index_register != UINT32_MAX && index_register >= 15U) ||
        index_value > UINT32_C(0x0000ffff) ||
        (minimum_alignment != 1U && minimum_alignment != 2U &&
         minimum_alignment != 4U && minimum_alignment != 8U &&
         minimum_alignment != 16U)) return -1;
    uint32_t offset = 0;
    if (indexed) {
        if (base_register >= 13U || index_register >= 13U || base_register == index_register) return -1;
        const uint32_t index = index_axis[vector_index % 8U];
        if (sr_index_axis_offset(index_value, index, &offset) != 0) return -1;
        if (index_value & UINT32_C(0x400)) offset = 0; /* Post-index accesses the original base. */
        index_value = index;
    }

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
    const uint32_t access_base = state->core[base_register];
    state->core[base_register] -= offset;
    if (state->exclusive_valid != 0U) {
        const uint32_t address = access_base;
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

int sr_apply_memory_vector_profile_batch_v1(
    uint32_t profile_kind,
    uint32_t base_register,
    uint32_t index_register,
    uint32_t index_value,
    uint32_t minimum_alignment,
    uint64_t first_index,
    uint32_t count,
    struct sr_exec_state_v1* states) {
    if (count != 0U && states == NULL) return -1;
    if (count != 0U && UINT64_MAX - first_index < (uint64_t)count - 1U) return -1;
    for (uint32_t offset = 0U; offset < count; ++offset) {
        if (sr_apply_memory_vector_profile_v1(
                profile_kind,
                base_register,
                index_register,
                index_value,
                minimum_alignment,
                first_index + offset,
                &states[offset]) != 0) return -1;
    }
    return 0;
}

static uint32_t control_isa_bit(uint32_t isa_policy, uint64_t selector) {
    if (isa_policy == SR_CONTROL_ISA_THUMB) return 1U;
    if (isa_policy == SR_CONTROL_ISA_MIXED) return (uint32_t)(selector & UINT64_C(1));
    return 0U;
}

int sr_apply_control_vector_profile_v1(
    uint32_t profile_kind,
    uint32_t register_a,
    uint32_t register_b,
    uint32_t isa_policy,
    uint64_t vector_index,
    struct sr_exec_state_v1* state) {
    if (state == NULL || register_a >= 15U || isa_policy > SR_CONTROL_ISA_MIXED) return -1;
    /* Targets are either 4-aligned (ARM) or 4-aligned plus one (Thumb), so a
       BXWritePC never sees the UNPREDICTABLE bits[1:0] == 0b10 pattern. */
    if (profile_kind == SR_CONTROL_PROFILE_REGISTER_TARGET) {
        if (register_b != UINT32_MAX) return -1;
        const uint64_t slots = SR_VECTOR_CONTROL_LANDING_SLOTS;
        state->core[register_a] = SR_VECTOR_CONTROL_LANDING_BASE +
            UINT32_C(4) * (uint32_t)(vector_index % slots) +
            control_isa_bit(isa_policy, vector_index / slots);
        return 0;
    }
    if (profile_kind == SR_CONTROL_PROFILE_TABLE_INDEX) {
        if (register_b != UINT32_MAX || isa_policy != SR_CONTROL_ISA_ARM) return -1;
        state->core[register_a] =
            (uint32_t)(vector_index % SR_VECTOR_CONTROL_INDEX_VALUES);
        return 0;
    }
    if (profile_kind == SR_CONTROL_PROFILE_SUM_TARGET) {
        if (register_b >= 15U || register_b == register_a) return -1;
        const uint64_t half = SR_VECTOR_CONTROL_LANDING_SLOTS / 2U;
        state->core[register_a] = SR_VECTOR_CONTROL_LANDING_BASE +
            UINT32_C(4) * (uint32_t)(vector_index % half);
        state->core[register_b] =
            UINT32_C(4) * (uint32_t)((vector_index / half) % half) +
            control_isa_bit(isa_policy, vector_index / (half * half));
        return 0;
    }
    return -1;
}

int sr_fill_function_memory_v1(
    uint64_t seed,
    uint64_t vector_index,
    uint32_t guest_address,
    uint8_t* output,
    uint32_t size) {
    if (size != 0U && output == NULL) return -1;
    uint64_t counter = seed ^ mix64(vector_index) ^
        mix64((uint64_t)guest_address << 1U) ^ UINT64_C(0x66756e6374696f6e);
    uint32_t word = 0U;
    for (uint32_t offset = 0U; offset < size; ++offset) {
        if ((offset & 3U) == 0U) word = next32(&counter);
        output[offset] = (uint8_t)(word >> ((offset & 3U) * 8U));
    }
    return 0;
}

int sr_generate_function_vector_v1(
    uint32_t function_entry,
    uint64_t seed,
    uint64_t vector_index,
    uint32_t stack_low,
    uint32_t stack_high,
    uint32_t heap_low,
    uint32_t heap_high,
    uint32_t return_sentinel,
    struct sr_exec_state_v1* output) {
    static const uint32_t integer_edges[] = {
        UINT32_C(0), UINT32_C(1), UINT32_C(0xffffffff),
        UINT32_C(0x7fffffff), UINT32_C(0x80000000),
        UINT32_C(0x0000ffff), UINT32_C(0x00010000),
        UINT32_C(31), UINT32_C(32), UINT32_C(33), UINT32_C(255),
    };
    if (output == NULL || stack_low >= stack_high || heap_low >= heap_high ||
        stack_high - stack_low < UINT32_C(256) ||
        heap_high - heap_low < UINT32_C(256) ||
        (stack_low & 15U) != 0U || (stack_high & 15U) != 0U ||
        return_sentinel == 0U) return -1;
    memset(output, 0, sizeof(*output));
    uint64_t counter = seed ^ mix64(vector_index) ^
        mix64((uint64_t)function_entry << 1U) ^ UINT64_C(0x42335f766563746f);
    for (uint32_t index = 0U; index < 15U; ++index) {
        output->core[index] = next32(&counter);
    }
    for (uint32_t offset = 0U; offset < sizeof(output->vectors); offset += 4U) {
        const uint32_t value = next32(&counter);
        memcpy(output->vectors + offset, &value, sizeof(value));
    }
    /* Edge values occupy the first vectors.  Every vector also carries heap
       and stack pointers in rotating argument registers, so random inputs do
       not reduce the campaign to immediate faults. */
    if (vector_index < sizeof(integer_edges) / sizeof(integer_edges[0])) {
        for (uint32_t index = 0U; index < 13U; ++index) {
            output->core[index] = integer_edges[
                (vector_index + index) %
                (sizeof(integer_edges) / sizeof(integer_edges[0]))];
        }
    }
    const uint32_t heap_span = heap_high - heap_low - UINT32_C(128);
    const uint32_t stack_span = stack_high - stack_low - UINT32_C(128);
    const uint32_t heap_pointer = (heap_low + UINT32_C(64) +
        (uint32_t)(mix64(vector_index ^ seed) % heap_span)) & ~UINT32_C(3);
    const uint32_t stack_pointer_value = (stack_low + UINT32_C(64) +
        (uint32_t)(mix64(vector_index + seed) % stack_span)) & ~UINT32_C(3);
    output->core[(uint32_t)(vector_index % UINT64_C(4))] = heap_pointer;
    output->core[(uint32_t)((vector_index + UINT64_C(1)) % UINT64_C(4))] =
        stack_pointer_value;
    output->core[13] = (stack_high - UINT32_C(128)) & ~UINT32_C(7);
    output->core[14] = return_sentinel;
    output->nzcv = (uint32_t)(vector_index & UINT64_C(15));
    output->fpscr = UINT32_C(0x60000000) |
        (uint32_t)((vector_index & UINT64_C(15)) << 22U);
    output->q_flag = (uint32_t)((vector_index >> 4U) & UINT64_C(1));
    output->ge_bits = (uint32_t)((vector_index >> 5U) & UINT64_C(15));
    return 0;
}

int sr_generate_function_vector_profile_v1(
    uint32_t profile, uint32_t function_entry, uint64_t seed, uint64_t vector_index,
    uint32_t stack_low, uint32_t stack_high, uint32_t heap_low, uint32_t heap_high,
    uint32_t return_sentinel, struct sr_exec_state_v1* output) {
    if (profile != 0U && profile != SR_FUNCTION_INPUT_BOUNDED_OBJECT &&
        profile != SR_FUNCTION_INPUT_BOUNDED_ARGUMENTS) return -1;
    const int result = sr_generate_function_vector_v1(
        function_entry, seed, vector_index, stack_low, stack_high,
        heap_low, heap_high, return_sentinel, output);
    if (result != 0 || profile == 0U) return result;
    /* Object-first ABI fixture: an aligned zero-initialized object plus small
       scalar arguments. No inferred C++ layout, function name, PC or result
       is involved. Counts cannot accidentally become rotating stack pointers.
       The broad seeded fixture remains independently selectable. */
    static const uint32_t edges[] = {0U, 1U, 2U, 7U, 8U, 15U, 16U, 31U,
                                    32U, 63U, 127U, 255U};
    const uint64_t counter = mix64(seed ^ mix64(vector_index));
    output->core[0] = (heap_low + 64U +
        (uint32_t)(counter % (heap_high - heap_low - 128U))) & ~UINT32_C(15);
    for (uint32_t reg = 1U; reg < 4U; ++reg) {
        output->core[reg] = edges[(vector_index % 12U + reg - 1U) % 12U];
    }
    return 0;
}

int sr_fill_function_memory_profile_v1(
    uint32_t profile, uint64_t seed, uint64_t vector_index, uint32_t guest_address,
    uint8_t* output, uint32_t size, uint32_t heap_low, uint32_t heap_high) {
    if (profile == 0U) return sr_fill_function_memory_v1(
        seed, vector_index, guest_address, output, size);
    if ((profile != SR_FUNCTION_INPUT_BOUNDED_OBJECT && profile != SR_FUNCTION_INPUT_BOUNDED_ARGUMENTS) || heap_low >= heap_high ||
        (size != 0U && output == NULL) || guest_address > UINT32_MAX - size) return -1;
    const uint32_t end = guest_address + size;
    if (guest_address < heap_high && heap_low < end) {
        if (guest_address < heap_low || end > heap_high) return -1;
        if (size != 0U) memset(output, 0, size);
        return 0;
    }
    return sr_fill_function_memory_v1(seed, vector_index, guest_address, output, size);
}

int sr_bound_function_stack_arguments_v1(
    uint32_t profile, uint64_t vector_index, uint32_t initial_sp,
    uint32_t guest_address, uint8_t* output, uint32_t size) {
    if (profile == 0U || profile == SR_FUNCTION_INPUT_BOUNDED_OBJECT) return 0;
    if (profile != SR_FUNCTION_INPUT_BOUNDED_ARGUMENTS || (initial_sp & 7U) != 0U ||
        (uint64_t)initial_sp + 64U > UINT64_C(0x100000000) ||
        (uint64_t)guest_address + size > UINT64_C(0x100000000) ||
        (size != 0U && output == NULL)) return -1;
    static const uint32_t edges[] = {0U,1U,2U,7U,8U,15U,16U,31U,32U,63U,127U,255U};
    const uint64_t end = (uint64_t)guest_address + size;
    const uint64_t argument_end = (uint64_t)initial_sp + 64U;
    const uint64_t low = guest_address > initial_sp ? guest_address : initial_sp;
    const uint64_t high = end < argument_end ? end : argument_end;
    for (uint64_t address = low; address < high; ++address) {
        const uint32_t offset = (uint32_t)(address - initial_sp);
        const uint32_t value = vector_index == 0U ? 0U :
            edges[((vector_index - 1U) % 12U + offset / 4U) % 12U];
        output[address - guest_address] = (uint8_t)(value >> ((offset & 3U) * 8U));
    }
    return 0;
}

int sr_apply_abstract_callee_v1(
    uint64_t seed,
    uint64_t vector_index,
    uint32_t event_index,
    uint32_t event_kind,
    uint32_t target,
    struct sr_exec_state_v1* state) {
    if (state == NULL || event_kind < SR_FUNCTION_EVENT_CALL ||
        event_kind > SR_FUNCTION_EVENT_RETURN ||
        event_kind == SR_FUNCTION_EVENT_RETURN) return -1;
    uint64_t counter = seed ^ mix64(vector_index) ^
        mix64(((uint64_t)event_index << 32U) | target) ^
        mix64(event_kind) ^ UINT64_C(0x42335f63616c6c65);
    state->core[0] = next32(&counter);
    state->core[1] = next32(&counter);
    /* Function-generator v2: full-width random results alone almost never
       exercise boolean/sentinel exits (P(r0 == 1) = 2^-32). Mix meaningful
       scalar edges with random results for EVERY callee shape. Keep consuming
       both random words so caller-saved garbage retains its independent stream.
       This schedules inputs, not success: loops without such exits still hit
       the unchanged event bound and fail closed on both architectures. */
    static const uint64_t result_edges[] = {
        UINT64_C(0), UINT64_C(1), UINT64_C(0xffffffffffffffff),
        UINT64_C(0x00000000ffffffff), UINT64_C(0x8000000000000000),
        UINT64_C(0x7fffffffffffffff),
    };
    const uint32_t result_phase = (uint32_t)(mix64(
        seed ^ mix64(vector_index) ^ mix64(target) ^ mix64(event_kind)) & UINT64_C(7));
    const uint32_t result_slot = (event_index + result_phase) & UINT32_C(7);
    if (result_slot < sizeof(result_edges) / sizeof(result_edges[0])) {
        const uint64_t value = result_edges[result_slot];
        state->core[0] = (uint32_t)value;
        state->core[1] = (uint32_t)(value >> 32U);
    }
    state->core[2] = next32(&counter);
    state->core[3] = next32(&counter);
    state->core[12] = next32(&counter);
    state->core[14] = next32(&counter);
    state->nzcv = next32(&counter) & UINT32_C(15);
    /* AAPCS-VFP caller-saved D0-D7 and D16-D31.  D8-D15 are preserved. */
    for (uint32_t offset = 0U; offset < 64U; offset += 4U) {
        const uint32_t value = next32(&counter);
        memcpy(state->vectors + offset, &value, sizeof(value));
    }
    for (uint32_t offset = 128U; offset < sizeof(state->vectors); offset += 4U) {
        const uint32_t value = next32(&counter);
        memcpy(state->vectors + offset, &value, sizeof(value));
    }
    return 0;
}
