/* Bounded ARM EHABI backtrace over guest .ARM.exidx/.ARM.extab data. */

#include "sr_runtime_internal.h"

#include <string.h>

#define SR_EHABI_STREAM_MAX 1024U
#define SR_EHABI_FRAME_MAX 32

static uint32_t sr_prel31(uint32_t word, uint32_t word_address) {
    const int32_t offset = (int32_t)(word << 1) >> 1;
    return word_address + (uint32_t)offset;
}

static bool sr_read_word(uint32_t address, uint32_t *word) {
    return sr_guest_read_u32(address, word);
}

static bool sr_exidx_find(const struct sr_image_descriptor *image, uint32_t pc,
                          uint32_t *entry_address, uint32_t *data) {
    if (image == NULL || image->exidx == 0 || image->exidx_count == 0) return false;
    uint32_t low = 0;
    uint32_t high = image->exidx_count;
    while (low < high) {
        const uint32_t middle = low + (high - low) / 2;
        const uint32_t address = image->exidx + middle * 8U;
        uint32_t word = 0;
        if (!sr_read_word(address, &word)) return false;
        if (sr_prel31(word, address) <= pc) low = middle + 1;
        else high = middle;
    }
    if (low == 0) return false;
    *entry_address = image->exidx + (low - 1U) * 8U;
    return sr_read_word(*entry_address + 4U, data);
}

static bool sr_stream_byte(uint8_t *stream, size_t *length, uint8_t value) {
    if (*length >= SR_EHABI_STREAM_MAX) return false;
    stream[(*length)++] = value;
    return true;
}

static bool sr_stream_word(uint8_t *stream, size_t *length, uint32_t word) {
    return sr_stream_byte(stream, length, (uint8_t)(word >> 24)) &&
        sr_stream_byte(stream, length, (uint8_t)(word >> 16)) &&
        sr_stream_byte(stream, length, (uint8_t)(word >> 8)) &&
        sr_stream_byte(stream, length, (uint8_t)word);
}

static bool sr_unwind_stream(uint32_t entry_address, uint32_t data,
                             uint8_t *stream, size_t *length) {
    *length = 0;
    if (data == 1U) return false;
    if ((data & UINT32_C(0x80000000)) != 0) {
        if (((data >> 24) & 0xfU) != 0) return false;
        return sr_stream_byte(stream, length, (uint8_t)(data >> 16)) &&
            sr_stream_byte(stream, length, (uint8_t)(data >> 8)) &&
            sr_stream_byte(stream, length, (uint8_t)data);
    }

    const uint32_t extab = sr_prel31(data, entry_address + 4U);
    uint32_t first = 0;
    if (!sr_read_word(extab, &first)) return false;
    uint32_t additional = 0;
    uint32_t next = extab + 4U;
    if ((first & UINT32_C(0x80000000)) != 0) {
        const uint32_t personality = (first >> 24) & 0xfU;
        if (personality == 0) {
            return sr_stream_byte(stream, length, (uint8_t)(first >> 16)) &&
                sr_stream_byte(stream, length, (uint8_t)(first >> 8)) &&
                sr_stream_byte(stream, length, (uint8_t)first);
        }
        if (personality != 1 && personality != 2) return false;
        additional = (first >> 16) & 0xffU;
        if (!sr_stream_byte(stream, length, (uint8_t)(first >> 8)) ||
            !sr_stream_byte(stream, length, (uint8_t)first)) return false;
    } else {
        uint32_t header = 0;
        if (!sr_read_word(next, &header)) return false;
        next += 4U;
        additional = header >> 24;
        if (!sr_stream_byte(stream, length, (uint8_t)(header >> 16)) ||
            !sr_stream_byte(stream, length, (uint8_t)(header >> 8)) ||
            !sr_stream_byte(stream, length, (uint8_t)header)) return false;
    }
    for (uint32_t index = 0; index < additional; ++index, next += 4U) {
        uint32_t word = 0;
        if (!sr_read_word(next, &word) || !sr_stream_word(stream, length, word)) return false;
    }
    return true;
}

static bool sr_vsp_add(uint32_t *vsp, uint64_t amount) {
    const uint64_t result = (uint64_t)*vsp + amount;
    if (result > UINT32_MAX) return false;
    *vsp = (uint32_t)result;
    return true;
}

static bool sr_vsp_sub(uint32_t *vsp, uint32_t amount) {
    if (*vsp < amount) return false;
    *vsp -= amount;
    return true;
}

static bool sr_pop_registers(uint32_t registers[16], uint16_t mask) {
    uint32_t cursor = registers[13];
    uint32_t new_sp = 0;
    bool popped_sp = false;
    for (uint32_t bit = 0; bit < 12; ++bit) {
        if ((mask & (1U << bit)) == 0) continue;
        uint32_t value = 0;
        if (!sr_read_word(cursor, &value)) return false;
        if (!sr_vsp_add(&cursor, 4)) return false;
        const uint32_t reg = bit + 4U;
        registers[reg] = value;
        if (reg == 13) {
            new_sp = value;
            popped_sp = true;
        }
    }
    registers[13] = popped_sp ? new_sp : cursor;
    return true;
}

static bool sr_pop_low_registers(uint32_t registers[16], uint8_t mask) {
    uint32_t cursor = registers[13];
    for (uint32_t reg = 0; reg < 4; ++reg) {
        if ((mask & (1U << reg)) == 0) continue;
        if (!sr_read_word(cursor, &registers[reg]) || !sr_vsp_add(&cursor, 4)) return false;
    }
    registers[13] = cursor;
    return true;
}

static bool sr_apply_stream(uint32_t registers[16], const uint8_t *stream, size_t length) {
    size_t position = 0;
    bool pc_popped = false;
    bool finished = false;
    while (position < length && !finished) {
        const uint8_t opcode = stream[position++];
        if ((opcode & 0xc0U) == 0x00U) {
            if (!sr_vsp_add(&registers[13], ((uint32_t)opcode << 2) + 4U)) return false;
        } else if ((opcode & 0xc0U) == 0x40U) {
            if (!sr_vsp_sub(&registers[13], ((uint32_t)(opcode & 0x3fU) << 2) + 4U)) {
                return false;
            }
        } else if ((opcode & 0xf0U) == 0x80U) {
            if (position >= length) return false;
            const uint16_t mask = (uint16_t)((opcode & 0x0fU) << 8) | stream[position++];
            if (mask == 0) return false;
            if (!sr_pop_registers(registers, mask)) return false;
            pc_popped |= (mask & (1U << (15U - 4U))) != 0;
        } else if ((opcode & 0xf0U) == 0x90U) {
            const uint32_t reg = opcode & 0xfU;
            if (reg == 13 || reg == 15) return false;
            registers[13] = registers[reg];
        } else if ((opcode & 0xf8U) == 0xa0U) {
            const uint32_t count = (opcode & 7U) + 1U;
            uint16_t mask = 0;
            for (uint32_t index = 0; index < count; ++index) mask |= 1U << index;
            if (!sr_pop_registers(registers, mask)) return false;
        } else if ((opcode & 0xf8U) == 0xa8U) {
            const uint32_t count = (opcode & 7U) + 1U;
            uint16_t mask = 1U << (14U - 4U);
            for (uint32_t index = 0; index < count; ++index) mask |= 1U << index;
            if (!sr_pop_registers(registers, mask)) return false;
        } else if (opcode == 0xb0U) {
            finished = true;
        } else if (opcode == 0xb1U) {
            if (position >= length || (stream[position] & 0xf0U) != 0 ||
                stream[position] == 0) return false;
            if (!sr_pop_low_registers(registers, stream[position++])) return false;
        } else if (opcode == 0xb2U) {
            uint64_t value = 0;
            uint32_t shift = 0;
            uint8_t byte;
            do {
                if (position >= length || shift >= 32) return false;
                byte = stream[position++];
                value |= (uint64_t)(byte & 0x7fU) << shift;
                shift += 7;
            } while ((byte & 0x80U) != 0);
            if (!sr_vsp_add(&registers[13], UINT64_C(0x204) + (value << 2))) return false;
        } else if (opcode == 0xb3U) {
            if (position >= length) return false;
            const uint8_t operand = stream[position++];
            if (!sr_vsp_add(&registers[13], 8U * ((operand & 0xfU) + 1U) + 4U)) return false;
        } else if ((opcode & 0xf8U) == 0xb8U) {
            if (!sr_vsp_add(&registers[13], 8U * ((opcode & 7U) + 1U) + 4U)) return false;
        } else if ((opcode & 0xf8U) == 0xc0U && (opcode & 7U) < 6U) {
            if (!sr_vsp_add(&registers[13], 8U * ((opcode & 7U) + 1U))) return false;
        } else if (opcode == 0xc6U || opcode == 0xc8U || opcode == 0xc9U) {
            if (position >= length) return false;
            const uint8_t operand = stream[position++];
            if (!sr_vsp_add(&registers[13], 8U * ((operand & 0xfU) + 1U))) return false;
        } else if (opcode == 0xc7U) {
            if (position >= length || (stream[position] & 0xf0U) != 0) return false;
            const uint32_t count = (uint32_t)__builtin_popcount(stream[position++]);
            if (!sr_vsp_add(&registers[13], 4U * count)) return false;
        } else if ((opcode & 0xf8U) == 0xd0U) {
            if (!sr_vsp_add(&registers[13], 8U * ((opcode & 7U) + 1U))) return false;
        } else {
            return false;
        }
    }
    if (!pc_popped) registers[15] = registers[14];
    return true;
}

int sr_ehabi_backtrace(const uint32_t initial[16], uint32_t *frames, int capacity) {
    if (initial == NULL || frames == NULL || capacity <= 0) return 0;
    if (capacity > SR_EHABI_FRAME_MAX) capacity = SR_EHABI_FRAME_MAX;
    uint32_t registers[16];
    memcpy(registers, initial, sizeof(registers));
    int count = 0;
    while (count < capacity && registers[15] != 0) {
        const uint32_t shown_pc = registers[15];
        frames[count++] = shown_pc;
        uint32_t lookup_pc = shown_pc & ~1U;
        if (count > 1 && lookup_pc >= 2) lookup_pc -= 2U;
        const struct sr_image_descriptor *image = sr_image_containing(lookup_pc);
        uint32_t entry_address = 0;
        uint32_t data = 0;
        if (!sr_exidx_find(image, lookup_pc, &entry_address, &data)) break;
        uint8_t stream[SR_EHABI_STREAM_MAX];
        size_t length = 0;
        const uint32_t old_pc = registers[15];
        const uint32_t old_sp = registers[13];
        if (!sr_unwind_stream(entry_address, data, stream, &length) ||
            !sr_apply_stream(registers, stream, length) ||
            (registers[15] == old_pc && registers[13] == old_sp)) {
            break;
        }
    }
    return count;
}
