#include "sr_e2_memory_effects.h"
#include <string.h>

int sr_rt_trace_memory_effect_validate(enum sr_e2_memory_effect effect,
                                 const struct sr_e2_call *call,
                                 const struct sr_e2_memory_view *memory,
                                 const struct sr_e2_adapter_replacement *out) {
    if (!call || !call->meta || !memory || !memory->window || !memory->readable || !out ||
        call->meta->word_count != 3 || call->meta->result_words != 1 ||
        effect < SR_E2_MEMCPY || effect > SR_E2_STRNCPY || out->write_count != 1) return 0;
    uint32_t destination = call->words[0], source = call->words[1], count = call->words[2];
    const struct sr_e2_write *write = &out->writes[0];
    if (write->address != destination || write->length != count || count > SR_E2_MAX_OUTPUT_BYTES ||
        out->value.result[0] != destination || out->value.result[1]) return 0;
    if (!count) return 1; /* No dereference for an empty range. */
    if (!write->bytes || !destination || !memory->readable(destination, count)) return 0;
    if (effect == SR_E2_MEMSET) {
        for (uint32_t i = 0; i < count; ++i) if (write->bytes[i] != (uint8_t)source) return 0;
        return 1;
    }
    if (effect == SR_E2_STRNCPY) {
        if (!source || (uint64_t)destination + count > (UINT64_C(1) << 32)) return 0;
        uint32_t length = 0;
        int terminated = 0;
        while (length < count && !terminated) {
            uint64_t address = (uint64_t)source + length;
            if (address > UINT32_MAX) return 0;
            uint32_t amount = count - length;
            if (amount > 256) amount = 256;
            /* A short source may end next to an inaccessible page. Probe a
               chunk only when readable, otherwise fall back to one byte;
               never demand count bytes past the first NUL. */
            if (address + amount > (UINT64_C(1) << 32) ||
                !memory->readable((uint32_t)address, amount)) amount = 1;
            if (!memory->readable((uint32_t)address, amount)) return 0;
            for (uint32_t i = 0; i < amount; ++i) {
                if (!memory->window[address + i]) { terminated = 1; break; }
                ++length;
            }
        }
        uint64_t read_end = (uint64_t)source + length + terminated;
        if (destination < read_end && source < (uint64_t)destination + count) return 0;
        if (length && memcmp(write->bytes, memory->window + source, length)) return 0;
        for (uint32_t i = length; i < count; ++i) if (write->bytes[i]) return 0;
        return 1;
    }
    if (!source || !memory->readable(source, count)) return 0;
    if (effect == SR_E2_MEMCPY && destination < (uint64_t)source + count &&
        source < (uint64_t)destination + count) return 0; /* Overlap is undefined. */
    return !memcmp(write->bytes, memory->window + source, count);
}
