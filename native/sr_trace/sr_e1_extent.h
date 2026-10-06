#ifndef ARMPORT_SR_E1_EXTENT_H
#define ARMPORT_SR_E1_EXTENT_H

#include "sr_e1_trace_internal.h"
#include <stdbool.h>

enum sr_e1_result_type { SR_E1_RESULT_UNKNOWN, SR_E1_RESULT_SIGNED, SR_E1_RESULT_UNSIGNED };
static inline bool sr_e1_extent_uses_result(uint8_t kind) {
    return kind == SR_E1_LEN_RESULT_MIN_ARG || kind == SR_E1_LEN_RESULT_MUL_ARG ||
           kind == SR_E1_LEN_RESULT_NUL || kind == SR_E1_LEN_RESULT_NUL_MIN_ARG;
}
static inline bool sr_e1_extent_uses_argument(uint8_t kind) {
    return kind == SR_E1_LEN_ARG || kind == SR_E1_LEN_ARG_MUL_ARG ||
           kind == SR_E1_LEN_RESULT_MIN_ARG || kind == SR_E1_LEN_RESULT_MUL_ARG ||
           kind == SR_E1_LEN_CSTRING_ARG || kind == SR_E1_LEN_RESULT_NUL_MIN_ARG;
}

/* Pure guest-ABI arithmetic: no pointer reads, host signed casts, or wrapping
   products. Unknown result semantics fail closed for result-derived extents. */
static inline bool sr_e1_numeric_extent(uint8_t kind, uint32_t a, uint32_t b,
                                        uint8_t unit, uint64_t result,
                                        uint8_t result_words, uint8_t result_type,
                                        uint32_t *length) {
    uint64_t value, factor = 1;
    if (!length || !unit) return false;
    switch (kind) {
        case SR_E1_LEN_FIXED: value = a; factor = unit; break;
        case SR_E1_LEN_ARG: value = a; factor = unit; break;
        case SR_E1_LEN_ARG_MUL_ARG: value = (uint64_t)a * b; factor = unit; break;
        case SR_E1_LEN_RESULT_MIN_ARG:
        case SR_E1_LEN_RESULT_MUL_ARG:
        case SR_E1_LEN_RESULT_NUL:
        case SR_E1_LEN_RESULT_NUL_MIN_ARG:
            if ((result_words != 1 && result_words != 2) ||
                (result_type != SR_E1_RESULT_SIGNED && result_type != SR_E1_RESULT_UNSIGNED)) return false;
            if (result_words == 1) result &= UINT32_MAX;
            if (result_type == SR_E1_RESULT_SIGNED &&
                (result & (UINT64_C(1) << (result_words == 1 ? 31 : 63)))) {
                /* A formatting failure does not establish which destination
                   bytes were written. Reject rather than inventing a NUL. */
                if (kind == SR_E1_LEN_RESULT_NUL || kind == SR_E1_LEN_RESULT_NUL_MIN_ARG) return false;
                result = 0;
            }
            if (kind == SR_E1_LEN_RESULT_NUL || kind == SR_E1_LEN_RESULT_NUL_MIN_ARG) {
                if (unit != 1) return false;
                if (kind == SR_E1_LEN_RESULT_NUL_MIN_ARG && result >= a) value = a;
                else {
                    if (result >= SR_E1_MAX_BUFFER_BYTES) return false;
                    value = result + 1;
                }
                break;
            }
            value = result;
            if (kind == SR_E1_LEN_RESULT_MIN_ARG) {
                if (value > a) value = a;
                factor = unit;
            } else factor = (uint64_t)a * unit;
            break;
        default: return false;
    }
    /* All factors fit uint64; compare before multiplying even when the result
       would otherwise wrap back into a small, apparently admissible extent. */
    if (factor && value > SR_E1_MAX_BUFFER_BYTES / factor) return false;
    *length = factor ? (uint32_t)(value * factor) : 0;
    return true;
}

#endif
