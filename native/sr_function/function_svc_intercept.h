#ifndef ARMPORT_SR_FUNCTION_SVC_INTERCEPT_H
#define ARMPORT_SR_FUNCTION_SVC_INTERCEPT_H

#include <stdint.h>

/* UDF cannot be assumed to honor a copied predicate on all ARM32 workers.
 * Save an owned SVC's original predicate and evaluate it at the captured
 * pre-instruction NZCV before creating an event or applying callee results.
 * Function/import entry traps retain their separate unconditional semantics. */
static inline int sr_function_svc_trap_v1(uint32_t original, uint32_t isa,
                                         uint32_t* trap, uint32_t* condition) {
    if (isa == 1U) {
        if ((original & UINT32_C(0x0f000000)) != UINT32_C(0x0f000000) ||
            original >> 28U == 15U) return 0;
        *condition = original >> 28U;
        *trap = UINT32_C(0xe7f000f0);
        return 1;
    }
    if (isa == 2U && (original & UINT32_C(0xffffff00)) == UINT32_C(0x0000df00)) {
        *condition = 14U;
        *trap = UINT32_C(0xde00);
        return 1;
    }
    return 0;
}

static inline int sr_function_condition_passes_v1(uint32_t condition, uint32_t nzcv) {
    const uint32_t n = (nzcv >> 3U) & 1U, z = (nzcv >> 2U) & 1U;
    const uint32_t c = (nzcv >> 1U) & 1U, v = nzcv & 1U;
    switch (condition) {
        case 0U: return z;
        case 1U: return !z;
        case 2U: return c;
        case 3U: return !c;
        case 4U: return n;
        case 5U: return !n;
        case 6U: return v;
        case 7U: return !v;
        case 8U: return c && !z;
        case 9U: return !c || z;
        case 10U: return n == v;
        case 11U: return n != v;
        case 12U: return !z && n == v;
        case 13U: return z || n != v;
        case 14U: return 1;
        default: return 0;
    }
}

#endif
