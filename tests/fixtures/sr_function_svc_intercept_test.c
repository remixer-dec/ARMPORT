#include <stdio.h>
#include "../../native/sr_function/function_svc_intercept.h"

int main(void) {
    const uint32_t immediates[] = {0U, 1U, 0x123U, 0xffffffU};
    uint32_t trap = 0U, captured_condition = 0U;
    for (uint32_t condition = 0U; condition < 15U; ++condition) {
        for (unsigned i = 0U; i < sizeof(immediates) / sizeof(immediates[0]); ++i) {
            const uint32_t original = condition << 28U | 0x0f000000U | immediates[i];
            if (!sr_function_svc_trap_v1(original, 1U, &trap, &captured_condition) ||
                trap != 0xe7f000f0U || captured_condition != condition) return 1;
        }
    }
    for (uint32_t immediate = 0U; immediate < 256U; ++immediate) {
        if (!sr_function_svc_trap_v1(0xdf00U | immediate, 2U, &trap, &captured_condition) ||
            trap != 0xde00U || captured_condition != 14U) return 2;
    }
    const uint32_t a32_near_misses[] = {0xff000123U, 0xe3a00000U, 0xe7f000f0U, 0xee000123U};
    for (unsigned i = 0U; i < sizeof(a32_near_misses) / sizeof(a32_near_misses[0]); ++i) {
        trap = 0x12345678U;
        if (sr_function_svc_trap_v1(a32_near_misses[i], 1U, &trap, &captured_condition) || trap != 0x12345678U) return 3;
    }
    if (sr_function_svc_trap_v1(0xde00U, 2U, &trap, &captured_condition) ||
        sr_function_svc_trap_v1(0x1234df00U, 2U, &trap, &captured_condition) ||
        sr_function_svc_trap_v1(0xef000000U, 0U, &trap, &captured_condition) ||
        sr_function_svc_trap_v1(0xef000000U, 3U, &trap, &captured_condition)) return 4;
    const uint16_t condition_masks[] = {0xf0f0U,0x0f0fU,0xccccU,0x3333U,0xff00U,0x00ffU,
        0xaaaaU,0x5555U,0x0c0cU,0xf3f3U,0xaa55U,0x55aaU,0x0a05U,0xf5faU,0xffffU};
    for (uint32_t condition = 0U; condition < 15U; ++condition) {
        for (uint32_t nzcv = 0U; nzcv < 16U; ++nzcv) {
            if (sr_function_condition_passes_v1(condition,nzcv) !=
                (int)((condition_masks[condition] >> nzcv) & 1U)) return 5;
        }
    }
    if (sr_function_condition_passes_v1(15U,15U)) return 6;
    puts("svc_intercept=PASS a32=60 thumb=256 predicates=240 rejected=9");
    return 0;
}
