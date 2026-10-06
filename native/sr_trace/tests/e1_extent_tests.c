#include "sr_e1_extent.h"
#include <inttypes.h>
#include <stdio.h>

int main(void) {
    unsigned kind, unit, words, type;
    uint32_t a, b;
    uint64_t result;
    while (scanf("%u %" SCNu32 " %" SCNu32 " %u %" SCNu64 " %u %u",
                 &kind, &a, &b, &unit, &result, &words, &type) == 7) {
        if (kind > UINT8_MAX || unit > UINT8_MAX || words > UINT8_MAX || type > UINT8_MAX) return 2;
        uint32_t length = UINT32_MAX;
        bool ok = sr_e1_numeric_extent((uint8_t)kind, a, b, (uint8_t)unit, result,
                                      (uint8_t)words, (uint8_t)type, &length);
        printf("%u %" PRIu32 "\n", ok ? 1u : 0u, length);
    }
    return ferror(stdin) ? 3 : 0;
}
