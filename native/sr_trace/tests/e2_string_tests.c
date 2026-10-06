#include "sr_e2_memory_effects.h"
#include <stdio.h>
#include <string.h>

static uint8_t window[1024];
static uint32_t readable_end = sizeof(window);
static int readable(uint32_t address, uint32_t length) {
    return address && address <= readable_end && length <= readable_end - address;
}
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "string-effect line=%d\n", __LINE__); return 1; } } while (0)
int main(void) {
    const struct sr_e2_meta meta = {0, "caller_supplied_string_api", 3, 1, 0};
    const struct sr_e2_memory_view memory = {window, readable};
    uint8_t expected[32];
    for (unsigned length = 0; length < 12; ++length) {
        for (unsigned count = 0; count < 16; ++count) {
            memset(window, 0xcc, sizeof(window));
            memset(window + 900, 'a' + length, length);
            window[900 + length] = 0;
            memset(expected, 0xbb, sizeof(expected));
            /* Independent libc oracle, not the provider's transformation. */
            strncpy((char *)expected, (const char *)window + 900, count);
            readable_end = 900 + (count <= length ? count : length + 1);
            struct sr_e2_call call = {.meta = &meta, .words = {100, 900, count}};
            struct sr_e2_adapter_replacement out = {.value = {{100, 0}, 0}, .write_count = 1,
                .writes = {{100, count, expected}}};
            CHECK(sr_rt_trace_memory_effect_validate(SR_E2_STRNCPY, &call, &memory, &out));
            if (count) {
                expected[count - 1] ^= 1;
                CHECK(!sr_rt_trace_memory_effect_validate(SR_E2_STRNCPY, &call, &memory, &out));
                expected[count - 1] ^= 1;
                out.value.result[0]++;
                CHECK(!sr_rt_trace_memory_effect_validate(SR_E2_STRNCPY, &call, &memory, &out));
                out.value.result[0]--;
                call.words[1] = 0;
                CHECK(!sr_rt_trace_memory_effect_validate(SR_E2_STRNCPY, &call, &memory, &out));
                call.words[1] = 900;
                --readable_end;
                CHECK(!sr_rt_trace_memory_effect_validate(SR_E2_STRNCPY, &call, &memory, &out));
            }
        }
    }
    readable_end = sizeof(window);
    memcpy(window + 100, "abc", 4);
    struct sr_e2_call call = {.meta = &meta, .words = {100, 100, 4}};
    struct sr_e2_adapter_replacement out = {.value = {{100, 0}, 0}, .write_count = 1,
        .writes = {{100, 4, (const uint8_t *)"abc"}}};
    CHECK(!sr_rt_trace_memory_effect_validate(SR_E2_STRNCPY, &call, &memory, &out));
    call.words[1] = UINT32_MAX;
    CHECK(!sr_rt_trace_memory_effect_validate(SR_E2_STRNCPY, &call, &memory, &out));
    puts("native-string-effect PASS vectors=192");
    return 0;
}
