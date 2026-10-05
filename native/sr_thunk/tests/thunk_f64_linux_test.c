#include "sr_runtime.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct sr_thunk_frame {
    uint32_t core[4];
    uint32_t guest_sp;
    uint32_t result[2];
    uint32_t status;
    struct sr_thread_context *context;
    uint8_t *window;
};

extern void sr_hostcall_ldexp(struct sr_thunk_frame *);
static uint8_t window_bytes[0x10000];

int sr_rt_capture_host_errno(void) {
    return 0;
}

int sr_rt_window_readable(uint32_t address, uint32_t size) {
    return size != 0 && (uint64_t)address + size <= sizeof(window_bytes);
}

int sr_rt_window_writable(uint32_t address, uint32_t size) {
    return sr_rt_window_readable(address, size);
}

int main(void) {
    struct sr_thread_context context = { .errno_slot_address = 0x100 };
    struct sr_thunk_frame frame = { .context = &context, .window = window_bytes,
                                    .guest_sp = 0x8000 };
    double input = 1.25, output = 0;
    uint64_t bits = 0;
    memcpy(&bits, &input, 8);
    frame.core[0] = (uint32_t)bits;
    frame.core[1] = (uint32_t)(bits >> 32);
    frame.core[2] = 3;
    sr_hostcall_ldexp(&frame);
    bits = frame.result[0] | ((uint64_t)frame.result[1] << 32);
    memcpy(&output, &bits, 8);
    if (frame.status != 0 || fabs(output - 10.0) > 0.0000001) return 1;
    puts("SR-D2 f64 thunk gate PASS");
    return 0;
}
