#include "sr_runtime.h"
    .arch armv8-a
    .text
    .p2align 2
    .global data_guest_begin,data_guest_end,data_guest_load
    .hidden data_guest_begin,data_guest_end,data_guest_load
data_guest_begin:
data_guest_load:
    // Actual prelinked GOT slot -> guest pointer object -> payload.
    ldr w9,[x28,w0,uxtw]
    ldr w0,[x28,w9,uxtw]
    ldr w9,[x28,w1,uxtw]
    ldr w9,[x28,w9,uxtw]
    add w3,w3,#1
    add w9,w9,w3,lsl #1
    ldrsh w1,[x28,w9,uxtw]
    ret
data_guest_end:
    .section .note.GNU-stack,"",%progbits
