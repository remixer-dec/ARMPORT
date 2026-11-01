#include "sr_runtime.h"
    .arch armv8-a
    .text
    .p2align 2
    .global signal_guest_begin, signal_guest_end, signal_guest_main, signal_guest_handler
    .hidden signal_guest_begin, signal_guest_end, signal_guest_main, signal_guest_handler
signal_guest_begin:
signal_guest_main:
    stp x29, x30, [sp, #-48]!
    stp x15, x10, [sp, #16]
    sub w27, w27, #4, lsl #12
    /* Stale image with native lazy IXC set: delivery must inherit real FPSR. */
    str wzr, [x15, #SR_CTX_FPSCR]
    mov w9, #1
    str w9, [x15, #SR_CTX_FP_STATE]
    mov x9, #0x10
    msr fpsr, x9
    adrp x9, signal_ready
    add x9, x9, :lo12:signal_ready
    mov w11, #1
    stlr w11, [x9]
    adrp x9, signal_done
    add x9, x9, :lo12:signal_done
1:  ldar w11, [x9]
    cbz w11, 1b
    str wzr, [x15, #SR_CTX_FP_STATE]
    add w27, w27, #4, lsl #12
    mov w0, #123
    ldp x15, x10, [sp, #16]
    ldp x29, x30, [sp], #48
    ret
signal_guest_handler:
    stp x29, x30, [sp, #-48]!
    stp x15, x10, [sp, #16]
    bl signal_test_handler
    ldp x15, x10, [sp, #16]
    ldp x29, x30, [sp], #48
    ret
signal_guest_end:
    .section .note.GNU-stack,"",%progbits
