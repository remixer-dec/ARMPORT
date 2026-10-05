#include "sr_runtime.h"

    .arch armv8-a
    .text
    .p2align 4

/* The non-initializer path contains an ordinary translated cross-library
   direct call.  The surrounding host frame preserves its incoming return. */
    .global sr_f_c5r_mb
    .type sr_f_c5r_mb, %function
sr_f_c5r_mb:
    cbnz w0, 1f
    movz w11, #0x0200
    movk w11, #0x1000, lsl #16
    add x11, x28, x11
    ldr w12, [x11]
    cmp w12, #1
    b.ne 2f
    mov w12, #2
    str w12, [x11]
    str w12, [x11, #8]
    mov w0, wzr
    ret
1:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl sr_f_c5r_fmod
    add w0, w0, #11
    ldp x29, x30, [sp], #16
    ret
2:
    mov w12, #-1
    str w12, [x11]
    mov w0, wzr
    ret
    .size sr_f_c5r_mb, .-sr_f_c5r_mb

    .section .note.GNU-stack,"",%progbits
