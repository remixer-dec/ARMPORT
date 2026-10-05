#include "sr_runtime.h"

    .arch armv8-a
    .text
    .p2align 4

/* One synthetic translated function.  A zero argument is the guest-image
   initializer; non-zero arguments exercise the normal translated entry. */
    .global sr_f_c5r_fmod
    .type sr_f_c5r_fmod, %function
sr_f_c5r_fmod:
    cbnz w0, 1f
    movz w11, #0x0200
    movk w11, #0x1000, lsl #16
    add x11, x28, x11
    ldr w12, [x11]
    cbnz w12, 2f
    mov w12, #1
    str w12, [x11]
    str w12, [x11, #4]
    mov w0, wzr
    ret
1:
    add w0, w0, #7
    ret
2:
    mov w12, #-1
    str w12, [x11]
    mov w0, wzr
    ret
    .size sr_f_c5r_fmod, .-sr_f_c5r_fmod

    .section .note.GNU-stack,"",%progbits
