#include "sr_runtime.h"
    .text
    .global sr_measure_calls
    .type sr_measure_calls, %function
/* Native (target, context, core words, count). The timed loop enters the actual
   generated guest ABI thunk; identical loop overhead is present in both runs. */
sr_measure_calls:
    stp x29, x30, [sp, #-192]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x27, x28, [sp, #48]
    stp q4, q5, [sp, #64]
    stp q6, q7, [sp, #96]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov w27, #0x1230
    mov x28, xzr
1:
    mov x15, x20
    mov w10, #0xabcd
    ldp w0, w1, [x21]
    ldp w2, w3, [x21, #8]
    blr x19
    subs x22, x22, #1
    b.ne 1b
    ldp q4, q5, [sp, #64]
    ldp q6, q7, [sp, #96]
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x27, x28, [sp, #48]
    ldp x29, x30, [sp], #192
    ret
    .size sr_measure_calls, .-sr_measure_calls
    .section .note.GNU-stack,"",%progbits
