#include "sr_runtime.h"
    .arch armv8-a
    .text
    .p2align 2
    .global exit_guest_begin, exit_guest_end, exit_guest_main, exit_guest_destructor
    .hidden exit_guest_begin, exit_guest_end, exit_guest_main, exit_guest_destructor
exit_guest_begin:
    .type exit_guest_main, %function
exit_guest_main:
    stp x29, x30, [sp, #-32]!
    str x15, [sp, #16]
    mov x29, sp
    sub w27, w27, #64
    str w27, [x15, #SR_CTX_GUEST_SP]
    bl exit_test_prepare
    ldr x15, [sp, #16]
    bl sr_thunk_pthread_exit
    brk #0
    .size exit_guest_main, .-exit_guest_main
    .type exit_guest_destructor, %function
exit_guest_destructor:
    stp x29, x30, [sp, #-48]!
    stp x15, x10, [sp, #16]
    mov x29, sp
    bl exit_test_destructor
    ldp x15, x10, [sp, #16]
    ldp x29, x30, [sp], #48
    ret
    .size exit_guest_destructor, .-exit_guest_destructor
exit_guest_end:
    .section .note.GNU-stack,"",%progbits
