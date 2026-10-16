#include "sr_runtime.h"
#include "sr_opensl.h"
    .arch armv8-a
    .text
    .p2align 2
    .macro SL_THUNK name, operation
    .global sr_sl_\name
    .hidden sr_sl_\name
    .type sr_sl_\name, %function
sr_sl_\name:
    sub sp, sp, #160
    stp x29, x30, [sp, #64]
    stp x15, x10, [sp, #80]
    stp q4, q5, [sp, #96]
    stp q6, q7, [sp, #128]
    mov x29, sp
    stp w0, w1, [sp]
    stp w2, w3, [sp, #8]
    str w27, [sp, #16]
    stp wzr, wzr, [sp, #20]
    str wzr, [sp, #28]
    str x15, [sp, #32]
    str x28, [sp, #40]
    str w27, [x15, #SR_CTX_GUEST_SP]
    mov x0, sp
    mov w1, #\operation
    bl sr_hle_opensl_dispatch
    ldr w17, [sp, #28]
    ldp w0, w1, [sp, #20]
    ldp q4, q5, [sp, #96]
    ldp q6, q7, [sp, #128]
    ldp x15, x10, [sp, #80]
    ldp x29, x30, [sp, #64]
    add sp, sp, #160
    cbz w17, 1f
    cmp w17, #SR_TRAP_HANDLE_INVALID
    b.eq 2f
    cmp w17, #SR_TRAP_IMPORT_UNIMPLEMENTED
    b.eq 3f
    brk #SR_TRAP_WINDOW_RANGE
2:  brk #SR_TRAP_HANDLE_INVALID
3:  brk #SR_TRAP_IMPORT_UNIMPLEMENTED
1:  ret
    .size sr_sl_\name, .-sr_sl_\name
    .endm
#define SL_EMIT(name, number) SL_THUNK name, number ;
SR_SL_OPERATIONS(SL_EMIT)
    .section .note.GNU-stack,"",%progbits
