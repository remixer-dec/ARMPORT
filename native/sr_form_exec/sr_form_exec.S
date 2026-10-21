#define SR_CTX_FPSCR 0
#define SR_CTX_FP_STATE 12
#include "../sr_runtime/sr_fp_status_asm.h"

.arch armv8-a
.text
.p2align 2
.global sr_exec_invoke_v1
.type sr_exec_invoke_v1, %function
sr_exec_invoke_v1:
    sub sp, sp, #224
    stp x29, x30, [sp, #0]
    mov x29, sp
    stp x19, x20, [x29, #16]
    stp x21, x22, [x29, #32]
    stp x23, x24, [x29, #48]
    stp x25, x26, [x29, #64]
    stp x27, x28, [x29, #80]
    stp d8, d9, [x29, #96]
    stp d10, d11, [x29, #112]
    stp d12, d13, [x29, #128]
    stp d14, d15, [x29, #144]
    str x0, [x29, #160]
    str x1, [x29, #168]
    str x2, [x29, #176]
    str x3, [x29, #184]
    str x4, [x29, #192]
    mrs x12, fpcr
    str x12, [x29, #200]
    mrs x12, fpsr
    str x12, [x29, #208]

    mov x11, x1
    ldr w12, [x11, #64]
    msr fpcr, x12
    msr fpsr, x12
    ldr q0, [x11, #80]
    ldr q1, [x11, #96]
    ldr q2, [x11, #112]
    ldr q3, [x11, #128]
    ldr q4, [x11, #144]
    ldr q5, [x11, #160]
    ldr q6, [x11, #176]
    ldr q7, [x11, #192]
    ldr q8, [x11, #208]
    ldr q9, [x11, #224]
    ldr q10, [x11, #240]
    ldr q11, [x11, #256]
    ldr q12, [x11, #272]
    ldr q13, [x11, #288]
    ldr q14, [x11, #304]
    ldr q15, [x11, #320]
    ldr w14, [x11, #60]
    lsl x14, x14, #28
    msr nzcv, x14
    ldr w0, [x11, #0]
    ldr w1, [x11, #4]
    ldr w2, [x11, #8]
    ldr w3, [x11, #12]
    ldr w19, [x11, #16]
    ldr w20, [x11, #20]
    ldr w21, [x11, #24]
    ldr w22, [x11, #28]
    ldr w23, [x11, #32]
    ldr w24, [x11, #36]
    ldr w25, [x11, #40]
    ldr w26, [x11, #44]
    ldr w9, [x11, #48]
    ldr w27, [x11, #52]
    ldr w10, [x11, #56]
    ldr x28, [x29, #176]
    ldr x15, [x29, #184]
    ldr x16, [x29, #160]
    blr x16

    // Match the production native-return boundary before restoring host FPSR.
    // Eager contexts remain authoritative; lazy contexts own live host flags.
    SR_FP_STATUS_OBSERVE
    ldr x11, [x29, #192]
    str w0, [x11, #0]
    str w1, [x11, #4]
    str w2, [x11, #8]
    str w3, [x11, #12]
    str w19, [x11, #16]
    str w20, [x11, #20]
    str w21, [x11, #24]
    str w22, [x11, #28]
    str w23, [x11, #32]
    str w24, [x11, #36]
    str w25, [x11, #40]
    str w26, [x11, #44]
    str w9, [x11, #48]
    str w27, [x11, #52]
    str w10, [x11, #56]
    mrs x12, nzcv
    lsr x12, x12, #28
    str w12, [x11, #64]
    ldr x12, [x29, #184]
    ldr w13, [x12, #0]
    str w13, [x11, #68]
    ldr w13, [x12, #4]
    str w13, [x11, #72]
    ldr w13, [x12, #8]
    str w13, [x11, #76]
    str q0, [x11, #80]
    str q1, [x11, #96]
    str q2, [x11, #112]
    str q3, [x11, #128]
    str q4, [x11, #144]
    str q5, [x11, #160]
    str q6, [x11, #176]
    str q7, [x11, #192]
    str q8, [x11, #208]
    str q9, [x11, #224]
    str q10, [x11, #240]
    str q11, [x11, #256]
    str q12, [x11, #272]
    str q13, [x11, #288]
    str q14, [x11, #304]
    str q15, [x11, #320]
    mov w12, #1
    str w12, [x11, #336]

    ldr x12, [x29, #200]
    msr fpcr, x12
    ldr x12, [x29, #208]
    msr fpsr, x12
    ldp d14, d15, [x29, #144]
    ldp d12, d13, [x29, #128]
    ldp d10, d11, [x29, #112]
    ldp d8, d9, [x29, #96]
    ldp x27, x28, [x29, #80]
    ldp x25, x26, [x29, #64]
    ldp x23, x24, [x29, #48]
    ldp x21, x22, [x29, #32]
    ldp x19, x20, [x29, #16]
    ldp x29, x30, [sp, #0]
    add sp, sp, #224
    ret
.size sr_exec_invoke_v1, .-sr_exec_invoke_v1
.section .note.GNU-stack,"",%progbits
