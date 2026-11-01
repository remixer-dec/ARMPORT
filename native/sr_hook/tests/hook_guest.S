/* SR-M1 synthetic recompiled functions in the SR-B1 frame shape. */

#include "sr_runtime.h"

    .arch armv8-a
    .text
    .p2align 2

    .macro SR_BEGIN name
    .global \name
    .global \name\()_end
    .type \name, %function
\name:
    nop
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    str w10, [x29, #16]
    .endm

    .macro SR_RETURN_W16 guest_pc
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 991f
    ldp x29, x30, [sp], #32
    ret
991:
    brk #SR_TRAP_RET_MISMATCH
    .word \guest_pc
    .endm

    .macro SR_MOV32 reg, value
    movz \reg, #((\value) & 0xffff)
    movk \reg, #((\value) >> 16), lsl #16
    .endm

    .global hook_guest_text_begin
    .hidden hook_guest_text_begin
hook_guest_text_begin:

/* 0x10001000: r0 + r1 + r2 + r3 + [sp]; push {r4, lr} / pop {r4, pc}. */
    SR_BEGIN hook_guest_sum5
    sub w27, w27, #8
    add x17, x28, w27, uxtw
    stp w19, w10, [x17]
    ldr w19, [x17, #8]
    add w0, w0, w1
    add w0, w0, w2
    add w0, w0, w3
    add w0, w0, w19
    mov w1, #0
    add x17, x28, w27, uxtw
    ldp w19, w16, [x17]
    add w27, w27, #8
    SR_RETURN_W16 0x10001030
hook_guest_sum5_end:
    .size hook_guest_sum5, .-hook_guest_sum5

/* 0x10002000: caller with live guest r4-r11, d8-d15 (V4-V7) and flags.
   r0-r3 and r0 again as the fifth argument go to sum5.  Returns
   r0 = sum5's result and r1 = a checksum that differs if any of r4-r11,
   q4-q7, x15, or the ARM32 sp changed across the call. */
    SR_BEGIN hook_guest_caller
    mov x9, x15
    mov w14, w27
    SR_MOV32 w19, 0x41414141
    SR_MOV32 w20, 0x42424242
    SR_MOV32 w21, 0x43434343
    SR_MOV32 w22, 0x44444444
    SR_MOV32 w23, 0x45454545
    SR_MOV32 w24, 0x46464646
    SR_MOV32 w25, 0x47474747
    SR_MOV32 w26, 0x48484848
    /* Eight distinct, non-periodic 64-bit lanes (a repeated-byte pattern
       would cancel in the fold below). */
    movz x13, #0x0123
    movk x13, #0x4567, lsl #16
    movk x13, #0x89ab, lsl #32
    movk x13, #0xcdef, lsl #48
    fmov d4, x13
    eor x13, x13, x13, ror #11
    mov v4.d[1], x13
    eor x13, x13, x13, ror #11
    fmov d5, x13
    eor x13, x13, x13, ror #11
    mov v5.d[1], x13
    eor x13, x13, x13, ror #11
    fmov d6, x13
    eor x13, x13, x13, ror #11
    mov v6.d[1], x13
    eor x13, x13, x13, ror #11
    fmov d7, x13
    eor x13, x13, x13, ror #11
    mov v7.d[1], x13
    /* Keep x15 and sp copies in guest stack memory above the argument. */
    sub w27, w27, #16
    add x17, x28, w27, uxtw
    str w0, [x17]
    str w14, [x17, #4]
    str x9, [x17, #8]
    SR_MOV32 w10, 0x10002080
    bl sr_f_10001000
    add x17, x28, w27, uxtw
    ldr w14, [x17, #4]
    ldr x9, [x17, #8]
    add w27, w27, #16
    /* Position-dependent fold: a register swap or a uniform clobber of
       several registers cannot cancel out. */
    mov w1, w19
    eor w1, w20, w1, ror #3
    eor w1, w21, w1, ror #3
    eor w1, w22, w1, ror #3
    eor w1, w23, w1, ror #3
    eor w1, w24, w1, ror #3
    eor w1, w25, w1, ror #3
    eor w1, w26, w1, ror #3
    fmov x13, d4
    eor x1, x13, x1, ror #7
    mov x13, v4.d[1]
    eor x1, x13, x1, ror #7
    fmov x13, d5
    eor x1, x13, x1, ror #7
    mov x13, v5.d[1]
    eor x1, x13, x1, ror #7
    fmov x13, d6
    eor x1, x13, x1, ror #7
    mov x13, v6.d[1]
    eor x1, x13, x1, ror #7
    fmov x13, d7
    eor x1, x13, x1, ror #7
    mov x13, v7.d[1]
    eor x1, x13, x1, ror #7
    eor x1, x1, x1, lsr #32
    cmp x9, x15
    cset w13, ne
    lsl w13, w13, #24
    eor w1, w1, w13
    sub w13, w14, w27
    eor w1, w1, w13
    ldr w16, [x29, #16]
    SR_RETURN_W16 0x10002100
hook_guest_caller_end:
    .size hook_guest_caller, .-hook_guest_caller

/* 0x10003000: an alternate-free function that throws: resumes (as the guest
   unwinder's register restore would) to the catch pad of its caller,
   0x10004000, which is above a hook. */
    SR_BEGIN hook_guest_thrower
    SR_MOV32 w16, 0x10004040
    b sr_resume
hook_guest_thrower_end:
    .size hook_guest_thrower, .-hook_guest_thrower

/* 0x10004000: catch owner that calls the thrower and catches at 0x10004040. */
    SR_BEGIN hook_guest_catcher
    sub sp, sp, #48
    ldr x17, [x15, #48]
    str x17, [sp]
    mov w17, #1
    stp w17, w27, [sp, #8]
    adrp x17, hook_catch_function
    add x17, x17, :lo12:hook_catch_function
    str x17, [sp, #16]
    mov x17, sp
    stp x17, x29, [sp, #24]
    str xzr, [sp, #40]
    str x17, [x15, #48]
    SR_MOV32 w10, 0x10004030
    bl sr_f_10003000
    brk #SR_TRAP_INDIRECT_MISS
    .word 0x10004030
    .global hook_guest_catch_pad
hook_guest_catch_pad:
    mov w0, #99
    ldur x17, [x29, #-48]
    str x17, [x15, #48]
    mov sp, x29
    ldr w16, [x29, #16]
    SR_RETURN_W16 0x10004050
hook_guest_catcher_end:
    .size hook_guest_catcher, .-hook_guest_catcher

/* 0x10005000: calls sum5(r1, 0, 0, 0, 0) r0 times and returns the last
   result (r1 when r0 is 0): the per-call cost of hooks on sum5. */
    SR_BEGIN hook_guest_loop
    sub w27, w27, #16
    add x17, x28, w27, uxtw
    str wzr, [x17]
    stp w19, w20, [x17, #4]
    str w10, [x17, #12]
    mov w19, w0
    mov w20, w1
    mov w0, w1
1:
    cbz w19, 2f
    mov w0, w20
    mov w1, #0
    mov w2, #0
    mov w3, #0
    SR_MOV32 w10, 0x10005040
    bl sr_f_10001000
    sub w19, w19, #1
    b 1b
2:
    add x17, x28, w27, uxtw
    ldp w19, w20, [x17, #4]
    ldr w16, [x17, #12]
    add w27, w27, #16
    SR_RETURN_W16 0x10005060
hook_guest_loop_end:
    .size hook_guest_loop, .-hook_guest_loop

/* A caller and callee intentionally leave FPSR pending at guest edges. */
    SR_BEGIN hook_guest_status_caller
    mov w11, #1
    str w11, [x15, #SR_CTX_FP_STATE]
    fmov s16, #1.0
    fmov s17, wzr
    fdiv s16, s16, s17
    SR_MOV32 w10, 0x10006010
    bl hook_guest_status_worker
    ldr w0, [x15, #SR_CTX_FPSCR]
    mrs x1, fpsr
    ldr w16, [x29, #16]
    SR_RETURN_W16 0x10006020
hook_guest_status_caller_end:
    .size hook_guest_status_caller, .-hook_guest_status_caller

    SR_BEGIN hook_guest_status_worker
    mov w11, #1
    str w11, [x15, #SR_CTX_FP_STATE]
    fmov s16, wzr
    fdiv s16, s16, s16
    ldr w16, [x29, #16]
    SR_RETURN_W16 0x10007010
hook_guest_status_worker_end:
    .size hook_guest_status_worker, .-hook_guest_status_worker

/* 0x10008000: r0 + 2*r1 + 3*r2 + 4*r3 + 5*s0 + 6*s1 + 7*s2 + 8*s3 for its
   stack words s0-s3, returned through sum5(x, 0, 0, 0, 0) called from a
   deeper frame. Then overwrites its incoming stack words, as AAPCS lets a
   callee do. */
    SR_BEGIN hook_guest_sum8
    sub w27, w27, #32
    add x17, x28, w27, uxtw
    stp w19, w10, [x17, #24]
    mov w19, w0
    add w19, w19, w1, lsl #1
    mov w13, #3
    madd w19, w2, w13, w19
    add w19, w19, w3, lsl #2
    ldr w12, [x17, #32]
    mov w13, #5
    madd w19, w12, w13, w19
    ldr w12, [x17, #36]
    mov w13, #6
    madd w19, w12, w13, w19
    ldr w12, [x17, #40]
    mov w13, #7
    madd w19, w12, w13, w19
    ldr w12, [x17, #44]
    add w19, w19, w12, lsl #3
    SR_MOV32 w12, 0xdeadbeef
    stp w12, w12, [x17, #32]
    stp w12, w12, [x17, #40]
    str wzr, [x17]
    mov w0, w19
    mov w1, #0
    mov w2, #0
    mov w3, #0
    SR_MOV32 w10, 0x10008080
    bl sr_f_10001000
    mov w1, #0
    add x17, x28, w27, uxtw
    ldp w19, w16, [x17, #24]
    add w27, w27, #32
    SR_RETURN_W16 0x100080a0
hook_guest_sum8_end:
    .size hook_guest_sum8, .-hook_guest_sum8

/* 0x10009000: a text renderer's shape: sum8(a, b, c, d, a+1, b+1, c+1, d+1)
   + sum8(d, c, b, a, 9, 8, 7, 6) + flush(0), or 0xbad when a word of its own
   frame changed meanwhile. */
    SR_BEGIN hook_guest_draw
    sub w27, w27, #64
    add x17, x28, w27, uxtw
    stp w19, w20, [x17, #32]
    stp w21, w22, [x17, #40]
    stp w23, w10, [x17, #48]
    mov w19, w0
    mov w20, w1
    mov w21, w2
    mov w22, w3
    SR_MOV32 w12, 0x51515151
    SR_MOV32 w13, 0x52525252
    stp w12, w13, [x17, #16]
    SR_MOV32 w12, 0x53535353
    SR_MOV32 w13, 0x54545454
    stp w12, w13, [x17, #24]
    add w12, w19, #1
    add w13, w20, #1
    stp w12, w13, [x17]
    add w12, w21, #1
    add w13, w22, #1
    stp w12, w13, [x17, #8]
    SR_MOV32 w10, 0x10009080
    bl sr_f_10008000
    mov w23, w0
    add x17, x28, w27, uxtw
    mov w12, #9
    mov w13, #8
    stp w12, w13, [x17]
    mov w12, #7
    mov w13, #6
    stp w12, w13, [x17, #8]
    mov w0, w22
    mov w1, w21
    mov w2, w20
    mov w3, w19
    SR_MOV32 w10, 0x100090c0
    bl sr_f_10008000
    add w23, w23, w0
    mov w0, #0
    SR_MOV32 w10, 0x10009100
    bl sr_f_1000a000
    add w0, w23, w0
    add x17, x28, w27, uxtw
    ldp w12, w13, [x17, #16]
    SR_MOV32 w14, 0x51515151
    cmp w12, w14
    b.ne 1f
    SR_MOV32 w14, 0x52525252
    cmp w13, w14
    b.ne 1f
    ldp w12, w13, [x17, #24]
    SR_MOV32 w14, 0x53535353
    cmp w12, w14
    b.ne 1f
    SR_MOV32 w14, 0x54545454
    cmp w13, w14
    b.eq 2f
1:
    mov w0, #0xbad
2:
    mov w1, #0
    ldp w19, w20, [x17, #32]
    ldp w21, w22, [x17, #40]
    ldp w23, w16, [x17, #48]
    add w27, w27, #64
    SR_RETURN_W16 0x10009180
hook_guest_draw_end:
    .size hook_guest_draw, .-hook_guest_draw

/* 0x1000a000: flush(x) = x. */
    SR_BEGIN hook_guest_flush
    mov w1, #0
    ldr w16, [x29, #16]
    SR_RETURN_W16 0x1000a010
hook_guest_flush_end:
    .size hook_guest_flush, .-hook_guest_flush

    .global hook_guest_text_end
    .hidden hook_guest_text_end
hook_guest_text_end:

/* Direct hook targets: host code in the recompiled calling contract
   (sr_hook.h).  r0 == 7 is handled (1000 + r1); anything else continues
   the original with a tail branch.  The far one is position-independent
   and always handles (r0 + 2000). */
    .global hook_direct_target
    .type hook_direct_target, %function
hook_direct_target:
    cmp w0, #7
    b.ne 1f
    add w0, w1, #1000
    ret
1:
    adrp x16, hook_direct_original
    ldr x16, [x16, :lo12:hook_direct_original]
    br x16
    .size hook_direct_target, .-hook_direct_target

    .global hook_direct_far
    .global hook_direct_far_end
hook_direct_far:
    add w0, w0, #2000
    ret
hook_direct_far_end:

    .global sr_f_10001000
    .set sr_f_10001000, hook_guest_sum5
    .global sr_f_10003000
    .set sr_f_10003000, hook_guest_thrower
    .global sr_f_10008000
    .set sr_f_10008000, hook_guest_sum8
    .global sr_f_1000a000
    .set sr_f_1000a000, hook_guest_flush

    .section .data.rel.ro,"aw",%progbits
    .p2align 3
hook_catch_pads:
    .word 0x10004040
    .word 0
    .xword hook_guest_catch_pad
    .global hook_catch_function
    .hidden hook_catch_function
hook_catch_function:
    .word 0x10004000
    .word 0x10004100
    .word 1
    .word 0
    .xword hook_catch_pads

/* Native direct replacement with both handled and tail-original exits. */
    .text
    .p2align 2
    .global hook_direct_status
    .type hook_direct_status, %function
hook_direct_status:
    adrp x16, hook_status_seen
    add x16, x16, :lo12:hook_status_seen
    ldr w11, [x15, #SR_CTX_FPSCR]
    ldr w12, [x15, #SR_CTX_FP_STATE]
    stp w11, w12, [x16]
    msr fpsr, xzr
    cbz w2, 1f
    adrp x16, hook_direct_original
    ldr x16, [x16, :lo12:hook_direct_original]
    br x16
1:
    ret
    .size hook_direct_status, .-hook_direct_status

    .section .note.GNU-stack,"",%progbits
