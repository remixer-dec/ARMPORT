/* SR-M1 probe library: an ARM32-convention caller with live guest r4-r11,
   d8-d15 (V4-V7), NZCV, and ARM32 stack, around one call to a real
   recompiled MBExp function.  Registered as its own runtime library. */

#include "sr_runtime.h"

    .arch armv8-a
    .text
    .p2align 2

    .global probe_text_begin
    .hidden probe_text_begin
probe_text_begin:

/* 0x17000000: probe(sret, this, &bits, &min); the fifth argument &max is
   r3 + 4.  Calls read_vec3 (0x100b6604).  Returns r0 = 0 and r1 = a checksum
   that differs if any of r4-r11, q4-q7, x15, NZCV, or the ARM32 sp
   changed across the call. */
    .global probe_read_vec3
    .global probe_read_vec3_end
    .type probe_read_vec3, %function
probe_read_vec3:
    nop
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    str w10, [x29, #16]
    mov x9, x15
    mov w14, w27
    movz w19, #0x4141
    movk w19, #0x4141, lsl #16
    movz w20, #0x4242
    movz w21, #0x4343
    movz w22, #0x4444
    movz w23, #0x4545
    movz w24, #0x4646
    movz w25, #0x4747
    movz w26, #0x4848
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
    add w13, w3, #4
    sub w27, w27, #16
    add x17, x28, w27, uxtw
    str w13, [x17]
    str w14, [x17, #4]
    str x9, [x17, #8]
    mov x13, #0x60000000
    msr nzcv, x13
    movz w10, #0x0080
    movk w10, #0x1700, lsl #16
    bl sr_f_100b6604
    mrs x12, nzcv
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
    mov w0, #0
    ldr w16, [x29, #16]
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 1f
    ldp x29, x30, [sp], #32
    ret
1:
    brk #SR_TRAP_RET_MISMATCH
    .word 0x17000100
probe_read_vec3_end:
    .size probe_read_vec3, .-probe_read_vec3

    .global probe_text_end
    .hidden probe_text_end
probe_text_end:

    .section .note.GNU-stack,"",%progbits
