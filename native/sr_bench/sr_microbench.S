/* Plan §4/§5 F0 and §3 D-A microbenchmarks (informational, never a gate).
   Each kernel runs x0 iterations of one dependent shape and returns. */
    .arch armv8.4-a
    .text
    .p2align 4

    .macro KERNEL name
    .global \name
    .type \name, %function
\name:
    .endm

/* ---- NZCV rebuild after a logical-S op (FlagM rule R1) ---------------- */
    .macro NZCV_LOOP name, rebuild
    KERNEL \name
    stp x29, x30, [sp, #-16]!
    mov w1, #1
    mov w2, #3
    mov w3, #0
    mov w4, #1
1:  mrs x14, nzcv
    tst w1, w2
    \rebuild
    csel w3, w3, w4, ne
    add w1, w1, w3
    sub x0, x0, #1
    cbnz x0, 1b
    ldp x29, x30, [sp], #16
    ret
    .endm

    .macro REBUILD_BASE
    mrs x13, nzcv
    bfxil x13, x14, #0, #30
    msr nzcv, x13
    .endm
    .macro REBUILD_FLAGM
    rmif x14, #28, #0b0011
    mrs x13, nzcv
    nop
    .endm
    .macro REBUILD_NONE
    .endm

    NZCV_LOOP sr_bench_nzcv_none, REBUILD_NONE
    NZCV_LOOP sr_bench_nzcv_base, REBUILD_BASE
    NZCV_LOOP sr_bench_nzcv_flagm, REBUILD_FLAGM

/* ---- NEON float runs with the standard-FPSCR toggle --------------------
   w0 iterations of 18 dependent-pair NEON float ops (the resampler's run
   length). x1 = 0: no toggles; 1: enter/leave around every op (today);
   2: one enter and one leave per run (plan §5 L1). */
    .macro NEON_OP op
    \op v0.4s, v0.4s, v1.4s
    .endm
    .macro TOGGLED op
    mrs x14, fpcr
    orr x12, x14, #0x3000000
    msr fpcr, x12
    NEON_OP \op
    msr fpcr, x14
    .endm
    .macro RUN18 wrap
    \wrap fmul
    \wrap fadd
    \wrap fmul
    \wrap fadd
    \wrap fmul
    \wrap fadd
    \wrap fmul
    \wrap fadd
    \wrap fmul
    \wrap fadd
    \wrap fmul
    \wrap fadd
    \wrap fmul
    \wrap fadd
    \wrap fmul
    \wrap fadd
    \wrap fmul
    \wrap fadd
    .endm

    KERNEL sr_bench_fpcr
    fmov v0.4s, #1.0
    fmov v1.4s, #1.0
    mrs x15, fpcr
    cmp x1, #1
    b.eq 2f
    b.hi 3f
1:  RUN18 NEON_OP
    sub x0, x0, #1
    cbnz x0, 1b
    ret
2:  RUN18 TOGGLED
    sub x0, x0, #1
    cbnz x0, 2b
    ret
3:  mrs x14, fpcr
    orr x12, x14, #0x3000000
    msr fpcr, x12
    RUN18 NEON_OP
    msr fpcr, x15
    sub x0, x0, #1
    cbnz x0, 3b
    ret

/* ---- Indirect dispatch hit path (§3 D-A) ------------------------------
   x0 iterations of a call through each path to a function that returns.
   Old: veneer -> GOT stub -> runtime stub (ldar slot, two record loads).
   New: veneer -> library stub (GOT cache base, ldr slot, ldp record). */
    .data
    .p2align 6
bench_cache: .space 4096 * 8
bench_record: .quad 0, 0
bench_got_runtime: .quad bench_runtime_old
bench_got_cache: .quad bench_cache
    .text

    KERNEL sr_bench_dispatch_prepare
    adrp x1, bench_record
    add x1, x1, :lo12:bench_record
    str w0, [x1]
    adrp x2, bench_target
    add x2, x2, :lo12:bench_target
    str x2, [x1, #8]
    lsr w3, w0, #1
    eor w3, w3, w0, lsr #13
    and w3, w3, #0xfff
    adrp x4, bench_cache
    add x4, x4, :lo12:bench_cache
    str x1, [x4, x3, lsl #3]
    ret

bench_target:
    ret

bench_veneer_old:
    b bench_stub_old
bench_stub_old:
    adrp x17, bench_got_runtime
    ldr x17, [x17, :lo12:bench_got_runtime]
    br x17
bench_runtime_old:
    mov x11, #0
    adrp x17, bench_cache
    add x17, x17, :lo12:bench_cache
    lsr w13, w16, #1
    eor w13, w13, w16, lsr #13
    and w13, w13, #0xfff
    add x17, x17, x13, lsl #3
    ldar x14, [x17]
    cbz x14, 9f
    ldr w12, [x14]
    sub w12, w12, w16
    cbnz w12, 9f
    ldr x14, [x14, #8]
    br x14
9:  brk #1

bench_veneer_new:
    b bench_stub_new
bench_stub_new:
    adrp x17, bench_got_cache
    lsr w13, w16, #1
    ldr x17, [x17, :lo12:bench_got_cache]
    eor w13, w13, w16, lsr #13
    and w13, w13, #0xfff
    ldr x14, [x17, x13, lsl #3]
    cbz x14, 9b
    ldp x12, x14, [x14]
    sub w12, w12, w16
    cbnz w12, 9b
    br x14

    .macro DISPATCH_LOOP name, veneer
    KERNEL \name
    stp x29, x30, [sp, #-16]!
    mov w16, w1
1:  bl \veneer
    sub x0, x0, #1
    cbnz x0, 1b
    ldp x29, x30, [sp], #16
    ret
    .endm

    DISPATCH_LOOP sr_bench_dispatch_old, bench_veneer_old
    DISPATCH_LOOP sr_bench_dispatch_new, bench_veneer_new

    KERNEL sr_bench_direct
    stp x29, x30, [sp, #-16]!
1:  bl bench_target
    sub x0, x0, #1
    cbnz x0, 1b
    ldp x29, x30, [sp], #16
    ret

    .section .note.GNU-stack,"",%progbits
