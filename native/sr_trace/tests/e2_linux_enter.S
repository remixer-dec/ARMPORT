/* A host test entry, not a translated product function. Exercises the exact
   160-byte D2 frame and the opt-in diagnostic thunk emitted by E2. */
    .text
    .global sr_e2_fixture_enter
    .type sr_e2_fixture_enter, %function
sr_e2_fixture_enter:
    sub sp, sp, #160
    stp x29, x30, [sp]
    stp x15, x10, [sp, #16]
    stp x27, x28, [sp, #32]
    stp q4, q5, [sp, #64]
    stp q6, q7, [sp, #96]
    mov x29, sp
    mov x15, x0
    mov x28, x1
    mov w27, #1024
    mov w10, #4
    movk w10, #0x1100, lsl #16
    mov w0, #41
    movi v4.16b, #0x5a
    movi v5.16b, #0x5a
    movi v6.16b, #0x5a
    movi v7.16b, #0x5a
    bl sr_e2_fixture_thunk
    mov w2, #0x5a5a
    movk w2, #0x5a5a, lsl #16
    umov w1, v4.s[0]
    cmp w1, w2
    b.ne 1f
    umov w1, v5.s[0]
    cmp w1, w2
    b.ne 1f
    umov w1, v6.s[0]
    cmp w1, w2
    b.ne 1f
    umov w1, v7.s[0]
    cmp w1, w2
    b.eq 2f
1:  mov w0, #-1
2:  ldp q4, q5, [sp, #64]
    ldp q6, q7, [sp, #96]
    ldp x27, x28, [sp, #32]
    ldp x15, x10, [sp, #16]
    ldp x29, x30, [sp]
    add sp, sp, #160
    ret
    .size sr_e2_fixture_enter, .-sr_e2_fixture_enter
    .section .note.GNU-stack,"",%progbits
