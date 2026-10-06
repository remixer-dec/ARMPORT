/* SR-W0 synthetic recompiled caller, linked into the libMBExpMobile.so proof.
   It enters the generated hidden import thunks exactly as translated code
   does: w0-w3 hold guest arguments, w27 the guest sp (further arguments are
   already stored there), x28 the window base, and x15 the thread context.

   uint32_t sr_w0_guest_call(uint32_t thunk, const uint32_t core[4],
                             uint32_t guest_sp, void *window, void *context); */

    .arch armv8-a
    .text
    .p2align 2

    .global sr_w0_guest_call
    .type sr_w0_guest_call, %function
sr_w0_guest_call:
    stp x29, x30, [sp, #-96]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    mov w9, w0
    mov x10, x1
    mov w27, w2
    mov x28, x3
    mov x15, x4
    ldp w0, w1, [x10]
    ldp w2, w3, [x10, #8]
    cbz w9, 1f
    cmp w9, #1
    b.eq 2f
    cmp w9, #2
    b.eq 3f
    mov w0, #-1
    b 9f
1:
    bl sr_thunk_glTexImage2D
    b 9f
2:
    bl sr_thunk_glCompressedTexImage2D
    b 9f
3:
    bl sr_thunk_glBufferData
9:
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp x29, x30, [sp], #96
    ret
    .size sr_w0_guest_call, .-sr_w0_guest_call

    .section .note.GNU-stack,"",%progbits
