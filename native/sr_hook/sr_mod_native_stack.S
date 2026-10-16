/* Native AAPCS64 stack switch. Both stacks retain full-width native pointers.
   The callback is ordinary native code, not a translated ARM32 entry. */
.text
.p2align 2
.global sr_mod_native_stack_call
.hidden sr_mod_native_stack_call
.type sr_mod_native_stack_call, %function
sr_mod_native_stack_call:
    .cfi_startproc
    stp x19, x30, [sp, #-16]!
    .cfi_def_cfa_offset 16
    .cfi_offset x19, -16
    .cfi_offset x30, -8
    mov x19, sp
    .cfi_def_cfa x19, 16
    mov x16, x0
    mov x0, x1
    mov sp, x2
    blr x16
    mov sp, x19
    ldp x19, x30, [sp], #16
    .cfi_def_cfa sp, 0
    .cfi_restore x19
    .cfi_restore x30
    ret
    .cfi_endproc
.size sr_mod_native_stack_call, .-sr_mod_native_stack_call
.section .note.GNU-stack,"",%progbits
