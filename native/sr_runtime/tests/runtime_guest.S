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

    .macro SR_RETURN guest_pc
    ldr w16, [x29, #16]
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 991f
    ldp x29, x30, [sp], #32
    ret
991:
    brk #SR_TRAP_RET_MISMATCH
    .word \guest_pc
    .endm

    /* Own pages: feature-variant tests make this text writable. */
    .balign 65536
    .global runtime_guest_text_begin
    .hidden runtime_guest_text_begin
runtime_guest_text_begin:

    SR_BEGIN runtime_guest_arm
    add w0, w0, w1
    SR_RETURN 0x10001008
runtime_guest_arm_end:
    .size runtime_guest_arm, .-runtime_guest_arm

/* Deliberately return without a template commit: the reverse-entry boundary
   owns observation even when a callee made no full FPSCR read. */
    SR_BEGIN runtime_guest_lazy_status
    mov w11, #1
    str w11, [x15, #SR_CTX_FP_STATE]
    fmov s16, #1.0
    fmov s17, wzr
    fdiv s16, s16, s17
    SR_RETURN 0x10001100
runtime_guest_lazy_status_end:
    .size runtime_guest_lazy_status, .-runtime_guest_lazy_status

/* r0 = AND operands' flags after "TST r0, r1" that keeps the entry C and V
   (entry NZCV in r2 bits 3:0), as the logical-S template rebuilds them; r1 =
   the same value read from x13, which the rebuild leaves behind. The three
   words at runtime_guest_flag_window are FlagM rule R1's baseline. */
    SR_BEGIN runtime_guest_flag_rebuild
    lsl w12, w2, #28
    msr nzcv, x12
    mrs x14, nzcv
    tst w0, w1
    .global runtime_guest_flag_window
    .hidden runtime_guest_flag_window
runtime_guest_flag_window:
    mrs x13, nzcv
    bfxil x13, x14, #0, #30
    msr nzcv, x13
    mrs x0, nzcv
    lsr x0, x0, #28
    lsr x1, x13, #28
    SR_RETURN 0x10001808
runtime_guest_flag_rebuild_end:
    .size runtime_guest_flag_rebuild, .-runtime_guest_flag_rebuild

    SR_BEGIN runtime_guest_thumb
    eor w0, w0, w1
    SR_RETURN 0x10002008
runtime_guest_thumb_end:
    .size runtime_guest_thumb, .-runtime_guest_thumb

    SR_BEGIN runtime_guest_trampoline
    add w0, w0, #7
    SR_RETURN 0x10003008
runtime_guest_trampoline_end:
    .size runtime_guest_trampoline, .-runtime_guest_trampoline

    SR_BEGIN runtime_guest_dispatch_caller
    movz w10, #0x4020
    movk w10, #0x1000, lsl #16
    movz w16, #0x3000
    movk w16, #0x1000, lsl #16
    bl sr_dispatch_call
    SR_RETURN 0x10004020
runtime_guest_dispatch_caller_end:
    .size runtime_guest_dispatch_caller, .-runtime_guest_dispatch_caller

    SR_BEGIN runtime_guest_bad_return
    mov w16, wzr
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 1f
    ldp x29, x30, [sp], #32
    ret
1:
    brk #SR_TRAP_RET_MISMATCH
    .word 0x10005010
runtime_guest_bad_return_end:
    .size runtime_guest_bad_return, .-runtime_guest_bad_return

    SR_BEGIN runtime_guest_fault_caller
    movz w10, #0x5f04
    movk w10, #0x1000, lsl #16
    bl runtime_guest_fault
    SR_RETURN 0x10005f04
runtime_guest_fault_caller_end:
    .size runtime_guest_fault_caller, .-runtime_guest_fault_caller

    SR_BEGIN runtime_guest_fault
    ldr w0, [x28, #16]
    SR_RETURN 0x10006008
runtime_guest_fault_end:
    .size runtime_guest_fault, .-runtime_guest_fault

    SR_BEGIN runtime_guest_alignment_fault
    movz w2, #1
    movk w2, #2, lsl #16
    add x12, x28, w2, uxtw
    brk #SR_MEMORY_ALIGNMENT_BRK
    .word 0x10006044
runtime_guest_alignment_fault_end:
    .size runtime_guest_alignment_fault, .-runtime_guest_alignment_fault

    SR_BEGIN runtime_guest_undefined_fault
    brk #SR_GUEST_UNDEFINED_BRK
    .word 0x10006084
runtime_guest_undefined_fault_end:
    .size runtime_guest_undefined_fault, .-runtime_guest_undefined_fault

    SR_BEGIN runtime_guest_mapped_alignment_fault
    movz w2, #1
    movk w2, #2, lsl #16
    add x12, x28, w2, uxtw
    /* No guest-PC word follows: the host map names the PC. */
    brk #SR_MAPPED_ALIGNMENT_BRK
runtime_guest_mapped_alignment_fault_end:
    .size runtime_guest_mapped_alignment_fault, .-runtime_guest_mapped_alignment_fault

    SR_BEGIN runtime_guest_dispatch_miss
    movz w10, #0x7020
    movk w10, #0x1000, lsl #16
    movz w16, #0x5678
    movk w16, #0x1234, lsl #16
    bl sr_dispatch_call
    SR_RETURN 0x10007020
runtime_guest_dispatch_miss_end:
    .size runtime_guest_dispatch_miss, .-runtime_guest_dispatch_miss

    SR_BEGIN runtime_guest_dispatch_mismatch
    movz w10, #0x8020
    movk w10, #0x1000, lsl #16
    movz w16, #0x2000
    movk w16, #0x1000, lsl #16
    bl sr_dispatch_call
    SR_RETURN 0x10008020
runtime_guest_dispatch_mismatch_end:
    .size runtime_guest_dispatch_mismatch, .-runtime_guest_dispatch_mismatch

    SR_BEGIN runtime_guest_svc
    mov w22, #41
    mov w16, #7
    bl sr_svc
    SR_RETURN 0x10009010
runtime_guest_svc_end:
    .size runtime_guest_svc, .-runtime_guest_svc

    SR_BEGIN runtime_guest_resume_a
    sub sp, sp, #48
    ldr x17, [x15, #SR_CTX_SHADOW_STACK]
    str x17, [sp, #0]
    mov w17, #1
    str w17, [sp, #8]
    str w27, [sp, #12]
    adrp x17, runtime_resume_function
    add x17, x17, :lo12:runtime_resume_function
    str x17, [sp, #16]
    mov x17, sp
    str x17, [sp, #24]
    str x29, [sp, #32]
    str x17, [x15, #SR_CTX_SHADOW_STACK]
    movz w10, #0xa040
    movk w10, #0x1000, lsl #16
    movz w16, #0xb000
    movk w16, #0x1000, lsl #16
    bl sr_dispatch_call
    brk #SR_TRAP_INDIRECT_MISS
    .word 0x1000a040
    .global runtime_guest_resume_pad
runtime_guest_resume_pad:
    ldr x17, [sp, #0]
    str x17, [x15, #SR_CTX_SHADOW_STACK]
    add w0, w0, #1
    add sp, sp, #48
    SR_RETURN 0x1000a100
runtime_guest_resume_a_end:
    .size runtime_guest_resume_a, .-runtime_guest_resume_a

    SR_BEGIN runtime_guest_resume_b
    mov w0, #42
    movz w16, #0xa101
    movk w16, #0x1000, lsl #16
    b sr_resume
runtime_guest_resume_b_end:
    .size runtime_guest_resume_b, .-runtime_guest_resume_b

    SR_BEGIN runtime_guest_eh_cross
    movz w16, #0xa101
    movk w16, #0x1000, lsl #16
    b sr_resume
runtime_guest_eh_cross_end:
    .size runtime_guest_eh_cross, .-runtime_guest_eh_cross

    .macro SR_INIT name, id, guest_pc
    SR_BEGIN \name
    movz w11, #0x0200
    movk w11, #0x1000, lsl #16
    add x11, x28, x11
    ldr w12, [x11]
    add w13, w12, #1
    str w13, [x11]
    add x14, x11, #4
    mov w13, #\id
    str w13, [x14, x12, lsl #2]
    SR_RETURN \guest_pc
\name\()_end:
    .size \name, .-\name
    .endm

    SR_INIT runtime_guest_init1, 1, 0x1000d010
    SR_INIT runtime_guest_init2, 2, 0x1000e010
    SR_INIT runtime_guest_init3, 3, 0x1000f010

    SR_BEGIN runtime_guest_cross_to_b
    movz w10, #0xf820
    movk w10, #0x1000, lsl #16
    movz w16, #0x2000
    movk w16, #0x1001, lsl #16
    bl sr_dispatch_call
    SR_RETURN 0x1000f820
runtime_guest_cross_to_b_end:
    .size runtime_guest_cross_to_b, .-runtime_guest_cross_to_b


    /* SR-C4 catch-owner frame, identical to the emitter's catch_push_lines. */
    .macro SR_CATCH_PUSH descriptor
    sub sp, sp, #48
    ldr x17, [x15, #48]
    str x17, [sp]
    mov w17, #1
    stp w17, w27, [sp, #8]
    adrp x17, \descriptor
    add x17, x17, :lo12:\descriptor
    str x17, [sp, #16]
    mov x17, sp
    stp x17, x29, [sp, #24]
    str xzr, [sp, #40]
    str x17, [x15, #48]
    .endm

    .macro SR_CATCH_POP
    ldur x17, [x29, #-48]
    str x17, [x15, #48]
    mov sp, x29
    .endm

    .macro SR_MOV32 reg, value
    movz \reg, #((\value) & 0xffff)
    movk \reg, #((\value) >> 16), lsl #16
    .endm

    /* setjmp owner: w0 = env, w1 = mode (0 plain, 1 across a boundary,
       2 across a signal boundary).  Returns r0 = the longjmp value and
       r1 = a checksum of guest r4-r11 and d8. */
    SR_BEGIN runtime_guest_setjmp_owner
    SR_CATCH_PUSH runtime_setjmp_function
    mov w19, #0x11
    mov w20, #0x22
    mov w21, #0x33
    mov w22, #0x44
    mov w23, #0x55
    mov w24, w1
    mov w25, w0
    mov w26, #0x88
    movz x13, #0x1234
    fmov d4, x13
    mov w1, #1
    SR_MOV32 w10, 0x1000f980
    bl sr_setjmp
    .global runtime_guest_setjmp_pad
runtime_guest_setjmp_pad:
    cbnz w0, 2f
    mov w0, w25
    mov w1, w24
    SR_MOV32 w10, 0x1000f9a0
    SR_MOV32 w16, 0x1000fa00
    bl sr_dispatch_call
    brk #SR_TRAP_INDIRECT_MISS
    .word 0x1000f9a0
2:
    eor w1, w19, w20
    eor w1, w1, w21
    eor w1, w1, w22
    eor w1, w1, w23
    eor w1, w1, w26
    fmov x13, d4
    eor w1, w1, w13
    SR_CATCH_POP
    SR_RETURN 0x1000f9f0
runtime_guest_setjmp_owner_end:
    .size runtime_guest_setjmp_owner, .-runtime_guest_setjmp_owner

    /* Clobbers every guest callee-saved register, then continues to the
       longjmp caller directly or through a host re-entry. */
    SR_BEGIN runtime_guest_setjmp_middle
    mov w19, #0
    mov w20, #0
    mov w21, #0
    mov w22, #0
    mov w23, #0
    mov w26, #0
    fmov d4, xzr
    cbnz w1, 1f
    SR_MOV32 w10, 0x1000fa40
    SR_MOV32 w16, 0x1000fb00
    bl sr_dispatch_call
    brk #SR_TRAP_INDIRECT_MISS
    .word 0x1000fa40
1:
    str w27, [x15, #SR_CTX_GUEST_SP]
    bl runtime_test_reenter
    brk #SR_TRAP_INDIRECT_MISS
    .word 0x1000fa60
runtime_guest_setjmp_middle_end:
    .size runtime_guest_setjmp_middle, .-runtime_guest_setjmp_middle

    /* siglongjmp(env = w0, 7) through the test's native longjmp thunk. */
    SR_BEGIN runtime_guest_longjmp_caller
    mov w1, #7
    bl runtime_test_longjmp
    brk #SR_TRAP_INDIRECT_MISS
    .word 0x1000fb10
runtime_guest_longjmp_caller_end:
    .size runtime_guest_longjmp_caller, .-runtime_guest_longjmp_caller

    /* Calls the boundary personality as the guest unwinder would. */
    SR_BEGIN runtime_guest_eh_boundary
    SR_MOV32 w10, 0x1000fc20
    SR_MOV32 w16, SR_EH_BOUNDARY_PERSONALITY
    bl sr_dispatch_call
    SR_RETURN 0x1000fc20
runtime_guest_eh_boundary_end:
    .size runtime_guest_eh_boundary, .-runtime_guest_eh_boundary

    .global runtime_guest_library_b_begin
    .hidden runtime_guest_library_b_begin
runtime_guest_library_b_begin:
    SR_INIT runtime_guest_init4, 4, 0x10011010

    SR_BEGIN runtime_guest_b_add
    add w0, w0, #31
    SR_RETURN 0x10012008
runtime_guest_b_add_end:
    .size runtime_guest_b_add, .-runtime_guest_b_add

    SR_BEGIN runtime_guest_cross_to_a
    movz w10, #0x3020
    movk w10, #0x1001, lsl #16
    movz w16, #0x3000
    movk w16, #0x1000, lsl #16
    bl sr_dispatch_call
    SR_RETURN 0x10013020
runtime_guest_cross_to_a_end:
    .size runtime_guest_cross_to_a, .-runtime_guest_cross_to_a

    SR_BEGIN runtime_guest_b_bad_return
    mov w16, wzr
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 1f
    ldp x29, x30, [sp], #32
    ret
1:
    brk #SR_TRAP_RET_MISMATCH
    .word 0x10014010
runtime_guest_b_bad_return_end:
    .size runtime_guest_b_bad_return, .-runtime_guest_b_bad_return

    SR_BEGIN runtime_guest_hostcall_caller
    mov w16, w0
    mov w0, w1
    movz w10, #0x5020
    movk w10, #0x1001, lsl #16
    bl sr_dispatch_call
    SR_RETURN 0x10015020
runtime_guest_hostcall_caller_end:
    .size runtime_guest_hostcall_caller, .-runtime_guest_hostcall_caller

    // Same guest-register/plain-ret convention as native import thunks.
    SR_BEGIN runtime_guest_import_native
    add w0, w0, w1
    add w0, w0, w2
    add w0, w0, w3
    add x9, x28, w27, uxtw
    ldp w2, w3, [x9]
    add w0, w0, w2
    add w0, w0, w3
    mov w1, #0x5678
    ldp x29, x30, [sp], #32
    ret
runtime_guest_import_native_end:
    .size runtime_guest_import_native, .-runtime_guest_import_native

    SR_BEGIN runtime_guest_import_landing
    ret
runtime_guest_import_landing_end:
    .size runtime_guest_import_landing, .-runtime_guest_import_landing

/* r0 = record {r0-r3, target, tail, out r0-r3, out NZCV, changed}. Calls the
   target, or tail-jumps to it from a nested frame, with every other guest
   register and flag set to a known value; changed collects differences in
   r4-r12, sp, lr and d0/d1. */
    SR_BEGIN runtime_guest_kuser_caller
    str x27, [x29, #24]
    mov w20, w0
    add x11, x28, w0, uxtw
    ldp w16, w12, [x11, #16]
    ldp w2, w3, [x11, #8]
    ldp w0, w1, [x11]
    mov w19, #0x104
    mov w21, #0x106
    mov w22, #0x107
    mov w23, #0x108
    mov w24, #0x109
    mov w25, #0x10a
    mov w26, #0x10b
    mov w9, #0x10c
    movi v0.16b, #0x5a
    SR_MOV32 w10, 0x10015a20
    mov w11, #0x50000000
    msr nzcv, x11
    cbnz w12, 1f
    bl sr_dispatch_call
    b 2f
1:
    bl 3f
2:
    mrs x14, nzcv
    add x11, x28, w20, uxtw
    stp w0, w1, [x11, #24]
    stp w2, w3, [x11, #32]
    lsr w14, w14, #28
    str w14, [x11, #40]
    eor w12, w19, #0x100
    eor w12, w12, #4
    mov w13, #0x106
    eor w13, w13, w21
    orr w12, w12, w13
    mov w13, #0x107
    eor w13, w13, w22
    orr w12, w12, w13
    mov w13, #0x108
    eor w13, w13, w23
    orr w12, w12, w13
    mov w13, #0x109
    eor w13, w13, w24
    orr w12, w12, w13
    mov w13, #0x10a
    eor w13, w13, w25
    orr w12, w12, w13
    mov w13, #0x10b
    eor w13, w13, w26
    orr w12, w12, w13
    mov w13, #0x10c
    eor w13, w13, w9
    orr w12, w12, w13
    ldr w13, [x29, #24]
    eor w13, w13, w27
    orr w12, w12, w13
    SR_MOV32 w13, 0x10015a20
    eor w13, w13, w10
    orr w12, w12, w13
    movi v1.16b, #0x5a
    eor v1.16b, v1.16b, v0.16b
    umaxv b1, v1.16b
    umov w13, v1.b[0]
    orr w12, w12, w13
    str w12, [x11, #44]
    SR_RETURN 0x10015a20
3:
    b sr_dispatch_jump
runtime_guest_kuser_caller_end:
    .size runtime_guest_kuser_caller, .-runtime_guest_kuser_caller

/* r0 = cell, r1 = rounds, r2 = target; adds 1 to the 32-bit cell per round
   through cmpxchg, or through an exclusive pair as translated LDREX/STREX
   uses when the target is 0. */
    SR_BEGIN runtime_guest_kuser_counter
    mov w19, w0
    mov w20, w1
    mov w21, w2
1:
    cbz w21, 2f
    ldr w0, [x28, w19, uxtw]
    add w1, w0, #1
    mov w2, w19
    mov w16, w21
    SR_MOV32 w10, 0x10015b20
    bl sr_dispatch_call
    b.cc 1b
    b 3f
2:
    add x12, x28, w19, uxtw
4:
    ldaxr w11, [x12]
    add w11, w11, #1
    stlxr w13, w11, [x12]
    cbnz w13, 4b
3:
    subs w20, w20, #1
    b.ne 1b
    SR_RETURN 0x10015b20
runtime_guest_kuser_counter_end:
    .size runtime_guest_kuser_counter, .-runtime_guest_kuser_counter

    .global runtime_guest_text_end
    .hidden runtime_guest_text_end
runtime_guest_text_end:
    .balign 65536

    .section .data.rel.ro,"aw",%progbits
    .p2align 3
    .hidden runtime_resume_pads
runtime_resume_pads:
    .word 0x1000a101
    .word 0
    .xword runtime_guest_resume_pad
    .hidden runtime_resume_function
runtime_resume_function:
    .word 0x1000a000
    .word 0x1000a200
    .word 1
    .word 0
    .xword runtime_resume_pads

    .hidden runtime_setjmp_pads
runtime_setjmp_pads:
    .word 0x1000f980
    .word 0
    .xword runtime_guest_setjmp_pad
    .hidden runtime_setjmp_function
runtime_setjmp_function:
    .word 0x1000f900
    .word 0x1000fa00
    .word 1
    .word 0
    .xword runtime_setjmp_pads

    .text
    /* Native stand-ins for the D3 siglongjmp thunk and a host call that
       re-enters guest code. */
    .global runtime_test_longjmp
    .type runtime_test_longjmp, %function
runtime_test_longjmp:
    mov w2, w1
    mov w1, w0
    mov x0, x15
    b runtime_test_longjmp_c
    .size runtime_test_longjmp, .-runtime_test_longjmp

    .global runtime_test_reenter
    .type runtime_test_reenter, %function
runtime_test_reenter:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl runtime_test_reenter_c
    ldp x29, x30, [sp], #16
    ret
    .size runtime_test_reenter, .-runtime_test_reenter

    .section .note.GNU-stack,"",%progbits

    .text
    .global runtime_test_invoke_native_thunk
    .global sr_library_tables_anchor
    .set sr_library_tables_anchor, runtime_guest_text_begin
    .type runtime_test_invoke_native_thunk, %function
runtime_test_invoke_native_thunk:
    mov w10, w0
    b runtime_test_native_thunk
    .size runtime_test_invoke_native_thunk, .-runtime_test_invoke_native_thunk
    .global runtime_test_native_thunk
    .type runtime_test_native_thunk, %function
runtime_test_native_thunk:
    brk #SR_TRAP_HANDLE_INVALID
    ret
    .size runtime_test_native_thunk, .-runtime_test_native_thunk
