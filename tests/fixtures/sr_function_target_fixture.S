.arch armv8-a
.text
.p2align 2

.macro sr_frame
    nop
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    str w10, [x29, #16]
.endm

.global sr_target_fixture_guest_undefined
sr_target_fixture_guest_undefined:
    nop
    brk #0x8021
    .word 0x14001000

// Real native helper bodies: no abstract callee and no synthetic memory delta.
.global sr_target_fixture_native_helper
sr_target_fixture_native_helper:
    nop
    add w0, w0, #1
    mov w9, #0x28000000
    str w0, [x28, w9, uxtw]
    ret

.global sr_target_fixture_native_nested
sr_target_fixture_native_nested:
    sr_frame
    sub w27, w27, #4
    add x12, x28, w27, uxtw
    str w10, [x12]
    mov w10, #0x1808
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_native_helper
    add w27, w27, #4
    ldp x29, x30, [sp], #32
    ret

.global sr_target_fixture_native_helper_thumb
sr_target_fixture_native_helper_thumb:
    nop
    // ADDS updates source APSR; materialize it in the logical guest NZCV.
    adds w0, w0, #1
    mov w3, #0x28000000
    str w0, [x28, w3, uxtw]
    ret

.global sr_target_fixture_native_nested_thumb
sr_target_fixture_native_nested_thumb:
    sr_frame
    sub w27, w27, #4
    add x12, x28, w27, uxtw
    str w10, [x12]
    mov w3, #0x1841
    movk w3, #0x1400, lsl #16
    mov w10, #0x1807
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_native_helper_thumb
    add w27, w27, #4
    ldp x29, x30, [sp], #32
    ret

.global sr_target_fixture_native_fault_thumb
sr_target_fixture_native_fault_thumb:
    nop
    mov w3, #-1
.global sr_target_fixture_native_fault_thumb_access
sr_target_fixture_native_fault_thumb_access:
    ldr w0, [x28, w3, uxtw]
    ret

.global sr_target_fixture_native_fault
sr_target_fixture_native_fault:
    nop
    mov w9, #-1
.global sr_target_fixture_native_fault_access
sr_target_fixture_native_fault_access:
    ldr w0, [x28, w9, uxtw]
    ret

// Host ABI diagnostics: guest execution may change the physical FP controls.
.global sr_target_fixture_read_fpcr
sr_target_fixture_read_fpcr:
    mrs x0, fpcr
    ret
.global sr_target_fixture_read_fpsr
sr_target_fixture_read_fpsr:
    mrs x0, fpsr
    ret
.global sr_target_fixture_write_host_fpenv
sr_target_fixture_write_host_fpenv:
    msr fpcr, x0
    msr fpsr, x1
    ret

.global sr_target_fixture_fpenv_boundary
.type sr_target_fixture_fpenv_boundary, %function
sr_target_fixture_fpenv_boundary:
    sr_frame
    mov x16, #0xc00000
    msr fpcr, x16
    mov x16, #0x1f
    movk x16, #0x800, lsl #16
    msr fpsr, x16
    mov w16, #0x2000
    movk w16, #0x1400, lsl #16
    ldp x29, x30, [sp], #32
    b sr_target_fixture_function_stub
.size sr_target_fixture_fpenv_boundary, .-sr_target_fixture_fpenv_boundary

.global sr_target_fixture_fpenv_fault
sr_target_fixture_fpenv_fault:
    sr_frame
    mov x16, #0xc00000
    msr fpcr, x16
    mov x16, #0x1f
    movk x16, #0x800, lsl #16
    msr fpsr, x16
    brk #5
    .word 0x14001000

.global sr_target_fixture_fpenv_return
sr_target_fixture_fpenv_return:
    sr_frame
    mov x16, #0xc00000
    msr fpcr, x16
    mov x16, #0x1f
    movk x16, #0x800, lsl #16
    msr fpsr, x16
    ldp x29, x30, [sp], #32
    ret

.global sr_target_fixture_structure_fault_load
.type sr_target_fixture_structure_fault_load, %function
sr_target_fixture_structure_fault_load:
    sr_frame
    mov w2, #-1
.global sr_target_fixture_structure_fault_load_access
sr_target_fixture_structure_fault_load_access:
    ldr d8, [x28, w2, uxtw]
    brk #5
    .word 0x14001004
.size sr_target_fixture_structure_fault_load, .-sr_target_fixture_structure_fault_load

.global sr_target_fixture_structure_fault_store
.type sr_target_fixture_structure_fault_store, %function
sr_target_fixture_structure_fault_store:
    sr_frame
    mov w2, #-1
.global sr_target_fixture_structure_fault_store_access
sr_target_fixture_structure_fault_store_access:
    str d8, [x28, w2, uxtw]
    brk #5
    .word 0x14001004
.size sr_target_fixture_structure_fault_store, .-sr_target_fixture_structure_fault_store

.global sr_target_fixture_wrap_fault
.type sr_target_fixture_wrap_fault, %function
sr_target_fixture_wrap_fault:
    sr_frame
    mov w4, #-1
    add x4, x28, w4, uxtw
.global sr_target_fixture_wrap_fault_access
sr_target_fixture_wrap_fault_access:
    str w1, [x4, #420]
    brk #5
    .word 0x14001004
.size sr_target_fixture_wrap_fault, .-sr_target_fixture_wrap_fault

.global sr_target_fixture_mapped_alignment
.type sr_target_fixture_mapped_alignment, %function
sr_target_fixture_mapped_alignment:
    sr_frame
    add x12, x28, #0x402
.global sr_target_fixture_mapped_alignment_access
sr_target_fixture_mapped_alignment_access:
    brk #0x8022
    brk #5
    .word 0x14001004
.size sr_target_fixture_mapped_alignment, .-sr_target_fixture_mapped_alignment

.macro sr_return guest
    ldr w16, [x29, #16]
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 9f
    ldp x29, x30, [sp], #32
    ret
9:
    brk #5
    .word \guest
.endm

.global sr_target_fixture_return
.type sr_target_fixture_return, %function
sr_target_fixture_return:
    sr_frame
    add w0, w0, #1
    sr_return 0x14001004
.size sr_target_fixture_return, .-sr_target_fixture_return

.global sr_target_fixture_bounded_heap_load
.type sr_target_fixture_bounded_heap_load, %function
sr_target_fixture_bounded_heap_load:
    sr_frame
    ldr w0, [x28, w0, uxtw]
    sr_return 0x14001004
.size sr_target_fixture_bounded_heap_load, .-sr_target_fixture_bounded_heap_load

.global sr_target_fixture_bounded_stack_load
.type sr_target_fixture_bounded_stack_load, %function
sr_target_fixture_bounded_stack_load:
    sr_frame
    ldr w0, [x28, w27, uxtw]
    sr_return 0x14001004
.size sr_target_fixture_bounded_stack_load, .-sr_target_fixture_bounded_stack_load

.global sr_target_fixture_write_guest
.type sr_target_fixture_write_guest, %function
sr_target_fixture_write_guest:
    sr_frame
    movz w2, #0x3000
    movk w2, #0x1400, lsl #16
.global sr_target_fixture_write_guest_access
sr_target_fixture_write_guest_access:
    str w0, [x28, w2, uxtw]
    sr_return 0x14001004
.size sr_target_fixture_write_guest, .-sr_target_fixture_write_guest

.global sr_target_fixture_call
.type sr_target_fixture_call, %function
sr_target_fixture_call:
    sr_frame
    sub w27, w27, #4
    add x12, x28, w27, uxtw
    str w10, [x12]
    movz w10, #0x1008
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    add w0, w0, #1
    add x12, x28, w27, uxtw
    ldr w16, [x12]
    add w27, w27, #4
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 1f
    ldp x29, x30, [sp], #32
    ret
1:
    brk #5
    .word 0x1400100c
.size sr_target_fixture_call, .-sr_target_fixture_call

.global sr_target_fixture_large_frame_call
.type sr_target_fixture_large_frame_call, %function
sr_target_fixture_large_frame_call:
    sr_frame
    sub w27, w27, #4
    add x12, x28, w27, uxtw
    str w10, [x12]
    sub w27, w27, #256
    sub w27, w27, #256, lsl #12
    movz w10, #0x1008
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    add w27, w27, #256, lsl #12
    add w27, w27, #256
    add w27, w27, #4
    sr_return 0x1400100c
.size sr_target_fixture_large_frame_call, .-sr_target_fixture_large_frame_call

.global sr_target_fixture_scalar_exit_loop
.type sr_target_fixture_scalar_exit_loop, %function
sr_target_fixture_scalar_exit_loop:
    sr_frame
1:
    movz w10, #0x1008
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    cmp w0, #1
    b.ne 1b
    sr_return 0x1400100c
.size sr_target_fixture_scalar_exit_loop, .-sr_target_fixture_scalar_exit_loop

.global sr_target_fixture_many_calls
.type sr_target_fixture_many_calls, %function
sr_target_fixture_many_calls:
    sr_frame
    mov w19, #512
1:
    movz w10, #0x1008
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    subs w19, w19, #1
    b.ne 1b
    sr_return 0x1400100c
.size sr_target_fixture_many_calls, .-sr_target_fixture_many_calls

.global sr_target_fixture_dirty_order
.type sr_target_fixture_dirty_order, %function
sr_target_fixture_dirty_order:
    sr_frame
    mov w0, #1
    movz w2, #0x5000
    movk w2, #0x1400, lsl #16
    strb w0, [x28, w2, uxtw]
    sub w2, w2, #8192
    strb w0, [x28, w2, uxtw]
    add w2, w2, #4096
    strb w0, [x28, w2, uxtw]
    movz w10, #0x1008
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    mov w0, #2
    movz w2, #0x5000
    movk w2, #0x1400, lsl #16
    strb w0, [x28, w2, uxtw]
    sr_return 0x1400100c
.size sr_target_fixture_dirty_order, .-sr_target_fixture_dirty_order

.global sr_target_fixture_no_exit_loop
.type sr_target_fixture_no_exit_loop, %function
sr_target_fixture_no_exit_loop:
    sr_frame
1:
    movz w10, #0x1008
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    b 1b
.size sr_target_fixture_no_exit_loop, .-sr_target_fixture_no_exit_loop

.global sr_target_fixture_dynamic_call
.type sr_target_fixture_dynamic_call, %function
sr_target_fixture_dynamic_call:
    sr_frame
    sub w27, w27, #4
    add x12, x28, w27, uxtw
    str w10, [x12]
    movz w10, #0x1008
    movk w10, #0x1400, lsl #16
    movz w16, #0x1800
    movk w16, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    add x12, x28, w27, uxtw
    ldr w16, [x12]
    add w27, w27, #4
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 3f
    ldp x29, x30, [sp], #32
    ret
3:
    brk #5
    .word 0x1400100c
.size sr_target_fixture_dynamic_call, .-sr_target_fixture_dynamic_call

.macro sr_dynamic_boundary_call name, guest_return, failure_pc
.global \name
.type \name, %function
\name:
    sr_frame
    sub w27, w27, #4
    add x12, x28, w27, uxtw
    str w10, [x12]
    movz w16, #0x2000
    movk w16, #0x1400, lsl #16
    ldr w2, [x28, w16, uxtw]
    mov w16, w2
    movz w10, #\guest_return
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    add x12, x28, w27, uxtw
    ldr w16, [x12]
    add w27, w27, #4
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 1f
    ldp x29, x30, [sp], #32
    ret
1:
    brk #5
    .word \failure_pc
.size \name, .-\name
.endm

sr_dynamic_boundary_call sr_target_fixture_boundary_arm_call, 0x100c, 0x14001010
sr_dynamic_boundary_call sr_target_fixture_boundary_thumb_call, 0x1007, 0x14001008

.global sr_target_fixture_boundary_tail
.type sr_target_fixture_boundary_tail, %function
sr_target_fixture_boundary_tail:
    sr_frame
    movz w16, #0x2000
    movk w16, #0x1400, lsl #16
    ldr w2, [x28, w16, uxtw]
    mov w16, w2
    ldp x29, x30, [sp], #32
    b sr_target_fixture_function_stub
.size sr_target_fixture_boundary_tail, .-sr_target_fixture_boundary_tail

.global sr_target_fixture_unowned_dynamic_call
.type sr_target_fixture_unowned_dynamic_call, %function
sr_target_fixture_unowned_dynamic_call:
    sr_frame
    movz w10, #0x1008
    movk w10, #0x1400, lsl #16
    movz w16, #0xdead
    movk w16, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    brk #5
    .word 0x1400100c
.size sr_target_fixture_unowned_dynamic_call, .-sr_target_fixture_unowned_dynamic_call

.global sr_target_fixture_dynamic_fetch
.type sr_target_fixture_dynamic_fetch, %function
sr_target_fixture_dynamic_fetch:
    sr_frame
    movz w16, #0x2000
    movk w16, #0x1400, lsl #16
    ldr w2, [x28, w16, uxtw]
    mov w16, w2
    movz w10, #0x1008
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    brk #5
    .word 0x1400100c
.size sr_target_fixture_dynamic_fetch, .-sr_target_fixture_dynamic_fetch

.global sr_target_fixture_dynamic_fetch_thumb_call
.type sr_target_fixture_dynamic_fetch_thumb_call, %function
sr_target_fixture_dynamic_fetch_thumb_call:
    sr_frame
    movz w16, #0x2000
    movk w16, #0x1400, lsl #16
    ldr w2, [x28, w16, uxtw]
    mov w16, w2
    movz w10, #0x1005
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_function_stub
    brk #5
    .word 0x14001008
.size sr_target_fixture_dynamic_fetch_thumb_call, .-sr_target_fixture_dynamic_fetch_thumb_call

.global sr_target_fixture_dynamic_fetch_jump
.type sr_target_fixture_dynamic_fetch_jump, %function
sr_target_fixture_dynamic_fetch_jump:
    sr_frame
    movz w16, #0x2000
    movk w16, #0x1400, lsl #16
    ldr w2, [x28, w16, uxtw]
    mov w16, w2
    bl sr_target_fixture_function_stub
    brk #5
    .word 0x14001008
.size sr_target_fixture_dynamic_fetch_jump, .-sr_target_fixture_dynamic_fetch_jump

.global sr_target_fixture_dynamic_fetch_load_pc
.type sr_target_fixture_dynamic_fetch_load_pc, %function
sr_target_fixture_dynamic_fetch_load_pc:
    sr_frame
    movz w16, #0x2000
    movk w16, #0x1400, lsl #16
    ldr w16, [x28, w16, uxtw]
    bl sr_target_fixture_function_stub
    brk #5
    .word 0x14001008
.size sr_target_fixture_dynamic_fetch_load_pc, .-sr_target_fixture_dynamic_fetch_load_pc

.global sr_target_fixture_tail
.type sr_target_fixture_tail, %function
sr_target_fixture_tail:
    sr_frame
    ldp x29, x30, [sp], #32
    b sr_target_fixture_function_stub
.size sr_target_fixture_tail, .-sr_target_fixture_tail

// Continuation labels are ordinary instruction addresses, without entry NOPs.
.global sr_fc_fixture_add
.set sr_fc_fixture_add, sr_target_fixture_native_helper+4
.global sr_fc_fixture_mov
.set sr_fc_fixture_mov, sr_target_fixture_native_fault+4

// Keep the current SR frame and clobber the physical BL link before a
// cross-owner continuation. The architectural return is in the SR frame.
.macro sr_continuation_entry name, target
.global \name
\name:
    sr_frame
    bl .Lcontinuation_host_link
    b \target
.endm
sr_continuation_entry sr_target_fixture_continuation_add, sr_fc_fixture_add
sr_continuation_entry sr_target_fixture_continuation_mov, sr_fc_fixture_mov
.Lcontinuation_host_link:
    ret

.global sr_target_fixture_continuation_bad_sp
sr_target_fixture_continuation_bad_sp:
    sr_frame
    sub sp, sp, #16
    b sr_fc_fixture_add
.global sr_target_fixture_continuation_bad_link
sr_target_fixture_continuation_bad_link:
    sr_frame
    mov w10, #0x1008
    movk w10, #0x1400, lsl #16
    b sr_fc_fixture_add

.global sr_target_fixture_continuation_nested
sr_target_fixture_continuation_nested:
    sr_frame
    sub w27, w27, #4
    add x12, x28, w27, uxtw
    str w10, [x12]
    mov w10, #0x1008
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_continuation_add
    add w0, w0, #1
    add x12, x28, w27, uxtw
    ldr w16, [x12]
    add w27, w27, #4
    ldp x29, x30, [sp], #32
    ret

.global sr_target_fixture_svc_import
.type sr_target_fixture_svc_import, %function
sr_target_fixture_svc_import:
    sr_frame
    sub w27, w27, #4
    add x12, x28, w27, uxtw
    str w10, [x12]
    bl sr_target_fixture_svc_stub
.global sr_target_fixture_svc_call_return
sr_target_fixture_svc_call_return:
    movz w10, #0x100c
    movk w10, #0x1400, lsl #16
    bl sr_target_fixture_import_stub
    add x12, x28, w27, uxtw
    ldr w16, [x12]
    add w27, w27, #4
    ldr w17, [x29, #16]
    eor w17, w17, w16
    cbnz w17, 2f
    ldp x29, x30, [sp], #32
    ret
2:
    brk #5
    .word 0x1400100c
.size sr_target_fixture_svc_import, .-sr_target_fixture_svc_import

.global sr_target_fixture_function_stub
.type sr_target_fixture_function_stub, %function
sr_target_fixture_function_stub:
    brk #0x8b30
.size sr_target_fixture_function_stub, .-sr_target_fixture_function_stub

.global sr_target_fixture_svc_stub
.type sr_target_fixture_svc_stub, %function
sr_target_fixture_svc_stub:
    brk #0x8b30
.size sr_target_fixture_svc_stub, .-sr_target_fixture_svc_stub

.global sr_target_fixture_import_stub
.type sr_target_fixture_import_stub, %function
sr_target_fixture_import_stub:
    brk #0x8b30
.size sr_target_fixture_import_stub, .-sr_target_fixture_import_stub

/* Product-style dynamic aliases used by the image patching contract tests. */
.global sr_f_14001000
.set sr_f_14001000, sr_target_fixture_return
.global sr_f_14001004
.set sr_f_14001004, sr_target_fixture_call
.global sr_f_14001008
.set sr_f_14001008, sr_target_fixture_tail
.global sr_f_1400100c
.set sr_f_1400100c, sr_target_fixture_svc_import
.global sr_f_14001010
.set sr_f_14001010, sr_target_fixture_dynamic_call
.global sr_f_14001014
.set sr_f_14001014, sr_target_fixture_unowned_dynamic_call

.section .note.GNU-stack,"",%progbits
