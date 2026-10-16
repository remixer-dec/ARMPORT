/* SR-M1 shared hook trampoline code.  See sr_hook.h for the contract and
   sr_hook.c for the record layout (SR_HOOK_* offsets below). */

#include "sr_runtime.h"

#define SR_HOOK_FUNCTION 0
#define SR_HOOK_NEXT 8
#define SR_HOOK_WINDOW 16
#define SR_SHADOW_KIND_BOUNDARY 2
#define SR_SHADOW_KIND_HOOK 4

    .arch armv8-a
    .text
    .p2align 2

/* Entered from a per-hook entry stub with x17 = the hook record, exactly as
   the recompiled original would be entered: w0-w3 arguments, w27 ARM32 sp,
   x28 window, x15 context, w10 ARM32 lr, x30 host return.

   Frame (192 bytes):
     0   x29, x30
     16  x15, x27
     32  x28, x17 (record)
     48  q4-q7
     112 fpcr
     120 w10, the ARM32 return address (sr_mod_hook_guest_return)
     128 hook shadow record (48 bytes): link, kind/guest sp, function,
         host sp/fp, reserved = record */
    .global sr_hook_entry_common
    .hidden sr_hook_entry_common
    .type sr_hook_entry_common, %function
sr_hook_entry_common:
    stp x29, x30, [sp, #-192]!
    mov x29, sp
    stp x15, x27, [sp, #16]
    stp x28, x17, [sp, #32]
    stp q4, q5, [sp, #48]
    stp q6, q7, [sp, #80]
    mrs x16, fpcr
    str x16, [sp, #112]
    str w10, [sp, #120]
    add x16, sp, #128
    ldr x14, [x15, #SR_CTX_SHADOW_STACK]
    str x14, [x16]
    mov w14, #SR_SHADOW_KIND_HOOK
    stp w14, w27, [x16, #8]
    str xzr, [x16, #16]
    mov x14, sp
    stp x14, x29, [x16, #24]
    str x17, [x16, #40]
    str x16, [x15, #SR_CTX_SHADOW_STACK]
    /* Publish the live ARM32 sp as import thunks do: guest calls from the
       hook body (sr_call_guest) must build frames below it. */
    str w27, [x15, #SR_CTX_GUEST_SP]
    ldr x16, [x17, #SR_HOOK_FUNCTION]
    blr x16
    ldp x15, x27, [sp, #16]
    ldr x28, [sp, #32]
    ldr x14, [sp, #128]
    str x14, [x15, #SR_CTX_SHADOW_STACK]
    ldr x16, [sp, #112]
    msr fpcr, x16
    ldp q4, q5, [sp, #48]
    ldp q6, q7, [sp, #80]
    lsr x1, x0, #32
    mov w0, w0
    ldp x29, x30, [sp], #192
    ret
    .size sr_hook_entry_common, .-sr_hook_entry_common

/* Entered from a per-hook `original` stub with x17 = the hook record, as an
   ordinary AArch64 function of (w0, w1, w2, w3) returning (r1 << 32) | r0.
   Recovers the ARM32 state of the innermost call of this hook on this
   thread, enters `next` with the ARM32 stack unchanged and the native-caller
   return sentinel as ARM32 lr, under a host-boundary shadow record.

   Frame (272 bytes):
     0   x29, x30
     16  x19-x28
     96  d8-d15
     160 w0-w3
     176 record, context
     192 caller fpcr
     208 boundary shadow record (48 bytes) */
    .global sr_hook_original_common
    .hidden sr_hook_original_common
    .type sr_hook_original_common, %function
sr_hook_original_common:
    stp x29, x30, [sp, #-272]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    stp d8, d9, [sp, #96]
    stp d10, d11, [sp, #112]
    stp d12, d13, [sp, #128]
    stp d14, d15, [sp, #144]
    stp w0, w1, [sp, #160]
    stp w2, w3, [sp, #168]
    str x17, [sp, #176]
    bl sr_rt_thread_context_current
    cbz x0, 9f
    mov x15, x0
    str x15, [sp, #184]
    ldr x17, [sp, #176]
    /* The innermost hook shadow record that this hook pushed. */
    ldr x16, [x15, #SR_CTX_SHADOW_STACK]
1:
    cbz x16, 5f
    ldr w14, [x16, #8]
    cmp w14, #SR_SHADOW_KIND_HOOK
    b.ne 2f
    ldr x13, [x16, #40]
    cmp x13, x17
    b.eq 3f
2:
    ldr x16, [x16]
    b 1b
5:
    /* No hooked call of this hook is active on this thread (for example a
       mod calling the original directly): enter like sr_call_guest, below
       the ARM32 sp of the thread's current host boundary, without stack
       arguments. */
    ldr w27, [x15, #SR_CTX_GUEST_SP]
    and w27, w27, #0xfffffff8
    b 4f
3:
    ldr w27, [x16, #12]
4:
    ldr x28, [x17, #SR_HOOK_WINDOW]
    /* Host-boundary record: the original runs as a host-to-guest entry. */
    add x16, sp, #208
    ldr x14, [x15, #SR_CTX_SHADOW_STACK]
    str x14, [x16]
    mov w14, #SR_SHADOW_KIND_BOUNDARY
    stp w14, w27, [x16, #8]
    str xzr, [x16, #16]
    mov x14, sp
    stp x14, x29, [x16, #24]
    str xzr, [x16, #40]
    str x16, [x15, #SR_CTX_SHADOW_STACK]
    /* The ARM32 FP mode is the context's FPSCR image. */
    mrs x14, fpcr
    str x14, [sp, #192]
    ldr w14, [x15, #SR_CTX_FPSCR]
    msr fpcr, x14
    ldp w0, w1, [sp, #160]
    ldp w2, w3, [sp, #168]
    movz w10, #(SR_GUEST_RETURN_SENTINEL & 0xffff)
    movk w10, #(SR_GUEST_RETURN_SENTINEL >> 16), lsl #16
    msr nzcv, xzr
    ldr x16, [x17, #SR_HOOK_NEXT]
    blr x16
    ldr x15, [sp, #184]
    ldr x14, [sp, #208]
    str x14, [x15, #SR_CTX_SHADOW_STACK]
    ldr x14, [sp, #192]
    msr fpcr, x14
    mov w0, w0
    orr x0, x0, x1, lsl #32
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp d8, d9, [sp, #96]
    ldp d10, d11, [sp, #112]
    ldp d12, d13, [sp, #128]
    ldp d14, d15, [sp, #144]
    ldp x29, x30, [sp], #272
    ret
9:
    /* No SR thread context could be created for this thread. */
    brk #SR_TRAP_INDIRECT_MISS
    .size sr_hook_original_common, .-sr_hook_original_common

/* Fixed per-hook stub template: ldr x17, record; ldr x16, target; br x16. */
    .global sr_hook_stub_template
    .hidden sr_hook_stub_template
    .type sr_hook_stub_template, %object
    .p2align 3
sr_hook_stub_template:
    ldr x17, 1f
    ldr x16, 2f
    br x16
    nop
1:
    .xword 0
2:
    .xword 0
    .size sr_hook_stub_template, .-sr_hook_stub_template

    .section .note.GNU-stack,"",%progbits
