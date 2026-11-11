/* SR-M1 shared hook trampoline code.  See sr_hook.h for the contract and
   sr_hook.c for the record layout (SR_HOOK_* offsets below). */

#include "sr_runtime.h"
#include "sr_fp_status_asm.h"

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
    SR_FP_STATUS_OBSERVE
    str q4, [sp, #48]
    str q5, [sp, #64]
    str q6, [sp, #80]
    str q7, [sp, #96]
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
    /* An FPCR write can stall the pipeline: skip it when unchanged. */
    ldr x16, [sp, #112]
    mrs x17, fpcr
    cmp x16, x17
    b.eq 7f
    msr fpcr, x16
7:
    /* Native hook arithmetic is private. Guest calls made by the hook have
       updated the context image; resume with that exact sticky state. */
    ldr w11, [x15, #SR_CTX_FPSCR]
    SR_FPSCR_STATUS 11, 11, 12
    msr fpsr, x11
    ldr q4, [sp, #48]
    ldr q5, [sp, #64]
    ldr q6, [sp, #80]
    ldr q7, [sp, #96]
    lsr x1, x0, #32
    mov w0, w0
    ldp x29, x30, [sp], #192
    ret
    .size sr_hook_entry_common, .-sr_hook_entry_common

/* Entered from a per-hook `original` stub with x17 = the hook record, as an
   ordinary AArch64 function of (w0, w1, w2, w3) returning (r1 << 32) | r0.
   sr_hook_original_enter (sr_hook.c) chooses the ARM32 sp: the stack of
   this hook's own call when that call is the innermost activation on this
   thread, otherwise a fresh frame below everything live, holding the
   adapter's staged stack words. `next` runs there with the native-caller
   return sentinel as ARM32 lr, under a host-boundary shadow record and
   with the context's guest sp published; sr_hook_original_leave restores
   replaced caller words and the previous guest sp.

   Frame (528 bytes):
     0   x29, x30
     16  x19-x28
     96  d8-d15
     160 w0-w3, then the result
     176 record, context
     192 caller fpcr, fpsr
     208 boundary shadow record (48 bytes)
     272 struct sr_hook_original_frame (256 bytes) */
    .global sr_hook_original_common
    .hidden sr_hook_original_common
    .type sr_hook_original_common, %function
sr_hook_original_common:
    sub sp, sp, #528
    stp x29, x30, [sp]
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
    str x0, [sp, #184]
    /* Before this call's boundary record: the innermost record decides. */
    ldr x1, [sp, #176]
    add x2, sp, #272
    bl sr_hook_original_enter
    mov w27, w0
    ldr x15, [sp, #184]
    ldr x17, [sp, #176]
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
    /* The ARM32 FP mode is the context's FPSCR image. Its status bits never
       reach FPCR, so the write is skipped when the controls already match. */
    mrs x13, fpcr
    mrs x12, fpsr
    stp x13, x12, [sp, #192]
    ldr w14, [x15, #SR_CTX_FPSCR]
    SR_FPSCR_STATUS 11, 14, 10
    cmp x12, x11
    b.eq 5f
    msr fpsr, x11
5:
    SR_FPSCR_CONTROL 11, 14
    cmp x13, x11
    b.eq 6f
    msr fpcr, x11
6:
    ldp w0, w1, [sp, #160]
    ldp w2, w3, [sp, #168]
    movz w10, #(SR_GUEST_RETURN_SENTINEL & 0xffff)
    movk w10, #(SR_GUEST_RETURN_SENTINEL >> 16), lsl #16
    msr nzcv, xzr
    ldr x16, [x17, #SR_HOOK_NEXT]
    blr x16
    ldr x15, [sp, #184]
    SR_FP_STATUS_OBSERVE
    ldr x14, [sp, #208]
    str x14, [x15, #SR_CTX_SHADOW_STACK]
    stp w0, w1, [sp, #160]
    mov x0, x15
    add x1, sp, #272
    bl sr_hook_original_leave
    ldp w0, w1, [sp, #160]
    ldp x14, x12, [sp, #192]
    msr fpsr, x12
    mrs x13, fpcr
    cmp x13, x14
    b.eq 8f
    msr fpcr, x14
8:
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
    ldp x29, x30, [sp]
    add sp, sp, #528
    ret
9:
    /* No SR thread context could be created for this thread. */
    brk #SR_TRAP_INDIRECT_MISS
    .size sr_hook_original_common, .-sr_hook_original_common

/* Leaf stub template (sr_hook_install_leaf), copied per hook with the
   kernel's address in its literal. Enters native AAPCS64 code that calls no
   game code, from a recompiled entry: w0-w3 arguments, w27 ARM32 sp, x28
   window, x15 context. Keeps what AAPCS64 code may clobber and recompiled
   callers rely on, x15 and all 128 bits of V4-V7 (ARM32 d8-d15); x19-x28
   are callee-saved. The kernel receives the ARM32 sp (w4, for stack
   arguments) and the window (x5); its w0/w1 are the result. No shadow
   record, FPCR switch or executor: the kernel never runs game code. */
    .global sr_hook_leaf_template
    .hidden sr_hook_leaf_template
    .global sr_hook_leaf_template_literal
    .hidden sr_hook_leaf_template_literal
    .global sr_hook_leaf_template_end
    .hidden sr_hook_leaf_template_end
    .type sr_hook_leaf_template, %object
    .p2align 3
sr_hook_leaf_template:
    stp x29, x30, [sp, #-96]!
    mov x29, sp
    /* Single q accesses: paired ones are slower on some cores, never faster. */
    str q4, [sp, #16]
    str q5, [sp, #32]
    str q6, [sp, #48]
    str q7, [sp, #64]
    str x15, [sp, #80]
    SR_FP_STATUS_OBSERVE
    /* As the hook entry does: any guest frame built later goes below it. */
    str w27, [x15, #SR_CTX_GUEST_SP]
    mov w4, w27
    mov x5, x28
    ldr x16, sr_hook_leaf_template_literal
    blr x16
    ldr x15, [sp, #80]
    ldr w11, [x15, #SR_CTX_FPSCR]
    SR_FPSCR_STATUS 11, 11, 12
    msr fpsr, x11
    ldr q4, [sp, #16]
    ldr q5, [sp, #32]
    ldr q6, [sp, #48]
    ldr q7, [sp, #64]
    ldp x29, x30, [sp], #96
    ret
    .p2align 3
sr_hook_leaf_template_literal:
    .xword 0
sr_hook_leaf_template_end:
    .size sr_hook_leaf_template, .-sr_hook_leaf_template

/* Native direct hooks can tail to the translated original. Observe before
   native execution and again after a possible guest tail; the original's
   pending state must not escape through this adapter into a native caller.
   The copied template uses only relative local branches and a target literal. */
    .global sr_hook_direct_template
    .hidden sr_hook_direct_template
    .global sr_hook_direct_template_literal
    .hidden sr_hook_direct_template_literal
    .global sr_hook_direct_template_end
    .hidden sr_hook_direct_template_end
    .type sr_hook_direct_template, %object
    .p2align 3
sr_hook_direct_template:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    SR_FP_STATUS_OBSERVE
    ldr x16, sr_hook_direct_template_literal
    blr x16
    SR_FP_STATUS_OBSERVE
    ldr w11, [x15, #SR_CTX_FPSCR]
    SR_FPSCR_STATUS 11, 11, 12
    msr fpsr, x11
    ldp x29, x30, [sp], #16
    ret
    .p2align 3
sr_hook_direct_template_literal:
    .xword 0
sr_hook_direct_template_end:
    .size sr_hook_direct_template, .-sr_hook_direct_template

/* A direct target may alter native FPSR and then decline to the original.
   Reestablish the guest environment before that guest tail starts computing
   new sticky flags. This stub retains the guest ABI and every argument. */
    .global sr_hook_direct_original_template
    .hidden sr_hook_direct_original_template
    .global sr_hook_direct_original_literal
    .hidden sr_hook_direct_original_literal
    .global sr_hook_direct_original_end
    .hidden sr_hook_direct_original_end
    .type sr_hook_direct_original_template, %object
    .p2align 3
sr_hook_direct_original_template:
    ldr w11, [x15, #SR_CTX_FPSCR]
    SR_FPSCR_STATUS 11, 11, 12
    msr fpsr, x11
    ldr x16, sr_hook_direct_original_literal
    br x16
sr_hook_direct_original_literal:
    .xword 0
sr_hook_direct_original_end:
    .size sr_hook_direct_original_template, .-sr_hook_direct_original_template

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
