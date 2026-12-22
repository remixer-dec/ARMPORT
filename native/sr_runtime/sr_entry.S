#include "sr_runtime.h"
#include "sr_fp_status_asm.h"

    .arch armv8-a
    .text
    .p2align 2

    .hidden sr_dispatch_cache
    .hidden sr_dispatch_resolve
#ifdef SR_DISPATCH_PROFILE
    .hidden sr_dispatch_profile_note
#endif
    .hidden sr_resume_prepare
    .hidden sr_svc_dispatch

    .macro SR_SPILL_STORE
    sub sp, sp, #SR_SPILL_BYTES
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x9, x10, [sp, #32]
    stp x15, x16, [sp, #48]
    stp x19, x20, [sp, #64]
    stp x21, x22, [sp, #80]
    stp x23, x24, [sp, #96]
    stp x25, x26, [sp, #112]
    stp x27, x28, [sp, #128]
    mrs x12, nzcv
    mrs x13, fpsr
    stp x12, x13, [sp, #SR_SPILL_NZCV]
    stp x29, x30, [sp, #SR_SPILL_HOST_FP]
    stp q0, q1, [sp, #176]
    stp q2, q3, [sp, #208]
    stp q4, q5, [sp, #240]
    stp q6, q7, [sp, #272]
    stp q8, q9, [sp, #304]
    stp q10, q11, [sp, #336]
    stp q12, q13, [sp, #368]
    stp q14, q15, [sp, #400]
    add x29, sp, #SR_SPILL_HOST_FP
    .endm

    .macro SR_SPILL_LOAD
    ldp q0, q1, [sp, #176]
    ldp q2, q3, [sp, #208]
    ldp q4, q5, [sp, #240]
    ldp q6, q7, [sp, #272]
    ldp q8, q9, [sp, #304]
    ldp q10, q11, [sp, #336]
    ldp q12, q13, [sp, #368]
    ldp q14, q15, [sp, #400]
    ldp x12, x13, [sp, #SR_SPILL_NZCV]
    msr nzcv, x12
    msr fpsr, x13
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x9, x10, [sp, #32]
    ldp x15, x16, [sp, #48]
    ldp x19, x20, [sp, #64]
    ldp x21, x22, [sp, #80]
    ldp x23, x24, [sp, #96]
    ldp x25, x26, [sp, #112]
    ldp x27, x28, [sp, #128]
    ldp x29, x30, [sp, #SR_SPILL_HOST_FP]
    add sp, sp, #SR_SPILL_BYTES
    .endm

    .global sr_entry_text_begin
    .hidden sr_entry_text_begin
sr_entry_text_begin:

    .if SR_DISPATCH_CACHE_RECORD_GUEST != 0 || SR_DISPATCH_CACHE_RECORD_HOST != 8
    .error "SR_DISPATCH: the hit path loads a record with one ldp"
    .endif

/* Hit path: two dependent loads (slot, then the record pair) and one indirect
   branch. A plain ldr suffices for the slot: records are immutable before
   their release publication, and reading one through the loaded pointer is an
   address dependency, which AArch64 orders. Only the low 32 bits of the
   record's first word are compared, so its padding is irrelevant. The kind
   (call or jump) is set only on the slow path. */
    .macro SR_DISPATCH name, kind, slow
    .global \name
    .type \name, %function
\name:
#ifdef SR_DISPATCH_PROFILE
    str w27, [x15, #SR_CTX_GUEST_SP]
    SR_SPILL_STORE
    mov w0, w16
    mov x1, #\kind
    ldr x2, [sp, #SR_SPILL_HOST_LR]
    bl sr_dispatch_profile_note
    SR_SPILL_LOAD
#endif
    adrp x17, sr_dispatch_cache
    add x17, x17, :lo12:sr_dispatch_cache
    lsr w13, w16, #1
    eor w13, w13, w16, lsr #13
    and w13, w13, #SR_DISPATCH_CACHE_MASK
    ldr x14, [x17, x13, lsl #3]
    cbz x14, \slow
    ldp x12, x14, [x14]
    sub w12, w12, w16
    cbnz w12, \slow
    br x14
    .size \name, .-\name
    .endm

    SR_DISPATCH sr_rt_dispatch_call, 0, sr_dispatch_slow_call
    SR_DISPATCH sr_rt_dispatch_jump, 1, sr_dispatch_slow_jump

/* x11 holds the kind on entry. The per-kind entries below set it off the
   hit path; they lie inside this function so its symbol covers them. */
    .global sr_dispatch_slow
    .hidden sr_dispatch_slow
    .type sr_dispatch_slow, %function
sr_dispatch_slow:
1:
    /* Host code runs below: publish the live ARM32 sp as thunks do. */
    str w27, [x15, #SR_CTX_GUEST_SP]
    SR_SPILL_STORE
    mov w0, w16
    mov x1, x11
    mov x2, sp
    bl sr_dispatch_resolve
    mov x17, x0
    SR_SPILL_LOAD
    br x17
sr_dispatch_slow_jump:
    mov x11, #1
    b 1b
sr_dispatch_slow_call:
    mov x11, #0
    b 1b
    .size sr_dispatch_slow, .-sr_dispatch_slow

    .global sr_enter_guest
    .hidden sr_enter_guest
    .type sr_enter_guest, %function
sr_enter_guest:
    sub sp, sp, #192
    stp x29, x30, [sp, #0]
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    stp d8, d9, [sp, #96]
    stp d10, d11, [sp, #112]
    stp d12, d13, [sp, #128]
    stp d14, d15, [sp, #144]
    mrs x11, fpcr
    mrs x12, fpsr
    stp x11, x12, [sp, #160]
    str x2, [sp, #176]
    mov x29, sp
    mov x17, x1
    mov x15, x0
    mov x28, x4
    mov w27, w3
    ldr w9, [x15, #SR_CTX_FPSCR]
    /* FP control writes can stall the pipeline: skip one that would leave
       the register unchanged. Compare only the image's FPCR (or FPSR) bits:
       the image always carries status, so a whole-word compare never matched. */
    SR_FPSCR_CONTROL 13, 9
    cmp x13, x11
    b.eq 1f
    msr fpcr, x13
1:
    SR_FPSCR_STATUS 13, 9, 10
    cmp x13, x12
    b.eq 2f
    msr fpsr, x13
2:
    ldp w0, w1, [x2, #0]
    ldp w2, w3, [x2, #8]
    mov w19, wzr
    mov w20, wzr
    mov w21, wzr
    mov w22, wzr
    mov w23, wzr
    mov w24, wzr
    mov w25, wzr
    mov w26, wzr
    mov w9, wzr
    movi v0.2d, #0
    movi v1.2d, #0
    movi v2.2d, #0
    movi v3.2d, #0
    movi v4.2d, #0
    movi v5.2d, #0
    movi v6.2d, #0
    movi v7.2d, #0
    movi v8.2d, #0
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    msr nzcv, xzr
    movz w10, #0xfff0
    movk w10, #0xffff, lsl #16
    blr x17
    /* Translated returns can retain pending sticky status. Commit before
       restoring the native caller's FPSR, including nested reverse entries. */
    SR_FP_STATUS_OBSERVE
    ldr x17, [sp, #176]
    stp w0, w1, [x17, #SR_ENTER_OUT]
    str w27, [x17, #SR_ENTER_OUT_SP]
    ldp x9, x10, [sp, #160]
    mrs x11, fpcr
    cmp x9, x11
    b.eq 3f
    msr fpcr, x9
3:
    msr fpsr, x10
    ldp d8, d9, [sp, #96]
    ldp d10, d11, [sp, #112]
    ldp d12, d13, [sp, #128]
    ldp d14, d15, [sp, #144]
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp x29, x30, [sp, #0]
    add sp, sp, #192
    ret
    .size sr_enter_guest, .-sr_enter_guest

    .global sr_rt_resume
    .type sr_rt_resume, %function
sr_rt_resume:
    str w27, [x15, #SR_CTX_GUEST_SP]
    stp w0, w1, [x15, #SR_CTX_RESUME_CORE]
    stp w2, w3, [x15, #SR_CTX_RESUME_CORE + 8]
    stp w19, w20, [x15, #SR_CTX_RESUME_CORE + 16]
    stp w21, w22, [x15, #SR_CTX_RESUME_CORE + 24]
    stp w23, w24, [x15, #SR_CTX_RESUME_CORE + 32]
    stp w25, w26, [x15, #SR_CTX_RESUME_CORE + 40]
    str w9, [x15, #SR_CTX_RESUME_CORE + 48]
    stp w27, w10, [x15, #SR_CTX_RESUME_CORE + 52]
    str w16, [x15, #SR_CTX_RESUME_CORE + 60]
    mrs x14, nzcv
    str w14, [x15, #SR_CTX_RESUME_NZCV]
    str w16, [x15, #SR_CTX_RESUME_TARGET]
    str wzr, [x15, #SR_CTX_RESUME_KIND]
    stp q0, q1, [x15, #SR_CTX_RESUME_VECTORS]
    stp q2, q3, [x15, #SR_CTX_RESUME_VECTORS + 32]
    stp q4, q5, [x15, #SR_CTX_RESUME_VECTORS + 64]
    stp q6, q7, [x15, #SR_CTX_RESUME_VECTORS + 96]
    stp q8, q9, [x15, #SR_CTX_RESUME_VECTORS + 128]
    stp q10, q11, [x15, #SR_CTX_RESUME_VECTORS + 160]
    stp q12, q13, [x15, #SR_CTX_RESUME_VECTORS + 192]
    stp q14, q15, [x15, #SR_CTX_RESUME_VECTORS + 224]
    mov x0, x15
    b sr_resume_from_context
    .size sr_rt_resume, .-sr_rt_resume

/* x0: a registered context whose resume area is complete.  Selects the catch
   record, discards the host frames above it, loads the guest registers, and
   branches to the pad.  Never returns. */
    .global sr_resume_from_context
    .hidden sr_resume_from_context
    .type sr_resume_from_context, %function
sr_resume_from_context:
    mov x19, x0
    mov x15, x0
    bl sr_resume_prepare
    mov x17, x0
    mov x15, x19
    ldr w14, [x15, #SR_CTX_RESUME_KIND]
    cbz w14, 1f
    /* longjmp restores the saved FPSCR like a guest vmsr. */
    ldr w14, [x15, #SR_CTX_FPSCR]
    SR_FPSCR_CONTROL 13, 14
    msr fpcr, x13
    SR_FPSCR_STATUS 13, 14, 12
    msr fpsr, x13
1:
    ldr x20, [x15, #SR_CTX_RESUME_HOST_SP]
    ldr x29, [x15, #SR_CTX_RESUME_HOST_FP]
    mov sp, x20
    ldp q0, q1, [x15, #SR_CTX_RESUME_VECTORS]
    ldp q2, q3, [x15, #SR_CTX_RESUME_VECTORS + 32]
    ldp q4, q5, [x15, #SR_CTX_RESUME_VECTORS + 64]
    ldp q6, q7, [x15, #SR_CTX_RESUME_VECTORS + 96]
    ldp q8, q9, [x15, #SR_CTX_RESUME_VECTORS + 128]
    ldp q10, q11, [x15, #SR_CTX_RESUME_VECTORS + 160]
    ldp q12, q13, [x15, #SR_CTX_RESUME_VECTORS + 192]
    ldp q14, q15, [x15, #SR_CTX_RESUME_VECTORS + 224]
    ldr w14, [x15, #SR_CTX_RESUME_NZCV]
    msr nzcv, x14
    ldp w0, w1, [x15, #SR_CTX_RESUME_CORE]
    ldp w2, w3, [x15, #SR_CTX_RESUME_CORE + 8]
    ldp w19, w20, [x15, #SR_CTX_RESUME_CORE + 16]
    ldp w21, w22, [x15, #SR_CTX_RESUME_CORE + 24]
    ldp w23, w24, [x15, #SR_CTX_RESUME_CORE + 32]
    ldp w25, w26, [x15, #SR_CTX_RESUME_CORE + 40]
    ldr w9, [x15, #SR_CTX_RESUME_CORE + 48]
    ldp w27, w10, [x15, #SR_CTX_RESUME_CORE + 52]
    ldr w16, [x15, #SR_CTX_RESUME_CORE + 60]
    br x17
    .size sr_resume_from_context, .-sr_resume_from_context

/* sr_setjmp (SR-C4 returns_twice lowering).  Called like a thunk: w0 = guest
   jmp_buf, w1 = save-signal-mask flag, w10 = the interworking return PC,
   which the emitter registered as a landing pad of the caller.  Stores the
   guest callee-saved state and returns 0.  The second return is a resume
   to that pad (sr_rt_longjmp), never through this frame.  Only guest
   caller-saved registers and template scratch are clobbered. */
    .global sr_rt_setjmp
    .type sr_rt_setjmp, %function
sr_rt_setjmp:
    add x17, x28, w0, uxtw
    mov w14, wzr
    cbz w1, 1f
    mov w14, #1
1:
    movz w16, #(SR_JMPBUF_MAGIC & 0xffff)
    movk w16, #(SR_JMPBUF_MAGIC >> 16), lsl #16
    stp w16, w14, [x17]
    str xzr, [x17, #SR_JMPBUF_SIGMASK]
    stp w19, w20, [x17, #SR_JMPBUF_CORE]
    stp w21, w22, [x17, #SR_JMPBUF_CORE + 8]
    stp w23, w24, [x17, #SR_JMPBUF_CORE + 16]
    stp w25, w26, [x17, #SR_JMPBUF_CORE + 24]
    stp w27, w10, [x17, #SR_JMPBUF_SP]
    ldr w16, [x15, #SR_CTX_FPSCR]
    ldr w13, [x15, #SR_CTX_THREAD_ORDINAL]
    stp w16, w13, [x17, #SR_JMPBUF_FPSCR]
    stp q4, q5, [x17, #SR_JMPBUF_VECTORS]
    stp q6, q7, [x17, #SR_JMPBUF_VECTORS + 32]
    cbz w14, 2f
    /* rt_sigprocmask(SIG_BLOCK, NULL, &buffer->sigmask, 8): read only. */
    mov x0, #0
    mov x1, #0
    add x2, x17, #SR_JMPBUF_SIGMASK
    mov x3, #8
    mov x8, #135
    svc #0
2:
    mov w0, wzr
    ret
    .size sr_rt_setjmp, .-sr_rt_setjmp

/* The boundary personality during a forced unwind (_Unwind_Backtrace):
   entered through sr_dispatch_call like a guest function, returns
   _URC_END_OF_STACK so the walk ends at the host boundary. */
    .global sr_eh_boundary_end
    .hidden sr_eh_boundary_end
    .type sr_eh_boundary_end, %function
sr_eh_boundary_end:
    mov w0, #SR_EH_URC_END_OF_STACK
    ret
    .size sr_eh_boundary_end, .-sr_eh_boundary_end

/* The ARM Linux kernel user helpers, entered through sr_dispatch_call or
   sr_dispatch_jump like a guest function. Results, flags and preserved
   registers are those of the kernel's ARMv7 code. The exclusives access the
   same cells as translated LDREX/STREX, so both exclude each other. */
    .global sr_kuser_memory_barrier
    .hidden sr_kuser_memory_barrier
    .type sr_kuser_memory_barrier, %function
sr_kuser_memory_barrier:
    dmb ish
    ret
    .size sr_kuser_memory_barrier, .-sr_kuser_memory_barrier

    .global sr_kuser_get_tls
    .hidden sr_kuser_get_tls
    .type sr_kuser_get_tls, %function
sr_kuser_get_tls:
    ldr w0, [x15, #SR_CTX_TPIDRURO]
    ret
    .size sr_kuser_get_tls, .-sr_kuser_get_tls

/* r0 = expected, r1 = new, r2 = address. Returns r0 = 0 with C set when the
   word was replaced, otherwise r0 != 0 with C clear. Clobbers r3. */
    .global sr_kuser_cmpxchg
    .hidden sr_kuser_cmpxchg
    .type sr_kuser_cmpxchg, %function
sr_kuser_cmpxchg:
    add x12, x28, w2, uxtw
    dmb ish
1:
    ldxr w13, [x12]
    subs w3, w13, w0
    b.ne 2f
    stxr w14, w1, [x12]
    cbnz w14, 1b
2:
    dmb ish
    /* An exclusive pair here ends any the caller had open. */
    str wzr, [x15, #SR_CTX_EXCLUSIVE_VALID]
    negs w0, w3
    ret
    .size sr_kuser_cmpxchg, .-sr_kuser_cmpxchg

/* As above for a 64-bit cell; r0 and r1 point to the expected and new values. */
    .global sr_kuser_cmpxchg64
    .hidden sr_kuser_cmpxchg64
    .type sr_kuser_cmpxchg64, %function
sr_kuser_cmpxchg64:
    ldr x11, [x28, w0, uxtw]
    ldr x17, [x28, w1, uxtw]
    add x12, x28, w2, uxtw
    dmb ish
1:
    ldxr x13, [x12]
    eor x14, x13, x11
    orr x3, x14, x14, lsr #32
    cbnz w3, 2f
    stxr w14, x17, [x12]
    cbnz w14, 1b
2:
    dmb ish
    str wzr, [x15, #SR_CTX_EXCLUSIVE_VALID]
    mov w3, w3
    negs w0, w3
    ret
    .size sr_kuser_cmpxchg64, .-sr_kuser_cmpxchg64

    .global sr_rt_svc
    .type sr_rt_svc, %function
sr_rt_svc:
    /* A syscall may deliver a signal to a guest handler on this thread. */
    str w27, [x15, #SR_CTX_GUEST_SP]
    SR_SPILL_STORE
    mov x0, sp
    bl sr_svc_dispatch
    SR_SPILL_LOAD
    ret
    .size sr_rt_svc, .-sr_rt_svc

    .global sr_entry_text_end
    .hidden sr_entry_text_end
sr_entry_text_end:

    .section .note.GNU-stack,"",%progbits
