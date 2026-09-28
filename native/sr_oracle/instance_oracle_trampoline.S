    .syntax unified
    .arch armv7-a
    .fpu neon
    .arm
    .text
    .align 2

    /*
     * r0 points at sr_oracle_launch_v1:
     *   0..63    r0-r14 and entry pc
     *   64       CPSR flag image (NZCVQ and GE)
     *   68       FPSCR
     *   72..327  d0-d31
     * The final load replaces every guest-visible core register, including
     * sp/lr, before entering the exact guest address.
     */
    .global sr_oracle_run_v1
    .hidden sr_oracle_run_v1
    .type sr_oracle_run_v1, %function
sr_oracle_run_v1:
    clrex
    ldr r1, [r0, #68]
    vmsr fpscr, r1
    add r1, r0, #72
    vldmia r1!, {d0-d15}
    vldmia r1!, {d16-d31}
    ldr r1, [r0, #64]
    /* GE[3:0] live in APSR[19:16], outside the CPSR flags field.  Restore the
       complete application-visible flag image instead of inheriting GE from
       the worker thread. */
    msr APSR_nzcvqg, r1
    ldmia r0, {r0-r12, sp, lr, pc}
    .size sr_oracle_run_v1, .-sr_oracle_run_v1

    .section .note.GNU-stack,"",%progbits
