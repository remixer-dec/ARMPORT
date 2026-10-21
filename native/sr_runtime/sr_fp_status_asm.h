#ifndef ARMPORT_SR_FP_STATUS_ASM_H
#define ARMPORT_SR_FP_STATUS_ASM_H

/* Guest-to-native observation. x15 is the live context. Only x11-x13 are
 * scratch; NZCV, x16/x17, guest values and FPCR are preserved. Guest register
 * regions must already have written back their lanes at a transfer. Keeping
 * the marker until after the image store makes signal observation exact at
 * every instruction in the fold. Zero markers from eager emissions are inert.
 */
    .macro SR_FP_STATUS_OBSERVE
    ldr w11, [x15, #SR_CTX_FP_STATE]
    tbz w11, #0, .Lsr_fp_boundary_done_\@
    mrs x11, fpsr
    ldr w12, [x15, #SR_CTX_FPSCR]
    movz w13, #0x009f
    movk w13, #0x0800, lsl #16
    and w11, w11, w13
    bic w12, w12, w13
    orr w12, w12, w11
    str w12, [x15, #SR_CTX_FPSCR]
    str wzr, [x15, #SR_CTX_FP_STATE]
.Lsr_fp_boundary_done_\@:
    .endm

#endif
