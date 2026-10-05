#include "sr_runtime.h"

    .arch armv8-a
    .text
    .p2align 4

/* Synthetic C1 support-image translation.  This exact object moves with the
   runtime archive during the extraction drill; it is never rebuilt. */
    .global sr_f_c5r_support
    .type sr_f_c5r_support, %function
sr_f_c5r_support:
    add w0, w0, #3
    ret
    .size sr_f_c5r_support, .-sr_f_c5r_support

    .section .note.GNU-stack,"",%progbits
