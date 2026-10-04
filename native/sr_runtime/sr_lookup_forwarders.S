#include "sr_runtime.h"

    .arch armv8-a
    .text
    .p2align 2

/* Public lookup API owned by the product profile's lookup libraries.
   Keeping these as veneers makes support-bundle extraction a relink-only operation. */
    .macro SR_LOOKUP_FORWARDER public, runtime
    .global \public
    .type \public, %function
\public:
    adrp x17, :got:\runtime
    ldr x17, [x17, :got_lo12:\runtime]
    br x17
    .size \public, .-\public
    .endm

    SR_LOOKUP_FORWARDER sr_window_base, sr_rt_window_base
    SR_LOOKUP_FORWARDER sr_guest_base, sr_rt_guest_base
    SR_LOOKUP_FORWARDER sr_guest_to_host, sr_rt_guest_to_host
    SR_LOOKUP_FORWARDER sr_host_to_guest, sr_rt_host_to_guest

    .section .note.GNU-stack,"",%progbits
