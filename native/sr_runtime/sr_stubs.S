#include "sr_runtime.h"

    .arch armv8-a
    .text
    .p2align 2

/* These are linked into every translated library.  x16 carries the guest
   target/immediate, so the veneer may use only x17. */
    .macro SR_RUNTIME_STUB local, runtime
    .global \local
    .hidden \local
    .type \local, %function
\local:
    adrp x17, :got:\runtime
    ldr x17, [x17, :got_lo12:\runtime]
    br x17
    .size \local, .-\local
    .endm

    SR_RUNTIME_STUB sr_dispatch_call, sr_rt_dispatch_call
    SR_RUNTIME_STUB sr_dispatch_jump, sr_rt_dispatch_jump
    SR_RUNTIME_STUB sr_resume, sr_rt_resume
    SR_RUNTIME_STUB sr_svc, sr_rt_svc
    SR_RUNTIME_STUB sr_setjmp, sr_rt_setjmp

    .section .note.GNU-stack,"",%progbits
