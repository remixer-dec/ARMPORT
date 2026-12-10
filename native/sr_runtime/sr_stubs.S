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

/* Indirect transfers probe the runtime's shared cache here, so a hit costs
   no branch into the runtime. The cache address comes from the GOT and its
   load runs in parallel with the hash; the hit path is otherwise the
   runtime's own (sr_entry.S SR_DISPATCH), and every miss enters the runtime
   stub, which probes again and resolves. Scratch: x12-x14, x17 (the runtime
   stub's own). A diagnostic profile build sends every transfer to the
   runtime so that its recorder sees each one. */
    .macro SR_DISPATCH_STUB local, runtime
    .global \local
    .hidden \local
    .type \local, %function
\local:
#ifndef SR_DISPATCH_PROFILE
    adrp x17, :got:sr_rt_dispatch_cache
    lsr w13, w16, #1
    ldr x17, [x17, :got_lo12:sr_rt_dispatch_cache]
    eor w13, w13, w16, lsr #13
    and w13, w13, #SR_DISPATCH_CACHE_MASK
    ldr x14, [x17, x13, lsl #3]
    cbz x14, 1f
    ldp x12, x14, [x14]
    sub w12, w12, w16
    cbnz w12, 1f
    br x14
1:
#endif
    adrp x17, :got:\runtime
    ldr x17, [x17, :got_lo12:\runtime]
    br x17
    .size \local, .-\local
    .endm

    SR_DISPATCH_STUB sr_dispatch_call, sr_rt_dispatch_call
    SR_DISPATCH_STUB sr_dispatch_jump, sr_rt_dispatch_jump
    SR_RUNTIME_STUB sr_resume, sr_rt_resume
    SR_RUNTIME_STUB sr_svc, sr_rt_svc
    SR_RUNTIME_STUB sr_setjmp, sr_rt_setjmp

    .section .note.GNU-stack,"",%progbits
