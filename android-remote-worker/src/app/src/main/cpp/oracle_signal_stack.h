#ifndef ARMPORT_ORACLE_SIGNAL_STACK_H
#define ARMPORT_ORACLE_SIGNAL_STACK_H

#include <signal.h>

#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1U << 31)
#endif

/* A guest SP is arbitrary architectural state, not proof that a handler is
   already on our signal stack. Linux's autodisarm flag makes it select the
   stack top even if that SP accidentally lies inside the stack mapping.
   siglongjmp bypasses sigreturn, so rearm before EVERY guest entry, including
   paired captures and incomplete-frame retries. No unsafe legacy fallback:
   kernels without the flag must fail signal setup, not publish false evidence.
   This changes host capture plumbing only; input states and observations stay
   byte-compatible with the existing oracle/cache ABI. */
static inline int armport_arm_oracle_signal_stack(const stack_t* stack,
                                                 stack_t* previous) {
    stack_t armed = *stack;
    armed.ss_flags = (int)SS_AUTODISARM;
    return sigaltstack(&armed, previous);
}

#endif
