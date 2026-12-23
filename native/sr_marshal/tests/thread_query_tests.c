#include "contract_fixture.h"
#include "sr_hle.h"
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>

#define SYMBOLS(X) X(DLERROR, dlerror) X(MEMALIGN, memalign) X(SEM_GETVALUE, sem_getvalue) \
    X(SEM_TIMEDWAIT, sem_timedwait) X(SEM_TRYWAIT, sem_trywait) \
    X(PTHREAD_ATTR_GETDETACHSTATE, pthread_attr_getdetachstate) \
    X(PTHREAD_ATTR_GETSTACK, pthread_attr_getstack) X(PTHREAD_GETATTR_NP, pthread_getattr_np) \
    X(SIGSUSPEND, sigsuspend)
#define DECLARE(op, name) CONTRACT_DECL(name);
SYMBOLS(DECLARE)
#define ROW(op, name) static const struct contract_call call_##name = CONTRACT_CALL(op, name);
SYMBOLS(ROW)

enum { SEMAPHORE = 0x30000, ATTRIBUTE = 0x30100, OUTPUT = 0x30200, TIME = 0x30300 };
static volatile sig_atomic_t delivered;
static void on_signal(int number) { delivered = number; }

int sr_test_extra_contracts(uint8_t *memory, size_t capacity, struct sr_thread_context *context) {
    (void)capacity;
    uint8_t *const guest_errno = memory + context->errno_slot_address;
    struct sr_marshal_frame f;
    context->stack_low = 0x40000; context->stack_high = 0x50000;
#define RUN(name, ...) do { \
        f = (struct sr_marshal_frame){.context=context, .window=memory, .core={__VA_ARGS__}, .guest_sp=0x1230}; \
        contract_put(guest_errno, 0); contract_invoke(call_##name, route, &f); assert(!f.status); } while (0)
    for (unsigned route = 0; route < 3; ++route) {
        assert(sr_hle_sem_init(SEMAPHORE, 0, 2) == 0);
        RUN(sem_trywait, SEMAPHORE); assert(f.result[0] == 0);
        memset(memory + OUTPUT - 4, 0xa5, 16);
        RUN(sem_getvalue, SEMAPHORE, OUTPUT);
        assert(f.result[0] == 0 && contract_word(memory + OUTPUT) == 1);
        assert(contract_word(memory + OUTPUT - 4) == 0xa5a5a5a5 && contract_word(memory + OUTPUT + 4) == 0xa5a5a5a5);
        contract_put(memory + TIME, 1); contract_put(memory + TIME + 4, 0);
        RUN(sem_timedwait, SEMAPHORE, TIME); assert(f.result[0] == 0);
        RUN(sem_timedwait, SEMAPHORE, TIME);
        assert(f.result[0] == UINT32_MAX && contract_word(guest_errno) == ETIMEDOUT);
        RUN(sem_trywait, SEMAPHORE);
        assert(f.result[0] == UINT32_MAX && contract_word(guest_errno) == EAGAIN);
        assert(sr_hle_sem_destroy(SEMAPHORE) == 0);

        RUN(pthread_getattr_np, sr_rt_hle_pthread_self(), ATTRIBUTE); assert(f.result[0] == 0);
        memset(memory + OUTPUT - 4, 0xa5, 16);
        RUN(pthread_attr_getstack, ATTRIBUTE, OUTPUT, OUTPUT + 4);
        assert(f.result[0] == 0 && contract_word(memory + OUTPUT) == 0x40000);
        assert(contract_word(memory + OUTPUT + 4) == 0x10000);
        assert(contract_word(memory + OUTPUT + 8) == 0xa5a5a5a5);
        RUN(pthread_attr_getdetachstate, ATTRIBUTE, OUTPUT);
        assert(f.result[0] == 0 && contract_word(memory + OUTPUT) == PTHREAD_CREATE_DETACHED);
        assert(sr_hle_attr_destroy(ATTRIBUTE) == 0);

        RUN(memalign, 4096, 100); assert(f.result[0] && f.result[0] % 4096 == 0);
        RUN(memalign, 24, 8); assert(f.result[0] && f.result[0] % 32 == 0);

        (void)dlerror();
        RUN(dlerror, 0); assert(f.result[0] == 0);
        assert(dlopen("libabsent-for-test.so", RTLD_NOW) == NULL);
        RUN(dlerror, 0); assert(strstr((char *)memory + f.result[0], "libabsent-for-test.so"));
        RUN(dlerror, 0); assert(f.result[0] == 0);

        /* SIGUSR1 is blocked and pending: only sigsuspend may deliver it. */
        sigset_t blocked, previous;
        struct sigaction action = {.sa_handler = on_signal}, old;
        sigemptyset(&blocked); sigaddset(&blocked, SIGUSR1);
        assert(!sigaction(SIGUSR1, &action, &old) && !pthread_sigmask(SIG_BLOCK, &blocked, &previous));
        delivered = 0; assert(!pthread_kill(pthread_self(), SIGUSR1) && !delivered);
        contract_put(memory + OUTPUT, UINT32_C(1) << (SIGTERM - 1));
        RUN(sigsuspend, OUTPUT);
        assert(delivered == SIGUSR1 && f.result[0] == UINT32_MAX && contract_word(guest_errno) == EINTR);
        assert(!pthread_sigmask(SIG_SETMASK, &previous, NULL) && !sigaction(SIGUSR1, &old, NULL));
    }
    f = (struct sr_marshal_frame){.context=context, .window=memory, .core={ATTRIBUTE, 0, OUTPUT}};
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_PTHREAD_ATTR_GETSTACK);
    assert(f.status == SR_TRAP_WINDOW_RANGE);
    printf("THREAD_QUERIES decision=PASS routes=3\n");
    return 0;
}
