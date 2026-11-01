/* Real kernel delivery while translated code owns an unpublished live w27. */
#include "sr_runtime_internal.h"
#include "sr_marshal.h"
#include "sr_hle.h"
#include "sr_fp_status.h"
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <sched.h>
#include <stdio.h>
#include <unistd.h>

extern const uint8_t signal_guest_begin[],signal_guest_end[],signal_guest_main[],signal_guest_handler[];
extern void sr_marshal_hostcall_bsd_signal(struct sr_marshal_frame *);
_Atomic unsigned signal_ready,signal_done;
static unsigned callbacks;
static pthread_t main_thread;
enum { MAIN=0x10001000, HANDLER=0x10002000, ITERATIONS=200 };

void signal_test_handler(uint32_t number) {
    struct sr_thread_context *ctx=sr_rt_thread_context_current();
    assert(number==SIGUSR1 && ctx && ctx->entry_depth==2);
    /* The captured live SP lies 16 KiB below the stale published SP. Handler
     * data/frames must be below it, including the existing red zone. */
    assert(ctx->guest_sp<=ctx->stack_high-16384-4352-128);
    assert(ctx->guest_sp>=ctx->stack_low && sr_thread_validate()==0);
    const struct sr_shadow_record *boundary=(void *)(uintptr_t)ctx->shadow_stack_pointer;
    assert(boundary && boundary->kind==SR_SHADOW_BOUNDARY && boundary->link);
    assert(boundary->link->kind==SR_SHADOW_SIGNAL);
    assert((ctx->fpscr_image&SR_FP_STATUS_MASK)==0x10);
    sigset_t blocked;assert(!sigprocmask(SIG_SETMASK,NULL,&blocked) && sigismember(&blocked,SIGUSR1)==1);
    ++callbacks;atomic_store_explicit(&signal_done,1,memory_order_release);
    errno=E2BIG;
}
static void *sender(void *unused) {
    (void)unused;
    while(!atomic_load_explicit(&signal_ready,memory_order_acquire)) sched_yield();
    assert(!pthread_kill(main_thread,SIGUSR1));return NULL;
}
int main(void) {
    alarm(35);main_thread=pthread_self();
    static const char *const names[]={"signal-fixture.so"};
    static const struct sr_guest_range ranges[]={{0x10000000,0x10010000}};
    struct sr_dispatch_entry dispatch[]={
        {.guest=MAIN,.isa_mask=SR_ISA_ARM|SR_ISA_THUMB,.kind=SR_DISPATCH_FUNCTION,
         .host_offset=(int32_t)(signal_guest_main-signal_guest_begin)},
        {.guest=HANDLER,.isa_mask=SR_ISA_ARM|SR_ISA_THUMB,.kind=SR_DISPATCH_FUNCTION,
         .host_offset=(int32_t)(signal_guest_handler-signal_guest_begin)}};
    const struct sr_runtime_tables tables={.abi_version=SR_RUNTIME_ABI_VERSION,
        .library_name=names[0],.build_id="signal-fixture",.contract_id="signal-fixture",
        .expected_library_count=1,.expected_libraries=names,.guest_range_count=1,.guest_ranges=ranges,
        .dispatch_count=2,.dispatch=dispatch,.host_anchor=signal_guest_begin,
        .translated_text_size=(uint32_t)(signal_guest_end-signal_guest_begin)};
    assert(!sr_rt_register(&tables));
    struct sr_thread_context *ctx=sr_rt_thread_context_current();assert(ctx);
    struct sigaction original;assert(!sigaction(SIGUSR1,NULL,&original));
    for(unsigned i=0;i<ITERATIONS;++i) {
        struct sr_marshal_frame f={.window=sr_rt_window_base(),.context=ctx,.core={SIGUSR1,HANDLER|(i%2)}};
        sr_marshal_hostcall_bsd_signal(&f);assert(!f.status);
        signal_ready=signal_done=0;pthread_t thread;assert(!pthread_create(&thread,NULL,sender,NULL));
        uint32_t old_sp=ctx->guest_sp;
        struct sr_guest_call call={.target=MAIN|(i%2)};
        assert(sr_rt_call_guest(&call)==SR_CALL_OK && call.result[0]==123);
        assert(!pthread_join(thread,NULL) && callbacks==i+1);
        assert(ctx->entry_depth==0 && ctx->guest_sp==old_sp && !ctx->shadow_stack_pointer);
        assert(sr_thread_validate()==0);
    }
    assert(!sigaction(SIGUSR1,&original,NULL));alarm(0);
    printf("SIGNAL_RUNTIME decision=PASS deliveries=%u live_w27=PASS lazy_fpsr=PASS nested_boundaries=PASS\n",ITERATIONS);
    return 0;
}
uint32_t eglGetConfigs(void *display,void **configs,int32_t capacity,int32_t *count) {
    (void)display;(void)configs;(void)capacity;(void)count;assert(!"unexpected EGL call");return 0;
}
