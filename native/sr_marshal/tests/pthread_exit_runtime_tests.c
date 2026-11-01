/* Real reverse entry, generated exit thunk, native pthread exit and real TLS
 * teardown. No simulated context allocator, guest call or permission map. */
#include "sr_runtime_internal.h"
#include "sr_hle.h"
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { TARGET=0x10001000, INNER=0x10001800, DTOR=0x10002000, ITERATIONS=300 };
extern const uint8_t exit_guest_begin[],exit_guest_end[],exit_guest_main[],exit_guest_destructor[];
static uint32_t key,low,high,guard,payload;
static unsigned destructors,prepared,checked_live_release,nesting;
static pid_t tid;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
static unsigned ready,go;
static struct timespec deadline(void) {
    struct timespec t;assert(!clock_gettime(CLOCK_REALTIME,&t));t.tv_sec+=5;return t;
}
uint32_t exit_test_prepare(void) {
    struct sr_thread_context *ctx=sr_rt_thread_context_current();
    assert(ctx && ctx->entry_depth>=1 && ctx->shadow_stack_pointer);
    if(nesting && ctx->entry_depth==1) {
        struct sr_guest_call inner={.target=INNER};
        (void)sr_rt_call_guest(&inner);assert(!"nested pthread_exit returned");
    }
    assert(ctx->entry_depth==(nesting?2U:1U));
    assert(sr_thread_context_registered(ctx));
    low=ctx->stack_low;high=ctx->stack_high;guard=ctx->guard_low;tid=(pid_t)syscall(SYS_gettid);
    if(!(checked_live_release & (1U<<ctx->entry_depth))) {
        checked_live_release|=1U<<ctx->entry_depth;
        sr_rt_thread_context_release(ctx);assert(sr_thread_context_registered(ctx));
    }
    assert(!sr_hle_pthread_setspecific(key,0xfacefeed));++prepared;
    pthread_mutex_lock(&lock);ready=1;pthread_cond_broadcast(&changed);
    struct timespec until=deadline();
    while(!go) assert(!pthread_cond_timedwait(&changed,&lock,&until));
    pthread_mutex_unlock(&lock);return payload;
}
void exit_test_destructor(uint32_t value) {
    assert(value==0xfacefeed);struct sr_thread_context *ctx=sr_rt_thread_context_current();
    assert(ctx && sr_thread_context_registered(ctx) && ctx->entry_depth==1);
    const struct sr_shadow_record *boundary=(void *)(uintptr_t)ctx->shadow_stack_pointer;
    assert(boundary && boundary->kind==SR_SHADOW_BOUNDARY && boundary->link==NULL);
    assert(ctx->guest_sp==ctx->stack_high && sr_thread_validate()==0);
    ++destructors;
    if(destructors<PTHREAD_DESTRUCTOR_ITERATIONS) assert(!sr_hle_pthread_setspecific(key,0xfacefeed));
}
static void setup(unsigned key_first) {
    if(key_first) assert(!sr_hle_pthread_key_create(&key,DTOR));
    static const char *const names[]={"exit-fixture.so"};
    static const struct sr_guest_range ranges[]={{0x10000000,0x10010000}};
    static struct sr_dispatch_entry dispatch[3];
    dispatch[0]=(struct sr_dispatch_entry){.guest=TARGET,.isa_mask=SR_ISA_ARM|SR_ISA_THUMB,
        .kind=SR_DISPATCH_FUNCTION,.host_offset=(int32_t)(exit_guest_main-exit_guest_begin)};
    dispatch[1]=dispatch[0];dispatch[1].guest=INNER;
    dispatch[2]=(struct sr_dispatch_entry){.guest=DTOR,.isa_mask=SR_ISA_ARM|SR_ISA_THUMB,
        .kind=SR_DISPATCH_FUNCTION,.host_offset=(int32_t)(exit_guest_destructor-exit_guest_begin)};
    static struct sr_runtime_tables tables;
    tables=(struct sr_runtime_tables){.abi_version=SR_RUNTIME_ABI_VERSION,
        .library_name=names[0],.build_id="pthread-exit-fixture",.contract_id="pthread-exit-fixture",
        .expected_library_count=1,.expected_libraries=names,.guest_range_count=1,.guest_ranges=ranges,
        .dispatch_count=3,.dispatch=dispatch,.host_anchor=exit_guest_begin,
        .translated_text_size=(uint32_t)(exit_guest_end-exit_guest_begin)};
    assert(!sr_rt_register(&tables));
    assert(sr_rt_hle_pthread_self());
    if(!key_first) assert(!sr_hle_pthread_key_create(&key,DTOR));
}
int main(int argc,char **argv) {
    assert(argc==2);unsigned key_first=(unsigned)atoi(argv[1]);assert(key_first<2);alarm(45);setup(key_first);
    const uint32_t baseline_contexts=sr_thread_context_live_count();
    const uint64_t baseline_committed=atomic_load(&sr_state.committed_bytes);
    uint32_t first=0,previous=0;
    for(unsigned i=0;i<ITERATIONS;++i) {
        ready=go=destructors=0;nesting=i%3==2;payload=i%2 ? UINT32_MAX : 0xfedc0000+i;uint32_t token;
        assert(!sr_rt_hle_thread_create(&token,TARGET|(i%2),0,0));
        pthread_mutex_lock(&lock);struct timespec until=deadline();
        while(!ready) assert(!pthread_cond_timedwait(&changed,&lock,&until));
        pthread_mutex_unlock(&lock);
        assert(token!=previous);previous=token;
        if(!i) first=low;else assert(first==low);
        if(i%2) assert(!sr_hle_pthread_detach(token));
        pthread_mutex_lock(&lock);go=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
        if(!(i%2)) {uint32_t result;assert(!sr_hle_pthread_join(token,&result) && result==payload);}
        else {
            struct timespec until_exit=deadline(),now;
            while(syscall(SYS_tgkill,getpid(),tid,0)==0) {
                assert(!clock_gettime(CLOCK_REALTIME,&now) && now.tv_sec<until_exit.tv_sec);sched_yield();
            }
            assert(errno==ESRCH);
        }
        assert(destructors==PTHREAD_DESTRUCTOR_ITERATIONS && !sr_rt_hle_thread_current(token));
        assert(sr_thread_context_live_count()==baseline_contexts && sr_thread_validate()==0);
        assert(!sr_rt_window_readable(low,high-low) && !sr_rt_window_writable(low,high-low));
        assert(!sr_rt_window_readable(guard,1) && atomic_load(&sr_state.committed_bytes)==baseline_committed);
    }
    assert(!sr_hle_pthread_key_delete(key) && prepared==ITERATIONS && checked_live_release==6);alarm(0);
    printf("EXIT_RUNTIME decision=PASS cases=%u key_first=%u tls_callbacks=%u stacks_reused=%u entry_depth_cleanup=PASS final_round_contexts=PASS nested_exits=100\n",
        ITERATIONS,key_first,ITERATIONS*PTHREAD_DESTRUCTOR_ITERATIONS,ITERATIONS-1);
    return 0;
}
/* The production bridge has a legacy EGL dependency. This fixture never calls
 * graphics; fail closed if exit accidentally reaches that unrelated provider. */
uint32_t eglGetConfigs(void *display,void **configs,int32_t capacity,int32_t *count) {
    (void)display;(void)configs;(void)capacity;(void)count;assert(!"unexpected EGL call");return 0;
}
