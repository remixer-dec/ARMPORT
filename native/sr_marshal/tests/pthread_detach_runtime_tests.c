/* Actual production window and thread-context cleanup, with a controlled
 * guest-call endpoint. No simulated context allocator or permission map. */
#include "sr_runtime_internal.h"
#include "sr_hle.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
static pthread_key_t observer;
static unsigned ready,go,done;
static uint32_t low,high,guard,observed_token;
static pid_t tid;
enum { TARGET=0x70710001, ITERATIONS=300 };
void sr_rt_log(int level,const char *format,...) {(void)level;(void)format;}
void *sr_rt_guest_entry(uint32_t target) {return target==TARGET ? (void *)(uintptr_t)target : NULL;}
static struct timespec deadline(void) {
    struct timespec t;assert(clock_gettime(CLOCK_REALTIME,&t)==0);t.tv_sec+=5;return t;
}
static void wait_flag(unsigned *flag) {
    struct timespec until=deadline();pthread_mutex_lock(&lock);
    while(!*flag) assert(pthread_cond_timedwait(&changed,&lock,&until)==0);
    pthread_mutex_unlock(&lock);
}
static void observed_exit(void *value) {
    assert(value==(void *)1);pthread_mutex_lock(&lock);done=1;
    pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
}
int sr_rt_call_guest(struct sr_guest_call *call) {
    assert(call->target==TARGET);
    struct sr_thread_context *ctx=sr_rt_thread_context_current();
    assert(ctx && sr_thread_context_registered(ctx));
    assert(ctx->host_thread==(uint64_t)pthread_self() && sr_thread_context_live_count()==1);
    assert(sr_rt_window_writable(ctx->stack_low,ctx->stack_high-ctx->stack_low));
    assert(!sr_rt_window_readable(ctx->guard_low,1));
    *(uint32_t *)sr_guest_pointer((uint32_t)ctx->errno_slot_address)=EDOM;
    assert(pthread_setspecific(observer,(void *)1)==0);
    pthread_mutex_lock(&lock);low=ctx->stack_low;high=ctx->stack_high;
    guard=ctx->guard_low;observed_token=sr_rt_hle_pthread_self();tid=(pid_t)syscall(SYS_gettid);
    ready=1;pthread_cond_broadcast(&changed);struct timespec until=deadline();
    while(!go) assert(pthread_cond_timedwait(&changed,&lock,&until)==0);
    pthread_mutex_unlock(&lock);call->result[0]=0xfedcba98;return SR_CALL_OK;
}
int main(void) {
    alarm(30);assert(sr_window_reserve()==0 && sr_thread_initialize()==0);
    assert(sr_rt_hle_pthread_self()); /* Register identity key before observer. */
    assert(pthread_key_create(&observer,observed_exit)==0);
    uint32_t first=0,previous=0;
    for(unsigned i=0;i<ITERATIONS;++i) {
        ready=go=done=0;uint32_t token;
        assert(sr_rt_hle_thread_create(&token,TARGET,0,i)==0);wait_flag(&ready);
        assert(token==observed_token && token!=previous && sr_rt_hle_thread_current(token));
        if(!i) first=low;else assert(low==first);
        assert(sr_thread_validate()==0);errno=ENOTTY;
        assert(sr_hle_pthread_detach(token)==0 && errno==ENOTTY);
        assert(sr_hle_pthread_join(token,NULL)==EINVAL);
        pthread_mutex_lock(&lock);go=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
        wait_flag(&done);
        /* The Linux observer runs after both production TLS owners. Waiting
         * for kernel exit also avoids reusing fixture state during teardown. */
        struct timespec until=deadline(),now;
        while(syscall(SYS_tgkill,getpid(),tid,0)==0) {
            assert(clock_gettime(CLOCK_REALTIME,&now)==0 && now.tv_sec<until.tv_sec);sched_yield();
        }
        assert(errno==ESRCH && !sr_rt_hle_thread_current(token));
        assert(sr_thread_context_live_count()==0 && sr_thread_validate()==0);
        assert(!sr_rt_window_readable(low,high-low) && !sr_rt_window_writable(low,high-low));
        assert(!sr_rt_window_readable(guard,1) && atomic_load(&sr_state.committed_bytes)==0);
        previous=token;
    }
    assert(pthread_key_delete(observer)==0);alarm(0);
    printf("DETACH_RUNTIME decision=PASS cases=%u contexts_released=%u stacks_reused=%u committed_bytes=0\n",
        ITERATIONS,ITERATIONS,ITERATIONS-1);
    assert(munmap(sr_state.window,(size_t)SR_WINDOW_RESERVATION)==0);sr_state.window=NULL;return 0;
}
