#include "contract_fixture.h"
#include "sr_hle_internal.h"
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

CONTRACT_DECL(pthread_detach);
static const struct contract_call call=CONTRACT_CALL(PTHREAD_DETACH,pthread_detach);
static uint8_t *memory;
static struct sr_thread_context *context;
static unsigned cases,provider_calls;
static pthread_key_t observer;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
enum { TARGET=0x70710001, JOBS=3 };
struct job { unsigned ready,go,tls_done,self_detach,returned; uint32_t token; pthread_t host; pid_t tid; };
static struct job jobs[JOBS];
static struct timespec deadline(void) {
    struct timespec t;assert(clock_gettime(CLOCK_REALTIME,&t)==0);t.tv_sec+=5;return t;
}
static void wait_flag(unsigned *flag) {
    struct timespec until=deadline();pthread_mutex_lock(&lock);
    while(!*flag) assert(pthread_cond_timedwait(&changed,&lock,&until)==0);
    pthread_mutex_unlock(&lock);
}
static double now(void) {
    struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC,&t)==0);return t.tv_sec+t.tv_nsec/1e9;
}
static struct sr_marshal_frame frame(uint32_t token) {
    return (struct sr_marshal_frame){.window=memory,.context=context,.guest_sp=0x1230,
        .core={token,0,0xdeadbeef,0x87654321}};
}
static void seed(void) {contract_put(memory+context->errno_slot_address,EDOM);errno=ENOTTY;}
static void check_errno(void) {assert(contract_word(memory+context->errno_slot_address)==EDOM && errno==ENOTTY);}
static void tls_observer(void *opaque) {
    struct job *j=opaque;pthread_mutex_lock(&lock);j->tls_done=1;
    pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
}
void *sr_rt_guest_entry(uint32_t target) {return target==TARGET ? (void *)(uintptr_t)target : NULL;}
int sr_test_extra_guest_call(struct sr_guest_call *guest,int *status) {
    if(guest->target!=TARGET) return 0;
    assert(guest->arguments[0]<JOBS);struct job *j=&jobs[guest->arguments[0]];
    assert(pthread_setspecific(observer,j)==0);
    uint32_t self=sr_rt_hle_pthread_self();assert(self && self==sr_rt_hle_pthread_self());
    pthread_mutex_lock(&lock);j->token=self;j->host=pthread_self();j->tid=(pid_t)syscall(SYS_gettid);
    j->ready=1;pthread_cond_broadcast(&changed);
    struct timespec until=deadline();
    while(!j->go) assert(pthread_cond_timedwait(&changed,&lock,&until)==0);
    unsigned detach=j->self_detach;pthread_mutex_unlock(&lock);
    if(detach) {errno=E2BIG;assert(sr_hle_pthread_detach(self)==0 && errno==E2BIG);}
    guest->result[0]=0xfedc0000U+guest->arguments[0];guest->result[1]=0;*status=SR_CALL_OK;
    pthread_mutex_lock(&lock);j->returned=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
    return 1;
}
static uint32_t start(unsigned index,unsigned detached,unsigned self,unsigned service) {
    struct job *j=&jobs[index];pthread_mutex_lock(&lock);memset(j,0,sizeof(*j));
    j->self_detach=self;pthread_mutex_unlock(&lock);uint32_t token=0;
    if(service) assert(sr_rt_hle_thread_create(&token,TARGET,0,index)==0);
    else {
        uint32_t attr=0x150000,slot=0x160000;
        assert(sr_hle_attr_init(attr)==0);
        assert(sr_hle_attr_setdetachstate(attr,detached ? PTHREAD_CREATE_DETACHED : PTHREAD_CREATE_JOINABLE)==0);
        struct sr_hle_frame f={.window=memory,.context=context,
            .core={slot,attr,TARGET,index}};
        sr_hle_pthread_create(&f);assert(!f.status && !f.result[0]);token=contract_word(memory+slot);
        assert(sr_hle_attr_destroy(attr)==0);
    }
    wait_flag(&j->ready);assert(j->token==token && token);return token;
}
static void let_return(unsigned index) {
    pthread_mutex_lock(&lock);jobs[index].go=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
    wait_flag(&jobs[index].returned);
}
static void wait_exit(unsigned index) {
    double until=now()+5;
    while(syscall(SYS_tgkill,getpid(),jobs[index].tid,0)==0) {assert(now()<until);sched_yield();}
    assert(errno==ESRCH);wait_flag(&jobs[index].tls_done);
}
static void finish(unsigned index) {let_return(index);wait_exit(index);}
static void live_and_exited(void) {
    for(unsigned route=0;route<3;++route) for(unsigned exited=0;exited<2;++exited) {
        uint32_t token=start(0,0,0,route==1);if(exited) finish(0);
        seed();struct sr_marshal_frame f=frame(token);contract_invoke(call,route,&f);
        assert(!f.status && !f.result[0] && !f.result[1]);check_errno();
        if(!exited) {
            assert(sr_hle_pthread_join(token,NULL)==EINVAL);
            assert(sr_hle_pthread_detach(token)==EINVAL);finish(0);
        }
        assert(!sr_rt_hle_thread_current(token) && sr_hle_pthread_detach(token)==ESRCH);++cases;
    }
    uint32_t token=start(0,1,0,0);seed();struct sr_marshal_frame f=frame(token);call.call(&f);
    assert(!f.status && f.result[0]==EINVAL);check_errno();finish(0);
    assert(!sr_rt_hle_thread_current(token));++cases;
    token=start(0,0,1,1);finish(0);assert(!sr_rt_hle_thread_current(token));++cases;
    uint32_t stale=token;
    for(unsigned i=0;i<520;++i) {
        token=start(0,0,0,i%2);assert(token!=stale);
        seed();f=frame(token);contract_invoke(call,i%3,&f);
        assert(!f.status && !f.result[0]);check_errno();finish(0);
        assert(!sr_rt_hle_thread_current(token) && sr_hle_pthread_detach(stale)==ESRCH);
        stale=token;++cases;
    }
}
static unsigned selected;
static void check_host(pthread_t host) {assert(pthread_equal(host,jobs[selected].host));}
static int success(pthread_t host) {check_host(host);++provider_calls;errno=ENOMEM;return pthread_detach(host);}
static int failing(pthread_t host) {check_host(host);++provider_calls;errno=ENOSPC;return EAGAIN;}
static int negative(pthread_t host) {check_host(host);++provider_calls;errno=EIO;return -1;}
static void failures_and_storage(void) {
    for(unsigned mode=0;mode<2;++mode) for(unsigned exited=0;exited<2;++exited) {
        uint32_t token=start(0,0,0,0);selected=0;if(exited) finish(0);
        seed();struct sr_marshal_frame f=frame(token);
        sr_rt_marshal_dispatch_import(&f,call.operation,mode ? (void *)negative : (void *)failing);
        assert(mode ? f.status==SR_TRAP_IMPORT_UNIMPLEMENTED : (!f.status && f.result[0]==EAGAIN));
        assert(sr_rt_hle_thread_current(token));check_errno();
        if(!exited) finish(0);
        uint32_t result=0;
        assert(sr_hle_pthread_join(token,&result)==0 && result==0xfedc0000U);++cases;
    }
    /* Scalar token operation needs no window, TLS errno slot or context. */
    for(unsigned mode=0;mode<7;++mode) {
        uint32_t token=start(0,0,0,1);seed();struct sr_marshal_frame f=frame(token);
        struct sr_thread_context altered=*context;
        if(mode==0) f.window=NULL;
        if(mode==1) f.context=NULL;
        if(mode==2) {altered.errno_slot_address=0;f.context=&altered;}
        if(mode==3) {altered.errno_slot_address=UINT64_C(0x100000000);f.context=&altered;}
        if(mode==4) {sr_test_read_low=context->errno_slot_address;sr_test_read_high=sr_test_read_low+4;}
        if(mode==5) {sr_test_write_low=context->errno_slot_address;sr_test_write_high=sr_test_write_low+4;}
        if(mode==6) {sr_test_read_low=1;sr_test_read_high=UINT32_MAX;sr_test_write_low=1;sr_test_write_high=UINT32_MAX;}
        call.call(&f);assert(!f.status && !f.result[0]);check_errno();
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;finish(0);++cases;
    }
    uint32_t token=start(0,0,0,0);seed();struct sr_marshal_frame f=frame(token);
    f.status=SR_TRAP_HANDLE_INVALID;unsigned before=provider_calls;
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
    assert(f.status==SR_TRAP_HANDLE_INVALID && provider_calls==before);check_errno();
    finish(0);assert(sr_hle_pthread_join(token,NULL)==0);++cases;
    const uint32_t invalid[]={0,1,255,256,UINT32_MAX,token,token^(1U<<8)};
    for(unsigned i=0;i<sizeof(invalid)/sizeof(*invalid);++i) {
        seed();f=frame(invalid[i]);before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
        assert(!f.status && f.result[0]==ESRCH && provider_calls==before);check_errno();++cases;
    }
    seed();f=frame(sr_rt_hle_pthread_self());before=provider_calls;
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
    assert(!f.status && f.result[0]==EINVAL && provider_calls==before);check_errno();++cases;
}

static unsigned entered,release_hook,fail_hook;
static unsigned claim_waiting;
void sr_test_thread_claim_wait(uint32_t token) {
    assert(token==jobs[0].token);
    pthread_mutex_lock(&lock);claim_waiting=1;
    pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
}
static void unlock(void *opaque) {pthread_mutex_unlock(opaque);}
static void block(void) {
    pthread_mutex_lock(&lock);
    pthread_cleanup_push(unlock,&lock);
    entered=1;pthread_cond_broadcast(&changed);struct timespec until=deadline();
    while(!release_hook) assert(pthread_cond_timedwait(&changed,&lock,&until)==0);
    pthread_cleanup_pop(1);
}
static int blocked_detach(pthread_t host) {check_host(host);++provider_calls;block();return fail_hook ? EAGAIN : pthread_detach(host);}
static int blocked_join(pthread_t host,void **result) {check_host(host);block();return pthread_join(host,result);}
static int blocked_kill(pthread_t host,int signal_number) {check_host(host);block();return pthread_kill(host,signal_number);}
struct action {unsigned operation;uint32_t token;void *provider;uint32_t result,status;};
static void *act(void *opaque) {
    struct action *a=opaque;struct sr_marshal_frame f=frame(a->token);errno=ENOTTY;
    sr_rt_marshal_dispatch_import(&f,a->operation,a->provider);
    a->result=f.result[0];a->status=f.status;pthread_testcancel();return NULL;
}
static pthread_t launch(struct action *a) {
    entered=release_hook=0;pthread_t t;assert(pthread_create(&t,NULL,act,a)==0);wait_flag(&entered);return t;
}
static void unblock(void) {pthread_mutex_lock(&lock);release_hook=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);}
static int nested(pthread_t host) {
    check_host(host);++provider_calls;uint32_t token=jobs[selected].token;
    assert(sr_hle_pthread_detach(token)==EINVAL && sr_hle_pthread_join(token,NULL)==EINVAL);
    assert(sr_hle_pthread_kill(token,0)==EINVAL);
    assert(sr_hle_pthread_detach(jobs[1].token)==0);errno=ENOSPC;return pthread_detach(host);
}
static int nested_kill(pthread_t host,int signal_number) {
    check_host(host);uint32_t token=jobs[selected].token;
    assert(sr_hle_pthread_detach(token)==EINVAL && sr_hle_pthread_join(token,NULL)==EINVAL);
    return pthread_kill(host,signal_number);
}
static pthread_t waiter(struct action *a) {
    pthread_mutex_lock(&lock);claim_waiting=0;pthread_mutex_unlock(&lock);
    pthread_t t;assert(pthread_create(&t,NULL,act,a)==0);wait_flag(&claim_waiting);return t;
}
static void claim_waits(void) {
    /* Independent join/kill callers wait for detach; self-owned calls reject
     * above. Both successful and failed native detach release the reservation. */
    for(unsigned error=0;error<2;++error) for(unsigned op=0;op<2;++op) {
        uint32_t token=start(0,0,0,0);selected=0;fail_hook=error;
        struct action a={call.operation,token,(void *)blocked_detach,0,0};pthread_t t=launch(&a);
        assert(sr_hle_pthread_detach(token)==EINVAL);
        struct action b={op ? SR_MARSHAL_OP_PTHREAD_KILL : SR_MARSHAL_OP_PTHREAD_JOIN,token,NULL,0,0};
        pthread_t w=waiter(&b);unblock();assert(pthread_join(t,NULL)==0);
        assert(!a.status && a.result==(error ? EAGAIN : 0));
        if(!op && error) finish(0);
        assert(pthread_join(w,NULL)==0 && !b.status && b.result==(!op && !error ? EINVAL : 0));
        if(op || !error) finish(0);
        if(op && error) assert(sr_hle_pthread_join(token,NULL)==0);
        assert(!sr_rt_hle_thread_current(token));++cases;
    }
    for(unsigned op=0;op<2;++op) {
        uint32_t token=start(0,0,0,1);selected=0;
        struct action a={SR_MARSHAL_OP_PTHREAD_KILL,token,(void *)blocked_kill,0,0};pthread_t t=launch(&a);
        struct action b={op ? call.operation : SR_MARSHAL_OP_PTHREAD_JOIN,token,NULL,0,0};
        pthread_t w=waiter(&b);unblock();assert(pthread_join(t,NULL)==0 && !a.status && !a.result);
        if(!op) finish(0);
        assert(pthread_join(w,NULL)==0 && !b.status && !b.result);
        if(op) finish(0);
        assert(!sr_rt_hle_thread_current(token));++cases;
    }
    /* Pending Linux cancellation is delivered after unlocking and within the
     * claim cleanup scope, so subsequent operations cannot inherit a lock. */
    for(unsigned op=0;op<2;++op) {
        uint32_t token=start(0,0,0,1);selected=0;fail_hook=1;
        struct action a={call.operation,token,(void *)blocked_detach,0,0};pthread_t t=launch(&a);
        struct action b={op ? SR_MARSHAL_OP_PTHREAD_KILL : SR_MARSHAL_OP_PTHREAD_JOIN,token,NULL,0,0};
        pthread_t w=waiter(&b);assert(pthread_cancel(w)==0);unblock();
        assert(pthread_join(t,NULL)==0 && !a.status && a.result==EAGAIN);
        void *result;assert(pthread_join(w,&result)==0 && result==PTHREAD_CANCELED);
        assert(sr_hle_pthread_detach(token)==0);finish(0);++cases;
    }
    uint32_t token=start(0,0,0,1);selected=0;struct sr_marshal_frame f=frame(token);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_PTHREAD_KILL,(void *)nested_kill);
    assert(!f.status && !f.result[0]);assert(sr_hle_pthread_detach(token)==0);finish(0);++cases;
}
static void races(void) {
    uint32_t token=start(0,0,0,1),other=start(1,0,0,0);selected=0;seed();
    struct sr_marshal_frame f=frame(token);sr_rt_marshal_dispatch_import(&f,call.operation,(void *)nested);
    assert(!f.status && !f.result[0]);check_errno();finish(0);finish(1);
    assert(!sr_rt_hle_thread_current(token) && !sr_rt_hle_thread_current(other));++cases;
    claim_waits();
    for(unsigned op=0;op<1;++op) {
        token=start(0,0,0,1);selected=0;
        struct action a={op ? SR_MARSHAL_OP_PTHREAD_KILL : SR_MARSHAL_OP_PTHREAD_JOIN,
            token,op ? (void *)blocked_kill : (void *)blocked_join,0,0};pthread_t t=launch(&a);
        assert(sr_hle_pthread_detach(token)==EINVAL);
        finish(0);unblock();assert(pthread_join(t,NULL)==0 && !a.status && !a.result);
        if(op) assert(sr_hle_pthread_detach(token)==0);
        assert(!sr_rt_hle_thread_current(token));++cases;
    }
    /* A detached target cannot lose its native identity during a claimed kill. */
    token=start(0,0,0,1);selected=0;assert(sr_hle_pthread_detach(token)==0);
    struct action a={SR_MARSHAL_OP_PTHREAD_KILL,token,(void *)blocked_kill,0,0};pthread_t t=launch(&a);
    let_return(0);double until=now()+5;
    while(sr_hle_pthread_kill(token,0)!=ESRCH) {assert(now()<until);sched_yield();}
    assert(sr_rt_hle_thread_current(token));unblock();assert(pthread_join(t,NULL)==0 && !a.status && !a.result);
    wait_exit(0);assert(!sr_rt_hle_thread_current(token));++cases;

    for(unsigned op=0;op<3;++op) {
        token=start(0,0,0,0);selected=0;fail_hook=0;
        a=(struct action){op==0 ? call.operation : op==1 ? SR_MARSHAL_OP_PTHREAD_JOIN : SR_MARSHAL_OP_PTHREAD_KILL,
            token,op==0 ? (void *)blocked_detach : op==1 ? (void *)blocked_join : (void *)blocked_kill,0,0};
        t=launch(&a);assert(pthread_cancel(t)==0);unblock();void *result;
        assert(pthread_join(t,&result)==0 && result==PTHREAD_CANCELED);
        if(op) assert(sr_hle_pthread_detach(token)==0);
        else assert(sr_hle_pthread_detach(token)==EINVAL);
        finish(0);assert(!sr_rt_hle_thread_current(token));++cases;
    }
}

static void *native_entry(void *opaque) {
    struct sr_guest_call guest={.target=TARGET,.arguments={(uint32_t)(uintptr_t)opaque}};
    int status;assert(sr_test_extra_guest_call(&guest,&status) && status==SR_CALL_OK);
    return (void *)(uintptr_t)guest.result[0];
}
static void source_oracles(void) {
    typedef int (*oracle)(unsigned,int,unsigned *,unsigned *);
    oracle source=(oracle)dlsym(RTLD_DEFAULT,"sr_test_bionic_detach");assert(source);
    for(unsigned state=0;state<5;++state) {
        unsigned next,joined;int result=source(state,0,&next,&joined);
        assert(result==(state<2 ? 0 : state<4 ? EINVAL : ESRCH));
        assert(joined==(state==1) && next==(state==0 ? 3 : state<4 ? state : 0));++cases;
    }
    unsigned next,joined;assert(source(1,EAGAIN,&next,&joined)==EAGAIN && joined==1);++cases;
    /* Independent native threads retain their actual full-width pthread_t. */
    for(unsigned exited=0;exited<2;++exited) {
        memset(&jobs[0],0,sizeof(jobs[0]));pthread_t native;
        assert(pthread_create(&native,NULL,native_entry,NULL)==0);wait_flag(&jobs[0].ready);
        if(exited) finish(0);
        int expected=pthread_detach(native);assert(expected==0);
        if(!exited) finish(0);
        uint32_t token=start(0,0,0,0);selected=0;
        if(exited) finish(0);
        seed();struct sr_marshal_frame f=frame(token);
        sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
        assert(!f.status && f.result[0]==(uint32_t)expected);check_errno();if(!exited) finish(0);++cases;
    }
}
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
typedef void (*import_call)(unsigned,struct sr_marshal_frame *);
static import_call importer_b;
static unsigned a_calls,b_calls;
static int hook_b(pthread_t host) {assert(pthread_equal(host,jobs[1].host));++b_calls;errno=ENOMEM;return pthread_detach(host);}
static int hook_a(pthread_t host) {
    assert(pthread_equal(host,jobs[0].host));++a_calls;errno=ENOSPC;
    struct sr_marshal_frame nested_frame=frame(jobs[1].token);importer_b(call.operation,&nested_frame);
    assert(!nested_frame.status && !nested_frame.result[0] && errno==ENOSPC);return pthread_detach(host);
}
static void imports(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);
    assert(a && b);import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    const char *symbol="pthread_detach";
    void *original_a=contract_import_patch(a,symbol,(void *)hook_a);
    void *original_b=contract_import_patch(b,symbol,(void *)hook_b);
    uint32_t token=start(0,0,0,1);start(1,0,0,0);seed();struct sr_marshal_frame f=frame(token);
    importer_a(call.operation,&f);assert(!f.status && !f.result[0] && a_calls==1 && b_calls==1);check_errno();
    finish(0);finish(1);++cases;
    token=start(1,0,0,1);seed();f=frame(token);importer_b(call.operation,&f);
    assert(!f.status && !f.result[0] && a_calls==1 && b_calls==2);check_errno();finish(1);++cases;
    contract_import_patch(a,symbol,NULL);token=start(0,0,0,1);seed();f=frame(token);importer_a(call.operation,&f);
    assert(!f.status && !f.result[0] && a_calls==1 && b_calls==2);check_errno();finish(0);++cases;
    contract_import_patch(a,symbol,original_a);contract_import_patch(b,symbol,original_b);
    token=start(0,0,0,1);seed();f=frame(token);importer_a(call.operation,&f);
    assert(!f.status && !f.result[0] && a_calls==1 && b_calls==2);check_errno();finish(0);++cases;
    dlclose(a);dlclose(b);
    puts("DETACH_IMPORTS decision=PASS importers=2 slots=2 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif
int sr_test_extra_contracts(uint8_t *guest,size_t size,struct sr_thread_context *thread) {
    assert(size>0x170000);memory=guest;context=thread;alarm(40);
    assert(pthread_key_create(&observer,tls_observer)==0);
    live_and_exited();failures_and_storage();races();source_oracles();
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    imports();
#endif
    assert(pthread_key_delete(observer)==0);alarm(0);
    printf("DETACH_LIBC decision=PASS cases=%u routes=3 source_oracle=BIONIC_UNCHANGED cancellation=PASS lifetime_races=PASS\n",cases);
    return 0;
}
