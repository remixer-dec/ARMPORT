#include "contract_fixture.h"
#include "sr_hle.h"
#include "import_fixture.h"
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

CONTRACT_DECL(sigprocmask);
CONTRACT_DECL(bsd_signal);
static const struct contract_call mask_call = CONTRACT_CALL(SIGPROCMASK, sigprocmask);
static const struct contract_call bsd_call = CONTRACT_CALL(BSD_SIGNAL, bsd_signal);
static uint8_t *memory;
static struct sr_thread_context *context;
static unsigned cases, provider_calls;
static volatile sig_atomic_t callbacks, last_target;
static _Atomic unsigned restart_ack;
enum { INPUT=0x20003, OUTPUT=0x160003, HANDLER_A=0x8100, HANDLER_B=0x8201 };
typedef void (*handler)(int);
typedef void (*importer)(unsigned, struct sr_marshal_frame *);

static struct sr_marshal_frame frame(uint32_t a, uint32_t b, uint32_t c) {
    return (struct sr_marshal_frame){.window=memory,.context=context,.core={a,b,c,0},.guest_sp=0x1230};
}
static void seed(void) { contract_put(memory+context->errno_slot_address, EDOM); errno=EBUSY; }
static void check_errno(int value) {
    assert(errno==EBUSY && contract_word(memory+context->errno_slot_address)==(uint32_t)value);
}
static void make_set(sigset_t *set, uint32_t bits) {
    sigemptyset(set);
    for (unsigned s=1;s<=32;++s) if ((bits>>(s-1))&1) sigaddset(set,(int)s);
}
static uint32_t low_bits(const sigset_t *set) {
    uint32_t result=0;
    for (unsigned s=1;s<=32;++s) if (sigismember(set,(int)s)==1) result|=1U<<(s-1);
    return result;
}
static void same_mask(const sigset_t *a,const sigset_t *b) {
    for (int s=1;s<=64;++s) assert(sigismember(a,s)==sigismember(b,s));
}
static void masks(void) {
    sigset_t original,baseline,expected,actual,input;
    assert(!pthread_sigmask(SIG_SETMASK,NULL,&original));
    sigemptyset(&baseline);sigaddset(&baseline,SIGUSR2);sigaddset(&baseline,60);
    uint32_t values[]={0,1U<<(SIGUSR1-1),1U<<(SIGUSR2-1),0x80000000,0xffffffff,
                       1U<<(SIGKILL-1),1U<<(SIGSTOP-1)};
    for (unsigned route=0;route<3;++route) for (unsigned how=0;how<5;++how)
    for (unsigned v=0;v<sizeof(values)/sizeof(values[0]);++v) for (unsigned alias=0;alias<2;++alias) {
        int operation=how<3?(int)how:901;
        unsigned query=how==4;
        assert(!pthread_sigmask(SIG_SETMASK,&baseline,NULL));make_set(&input,values[v]);
        sigset_t old;memset(&old,0xa5,sizeof(old));errno=EDOM;
        int result=sigprocmask(operation,query?NULL:&input,&old),result_errno=errno;
        assert(!pthread_sigmask(SIG_SETMASK,NULL,&expected));
        assert(!pthread_sigmask(SIG_SETMASK,&baseline,NULL));
        uint32_t out=alias?INPUT:OUTPUT;memset(memory+out-1,0xa5,6);
        contract_put(memory+INPUT,values[v]);seed();
        struct sr_marshal_frame f=frame((uint32_t)operation,query?0:INPUT,out);
        contract_invoke(mask_call,route,&f);
        assert(!f.status && (int32_t)f.result[0]==result && !f.result[1]);
        assert(contract_word(memory+out)==(result==0?low_bits(&old):(alias?values[v]:0xa5a5a5a5)));
        assert(memory[out-1]==0xa5 && memory[out+4]==0xa5);check_errno(result_errno);
        assert(!pthread_sigmask(SIG_SETMASK,NULL,&actual));same_mask(&expected,&actual);++cases;
    }
    assert(!pthread_sigmask(SIG_SETMASK,&original,NULL));
}
static int hook_mode;
static int mask_hook(int how,const sigset_t *input,sigset_t *output) {
    ++provider_calls;assert(how==SIG_BLOCK && input && output);
    assert(low_bits(input)==(1U<<(SIGUSR1-1)));
    assert((const void *)input!=(memory+INPUT) && (void *)output!=(memory+OUTPUT));
    sigemptyset((sigset_t *)input);sigemptyset(output);sigaddset(output,SIGHUP);errno=ERANGE;
    if (hook_mode==1) { sr_test_write_low=OUTPUT;sr_test_write_high=OUTPUT+4; }
    if (hook_mode==2) { sr_test_write_low=(uint32_t)context->errno_slot_address;sr_test_write_high=sr_test_write_low+4; }
    return hook_mode==3?2:0;
}
static void mask_faults(size_t capacity) {
    for (unsigned mode=0;mode<8;++mode) {
        seed();contract_put(memory+INPUT,1U<<(SIGUSR1-1));contract_put(memory+OUTPUT,0xa5a5a5a5);
        struct sr_marshal_frame f=frame(SIG_BLOCK,INPUT,OUTPUT);
        struct sr_thread_context altered=*context;
        if (mode==0) { sr_test_read_low=INPUT;sr_test_read_high=INPUT+4; }
        if (mode==1) { sr_test_write_low=OUTPUT;sr_test_write_high=OUTPUT+4; }
        if (mode==2) f.core[1]=(uint32_t)capacity-3;
        if (mode==3) f.core[2]=UINT32_MAX-2;
        if (mode==4) f.context=NULL;
        if (mode==5) { altered.errno_slot_address=UINT64_MAX;f.context=&altered; }
        if (mode==6) { sr_test_write_low=(uint32_t)context->errno_slot_address;sr_test_write_high=sr_test_write_low+4; }
        if (mode==7) f.status=SR_TRAP_HANDLE_INVALID;
        unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,mask_call.operation,(void *)mask_hook);
        assert(f.status && provider_calls==before && contract_word(memory+OUTPUT)==0xa5a5a5a5);
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;check_errno(EDOM);++cases;
    }
    for (hook_mode=0;hook_mode<4;++hook_mode) {
        seed();contract_put(memory+INPUT,1U<<(SIGUSR1-1));contract_put(memory+OUTPUT,0xa5a5a5a5);
        struct sr_marshal_frame f=frame(SIG_BLOCK,INPUT,OUTPUT);
        sr_rt_marshal_dispatch_import(&f,mask_call.operation,(void *)mask_hook);
        assert((f.status!=0)==(hook_mode!=0));
        assert(contract_word(memory+INPUT)==(1U<<(SIGUSR1-1)));
        assert(contract_word(memory+OUTPUT)==(hook_mode?0xa5a5a5a5:1U<<(SIGHUP-1)));
        sr_test_write_low=sr_test_write_high=0;check_errno(hook_mode?EDOM:ERANGE);++cases;
    }
    /* The old-mask destination may be write-only. Providers receive private
     * native storage and cannot acquire read access to the guest output. */
    seed();hook_mode=0;contract_put(memory+INPUT,1U<<(SIGUSR1-1));
    sr_test_read_low=OUTPUT;sr_test_read_high=OUTPUT+4;
    struct sr_marshal_frame f=frame(SIG_BLOCK,INPUT,OUTPUT);
    sr_rt_marshal_dispatch_import(&f,mask_call.operation,(void *)mask_hook);
    assert(!f.status && contract_word(memory+OUTPUT)==(1U<<(SIGHUP-1)));
    sr_test_read_low=sr_test_read_high=0;check_errno(ERANGE);++cases;
    /* An ordinary output write can overwrite guest errno itself. Commit the
     * seeded provider errno first so it cannot erase the returned old mask. */
    sigset_t original,baseline;assert(!pthread_sigmask(SIG_SETMASK,NULL,&original));
    sigemptyset(&baseline);sigaddset(&baseline,SIGUSR2);assert(!pthread_sigmask(SIG_SETMASK,&baseline,NULL));
    seed();contract_put(memory+INPUT,1U<<(SIGUSR1-1));
    f=frame(SIG_BLOCK,INPUT,(uint32_t)context->errno_slot_address);contract_invoke(mask_call,0,&f);
    assert(!f.status && f.result[0]==0 && errno==EBUSY);
    assert(contract_word(memory+context->errno_slot_address)==(1U<<(SIGUSR2-1)));
    assert(!pthread_sigmask(SIG_SETMASK,&original,NULL));++cases;
}
int sr_test_extra_guest_call(struct sr_guest_call *call,int *status) {
    if (call->target!=HANDLER_A && call->target!=HANDLER_B) return 0;
    assert(call->arguments[0]==SIGUSR1);
    sigset_t active;assert(!sigprocmask(SIG_SETMASK,NULL,&active));
    assert(sigismember(&active,SIGUSR1)==1);++callbacks;last_target=(sig_atomic_t)call->target;
    atomic_store_explicit(&restart_ack,1,memory_order_release);
    errno=E2BIG;*status=SR_CALL_OK;return 1;
}
static handler captured[2];
static unsigned capture_count;
static handler capture_hook(int sig,handler target) {
    assert(sig==SIGUSR1 && capture_count<2);captured[capture_count++]=target;
    return signal(sig,target);
}
static handler unknown_handler(int sig,handler target) { (void)sig;(void)target;return (handler)(uintptr_t)0x1234567887654321; }
static void handlers(void) {
    struct sigaction original;assert(!sigaction(SIGUSR1,NULL,&original));
    assert(signal(SIGUSR1,SIG_DFL)!=SIG_ERR);
    uint32_t previous=0;
    for (unsigned route=0;route<3;++route) for (unsigned i=0;i<12;++i) {
        uint32_t target=i%4==0?1:i%4==1?HANDLER_A:i%4==2?HANDLER_B:0;
        seed();struct sr_marshal_frame f=frame(SIGUSR1,target,0);contract_invoke(bsd_call,route,&f);
        assert(!f.status && f.result[0]==previous && !f.result[1]);check_errno(EDOM);previous=target;
        if (target>1) {
            unsigned before=(unsigned)callbacks;assert(!raise(SIGUSR1));
            assert((unsigned)callbacks==before+1 && (uint32_t)last_target==target && errno==EBUSY);
            assert(!raise(SIGUSR1) && (unsigned)callbacks==before+2);++cases;
        }
        ++cases;
    }
    for (unsigned i=0;i<2;++i) {
        seed();struct sr_marshal_frame f=frame(SIGUSR1,i?HANDLER_B:HANDLER_A,0);
        sr_rt_marshal_dispatch_import(&f,bsd_call.operation,(void *)capture_hook);assert(!f.status);
    }
    /* An old native wrapper keeps its original target after replacement. */
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGUSR1);
    assert(!pthread_sigmask(SIG_BLOCK,&blocked,&old));captured[0](SIGUSR1);assert(last_target==HANDLER_A);
    captured[1](SIGUSR1);assert(last_target==HANDLER_B);assert(!pthread_sigmask(SIG_SETMASK,&old,NULL));++cases;
    seed();struct sr_marshal_frame f=frame(SIGUSR1,HANDLER_A,0);
    sr_rt_marshal_dispatch_import(&f,bsd_call.operation,(void *)unknown_handler);
    assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED);check_errno(EDOM);++cases;
    for (int sig=-1;sig<=65;sig+=66) {
        seed();f=frame((uint32_t)sig,1,0);contract_invoke(bsd_call,0,&f);
        assert(!f.status && f.result[0]==UINT32_MAX);check_errno(EINVAL);++cases;
    }
    seed();f=frame(SIGUSR1,UINT32_MAX,0);contract_invoke(bsd_call,0,&f);
    assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED);check_errno(EDOM);++cases;
    assert(!sigaction(SIGUSR1,&original,NULL));
}
struct restart_args { int write_fd; pid_t reader; pthread_t thread; };
static void *restart_writer(void *opaque) {
    struct restart_args *args=opaque;char path[96],state[96];
    snprintf(path,sizeof(path),"/proc/self/task/%d/wchan",args->reader);
    unsigned tries;
    for(tries=0;tries<5000;++tries) {
        FILE *f=fopen(path,"r");assert(f);assert(fgets(state,sizeof(state),f));fclose(f);
        if(strstr(state,"pipe_read")) break;
        usleep(1000);
    }
    assert(tries<5000 && !pthread_kill(args->thread,SIGUSR1));
    while(!atomic_load_explicit(&restart_ack,memory_order_acquire)) sched_yield();
    assert(write(args->write_fd,"R",1)==1);return NULL;
}
static void restart_and_legacy_interoperation(void) {
    struct sigaction original;assert(!sigaction(SIGUSR1,NULL,&original));
    seed();struct sr_marshal_frame f=frame(SIGUSR1,HANDLER_A,0);contract_invoke(bsd_call,0,&f);assert(!f.status);
    int descriptors[2];assert(!pipe(descriptors));restart_ack=0;
    struct restart_args args={descriptors[1],(pid_t)syscall(SYS_gettid),pthread_self()};pthread_t thread;
    assert(!pthread_create(&thread,NULL,restart_writer,&args));
    char byte;assert(read(descriptors[0],&byte,1)==1 && byte=='R');assert(!pthread_join(thread,NULL));
    assert(!close(descriptors[0]) && !close(descriptors[1]));++cases;
    struct sr_hle_frame h={.window=memory,.context=context,.core={SIGUSR1,0,OUTPUT}};
    sr_hle_sigaction(&h);assert(!h.status && contract_word(memory+OUTPUT)==HANDLER_A);++cases;
    memset(memory+INPUT,0,20);contract_put(memory+INPUT,HANDLER_B);
    h=(struct sr_hle_frame){.window=memory,.context=context,.core={SIGUSR1,INPUT,OUTPUT}};
    sr_hle_sigaction(&h);assert(!h.status && contract_word(memory+OUTPUT)==HANDLER_A);
    seed();f=frame(SIGUSR1,HANDLER_A,0);contract_invoke(bsd_call,0,&f);
    assert(!f.status && f.result[0]==HANDLER_B);++cases;
    memset(memory+INPUT,0,20);contract_put(memory+INPUT,HANDLER_B);
    h=(struct sr_hle_frame){.window=memory,.context=context,.core={SIGUSR1,INPUT,INPUT}};
    sr_hle_sigaction(&h);assert(!h.status && contract_word(memory+INPUT)==HANDLER_A);
    seed();f=frame(SIGUSR1,0,0);contract_invoke(bsd_call,0,&f);
    assert(!f.status && f.result[0]==HANDLER_B);++cases;
    assert(!sigaction(SIGUSR1,&original,NULL));
}
static void capacity_bound(void) {
    pid_t child=fork();assert(child>=0);
    if(!child) {
        unsigned accepted=0,rejected=0;
        for(unsigned i=0;i<64;++i) {
            struct sigaction before,after;assert(!sigaction(SIGUSR2,NULL,&before));
            seed();struct sr_marshal_frame f=frame(SIGUSR2,0x9000+i*4,0);contract_invoke(bsd_call,0,&f);
            assert(!f.status);
            if(f.result[0]==UINT32_MAX) {
                check_errno(ENOMEM);assert(!sigaction(SIGUSR2,NULL,&after) && before.sa_handler==after.sa_handler);++rejected;
            } else { check_errno(EDOM);++accepted; }
        }
        assert(accepted==62 && rejected==2);
        seed();struct sr_marshal_frame f=frame(SIGUSR2,HANDLER_A,0);contract_invoke(bsd_call,0,&f);
        assert(!f.status && f.result[0]!=UINT32_MAX);check_errno(EDOM);_exit(0);
    }
    int status;assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));++cases;
}
static pthread_barrier_t registration_barrier;
static void *register_concurrently(void *opaque) {
    unsigned index=(unsigned)(uintptr_t)opaque;
    struct sr_thread_context owned=*context;
    owned.errno_slot_address=0x180000+index*16;
    contract_put(memory+owned.errno_slot_address,EDOM);errno=EBUSY;
    int status=pthread_barrier_wait(&registration_barrier);
    assert(status==0 || status==PTHREAD_BARRIER_SERIAL_THREAD);
    for(unsigned i=0;i<128;++i) {
        struct sr_marshal_frame f=frame(SIGUSR2,i?0xa100+(index%4)*4:0xa100,0);f.context=&owned;
        sr_rt_marshal_dispatch(&f,bsd_call.operation);
        assert(!f.status && (f.result[0]==0 ||
            (f.result[0]>=0xa100 && f.result[0]<=0xa10c && !(f.result[0]&3))));
        assert(errno==EBUSY && contract_word(memory+owned.errno_slot_address)==EDOM);
    }
    return NULL;
}
static void concurrent_registration(void) {
    pid_t child=fork();assert(child>=0);
    if(!child) {
        assert(signal(SIGUSR2,SIG_DFL)!=SIG_ERR);
        assert(!pthread_barrier_init(&registration_barrier,NULL,8));pthread_t threads[8];
        for(unsigned i=0;i<8;++i) assert(!pthread_create(&threads[i],NULL,register_concurrently,(void *)(uintptr_t)i));
        for(unsigned i=0;i<8;++i) assert(!pthread_join(threads[i],NULL));
        assert(!pthread_barrier_destroy(&registration_barrier));_exit(0);
    }
    int status;assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));++cases;
}
static importer nested;
static handler hook_b(int sig,handler target) { ++provider_calls;return signal(sig,target); }
static handler hook_a(int sig,handler target) {
    ++provider_calls;struct sr_marshal_frame inner=frame(SIGUSR2,1,0);
    nested(bsd_call.operation,&inner);assert(!inner.status);return signal(sig,target);
}
static int mask_b(int how,const sigset_t *in,sigset_t *out) { ++provider_calls;return sigprocmask(how,in,out); }
static int mask_a(int how,const sigset_t *in,sigset_t *out) {
    ++provider_calls;struct sr_marshal_frame inner=frame(999,0,0);
    nested(mask_call.operation,&inner);assert(!inner.status);return sigprocmask(how,in,out);
}
static void importers(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);assert(a && b);
    importer first=(importer)dlsym(a,"sr_test_contract_import");nested=(importer)dlsym(b,"sr_test_contract_import");assert(first && nested);
    struct sigaction originals[2];assert(!sigaction(SIGUSR1,NULL,&originals[0]) && !sigaction(SIGUSR2,NULL,&originals[1]));
    const char *names[]={"sigprocmask","bsd_signal"};
    void *one[]={(void *)mask_a,(void *)hook_a},*two[]={(void *)mask_b,(void *)hook_b};
    for (unsigned i=0;i<2;++i) {
        void *oa=contract_import_patch(a,names[i],one[i]),*ob=contract_import_patch(b,names[i],two[i]);
        for (unsigned mode=0;mode<4;++mode) {
            if (mode==1) contract_import_patch(a,names[i],two[i]);
            if (mode==2) contract_import_patch(a,names[i],NULL);
            if (mode==3) contract_import_patch(a,names[i],oa);
            seed();struct sr_marshal_frame f=i?frame(SIGUSR1,1,0):frame(999,0,0);
            unsigned before=provider_calls;first(i?bsd_call.operation:mask_call.operation,&f);
            assert(!f.status && provider_calls-before==(mode==0?2U:mode==1?1U:0U));++cases;
        }
        assert(contract_import_patch(b,names[i],ob)==two[i]);
    }
    assert(!sigaction(SIGUSR1,&originals[0],NULL) && !sigaction(SIGUSR2,&originals[1],NULL));
    assert(!dlclose(a) && !dlclose(b));puts("SIGNAL_IMPORTS decision=PASS importers=2 slots=4");
}
int sr_test_extra_contracts(uint8_t *window,size_t capacity,struct sr_thread_context *ctx) {
    memory=window;context=ctx;alarm(20);masks();mask_faults(capacity);handlers();
    restart_and_legacy_interoperation();capacity_bound();concurrent_registration();importers();alarm(0);
    printf("SIGNAL_LIBC decision=PASS cases=%u callbacks=%d mask_controls=PASS immutable_handlers=PASS\n",cases,(int)callbacks);
    return 0;
}
