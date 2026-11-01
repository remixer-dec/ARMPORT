#include "contract_fixture.h"
#include "sr_hle_internal.h"
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

CONTRACT_DECL(pthread_exit);
static const struct contract_call call=CONTRACT_CALL(PTHREAD_EXIT,pthread_exit);
static uint8_t *memory;
static struct sr_thread_context *context;
static unsigned cases,provider_calls,cleanup_calls,tls_calls,guest_dtors;
static pthread_key_t observer;
static uint32_t guest_key;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
enum { TARGET=0x70720001, DTOR=0x70720011 };
static struct {unsigned ready,go,route,kind,control;uint32_t value,token;pid_t tid;} job;
static struct sr_marshal_frame frame(uint32_t value) {
    return (struct sr_marshal_frame){.window=memory,.context=context,.guest_sp=0x1230,
        .core={value,0xdeadbeef,0x87654321,0xabcdef98},.result={0x12345678,0xabcdef01}};
}
static struct timespec deadline(void) {
    struct timespec t;assert(clock_gettime(CLOCK_REALTIME,&t)==0);t.tv_sec+=5;return t;
}
static double now(void) {struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return t.tv_sec+t.tv_nsec/1e9;}
static void wait_ready(void) {
    struct timespec until=deadline();pthread_mutex_lock(&lock);
    while(!job.ready) assert(!pthread_cond_timedwait(&changed,&lock,&until));
    pthread_mutex_unlock(&lock);
}
static void cleanup(void *value) {assert(value==(void *)1);++cleanup_calls;}
static void observed(void *value) {
    assert(value==(void *)1);++tls_calls;
    if(tls_calls<PTHREAD_DESTRUCTOR_ITERATIONS) assert(!pthread_setspecific(observer,value));
}
void *sr_rt_guest_entry(uint32_t target) {return target==TARGET ? (void *)(uintptr_t)target : NULL;}
static void (*importer)(unsigned,struct sr_marshal_frame *);
int sr_test_extra_guest_call(struct sr_guest_call *guest,int *status) {
    if(guest->target==DTOR) {
        assert(guest->arguments[0]==0xfacefeed);++guest_dtors;
        if(guest_dtors<PTHREAD_DESTRUCTOR_ITERATIONS) assert(!sr_hle_pthread_setspecific(guest_key,0xfacefeed));
        guest->result[0]=0;*status=SR_CALL_OK;return 1;
    }
    if(guest->target!=TARGET) return 0;
    assert(!pthread_setspecific(observer,(void *)1));
    assert(!sr_hle_pthread_setspecific(guest_key,0xfacefeed));
    pthread_cleanup_push(cleanup,(void *)1);
    pthread_mutex_lock(&lock);job.token=sr_rt_hle_pthread_self();job.tid=(pid_t)syscall(SYS_gettid);
    job.ready=1;pthread_cond_broadcast(&changed);struct timespec until=deadline();
    while(!job.go) assert(!pthread_cond_timedwait(&changed,&lock,&until));
    pthread_mutex_unlock(&lock);
    if(job.kind==4) assert(!sr_hle_pthread_detach(job.token));
    struct sr_marshal_frame f=frame(job.value);errno=ENOTTY;
    if(job.control) pthread_exit((void *)(uintptr_t)job.value);
    if(importer) importer(call.operation,&f);else contract_invoke(call,job.route,&f);
    assert(!"pthread_exit returned to guest");
    pthread_cleanup_pop(1);
    return 1;
}
static void *native_entry(void *unused) {
    (void)unused;struct sr_guest_call guest={.target=TARGET};int status;
    (void)sr_test_extra_guest_call(&guest,&status);assert(!"native entry returned");return NULL;
}
static void lifetime(unsigned route,unsigned kind,uint32_t value,unsigned control,uint32_t expected) {
    memset(&job,0,sizeof(job));job.route=route;job.kind=kind;job.value=value;job.control=control;
    cleanup_calls=tls_calls=guest_dtors=0;uint32_t token=0;pthread_t native=(pthread_t)0;
    contract_put(memory+context->errno_slot_address,EDOM);
    if(control || kind==2) assert(!pthread_create(&native,NULL,native_entry,NULL));
    else if(kind==1 || kind==4) assert(!sr_rt_hle_thread_create(&token,TARGET,0,0));
    else {
        assert(!sr_hle_attr_init(0x150000));
        assert(!sr_hle_attr_setdetachstate(0x150000,kind==3?PTHREAD_CREATE_DETACHED:PTHREAD_CREATE_JOINABLE));
        struct sr_hle_frame f={.window=memory,.context=context,.core={0x160000,0x150000,TARGET,0}};
        sr_hle_pthread_create(&f);assert(!f.status && !f.result[0]);token=contract_word(memory+0x160000);
        assert(!sr_hle_attr_destroy(0x150000));
    }
    wait_ready();if(!token)token=job.token;assert(token && token==job.token);
    pthread_mutex_lock(&lock);job.go=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
    if(control || kind==2) {void *result;assert(!pthread_join(native,&result) && (uintptr_t)result==expected);}
    else if(kind<3) {uint32_t result;assert(!sr_hle_pthread_join(token,&result) && result==expected);}
    else {
        double until=now()+5;
        while(syscall(SYS_tgkill,getpid(),job.tid,0)==0) {assert(now()<until);sched_yield();}
        assert(errno==ESRCH);
    }
    assert(cleanup_calls==1 && tls_calls==PTHREAD_DESTRUCTOR_ITERATIONS && guest_dtors==PTHREAD_DESTRUCTOR_ITERATIONS);
    assert(!sr_rt_hle_thread_current(token));assert(contract_word(memory+context->errno_slot_address)==EDOM);++cases;
}
static uint32_t captured;
static void returning(void *value) {captured=(uint32_t)(uintptr_t)value;++provider_calls;errno=EIO;}
static void broken_and_storage(void) {
    for(unsigned mode=0;mode<8;++mode) {
        struct sr_marshal_frame f=frame(0xfedcba98);struct sr_thread_context altered=*context;
        if(mode==0)f.window=NULL;
        if(mode==1)f.context=NULL;
        if(mode==2) {altered.errno_slot_address=0;f.context=&altered;}
        if(mode==3) {altered.errno_slot_address=UINT64_C(0x100000000);f.context=&altered;}
        if(mode==4) {sr_test_read_low=1;sr_test_read_high=UINT32_MAX;}
        if(mode==5) {sr_test_write_low=1;sr_test_write_high=UINT32_MAX;}
        if(mode==6) {sr_test_read_low=sr_test_write_low=1;sr_test_read_high=sr_test_write_high=UINT32_MAX;}
        if(mode==7)f.status=SR_TRAP_HANDLE_INVALID;
        contract_put(memory+context->errno_slot_address,EDOM);errno=ENOTTY;unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,call.operation,(void *)returning);
        assert(f.status==(mode==7?SR_TRAP_HANDLE_INVALID:SR_TRAP_IMPORT_UNIMPLEMENTED));
        assert(provider_calls==before+(mode!=7) && (mode==7 || captured==0xfedcba98));
        assert(f.result[0]==0x12345678 && f.result[1]==0xabcdef01);
        assert(errno==ENOTTY && contract_word(memory+context->errno_slot_address)==EDOM);
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;++cases;
    }
}
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
static void (*importer_b)(unsigned,struct sr_marshal_frame *);
static unsigned a_calls,b_calls,nesting;
static void hook_b(void *value) {
    assert((uintptr_t)value==job.value);++b_calls;
    if(nesting) {errno=ENOSPC;return;}
    pthread_exit((void *)(uintptr_t)(job.value^0x2468ace0));
}
static void hook_a(void *value) {
    assert((uintptr_t)value==job.value);++a_calls;errno=ENOTTY;nesting=1;
    struct sr_marshal_frame f=frame(job.value);importer_b(call.operation,&f);nesting=0;
    assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED && errno==ENOTTY);
    pthread_exit((void *)(uintptr_t)(job.value^0x13579bdf));
}
static void imports(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);assert(a && b);
    void (*importer_a)(unsigned,struct sr_marshal_frame *)=(void *)dlsym(a,"sr_test_contract_import");
    importer_b=(void *)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    void *old_a=contract_import_patch(a,"pthread_exit",(void *)hook_a);
    void *old_b=contract_import_patch(b,"pthread_exit",(void *)hook_b);
    importer=importer_a;lifetime(0,1,0xfedcba98,0,0xfedcba98^0x13579bdf);
    assert(a_calls==1 && b_calls==1);
    importer=importer_b;lifetime(0,1,0x87654321,0,0x87654321^0x2468ace0);
    assert(a_calls==1 && b_calls==2);
    contract_import_patch(a,"pthread_exit",NULL);importer=importer_a;
    lifetime(0,1,0xffffffff,0,0xffffffff);assert(a_calls==1 && b_calls==2);
    contract_import_patch(a,"pthread_exit",old_a);contract_import_patch(b,"pthread_exit",old_b);
    lifetime(0,1,0x12345678,0,0x12345678);assert(a_calls==1 && b_calls==2);
    importer=NULL;dlclose(a);dlclose(b);
    puts("EXIT_IMPORTS decision=PASS importers=2 slots=2 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif
int sr_test_extra_contracts(uint8_t *guest,size_t size,struct sr_thread_context *thread) {
    assert(size>0x170000);memory=guest;context=thread;alarm(45);
    assert(!pthread_key_create(&observer,observed));assert(!sr_hle_pthread_key_create(&guest_key,DTOR));
    const uint32_t values[]={0,1,0x1000,0x7fffffff,0x80000000,0xfedcba98,0xffffffff};
    for(unsigned i=0;i<sizeof(values)/sizeof(*values);++i) {
        lifetime(0,2,values[i],1,values[i]);
        for(unsigned route=0;route<3;++route) for(unsigned kind=0;kind<5;++kind)
            lifetime(route,kind,values[i],0,values[i]);
    }
    for(unsigned i=0;i<300;++i) lifetime(i%3,i%5,0xcafe0000+i,0,0xcafe0000+i);
    broken_and_storage();
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    imports();
#endif
    assert(!sr_hle_pthread_key_delete(guest_key));assert(!pthread_key_delete(observer));alarm(0);
    printf("EXIT_LIBC decision=PASS cases=%u routes=3 native_controls=7 cleanup=PASS tls_rounds=%u opaque_results=PASS\n",cases,PTHREAD_DESTRUCTOR_ITERATIONS);
    return 0;
}
