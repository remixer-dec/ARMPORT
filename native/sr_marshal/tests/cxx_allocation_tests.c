#include "contract_fixture.h"
#include "sr_runtime_internal.h"
#include "sr_hle.h"
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

CONTRACT_DECL(_Znwj);CONTRACT_DECL(_Znaj);CONTRACT_DECL(_ZdaPv);CONTRACT_DECL(_ZdlPv);
static const struct contract_call allocate[]={CONTRACT_CALL(CXX_NEW,_Znwj),CONTRACT_CALL(CXX_NEW_ARRAY,_Znaj)};
static const struct contract_call release_scalar=CONTRACT_CALL(CXX_DELETE,_ZdlPv);
static const struct contract_call release=CONTRACT_CALL(CXX_DELETE_ARRAY,_ZdaPv);
extern const uint8_t cxx_guest_begin[],cxx_guest_end[],cxx_guest_main[],cxx_guest_oom[];
enum { MAIN=0x10001000, OOM=0x10002000 };
static uint8_t *memory;
static struct sr_thread_context *context;
static unsigned cases,guest_checks,source_allocations,source_releases;
static int fatal_pipe=-1;
typedef void *(*source_new)(size_t);
typedef void (*source_delete)(void *);
static source_new source_new_functions[2];
static source_delete source_delete_array;
static struct sr_marshal_frame frame(uint32_t size) {
    return (struct sr_marshal_frame){.window=memory,.context=context,.core={size},
        .guest_sp=0x1230,.result={0xabcdef01,0x12345678}};
}
/* Synthetic register probes publish a synthetic SP. Restore the real stack
 * before the next actual reverse entry, while retaining all capture checks. */
static void invoke(struct contract_call call,unsigned route,struct sr_marshal_frame *f) {
    uint32_t saved_sp=f->context?f->context->guest_sp:0;
    contract_invoke(call,route,f);
    if(route==2 && f->context) f->context->guest_sp=saved_sp;
}
static void seed(void) { contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY; }
static void check_errno(void) {
    assert(errno==EBUSY && contract_word(memory+context->errno_slot_address)==EDOM);
}
static void verify_bytes(uint32_t guest,uint32_t size) {
    assert(guest && !(guest&15) && sr_rt_heap_usable_size(guest)>=(size?size:1));
    assert(sr_rt_window_readable(guest,size?size:1) && sr_rt_window_writable(guest,size?size:1));
    uint32_t actual=size?size:1;memory[guest]=0x56;memory[guest+actual-1]=0xa9;
    assert(memory[guest+actual-1]==0xa9);
}
static void *source_malloc(size_t size) {
    ++source_allocations;assert(size<=UINT32_MAX);
    uint32_t result=sr_rt_heap_malloc(size);return result?memory+result:NULL;
}
static void source_free(void *pointer) {
    ++source_releases;
    if(!pointer) {sr_rt_heap_free(0);return;}
    assert((uint8_t *)pointer>=memory && (uint64_t)((uint8_t *)pointer-memory)<=UINT32_MAX);
    sr_rt_heap_free((uint32_t)((uint8_t *)pointer-memory));
}
static void source_fatal(void) {
    if(fatal_pipe>=0) assert(write(fatal_pipe,"F",1)==1);
    abort();
}
static void basic_and_source(void) {
    uint32_t sizes[]={0,1,7,15,16,17,31,32,33,63,64,65,127,128,129,255,256,
        511,512,513,1023,1024,1025,2047,2048,2049,4095,4096,4097,65535,65536,65537,1000000};
    for(unsigned kind=0;kind<2;++kind) for(unsigned route=0;route<3;++route)
    for(unsigned i=0;i<sizeof(sizes)/sizeof(sizes[0]);++i) {
        uint32_t size=sizes[i];errno=EBUSY;
        void *control=source_new_functions[kind](size);assert(control);
        verify_bytes((uint32_t)((uint8_t *)control-memory),size);source_delete_array(control);assert(errno==EBUSY);
        seed();struct sr_marshal_frame f=frame(size);invoke(allocate[kind],route,&f);
        assert(!f.status && !f.result[1]);uint32_t guest=f.result[0];verify_bytes(guest,size);check_errno();
        f=frame(guest);invoke(release,route,&f);assert(!f.status);check_errno();++cases;
    }
    for(unsigned route=0;route<3;++route) {
        uint32_t live[24];
        for(unsigned i=0;i<24;++i) {
            struct sr_marshal_frame f=frame(0);invoke(allocate[i%2],route,&f);assert(!f.status);
            live[i]=f.result[0];assert(live[i]);for(unsigned j=0;j<i;++j) assert(live[j]!=live[i]);
        }
        for(unsigned i=0;i<24;++i) { struct sr_marshal_frame f=frame(live[i]);invoke(release,route,&f);assert(!f.status); }
        ++cases;
    }
}
static void cookies_and_c_owner(void) {
    for(unsigned route=0;route<3;++route) for(unsigned count=1;count<17;count+=3) {
        uint32_t bytes=8+count*12;seed();struct sr_marshal_frame f=frame(bytes);
        invoke(allocate[1],route,&f);assert(!f.status);uint32_t base=f.result[0];
        contract_put(memory+base,12);contract_put(memory+base+4,count);memset(memory+base+8,0x69,count*12);
        assert(contract_word(memory+base)==12 && contract_word(memory+base+4)==count);
        f=frame(base);invoke(release,route,&f);assert(!f.status);check_errno();++cases;
    }
    uint32_t c=sr_rt_heap_calloc(13,24);assert(c);seed();
    struct sr_marshal_frame f=frame(c);invoke(release,1,&f);assert(!f.status);check_errno();++cases;
    f=frame(73);invoke(allocate[0],1,&f);assert(!f.status);sr_rt_heap_free(f.result[0]);++cases;
    f=frame(91);invoke(allocate[1],1,&f);assert(!f.status);
    struct sr_hle_frame h={.core={f.result[0]},.window=memory,.context=context};sr_hle_free(&h);assert(!h.status);++cases;
}
static void edges(void) {
    for(unsigned kind=0;kind<3;++kind) for(unsigned route=0;route<2;++route) {
        seed();struct sr_marshal_frame f=frame(0);f.context=NULL;f.window=NULL;
        invoke(kind<2?allocate[kind]:release,route,&f);assert(!f.status && errno==EBUSY);
        if(kind<2) {assert(f.result[0]);sr_rt_heap_free(f.result[0]);}++cases;
    }
    for(unsigned kind=0;kind<2;++kind) for(unsigned route=0;route<2;++route) {
        /* High-bit sizes remain unsigned and can fit this guest heap. Touch
         * only boundary bytes; do not materialize a multi-GiB test payload. */
        const uint32_t valid=UINT32_C(0x80000000);
        if(route==0) {
            errno=EBUSY;void *control=source_new_functions[kind](valid);assert(control);
            verify_bytes((uint32_t)((uint8_t *)control-memory),valid);
            source_delete_array(control);assert(errno==EBUSY);
        }
        seed();struct sr_marshal_frame positive=frame(valid);invoke(allocate[kind],route,&positive);
        assert(!positive.status);verify_bytes(positive.result[0],valid);
        sr_rt_heap_free(positive.result[0]);check_errno();++cases;
        uint32_t huge[]={(uint32_t)((uint64_t)SR_GUEST_HEAP_HI-SR_GUEST_HEAP_LO+1),UINT32_MAX};
        for(unsigned i=0;i<2;++i) {
            seed();struct sr_marshal_frame f=frame(huge[i]);invoke(allocate[kind],route,&f);
            assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED && f.result[0]==0xabcdef01 && f.result[1]==0x12345678);
            check_errno();++cases;
        }
    }
    for(unsigned kind=0;kind<3;++kind) {
        unsigned op=kind<2?allocate[kind].operation:release.operation;
        seed();struct sr_marshal_frame f=frame(32);f.status=SR_TRAP_HANDLE_INVALID;
        sr_rt_marshal_dispatch(&f,op);assert(f.status==SR_TRAP_HANDLE_INVALID && f.result[0]==0xabcdef01);check_errno();++cases;
        f=frame(32);sr_rt_marshal_dispatch_import(&f,op,(void *)(uintptr_t)1);
        assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED && f.result[0]==0xabcdef01);check_errno();++cases;
    }
}
static void scalar_owner(void) {
    for(unsigned route=0;route<3;++route) {
        seed();struct sr_marshal_frame f=frame(0);invoke(release_scalar,route,&f);
        assert(!f.status);check_errno();++cases;
        for(unsigned kind=0;kind<2;++kind) {
            f=frame(113+kind);invoke(allocate[kind],route,&f);assert(!f.status);
            verify_bytes(f.result[0],113+kind);f.core[0]=f.result[0];
            invoke(release_scalar,route,&f);assert(!f.status);check_errno();++cases;
        }
    }
    seed();struct sr_marshal_frame f=frame(0);f.status=SR_TRAP_HANDLE_INVALID;
    release_scalar.call(&f);assert(f.status==SR_TRAP_HANDLE_INVALID);check_errno();++cases;
    f=frame(0);sr_rt_marshal_dispatch_import(&f,release_scalar.operation,(void *)(uintptr_t)1);
    assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED);check_errno();++cases;
}
static void fatal_controls(void) {
    for(unsigned mode=0;mode<13;++mode) {
        int pipefd[2];assert(!pipe(pipefd));pid_t child=fork();assert(child>=0);
        if(!child) {
            close(pipefd[0]);fatal_pipe=pipefd[1];
            /* Retain each expected fatal report in the enclosing native log. */
            if(mode<2) { (void)source_new_functions[mode](UINT32_MAX);_exit(90); }
            if(mode==2) {struct sr_guest_call call={.target=OOM};(void)sr_rt_call_guest(&call);_exit(91);}
            uint32_t p=sr_rt_heap_malloc(64);assert(p);
            if(mode==3) ++p;
            if(mode==4) {sr_rt_heap_free(p);}
            if(mode==5) p=UINT32_MAX;
            if(mode==6) p=SR_GUEST_HEAP_LO-16;
            if(mode==7) {struct sr_marshal_frame f=frame(p);invoke(release,1,&f);}
            struct sr_marshal_frame f=frame(p);if(mode>=8) {
                if(mode==8) ++p;
                if(mode==9) sr_rt_heap_free(p);
                if(mode==10) p=UINT32_MAX;
                if(mode==11) p=SR_GUEST_HEAP_LO-16;
                if(mode==12) {struct sr_marshal_frame once=frame(p);invoke(release_scalar,1,&once);}
            }
            f.core[0]=p;
            struct contract_call owner=mode>=8?release_scalar:release;
            invoke(owner,mode%3,&f);_exit(92);
        }
        close(pipefd[1]);char markers[4];ssize_t bytes=read(pipefd[0],markers,sizeof(markers));assert(bytes>=0);close(pipefd[0]);
        int status;pid_t waited=waitpid(child,&status,0);
        if(waited!=child || !WIFSIGNALED(status) || WTERMSIG(status)!=SIGABRT)
            fprintf(stderr,"fatal control failed: mode=%u waited=%d status=%d\n",mode,(int)waited,status);
        assert(waited==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGABRT);
        assert(mode<2?(bytes==1 && markers[0]=='F'):bytes==0);++cases;
    }
}
void cxx_guest_check(uint32_t guest) {
    struct sr_thread_context *ctx=sr_rt_thread_context_current();assert(ctx && ctx->entry_depth==1);
    verify_bytes(guest,80);++guest_checks;
}
__attribute__((noreturn)) void cxx_oom_returned(void) { _exit(93); }
static void *concurrent(void *opaque) {
    uintptr_t seed_value=(uintptr_t)opaque;
    for(unsigned i=0;i<256;++i) {
        uint32_t size=(uint32_t)((i*7919+seed_value*13)%17000);
        struct sr_marshal_frame f=frame(size);f.context=NULL;f.window=NULL;errno=EBUSY;
        allocate[i%2].call(&f);assert(!f.status && f.result[0] && errno==EBUSY);verify_bytes(f.result[0],size);
        f.core[0]=f.result[0];release.call(&f);assert(!f.status && errno==EBUSY);
    }
    return NULL;
}
int main(int argc,char **argv) {
    assert(argc==2);alarm(45);struct rlimit no_core={0,0};assert(!setrlimit(RLIMIT_CORE,&no_core));
    static const char *const names[]={"cxx-fixture.so"};
    static const struct sr_guest_range ranges[]={{0x10000000,0x10010000}};
    struct sr_dispatch_entry dispatch[]={
        {.guest=MAIN,.isa_mask=SR_ISA_ARM|SR_ISA_THUMB,.kind=SR_DISPATCH_FUNCTION,.host_offset=(int32_t)(cxx_guest_main-cxx_guest_begin)},
        {.guest=OOM,.isa_mask=SR_ISA_ARM|SR_ISA_THUMB,.kind=SR_DISPATCH_FUNCTION,.host_offset=(int32_t)(cxx_guest_oom-cxx_guest_begin)}};
    const struct sr_runtime_tables tables={.abi_version=SR_RUNTIME_ABI_VERSION,.library_name=names[0],
        .build_id="cxx-fixture",.contract_id="cxx-fixture",.expected_library_count=1,.expected_libraries=names,
        .guest_range_count=1,.guest_ranges=ranges,.dispatch_count=2,.dispatch=dispatch,.host_anchor=cxx_guest_begin,
        .translated_text_size=(uint32_t)(cxx_guest_end-cxx_guest_begin)};
    assert(!sr_rt_register(&tables));memory=sr_rt_window_base();context=sr_rt_thread_context_current();assert(memory && context);
    void *provider=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(provider);
    void (*bind)(void *(*)(size_t),void (*)(void *),void (*)(void))=(void *)dlsym(provider,"sr_source_bind");assert(bind);
    bind(source_malloc,source_free,source_fatal);
    source_new_functions[0]=(source_new)dlsym(provider,"_Znwm");source_new_functions[1]=(source_new)dlsym(provider,"_Znam");
    source_delete_array=(source_delete)dlsym(provider,"_ZdaPv");assert(source_new_functions[0] && source_new_functions[1] && source_delete_array);
    struct sr_heap_stats before,after;sr_rt_heap_get_stats(&before);
    basic_and_source();cookies_and_c_owner();edges();scalar_owner();fatal_controls();
    for(unsigned i=0;i<200;++i) {struct sr_guest_call call={.target=MAIN|(i%2)};assert(sr_rt_call_guest(&call)==SR_CALL_OK && call.result[0]==123);++cases;}
    assert(guest_checks==200 && !context->entry_depth && !context->shadow_stack_pointer);
    pthread_t workers[8];for(uintptr_t i=0;i<8;++i) assert(!pthread_create(&workers[i],NULL,concurrent,(void *)i));
    for(unsigned i=0;i<8;++i) assert(!pthread_join(workers[i],NULL));
    struct sr_heap_validation validation;assert(!sr_rt_heap_validate(&validation));sr_rt_heap_get_stats(&after);
    assert(after.live_allocations==before.live_allocations && after.usable_bytes==before.usable_bytes);
    assert(source_allocations==200 && source_releases==200);assert(!dlclose(provider));alarm(0);
    printf("CXX_ALLOCATION decision=PASS cases=%u source_controls=%u guest_entries=%u concurrent_allocations=2048 ownership=PASS fatal_controls=13\n",cases,source_allocations,guest_checks);
    return 0;
}
uint32_t eglGetConfigs(void *display,void **configs,int32_t capacity,int32_t *count) {
    (void)display;(void)configs;(void)capacity;(void)count;assert(!"unexpected EGL call");return 0;
}
