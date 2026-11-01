#include "contract_fixture.h"
#include "sr_hle.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

/* Compile the unchanged Bionic body with its ARM guest type. glibc's native
 * opaque attribute stays separate; its bytes are never the guest oracle. */
#define pthread_mutexattr_t int32_t
#define pthread_mutexattr_destroy bionic_mutexattr_destroy
#include "reference/bionic_mutexattr_destroy.inc"
#undef pthread_mutexattr_destroy
#undef pthread_mutexattr_t

CONTRACT_DECL(pthread_mutexattr_destroy);
static const struct contract_call call = CONTRACT_CALL(PTHREAD_MUTEXATTR_DESTROY,pthread_mutexattr_destroy);
static uint8_t *memory;
static size_t capacity;
static struct sr_thread_context *context;
static unsigned cases, provider_calls;
static uint32_t current;
static const uint32_t object = 0x150000, other = 0x160000, mutex = 0x170000;

static struct sr_marshal_frame frame(uint32_t address) {
    return (struct sr_marshal_frame){.window=memory,.context=context,
        .core={address,0x87654321,0xdeadbeef,0xabcdef01},.guest_sp=0x1230};
}
static void seed(void) {
    contract_put(memory+context->errno_slot_address,EDOM); errno=ENOTTY;
}
static void check_errno(void) {
    assert(contract_word(memory+context->errno_slot_address)==EDOM && errno==ENOTTY);
}
static void native_pointer(pthread_mutexattr_t *attr) {
    assert(attr && ((uintptr_t)attr < (uintptr_t)memory ||
                   (uintptr_t)attr >= (uintptr_t)memory+capacity));
}
static void initialize(uint32_t address,int type) {
    assert(sr_hle_mutexattr_init(address)==0);
    assert(sr_hle_mutexattr_settype(address,type)==0);
}
static int poison_expected(uint32_t before,uint32_t *after) {
    int32_t guest; memcpy(&guest,&before,4);
    int result=bionic_mutexattr_destroy(&guest); memcpy(after,&guest,4); return result;
}
static void valid_lifetimes(void) {
    const int types[]={PTHREAD_MUTEX_NORMAL,PTHREAD_MUTEX_RECURSIVE,PTHREAD_MUTEX_ERRORCHECK};
    const uint32_t initial[]={0,1,2,0x12345678,UINT32_MAX};
    for(unsigned route=0;route<3;++route) for(unsigned offset=0;offset<4;++offset)
    for(unsigned t=0;t<3;++t) for(unsigned i=0;i<5;++i) {
        uint32_t at=object+offset,expected;
        pthread_mutexattr_t native;
        assert(pthread_mutexattr_init(&native)==0);
        assert(pthread_mutexattr_settype(&native,types[t])==0);
        initialize(at,types[t]);
        memset(memory+object-1,0xa5,12);contract_put(memory+at,initial[i]);
        assert(poison_expected(initial[i],&expected)==pthread_mutexattr_destroy(&native));
        seed();struct sr_marshal_frame f=frame(at);contract_invoke(call,route,&f);
        assert(!f.status && !f.result[0] && !f.result[1]); check_errno();
        assert(contract_word(memory+at)==expected);
        for(unsigned j=0;j<12;++j) if(j<offset+1 || j>=offset+5)
            assert(memory[object-1+j]==0xa5);
        f=frame(at);call.call(&f);
        assert(!f.status && f.result[0]==EINVAL && contract_word(memory+at)==expected);
        assert(sr_hle_mutexattr_settype(at,PTHREAD_MUTEX_NORMAL)==EINVAL);
        assert(sr_hle_mutex_init(mutex,at)==EINVAL);
        check_errno();++cases;
    }
    /* Reclaim capacity, reinitialize the same identity, and retain mutex type
     * behavior after unrelated attribute destruction. Exceeds table capacity. */
    for(unsigned i=0;i<1152;++i) {
        uint32_t at=object+i*8;
        initialize(at,PTHREAD_MUTEX_RECURSIVE);
        if(i==0) assert(sr_hle_mutex_init(mutex,at)==0);
        struct sr_marshal_frame f=frame(at);call.call(&f);
        assert(!f.status && !f.result[0]);++cases;
        if(i==0) {
            /* The mutex owns its type independently of the retired attr. */
            assert(sr_hle_mutex_lock(mutex,0)==0 && sr_hle_mutex_trylock(mutex,0)==0);
            assert(sr_hle_mutex_unlock(mutex,0)==0 && sr_hle_mutex_unlock(mutex,0)==0);
            assert(sr_hle_mutex_destroy(mutex)==0);
        }
    }
}

static int failing(pthread_mutexattr_t *attr) {
    native_pointer(attr);++provider_calls;
    int type;assert(pthread_mutexattr_gettype(attr,&type)==0 && type==PTHREAD_MUTEX_RECURSIVE);
    assert(pthread_mutexattr_settype(attr,PTHREAD_MUTEX_NORMAL)==0);
    errno=ENOSPC;return EAGAIN;
}
static int success(pthread_mutexattr_t *attr) {
    native_pointer(attr);++provider_calls;
    int type;assert(pthread_mutexattr_gettype(attr,&type)==0 && type==PTHREAD_MUTEX_RECURSIVE);
    int result=pthread_mutexattr_destroy(attr);errno=ENOSPC;return result;
}
static int negative(pthread_mutexattr_t *attr) {
    native_pointer(attr);++provider_calls;errno=EIO;return -1;
}
static int revoke(pthread_mutexattr_t *attr) {
    int result=success(attr);
    sr_test_write_low=current+3;sr_test_write_high=current+4;return result;
}
static void failure_and_permissions(void) {
    current=object;
    initialize(current,PTHREAD_MUTEX_RECURSIVE);contract_put(memory+current,0x12345678);
    for(unsigned mode=0;mode<2;++mode) {
        seed();struct sr_marshal_frame f=frame(current);
        sr_rt_marshal_dispatch_import(&f,call.operation,mode ? (void *)negative : (void *)failing);
        assert(mode ? f.status==SR_TRAP_IMPORT_UNIMPLEMENTED : (!f.status && f.result[0]==EAGAIN));
        assert(contract_word(memory+current)==0x12345678);check_errno();++cases;
    }
    /* Both error paths left the original native attribute intact. */
    seed();struct sr_marshal_frame f=frame(current);
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
    assert(!f.status && !f.result[0] && contract_word(memory+current)==UINT32_MAX);check_errno();++cases;

    for(unsigned mode=0;mode<7;++mode) {
        uint32_t at=mode==0 ? 0 : mode==1 ? UINT32_MAX :
                    mode==2 ? (uint32_t)capacity-3 : mode==3 ? UINT32_MAX-2 : object;
        initialize(at ? at : other,PTHREAD_MUTEX_RECURSIVE);
        if(mode>=4) {sr_test_write_low=at+(mode-4);sr_test_write_high=sr_test_write_low+1;}
        contract_put(memory+object,0x12345678);seed();f=frame(at);unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
        assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);
        assert(contract_word(memory+object)==0x12345678);check_errno();++cases;
        sr_test_write_low=sr_test_write_high=0;
        assert(sr_hle_mutexattr_destroy(at ? at : other)==0);
    }
    /* Fourth-byte denial is independently checked. */
    initialize(object,PTHREAD_MUTEX_RECURSIVE);seed();f=frame(object);
    sr_test_write_low=object+3;sr_test_write_high=object+4;unsigned before=provider_calls;
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
    assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);check_errno();++cases;
    sr_test_write_low=sr_test_write_high=0;
    /* Output-only attr: guest reads denied, no context or errno access needed. */
    sr_test_read_low=object;sr_test_read_high=object+4;f=frame(object);f.context=NULL;
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
    assert(!f.status && !f.result[0] && contract_word(memory+object)==UINT32_MAX);check_errno();++cases;
    sr_test_read_low=sr_test_read_high=0;

    for(unsigned mode=0;mode<4;++mode) {
        initialize(object,PTHREAD_MUTEX_RECURSIVE);seed();f=frame(object);
        struct sr_thread_context altered=*context;
        if(mode==0) {altered.errno_slot_address=0;f.context=&altered;}
        if(mode==1) {altered.errno_slot_address=UINT64_C(0x100000000);f.context=&altered;}
        if(mode==2) {sr_test_read_low=context->errno_slot_address;sr_test_read_high=sr_test_read_low+4;}
        if(mode==3) {sr_test_write_low=context->errno_slot_address;sr_test_write_high=sr_test_write_low+4;}
        call.call(&f);assert(!f.status && !f.result[0]);check_errno();++cases;
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
    }
    initialize(object,PTHREAD_MUTEX_RECURSIVE);contract_put(memory+object,0x12345678);seed();f=frame(object);
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)revoke);
    assert(f.status==SR_TRAP_WINDOW_RANGE && contract_word(memory+object)==0x12345678);
    check_errno();sr_test_write_low=sr_test_write_high=0;
    assert(sr_hle_mutexattr_destroy(object)==EINVAL);++cases;

    /* A different side kind at the same address cannot be destroyed. */
    assert(sr_hle_mutex_init(object,0)==0);seed();f=frame(object);before=provider_calls;
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
    assert(!f.status && f.result[0]==EINVAL && provider_calls==before);check_errno();
    assert(sr_hle_mutex_lock(object,0)==0 && sr_hle_mutex_unlock(object,0)==0);
    assert(sr_hle_mutex_destroy(object)==0);++cases;

    initialize(object,PTHREAD_MUTEX_RECURSIVE);
    for(unsigned mode=0;mode<2;++mode) {
        seed();f=frame(object);before=provider_calls;
        if(mode) f.window=NULL; else f.status=SR_TRAP_HANDLE_INVALID;
        sr_rt_marshal_dispatch_import(&f,call.operation,(void *)success);
        assert(f.status==(mode ? SR_TRAP_WINDOW_RANGE : SR_TRAP_HANDLE_INVALID));
        assert(provider_calls==before);check_errno();++cases;
    }
    assert(sr_hle_mutexattr_destroy(object)==0);

    /* There is no implicit errno publication. Explicit output aliasing still
     * writes the caller's four bytes, including an intentionally aliased TLS slot. */
    uint32_t alias=(uint32_t)context->errno_slot_address;
    initialize(alias,PTHREAD_MUTEX_RECURSIVE);seed();f=frame(alias);call.call(&f);
    assert(!f.status && !f.result[0] && contract_word(memory+alias)==UINT32_MAX && errno==ENOTTY);
    seed();++cases;
}

static int reentrant(pthread_mutexattr_t *attr) {
    native_pointer(attr);++provider_calls;
    assert(sr_hle_mutexattr_destroy(current)==EBUSY);
    assert(sr_hle_mutexattr_init(current)==EBUSY);
    assert(sr_hle_mutexattr_settype(current,PTHREAD_MUTEX_NORMAL)==EBUSY);
    assert(sr_hle_mutex_init(mutex,current)==EBUSY);
    initialize(other,PTHREAD_MUTEX_NORMAL);
    assert(sr_hle_mutexattr_destroy(other)==0);
    return pthread_mutexattr_destroy(attr);
}
static int initializing(pthread_mutexattr_t *attr) {
    native_pointer(attr);
    assert(sr_hle_mutexattr_destroy(current)==EBUSY);
    return pthread_mutexattr_init(attr);
}
static pthread_mutex_t gate=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t event=PTHREAD_COND_INITIALIZER;
static unsigned entered,release_hook;
static int block(pthread_mutexattr_t *attr) {
    native_pointer(attr);
    pthread_mutex_lock(&gate);entered=1;pthread_cond_signal(&event);
    while(!release_hook) pthread_cond_wait(&event,&gate);
    pthread_mutex_unlock(&gate);return 0;
}
static int blocked_destroy(pthread_mutexattr_t *attr) {
    block(attr);return pthread_mutexattr_destroy(attr);
}
static int blocked_settype(pthread_mutexattr_t *attr,int type) {
    block(attr);return pthread_mutexattr_settype(attr,type);
}
static void *worker(void *mode) {
    struct sr_marshal_frame f=frame(object);errno=ENOTTY;
    if(mode) sr_rt_marshal_dispatch_import(&f,call.operation,(void *)blocked_destroy);
    else { f.core[1]=PTHREAD_MUTEX_RECURSIVE;
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_PTHREAD_MUTEXATTR_SETTYPE,(void *)blocked_settype); }
    assert(!f.status && !f.result[0]);return NULL;
}
static void reentry_and_concurrency(void) {
    initialize(object,PTHREAD_MUTEX_RECURSIVE);current=object;seed();
    struct sr_marshal_frame f=frame(object);
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)reentrant);
    assert(!f.status && !f.result[0]);check_errno();++cases;
    seed();f=frame(object);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_PTHREAD_MUTEXATTR_INIT,(void *)initializing);
    assert(!f.status && !f.result[0]);check_errno();
    f=frame(object);call.call(&f);assert(!f.status && !f.result[0]);++cases;
    for(unsigned mode=0;mode<2;++mode) {
        initialize(object,PTHREAD_MUTEX_NORMAL);entered=release_hook=0;
        pthread_t thread;assert(pthread_create(&thread,NULL,worker,(void *)(uintptr_t)mode)==0);
        pthread_mutex_lock(&gate);
        while(!entered) pthread_cond_wait(&event,&gate);
        pthread_mutex_unlock(&gate);
        /* A blocked provider must not hold the table lock. */
        assert(sr_hle_mutexattr_destroy(object)==EBUSY);
        if(mode) {
            assert(sr_hle_mutexattr_init(object)==EBUSY);
            assert(sr_hle_mutexattr_settype(object,PTHREAD_MUTEX_NORMAL)==EBUSY);
            assert(sr_hle_mutex_init(mutex,object)==EBUSY);
        }
        initialize(other,PTHREAD_MUTEX_NORMAL);assert(sr_hle_mutexattr_destroy(other)==0);
        pthread_mutex_lock(&gate);release_hook=1;pthread_cond_signal(&event);pthread_mutex_unlock(&gate);
        assert(pthread_join(thread,NULL)==0);
        if(!mode) {f=frame(object);call.call(&f);assert(!f.status && !f.result[0]);}
        else assert(sr_hle_mutexattr_destroy(object)==EINVAL);
        ++cases;
    }
}

#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
typedef void (*import_call)(unsigned,struct sr_marshal_frame *);
static import_call importer_b;
static unsigned a_calls,b_calls;
static int hook_b(pthread_mutexattr_t *attr) {
    native_pointer(attr);++b_calls;errno=ENOMEM;return pthread_mutexattr_destroy(attr);
}
static int hook_a(pthread_mutexattr_t *attr) {
    native_pointer(attr);++a_calls;errno=ENOSPC;
    struct sr_marshal_frame nested=frame(other);importer_b(call.operation,&nested);
    assert(!nested.status && !nested.result[0] && errno==ENOSPC);
    assert(sr_hle_mutexattr_destroy(object)==EBUSY);
    return pthread_mutexattr_destroy(attr);
}
static void imports(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);
    assert(a && b);import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    const char *symbol="pthread_mutexattr_destroy";
    void *original_a=contract_import_patch(a,symbol,(void *)hook_a);
    void *original_b=contract_import_patch(b,symbol,(void *)hook_b);
    initialize(object,PTHREAD_MUTEX_NORMAL);initialize(other,PTHREAD_MUTEX_RECURSIVE);
    seed();struct sr_marshal_frame f=frame(object);importer_a(call.operation,&f);
    assert(!f.status && !f.result[0] && a_calls==1 && b_calls==1);check_errno();++cases;
    initialize(object,PTHREAD_MUTEX_NORMAL);seed();f=frame(object);importer_b(call.operation,&f);
    assert(!f.status && !f.result[0] && a_calls==1 && b_calls==2);check_errno();++cases;
    contract_import_patch(a,symbol,NULL);
    initialize(object,PTHREAD_MUTEX_NORMAL);seed();f=frame(object);importer_a(call.operation,&f);
    assert(!f.status && !f.result[0] && a_calls==1 && b_calls==2);check_errno();++cases;
    contract_import_patch(a,symbol,original_a);contract_import_patch(b,symbol,original_b);
    initialize(object,PTHREAD_MUTEX_NORMAL);seed();f=frame(object);importer_b(call.operation,&f);
    assert(!f.status && !f.result[0] && a_calls==1 && b_calls==2);check_errno();++cases;
    dlclose(a);dlclose(b);
    puts("MUTEXATTR_IMPORTS decision=PASS importers=2 slots=2 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif

int sr_test_extra_contracts(uint8_t *guest,size_t size,struct sr_thread_context *thread) {
    assert(size>0x180000);memory=guest;capacity=size;context=thread;
    valid_lifetimes();failure_and_permissions();reentry_and_concurrency();
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    imports();
#endif
    printf("MUTEXATTR_LIBC decision=PASS cases=%u routes=3 source_oracle=BIONIC_UNCHANGED concurrency=PASS\n",cases);
    return 0;
}
