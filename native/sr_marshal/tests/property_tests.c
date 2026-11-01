#include "contract_fixture.h"
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

CONTRACT_DECL(__system_property_get);
static const struct contract_call call=CONTRACT_CALL(SYSTEM_PROPERTY_GET,__system_property_get);
typedef int (*property_get)(const char *,char *);
typedef void (*property_setup)(const char *,const char *,unsigned,unsigned);
static property_get source_get;
static property_setup source_setup;
static uint8_t *memory;
static size_t capacity;
static struct sr_thread_context *context;
static unsigned cases, provider_calls;
static const uint32_t input=0x20003, output=0x160003;

static struct sr_marshal_frame frame(uint32_t name,uint32_t value) {
    return (struct sr_marshal_frame){.window=memory,.context=context,
        .core={name,value,0xdeadbeef,0x87654321},.guest_sp=0x1230};
}
static void seed(void) {
    contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;
}
static void unchanged(uint32_t at,unsigned length) {
    for(unsigned i=0;i<length;++i) assert(memory[at+i]==0xa5);
}
static void check_errno(void) {
    assert(contract_word(memory+context->errno_slot_address)==EDOM && errno==EBUSY);
}
static void check_native_pointers(const char *name,char *value) {
    assert(name && value);
    assert((uintptr_t)name<(uintptr_t)memory || (uintptr_t)name>=(uintptr_t)memory+capacity);
    assert((uintptr_t)value<(uintptr_t)memory || (uintptr_t)value>=(uintptr_t)memory+capacity);
}

static void run_case(const char *name,const char *value,unsigned length,unsigned flags,unsigned route) {
    source_setup(name,value,length,flags);strcpy((char *)memory+input,name);
    char expected[94];memset(expected,0xa5,sizeof(expected));errno=EAGAIN;
    int result=source_get(name,expected+1);assert(result>=0 && result<=91 && errno==EAGAIN);
    memset(memory+output-1,0xa5,94);seed();struct sr_marshal_frame f=frame(input,output);
    contract_invoke(call,route,&f);
    assert(!f.status && (int32_t)f.result[0]==result && !f.result[1]);check_errno();
    assert(!memcmp(memory+output-1,expected,sizeof(expected)));
    assert(!strcmp((char *)memory+input,name));++cases;
}

static int malformed_mode;
static int malformed(const char *name,char *value) {
    ++provider_calls;check_native_pointers(name,value);errno=ENOSPC;
    memset(value,'x',92);
    switch(malformed_mode) {
    case 0: value[0]=0;return -1;
    case 1: value[91]=0;return 92;
    case 2: value[0]=0;return INT_MAX;
    case 3: value[0]=0;return INT_MIN;
    case 4: return 0; /* untouched/missing NUL cannot masquerade as empty. */
    case 5: value[3]=0;return 4;
    case 6: value[5]=0;return 4;
    case 7: value[0]=0;return 4;
    case 8: return 91;
    default: assert(0);return -1;
    }
}
static int valid_hook(const char *name,char *value) {
    ++provider_calls;check_native_pointers(name,value);
    assert(!strcmp(name,"fixture.name"));
    ((char *)name)[0]='Q'; /* the provider can mutate only its private copy */
    memcpy(value,"hook",5);errno=ERANGE;return 4;
}
static int revoked_hook(const char *name,char *value) {
    ++provider_calls;check_native_pointers(name,value);memcpy(value,"x",2);errno=ERANGE;
    sr_test_write_low=output+91;sr_test_write_high=output+92;return 1;
}

static void test_faults(void) {
    const char *name="fixture.name";source_setup(name,"native",6,0);
    for(unsigned kind=0;kind<9;++kind) {
        strcpy((char *)memory+input,name);memset(memory+output,0xa5,92);seed();
        uint32_t n=input,v=output;
        if(kind==0) { sr_test_read_low=input;sr_test_read_high=input+1; }
        if(kind==1) { sr_test_write_low=output+91;sr_test_write_high=output+92; }
        if(kind==2) n=0;
        if(kind==3) v=0;
        if(kind==4) v=(uint32_t)capacity-91;
        if(kind==5) v=UINT32_MAX-90;
        if(kind==6) n=UINT32_MAX;
        if(kind==7) {
            n=(uint32_t)capacity-SR_WINDOW_GRANULE;
            memset(memory+n,'X',SR_WINDOW_GRANULE);
        }
        if(kind==8) {
            n=input;memset(memory+input,'X',1U<<20);memory[input+(1U<<20)]=0;
        }
        struct sr_marshal_frame f=frame(n,v);unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,call.operation,(void *)valid_hook);
        assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);unchanged(output,92);
        check_errno();++cases;
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
    }
    for(malformed_mode=0;malformed_mode<9;++malformed_mode) {
        strcpy((char *)memory+input,name);memset(memory+output,0xa5,92);seed();
        struct sr_marshal_frame f=frame(input,output);unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,call.operation,(void *)malformed);
        assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED && provider_calls==before+1);
        unchanged(output,92);check_errno();++cases;
    }
    strcpy((char *)memory+input,name);memset(memory+output,0xa5,92);seed();
    struct sr_marshal_frame f=frame(input,output);
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)valid_hook);
    assert(!f.status && f.result[0]==4 && !memcmp(memory+output,"hook",5));
    assert(!strcmp((char *)memory+input,name));unchanged(output+5,87);check_errno();++cases;
    memset(memory+output,0xa5,92);seed();f=frame(input,output);
    sr_rt_marshal_dispatch_import(&f,call.operation,(void *)revoked_hook);
    assert(f.status==SR_TRAP_WINDOW_RANGE);unchanged(output,92);check_errno();++cases;
    sr_test_write_low=sr_test_write_high=0;
    /* Write-only output and read-only input on independent permission granules. */
    sr_test_read_low=output;sr_test_read_high=output+92;
    sr_test_write_low=input;sr_test_write_high=input+1;
    run_case(name,"native",6,0,1);
    sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;

    /* The API does not consume TLS errno. Denied slots and absent/invalid
     * contexts must remain legal rather than acquiring guest_errno semantics. */
    for(unsigned mode=0;mode<5;++mode) {
        source_setup(name,"native",6,0);strcpy((char *)memory+input,name);seed();
        struct sr_thread_context altered=*context;f=frame(input,output);
        if(mode==0) f.context=NULL;
        if(mode==1) { altered.errno_slot_address=0;f.context=&altered; }
        if(mode==2) { altered.errno_slot_address=UINT64_C(0x100000000);f.context=&altered; }
        if(mode==3) { sr_test_read_low=context->errno_slot_address;sr_test_read_high=sr_test_read_low+4; }
        if(mode==4) { sr_test_write_low=context->errno_slot_address;sr_test_write_high=sr_test_write_low+4; }
        call.call(&f);assert(!f.status && f.result[0]==6 && !memcmp(memory+output,"native",7));
        check_errno();++cases;
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
    }
}

static void test_aliases(void) {
    for(unsigned offset=0;offset<4;++offset) {
        const char *name="fixture.alias.name";
        source_setup(name,"alias-result",12,0);
        memset(memory+input-1,0xa5,128);strcpy((char *)memory+input,name);
        uint32_t destination=input+offset;char expected[92];memcpy(expected,memory+destination,92);
        assert(source_get(name,expected)==12);seed();struct sr_marshal_frame f=frame(input,destination);
        call.call(&f);assert(!f.status && f.result[0]==12);
        assert(!memcmp(memory+destination,expected,92));check_errno();++cases;
    }
    /* Output may intentionally name ordinary guest storage, including errno. */
    const char *name="fixture.alias.name";
    source_setup(name,"alias-result",12,0);strcpy((char *)memory+input,name);seed();
    struct sr_marshal_frame f=frame(input,(uint32_t)context->errno_slot_address);
    call.call(&f);assert(!f.status && f.result[0]==12 && errno==EBUSY);
    assert(!memcmp(memory+context->errno_slot_address,"alias-result",13));++cases;
}

#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
typedef void (*import_call)(unsigned,struct sr_marshal_frame *);
static import_call importer_b;
static unsigned a_calls,b_calls;
static int hook_b(const char *name,char *value) {
    check_native_pointers(name,value);++b_calls;memcpy(value,"native B",9);errno=EIO;return 8;
}
static int hook_a(const char *name,char *value) {
    check_native_pointers(name,value);++a_calls;errno=ENOTTY;
    struct sr_marshal_frame nested=frame(input,0x180003);
    importer_b(call.operation,&nested);
    assert(!nested.status && nested.result[0]==8 && !memcmp(memory+0x180003,"native B",9));
    assert(errno==ENOTTY);memcpy(value,"patched A",10);errno=ENOMEM;return 9;
}
static void test_imports(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);
    assert(a && b);import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    const char *symbol="__system_property_get";
    assert(contract_import_slot(a,symbol) && contract_import_slot(b,symbol));
    void *original_a=contract_import_patch(a,symbol,(void *)hook_a);
    void *original_b=contract_import_patch(b,symbol,(void *)hook_b);
    const char *name="fixture.importer";source_setup(name,"source",6,0);
    strcpy((char *)memory+input,name);seed();struct sr_marshal_frame f=frame(input,output);
    importer_a(call.operation,&f);
    assert(!f.status && f.result[0]==9 && a_calls==1 && b_calls==1);
    assert(!memcmp(memory+output,"patched A",10));check_errno();++cases;
    seed();f=frame(input,output);importer_b(call.operation,&f);
    assert(!f.status && f.result[0]==8 && a_calls==1 && b_calls==2);
    assert(!memcmp(memory+output,"native B",9));check_errno();++cases;
    contract_import_patch(a,symbol,NULL);seed();f=frame(input,output);importer_a(call.operation,&f);
    assert(!f.status && f.result[0]==6 && a_calls==1 && b_calls==2);
    assert(!memcmp(memory+output,"source",7));check_errno();++cases;
    contract_import_patch(a,symbol,original_a);contract_import_patch(b,symbol,original_b);
    seed();f=frame(input,output);importer_b(call.operation,&f);
    assert(!f.status && f.result[0]==6 && a_calls==1 && b_calls==2);check_errno();++cases;
    dlclose(a);dlclose(b);
    puts("PROPERTY_IMPORTS decision=PASS importers=2 slots=2 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif

int sr_test_extra_contracts(uint8_t *guest,size_t size,struct sr_thread_context *thread) {
    assert(size>0x190000);memory=guest;capacity=size;context=thread;
    source_setup=(property_setup)dlsym(RTLD_DEFAULT,"sr_property_fixture_set");
    source_get=(property_get)dlsym(RTLD_DEFAULT,"__system_property_get");
    if(!source_setup) {
        assert(!source_get);
        strcpy((char *)memory+input,"absent.service");
        for(unsigned route=0;route<2;++route) {
            memset(memory+output,0xa5,92);seed();struct sr_marshal_frame f=frame(input,output);
            contract_invoke(call,route,&f);
            assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED);unchanged(output,92);check_errno();
        }
        puts("PROPERTY_ABSENT decision=PASS raw=PASS generated=PASS fabricated_values=0");return 0;
    }
    assert(source_get);char value[92];
    for(unsigned route=0;route<3;++route) for(unsigned shape=0;shape<5;++shape)
        for(unsigned length=0;length<92;++length) {
            for(unsigned i=0;i<length;++i) { value[i]=(char)(0x80+(i%127)); }
            value[length]=0;
            const char *name=shape>=3?"ro.fixture":"persist.fixture";
            unsigned flags=shape==1?1:shape==2?2:shape==4?4:0;
            run_case(name,value,length,flags,route);
        }
    const unsigned lengths[]={0,1,31,32,33,255,4095,4096,65537,(1U<<20)-1};
    char *name=malloc(1U<<20);assert(name);
    for(unsigned i=0;i<sizeof(lengths)/sizeof(*lengths);++i) {
        memset(name,'n',lengths[i]);name[lengths[i]]=0;
        for(unsigned route=0;route<3;++route)run_case(name,"named",5,0,route);
    }
    free(name);test_faults();test_aliases();
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    test_imports();
#endif
    printf("ANDROID_PROPERTY decision=PASS cases=%u bionic_reference=PASS guest_pcs=PASS permissions=PASS errno=PASS aliases=PASS\n",cases);
    return 0;
}
