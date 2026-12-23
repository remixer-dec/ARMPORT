#include "contract_fixture.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <unistd.h>

CONTRACT_DECL(sysinfo); CONTRACT_DECL(uname);
static const struct contract_call calls[] = {
    CONTRACT_CALL(SYSINFO, sysinfo), CONTRACT_CALL(UNAME, uname),
};
/* Independently typed ARM public record; public-header proof checks every
 * field's actual ARMv7/AArch64 position separately. */
struct compat_sysinfo {
    int32_t uptime; uint32_t loads[3];
    uint32_t totalram, freeram, sharedram, bufferram, totalswap, freeswap;
    uint16_t procs, pad; uint32_t totalhigh, freehigh, mem_unit; char _f[8];
};
_Static_assert(sizeof(struct compat_sysinfo)==64, "ARM sysinfo size");
_Static_assert(offsetof(struct compat_sysinfo,procs)==40, "ARM procs offset");
_Static_assert(offsetof(struct compat_sysinfo,mem_unit)==52, "ARM memory unit offset");

/* The unchanged kernel compat syscall below is the independent conversion
 * oracle. This shim provides only environment: captured source, types, page
 * size and a non-faulting user copy. Production never includes kernel code. */
static struct sysinfo oracle_source;
static void do_sysinfo(struct sysinfo *s) { *s=oracle_source; }
static int copy_to_user(void *to, const void *from, size_t bytes) {
    memcpy(to,from,bytes); return 0;
}
#define __user
#define upper_32_bits(value) ((uint64_t)(value) >> 32)
#define PAGE_SIZE ((unsigned long)sysconf(_SC_PAGESIZE))
#define COMPAT_SYSCALL_DEFINE1(name, type, arg) static int reference_##name(type arg)
#include "reference/linux_compat_sysinfo.inc"
#undef COMPAT_SYSCALL_DEFINE1
#undef PAGE_SIZE
#undef upper_32_bits
#undef __user

static unsigned cases, provider_calls;
static const uint32_t output=0x80003;
static uint8_t *guest_memory;
static size_t guest_capacity;
static struct sr_thread_context *guest_context;
static struct sysinfo synthetic_info;
static struct utsname synthetic_name;
static int provider_result, provider_errno, revoke_mode;

static struct sr_marshal_frame frame(uint32_t destination) {
    return (struct sr_marshal_frame){.context=guest_context,.window=guest_memory,
        .core={destination,0xdeadbeef,0x87654321,0xbadf00d},.guest_sp=0x1230};
}
static void seed(void) {
    contract_put(guest_memory+guest_context->errno_slot_address, EDOM); errno=EBUSY;
}
static void check_errno(int expected) {
    assert(contract_word(guest_memory+guest_context->errno_slot_address)==(uint32_t)expected);
    assert(errno==EBUSY);
}
static void guard(unsigned size) { memset(guest_memory+output-1,0xa5,size+2); }
static void unchanged(unsigned size) {
    for(unsigned i=0;i<size;++i) assert(guest_memory[output+i]==0xa5);
}
static void provider_effect(void) {
    ++provider_calls;
    if(provider_errno>=0) errno=provider_errno;
    if(revoke_mode==1) { sr_test_write_low=output;sr_test_write_high=output+390; }
    if(revoke_mode==2) { sr_test_write_low=guest_context->errno_slot_address;sr_test_write_high=sr_test_write_low+4; }
    if(revoke_mode==3) { sr_test_read_low=guest_context->errno_slot_address;sr_test_read_high=sr_test_read_low+4; }
}
static int info_provider(struct sysinfo *s) {
    assert(s && (uintptr_t)s % _Alignof(struct sysinfo)==0);
    assert((uintptr_t)s < (uintptr_t)guest_memory ||
           (uintptr_t)s >= (uintptr_t)guest_memory+guest_capacity);
    *s=synthetic_info; provider_effect(); return provider_result;
}
static int name_provider(struct utsname *s) {
    assert(s && (uintptr_t)s % _Alignof(struct utsname)==0);
    assert((uintptr_t)s < (uintptr_t)guest_memory ||
           (uintptr_t)s >= (uintptr_t)guest_memory+guest_capacity);
    *s=synthetic_name; provider_effect(); return provider_result;
}
static void *providers[]={(void *)info_provider,(void *)name_provider};
static void reset_provider(void) {
    memset(&synthetic_info,0,sizeof(synthetic_info)); synthetic_info.mem_unit=1;
    memset(&synthetic_name,0,sizeof(synthetic_name));
    provider_result=0;provider_errno=-1;revoke_mode=0;
}
static void check_info(const uint8_t *bytes, const struct sysinfo *source) {
    struct compat_sysinfo expected;
    oracle_source=*source; assert(reference_sysinfo(&expected)==0);
    assert(!memcmp(bytes,&expected,sizeof(expected)));
}
static void check_name(const uint8_t *bytes, const struct utsname *source) {
    const char *fields[]={source->sysname,source->nodename,source->release,
        source->version,strcmp(source->machine,"aarch64")?source->machine:"armv8l",source->domainname};
    for(unsigned i=0;i<6;++i) assert(!strcmp((const char *)bytes+i*65,fields[i]));
}
static void run_synthetic(unsigned which, int error) {
    unsigned size=which?390:64; guard(size);seed();
    struct sr_marshal_frame f=frame(output);
    unsigned before=provider_calls;
    sr_rt_marshal_dispatch_import(&f,calls[which].operation,providers[which]);
    assert(!f.status && !f.result[1] && provider_calls==before+1);
    int expected_result=error?-1:provider_result;
    assert((int32_t)f.result[0]==expected_result);
    check_errno(error?error:provider_errno>=0?provider_errno:EDOM);
    if(expected_result) unchanged(size);
    else if(which) check_name(guest_memory+output,&synthetic_name);
    else check_info(guest_memory+output,&synthetic_info);
    assert(guest_memory[output-1]==0xa5 && guest_memory[output+size]==0xa5);++cases;
}
static unsigned long *memory_fields(struct sysinfo *s, unsigned index) {
    unsigned long *fields[]={&s->totalram,&s->freeram,&s->sharedram,&s->bufferram,
        &s->totalswap,&s->freeswap,&s->totalhigh,&s->freehigh};
    return fields[index];
}

static void test_info(void) {
    const int64_t times[]={INT32_MIN,-1,0,1,INT32_MAX};
    for(unsigned i=0;i<sizeof(times)/sizeof(*times);++i) {
        reset_provider();synthetic_info.uptime=times[i];run_synthetic(0,0);
    }
    const uint32_t values[]={0,1,0x80000000U,UINT32_MAX};
    for(unsigned field=0;field<3;++field) for(unsigned j=0;j<4;++j) {
        reset_provider();synthetic_info.loads[field]=values[j];run_synthetic(0,0);
    }
    const uint16_t processes[]={0,1,32768,65535};
    for(unsigned i=0;i<4;++i) {
        reset_provider();synthetic_info.procs=processes[i];run_synthetic(0,0);
    }
    /* Every memory field independently, preserving representable native units. */
    const uint32_t units[]={1,3,4096,65536,UINT32_MAX};
    for(unsigned field=0;field<8;++field) for(unsigned j=0;j<4;++j)
        for(unsigned u=0;u<5;++u) {
            reset_provider();*memory_fields(&synthetic_info,field)=values[j];
            synthetic_info.mem_unit=units[u];run_synthetic(0,0);
        }
    /* Kernel scaling uses the same shift for all eight fields and floors
     * discarded unit fractions, including non-power-of-two hook units. */
    unsigned long page=(unsigned long)sysconf(_SC_PAGESIZE);assert(page>=4096);
    for(unsigned trigger=0;trigger<2;++trigger) for(unsigned field=0;field<8;++field)
        for(unsigned u=0;u<3;++u) {
            reset_provider();synthetic_info.mem_unit=units[u];
            /* A page-sized source unit cannot narrow a >32-bit counter. */
            if(units[u]>=page) continue;
            synthetic_info.totalram=trigger?0:UINT64_C(0x100000001);
            synthetic_info.totalswap=trigger?UINT64_C(0x100000003):0;
            *memory_fields(&synthetic_info,field)=UINT64_C(0x100000007);
            run_synthetic(0,0);
        }
    for(unsigned i=0;i<2;++i) {
        reset_provider();synthetic_info.uptime=i?INT64_C(2147483648):INT64_C(-2147483649);
        run_synthetic(0,EOVERFLOW);
    }
    for(unsigned i=0;i<3;++i) {
        reset_provider();synthetic_info.loads[i]=UINT64_C(0x100000000);
        run_synthetic(0,EOVERFLOW);
    }
    reset_provider();synthetic_info.mem_unit=0;run_synthetic(0,EOVERFLOW);
    for(unsigned i=0;i<8;++i) {
        reset_provider();*memory_fields(&synthetic_info,i)=UINT64_MAX;
        run_synthetic(0,EOVERFLOW);
        reset_provider();synthetic_info.totalram=UINT64_C(0x100000000);
        *memory_fields(&synthetic_info,i)=UINT64_MAX;
        run_synthetic(0,EOVERFLOW);
    }
    reset_provider();synthetic_info.mem_unit=UINT32_MAX;
    synthetic_info.totalram=UINT64_C(0x100000000);run_synthetic(0,EOVERFLOW);
    /* Exact highest page-unit representation, then the first overflow. */
    reset_provider();synthetic_info.totalram=(uint64_t)UINT32_MAX*page+page-1;
    run_synthetic(0,0);++synthetic_info.totalram;run_synthetic(0,EOVERFLOW);
}

static void test_names(void) {
    for(unsigned field=0;field<6;++field) for(unsigned length=0;length<=64;length+=length?63:1) {
        reset_provider();
        char *fields[]={synthetic_name.sysname,synthetic_name.nodename,synthetic_name.release,
            synthetic_name.version,synthetic_name.machine,synthetic_name.domainname};
        memset(fields[field],0xa7,65);memset(fields[field],'A'+field,length);
        fields[field][length]=0;run_synthetic(1,0);
    }
    for(unsigned field=0;field<6;++field) {
        reset_provider();
        char *fields[]={synthetic_name.sysname,synthetic_name.nodename,synthetic_name.release,
            synthetic_name.version,synthetic_name.machine,synthetic_name.domainname};
        memset(fields[field],'x',65);run_synthetic(1,EIO);
    }
}

static void test_permissions(void) {
    for(unsigned which=0;which<2;++which) {
        unsigned size=which?390:64;
        for(unsigned kind=0;kind<10;++kind) {
            reset_provider();guard(size);seed();unsigned before=provider_calls;
            uint32_t destination=output;
            if(kind==0) { sr_test_write_low=output+size-1;sr_test_write_high=output+size; }
            if(kind==1) { sr_test_write_low=guest_context->errno_slot_address;sr_test_write_high=sr_test_write_low+4; }
            if(kind==2) { sr_test_read_low=guest_context->errno_slot_address;sr_test_read_high=sr_test_read_low+4; }
            if(kind==3) destination=0;
            if(kind==4) destination=(uint32_t)guest_capacity-size+1;
            if(kind==5) destination=UINT32_MAX-size+2;
            if(kind==6) destination=(uint32_t)guest_context->errno_slot_address;
            if(kind==7) destination=(uint32_t)guest_context->errno_slot_address-size+1;
            struct sr_thread_context context=*guest_context;
            if(kind==8) context.errno_slot_address=0;
            if(kind==9) context.errno_slot_address=UINT64_C(0x100000000);
            struct sr_marshal_frame f=frame(destination);f.context=&context;
            sr_rt_marshal_dispatch_import(&f,calls[which].operation,providers[which]);
            assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);unchanged(size);
            assert(errno==EBUSY);++cases;
            sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
        }
        /* Output-only memory is legal; old bytes are never consumed. */
        reset_provider();sr_test_read_low=output;sr_test_read_high=output+size;
        run_synthetic(which,0);sr_test_read_low=sr_test_read_high=0;
        /* Adjacent storage is legal, while each overlapping edge is rejected. */
        uint64_t saved=guest_context->errno_slot_address;
        guest_context->errno_slot_address=output+size;
        reset_provider();seed();struct sr_marshal_frame adjacent=frame(output);
        sr_rt_marshal_dispatch_import(&adjacent,calls[which].operation,providers[which]);
        assert(!adjacent.status && !adjacent.result[0]);check_errno(EDOM);++cases;
        guest_context->errno_slot_address=saved;
        for(unsigned reason=1;reason<=3;++reason) {
            reset_provider();revoke_mode=reason;guard(size);seed();
            struct sr_marshal_frame f=frame(output);
            sr_rt_marshal_dispatch_import(&f,calls[which].operation,providers[which]);
            assert(f.status==SR_TRAP_WINDOW_RANGE);unchanged(size);check_errno(EDOM);++cases;
            sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
        }
        for(unsigned error=0;error<3;++error) {
            reset_provider();provider_result=-1;
            provider_errno=error==0?EFAULT:error==1?EINTR:EINVAL;
            memset(&synthetic_info,0xff,sizeof(synthetic_info));
            memset(&synthetic_name,0xff,sizeof(synthetic_name));
            run_synthetic(which,0);
        }
        reset_provider();provider_errno=ENOSPC;run_synthetic(which,0);
    }
}

#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
typedef void (*import_call)(unsigned, struct sr_marshal_frame *);
static import_call importer_b;
static unsigned patched_calls, nested_calls;
static int nested_name(struct utsname *s) {
    ++nested_calls;return uname(s);
}
static void nest(void) {
    struct sr_marshal_frame inner=frame(0xa0003);
    importer_b(SR_MARSHAL_OP_UNAME,&inner);assert(!inner.status && !inner.result[0]);
}
static int hooked_info(struct sysinfo *s) {
    ++patched_calls;nest();return info_provider(s);
}
static int hooked_name(struct utsname *s) {
    ++patched_calls;nest();return name_provider(s);
}
static void test_imports(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);
    assert(a && b);
    import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    const char *symbols[]={"sysinfo","uname"};
    void *hooks[]={(void *)hooked_info,(void *)hooked_name};
    void *original_b=contract_import_patch(b,"uname",(void *)nested_name);
    for(unsigned which=0;which<2;++which) {
        assert(contract_import_slot(a,symbols[which]) && contract_import_slot(b,symbols[which]));
        void *original=contract_import_patch(a,symbols[which],hooks[which]);
        reset_provider();synthetic_info.totalram=987654;synthetic_info.procs=634;
        strcpy(synthetic_name.machine,"hook-native-identity");
        strcpy(synthetic_name.domainname,"hook.example");
        guard(which?390:64);seed();struct sr_marshal_frame f=frame(output);
        unsigned before=patched_calls,nested_before=nested_calls;
        importer_a(calls[which].operation,&f);
        assert(!f.status && !f.result[0] && patched_calls==before+1 && nested_calls==nested_before+1);
        check_errno(EDOM);
        if(which) check_name(guest_memory+output,&synthetic_name);
        else check_info(guest_memory+output,&synthetic_info);
        ++cases;
        /* B uses its own native slot; A's changed object cannot leak across. */
        seed();f=frame(output);importer_b(calls[which].operation,&f);
        assert(!f.status && !f.result[0] && patched_calls==before+1);check_errno(EDOM);
        if(which) { struct utsname native;assert(uname(&native)==0);check_name(guest_memory+output,&native); }
        else { struct compat_sysinfo result;memcpy(&result,guest_memory+output,sizeof(result));assert(result.totalram!=987654); }
        ++cases;
        contract_import_patch(a,symbols[which],NULL);seed();f=frame(output);
        nested_before=nested_calls;importer_a(calls[which].operation,&f);
        assert(!f.status && !f.result[0] && patched_calls==before+1 && nested_calls==nested_before);
        check_errno(EDOM);++cases;
        contract_import_patch(a,symbols[which],original);
        /* A replaced slot can return the exact captured native snapshot. */
        void *native_original=contract_import_patch(a,symbols[which],providers[which]);
        reset_provider();assert(sysinfo(&synthetic_info)==0 && uname(&synthetic_name)==0);
        seed();f=frame(output);importer_a(calls[which].operation,&f);
        assert(!f.status && !f.result[0]);check_errno(EDOM);
        if(which) check_name(guest_memory+output,&synthetic_name);
        else check_info(guest_memory+output,&synthetic_info);
        ++cases;contract_import_patch(a,symbols[which],native_original);
    }
    contract_import_patch(b,"uname",original_b);dlclose(a);dlclose(b);
    puts("SYSTEM_RECORD_IMPORTS decision=PASS importers=2 slots=4 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif

int sr_test_extra_contracts(uint8_t *memory, size_t capacity, struct sr_thread_context *context) {
    assert(capacity>0xa1000);guest_memory=memory;guest_capacity=capacity;guest_context=context;
    /* Real native APIs, raw dispatch, generated wrappers and the guest PCS.
     * Volatile kernel counters are tested exactly with captured providers below. */
    for(unsigned route=0;route<3;++route) for(unsigned which=0;which<2;++which) {
        struct sysinfo before,after;struct utsname name;
        assert(sysinfo(&before)==0 && uname(&name)==0);
        guard(which?390:64);seed();struct sr_marshal_frame f=frame(output);
        contract_invoke(calls[which],route,&f);
        assert(!f.status && !f.result[0] && !f.result[1]);check_errno(EDOM);
        if(which) check_name(memory+output,&name);
        else {
            assert(sysinfo(&after)==0);struct compat_sysinfo actual,first,last;
            memcpy(&actual,memory+output,sizeof(actual));
            oracle_source=before;assert(reference_sysinfo(&first)==0);
            oracle_source=after;assert(reference_sysinfo(&last)==0);
            assert(actual.uptime>=first.uptime && actual.uptime<=last.uptime);
            assert(actual.totalram==first.totalram && actual.totalram==last.totalram);
            assert(actual.totalswap==first.totalswap && actual.mem_unit==first.mem_unit);
            assert(!actual.pad);for(unsigned j=0;j<sizeof(actual._f);++j)assert(!actual._f[j]);
        }
        assert(memory[output-1]==0xa5 && memory[output+(which?390:64)]==0xa5);++cases;
    }
    test_info();test_names();test_permissions();
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    test_imports();
#endif
    printf("SYSTEM_RECORDS decision=PASS cases=%u guest_pcs=PASS kernel_reference=PASS layouts=PASS errno=PASS permissions=PASS\n",cases);
    return 0;
}
