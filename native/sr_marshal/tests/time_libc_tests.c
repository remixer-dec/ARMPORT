#include "contract_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

CONTRACT_DECL(gmtime); CONTRACT_DECL(localtime); CONTRACT_DECL(localtime_r);
CONTRACT_DECL(mktime); CONTRACT_DECL(utimes);
static const struct contract_call calls[] = {
    CONTRACT_CALL(GMTIME,gmtime), CONTRACT_CALL(LOCALTIME,localtime),
    CONTRACT_CALL(LOCALTIME_R,localtime_r), CONTRACT_CALL(MKTIME,mktime),
    CONTRACT_CALL(UTIMES,utimes),
};
static uint8_t *memory;
static size_t capacity;
static struct sr_thread_context *context;
static const uint32_t input=0x20003, output=0x80003, path_at=0x40003, times_at=0x60003;
static unsigned cases, provider_calls, revoke_mode;
static int synthetic_errno=-1, synthetic_failure, wrong_return;
static time_t synthetic_time;
static struct tm synthetic_tm;
static uint32_t static_guest;
static char file_a[128], file_b[128];

static struct sr_marshal_frame frame(unsigned which) {
    return (struct sr_marshal_frame){.context=context,.window=memory,
        .core={which==4?path_at:input,which==4?times_at:output,0xdeadbeef,0xbaadf00d},
        .guest_sp=0x1230};
}
static void seed(void) {
    contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;
}
static void check_errno(int error) {
    assert(errno==EBUSY);
    assert(contract_word(memory+context->errno_slot_address)==(uint32_t)error);
}
static void guard(void) { memset(memory+output-1,0xa5,46); }
static void unchanged(void) { for(unsigned i=0;i<44;++i)assert(memory[output+i]==0xa5); }
static void clear_permissions(void) {
    sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
}
/* Independent named-field ARM record mapping, compared against native libc. */
static void check_tm(uint32_t guest, const struct tm *native) {
    int32_t fields[]={native->tm_sec,native->tm_min,native->tm_hour,native->tm_mday,
        native->tm_mon,native->tm_year,native->tm_wday,native->tm_yday,native->tm_isdst,
        (int32_t)native->tm_gmtoff};
    assert(guest && guest<=capacity-44 && !memcmp(memory+guest,fields,40));
    uint32_t zone=contract_word(memory+guest+40);
    if(!native->tm_zone) assert(!zone);
    else { assert(zone && zone<capacity);assert(!strcmp((char *)memory+zone,native->tm_zone)); }
}
static void put_tm(const struct tm *native) {
    int32_t fields[]={native->tm_sec,native->tm_min,native->tm_hour,native->tm_mday,
        native->tm_mon,native->tm_year,native->tm_wday,native->tm_yday,native->tm_isdst,
        (int32_t)native->tm_gmtoff};
    memcpy(memory+input,fields,40);
    /* Deliberately invalid: the input zone is semantically ignored by mktime. */
    contract_put(memory+input+40,UINT32_MAX);
}
static void outside(const void *value, size_t alignment) {
    assert(value && (uintptr_t)value%alignment==0);
    assert((uintptr_t)value<(uintptr_t)memory || (uintptr_t)value>=(uintptr_t)memory+capacity);
}
static void effect(void) {
    ++provider_calls;
    assert(errno==EDOM);
    if(synthetic_errno>=0)errno=synthetic_errno;
    if(revoke_mode==1) { sr_test_write_low=output;sr_test_write_high=output+44; }
    if(revoke_mode==2) { sr_test_write_low=(uint32_t)context->errno_slot_address;sr_test_write_high=sr_test_write_low+4; }
    if(revoke_mode==3) { sr_test_read_low=(uint32_t)context->errno_slot_address;sr_test_read_high=sr_test_read_low+4; }
}
static struct tm *convert_provider(const time_t *value) {
    outside(value,_Alignof(time_t));assert(*value==INT32_MIN);effect();
    return synthetic_failure?NULL:&synthetic_tm;
}
static struct tm *convert_r_provider(const time_t *value, struct tm *result) {
    outside(result,_Alignof(struct tm));
    if(!convert_provider(value))return NULL;
    *result=synthetic_tm;return wrong_return?&synthetic_tm:result;
}
static time_t make_provider(struct tm *value) {
    outside(value,_Alignof(struct tm));assert(!value->tm_zone);
    assert(value->tm_year==123 && value->tm_mon==1 && value->tm_mday==3);
    *value=synthetic_tm;effect();return synthetic_time;
}
static int times_provider(const char *path, const struct timeval *values) {
    outside(path,1);assert(!strcmp(path,file_a));
    if(values) {
        outside(values,_Alignof(struct timeval));
        assert(values[0].tv_sec==INT32_MIN && values[0].tv_usec==-1);
        assert(values[1].tv_sec==INT32_MAX && values[1].tv_usec==1000000);
    }
    effect();return synthetic_failure?-1:0;
}
static void *providers[]={(void *)convert_provider,(void *)convert_provider,
    (void *)convert_r_provider,(void *)make_provider,(void *)times_provider};
static void reset_synthetic(void) {
    synthetic_tm=(struct tm){.tm_sec=5,.tm_min=4,.tm_hour=3,.tm_mday=2,.tm_mon=1,
        .tm_year=123,.tm_wday=4,.tm_yday=33,.tm_isdst=-1,.tm_gmtoff=20700,.tm_zone="owned-zone"};
    synthetic_time=1234567;synthetic_errno=-1;synthetic_failure=wrong_return=0;revoke_mode=0;
    contract_put(memory+input,INT32_MIN);
    strcpy((char *)memory+path_at,file_a);
    const int32_t values[]={INT32_MIN,-1,INT32_MAX,1000000};memcpy(memory+times_at,values,16);
}
static void prepare_make(void) {
    struct tm source={.tm_year=123,.tm_mon=1,.tm_mday=3,.tm_isdst=-1};put_tm(&source);
}
static void synthetic(unsigned which, int error) {
    guard();seed();if(which==3)prepare_make();
    struct sr_marshal_frame f=frame(which);unsigned before=provider_calls;
    sr_rt_marshal_dispatch_import(&f,calls[which].operation,providers[which]);
    assert(!f.status && !f.result[1] && provider_calls==before+1);
    check_errno(error?error:synthetic_errno>=0?synthetic_errno:EDOM);
    if(error || synthetic_failure) {
        assert(f.result[0]==(which<3?0:UINT32_MAX));
        if(which==2)unchanged();
    } else if(which<3) {
        assert(f.result[0]==(which==2?output:static_guest));check_tm(f.result[0],&synthetic_tm);
    } else if(which==3) {
        assert((int32_t)f.result[0]==synthetic_time);check_tm(input,&synthetic_tm);
    } else assert(f.result[0]==0);
    assert(memory[output-1]==0xa5 && memory[output+44]==0xa5);++cases;
}

static void test_calendars(void) {
    const char *zones[]={"UTC0","EST5EDT,M3.2.0/2,M11.1.0/2","NPT-5:45", "JST-9", "WST3:30"};
    const int32_t seconds[]={INT32_MIN,-86401,-1,0,1,951782400,1583650800,1604210400,INT32_MAX};
    uint32_t old_zone[64];char old_text[64][32];unsigned retained=0;
    for(unsigned z=0;z<5;++z) {
        assert(setenv("TZ",zones[z],1)==0);tzset();
        for(unsigned route=0;route<3;++route) for(unsigned which=0;which<3;++which)
            for(unsigned j=0;j<9;++j) {
                time_t native_time=seconds[j];struct tm expected;
                errno=EDOM;
                struct tm *p=which==0?gmtime(&native_time):which==1?localtime(&native_time):localtime_r(&native_time,&expected);
                assert(p);expected=*p;int error=errno;
                guard();contract_put(memory+input,(uint32_t)seconds[j]);seed();
                struct sr_marshal_frame f=frame(which);contract_invoke(calls[which],route,&f);
                assert(!f.status && !f.result[1]);check_errno(error);check_tm(f.result[0],&expected);
                if(which<2) {
                    if(!static_guest) { static_guest=f.result[0]; }
                    assert(f.result[0]==static_guest);
                } else assert(f.result[0]==output);
                if(retained<64 && expected.tm_zone) {
                    old_zone[retained]=contract_word(memory+f.result[0]+40);
                    snprintf(old_text[retained],32,"%s",expected.tm_zone);++retained;
                }
                assert(memory[output-1]==0xa5 && memory[output+44]==0xa5);++cases;
            }
        for(unsigned i=0;i<retained;++i)assert(!strcmp((char *)memory+old_zone[i],old_text[i]));
        /* Normalization, DST folds/gaps, LP32 boundaries and ignored fields. */
        const struct tm samples[]={
            {.tm_year=123,.tm_mon=13,.tm_mday=0,.tm_sec=90,.tm_isdst=-1},
            {.tm_year=120,.tm_mon=2,.tm_mday=8,.tm_hour=2,.tm_min=30,.tm_isdst=-1},
            {.tm_year=120,.tm_mon=10,.tm_mday=1,.tm_hour=1,.tm_min=30,.tm_isdst=-1},
            {.tm_year=69,.tm_mon=11,.tm_mday=31,.tm_hour=23,.tm_min=59,.tm_sec=59,.tm_isdst=-1},
            {.tm_year=138,.tm_mon=0,.tm_mday=19,.tm_hour=3,.tm_min=14,.tm_sec=7,.tm_isdst=-1},
            {.tm_year=138,.tm_mon=0,.tm_mday=19,.tm_hour=3,.tm_min=14,.tm_sec=8,.tm_isdst=-1},
            {.tm_year=1,.tm_mon=11,.tm_mday=13,.tm_hour=20,.tm_min=45,.tm_sec=52,.tm_isdst=-1},
            {.tm_year=INT_MAX,.tm_mon=0,.tm_mday=1,.tm_isdst=-1},
        };
        for(unsigned route=0;route<3;++route)for(unsigned j=0;j<8;++j) {
            struct tm expected=samples[j];errno=EDOM;time_t value=mktime(&expected);int error=errno;
            int overflow=value<INT32_MIN || value>INT32_MAX || value==(time_t)-1;
            put_tm(&samples[j]);uint8_t before[44];memcpy(before,memory+input,44);seed();
            struct sr_marshal_frame f=frame(3);contract_invoke(calls[3],route,&f);
            assert(!f.status && !f.result[1]);check_errno(overflow?EOVERFLOW:error);
            assert(f.result[0]==(overflow?UINT32_MAX:(uint32_t)(int32_t)value));
            if(overflow)assert(!memcmp(before,memory+input,44));else check_tm(input,&expected);
            ++cases;
        }
    }
    setenv("TZ","UTC0",1);tzset();
}

static void test_synthetic(void) {
    for(unsigned which=0;which<4;++which) {
        const long offsets[]={INT32_MIN,-1,0,INT32_MAX,(long)INT32_MIN-1,(long)INT32_MAX+1};
        for(unsigned i=0;i<6;++i) {
            reset_synthetic();synthetic_tm.tm_gmtoff=offsets[i];
            synthetic(which,i>=4?EOVERFLOW:0);
        }
        reset_synthetic();synthetic_tm.tm_zone=NULL;synthetic(which,0);
        reset_synthetic();synthetic_tm.tm_zone="";synthetic(which,0);
        reset_synthetic();synthetic_errno=EINTR;synthetic(which,0);
        if(which<3) { reset_synthetic();synthetic_failure=1;synthetic_errno=EIO;synthetic(which,0); }
    }
    const int64_t results[]={INT32_MIN,-2,-1,0,INT32_MAX,(int64_t)INT32_MIN-1,(int64_t)INT32_MAX+1};
    for(unsigned i=0;i<7;++i) {
        reset_synthetic();synthetic_time=results[i];synthetic(3,i==2 || i>=5?EOVERFLOW:0);
    }
    char *huge=malloc((1U<<20)+1);assert(huge);memset(huge,'z',1U<<20);huge[1U<<20]=0;
    for(unsigned which=0;which<4;++which) { reset_synthetic();synthetic_tm.tm_zone=huge;synthetic(which,EOVERFLOW); }
    free(huge);
    reset_synthetic();wrong_return=1;seed();guard();struct sr_marshal_frame bad=frame(2);
    sr_rt_marshal_dispatch_import(&bad,calls[2].operation,providers[2]);
    assert(bad.status==SR_TRAP_IMPORT_UNIMPLEMENTED);unchanged();check_errno(EDOM);++cases;
    /* A failed conversion cannot replace the shared guest tm. */
    uint8_t snapshot[44];memcpy(snapshot,memory+static_guest,44);
    reset_synthetic();synthetic_failure=1;synthetic(0,0);assert(!memcmp(snapshot,memory+static_guest,44));
    /* Caller output aliases its time input: snapshot before provider effects. */
    reset_synthetic();seed();struct sr_marshal_frame alias=frame(2);alias.core[1]=input;
    sr_rt_marshal_dispatch_import(&alias,calls[2].operation,providers[2]);
    assert(!alias.status && alias.result[0]==input);check_tm(input,&synthetic_tm);++cases;
}

static void test_permissions(void) {
    for(unsigned which=0;which<5;++which) {
        for(unsigned kind=0;kind<9;++kind) {
            reset_synthetic();if(which==3)prepare_make();guard();seed();
            struct sr_marshal_frame f=frame(which);struct sr_thread_context copy=*context;
            if(kind==0)f.core[0]=0;
            if(kind==1)f.core[0]=UINT32_MAX;
            if(kind==2) { sr_test_read_low=f.core[0];sr_test_read_high=f.core[0]+1; }
            if(kind==3) { sr_test_write_low=(uint32_t)context->errno_slot_address;sr_test_write_high=sr_test_write_low+4; }
            if(kind==4) { sr_test_read_low=(uint32_t)context->errno_slot_address;sr_test_read_high=sr_test_read_low+4; }
            if(kind==5) { copy.errno_slot_address=0;f.context=&copy; }
            if(kind==6) { copy.errno_slot_address=UINT64_C(0x100000000);f.context=&copy; }
            if(kind==7)f.context=NULL;
            if(kind==8) {
                if(which==2)f.core[1]=(uint32_t)context->errno_slot_address;
                else if(which==3)f.core[0]=(uint32_t)context->errno_slot_address;
                else if(which==4)f.core[1]=(uint32_t)capacity-15;
                else { sr_test_write_low=static_guest;sr_test_write_high=static_guest+44; }
            }
            unsigned before=provider_calls;
            sr_rt_marshal_dispatch_import(&f,calls[which].operation,providers[which]);
            assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);unchanged();
            assert(errno==EBUSY);++cases;clear_permissions();
        }
        for(unsigned reason=1;reason<=3;++reason) {
            if(reason==1 && which!=2)continue;
            reset_synthetic();if(which==3)prepare_make();guard();seed();revoke_mode=reason;
            uint8_t before[44];memcpy(before,memory+input,44);
            struct sr_marshal_frame f=frame(which);
            sr_rt_marshal_dispatch_import(&f,calls[which].operation,providers[which]);
            assert(f.status==SR_TRAP_WINDOW_RANGE);unchanged();check_errno(EDOM);
            if(which==3)assert(!memcmp(before,memory+input,44));
            ++cases;clear_permissions();
        }
    }
    /* Exact direction permissions and complete spans before effects. */
    reset_synthetic();sr_test_read_low=output;sr_test_read_high=output+44;synthetic(2,0);clear_permissions();
    reset_synthetic();sr_test_write_low=input;sr_test_write_high=input+4;synthetic(0,0);clear_permissions();
    for(unsigned which=2;which<4;++which) {
        reset_synthetic();if(which==3)prepare_make();seed();
        uint32_t at=which==2?output:input;sr_test_write_low=at+43;sr_test_write_high=at+44;
        unsigned before=provider_calls;struct sr_marshal_frame f=frame(which);
        sr_rt_marshal_dispatch_import(&f,calls[which].operation,providers[which]);
        assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);clear_permissions();++cases;
    }
}

static void test_files(void) {
    const int32_t values[][4]={{0,0,0,0},{1,1,2,999999},{INT32_MAX,123456,1234567890,654321},
        {-1,0,-2,999999},{INT32_MIN,1,INT32_MIN,2},{100,-1,200,0},{100,0,200,1000000}};
    strcpy((char *)memory+path_at,file_a);
    for(unsigned route=0;route<3;++route) for(unsigned i=0;i<7;++i) {
        struct timeval native[2]={{values[i][0],values[i][1]},{values[i][2],values[i][3]}};
        /* Reset independent files to known timestamps before both calls. */
        struct timeval initial[2]={{123456,0},{123456,0}};
        assert(utimes(file_a,initial)==0 && utimes(file_b,initial)==0);
        errno=EDOM;int expected=utimes(file_b,native),error=errno;
        memcpy(memory+times_at,values[i],16);seed();struct sr_marshal_frame f=frame(4);
        contract_invoke(calls[4],route,&f);
        assert(!f.status && (int32_t)f.result[0]==expected && !f.result[1]);check_errno(error);
        struct stat a,b;assert(stat(file_a,&a)==0 && stat(file_b,&b)==0);
        assert(a.st_atim.tv_sec==b.st_atim.tv_sec && a.st_atim.tv_nsec==b.st_atim.tv_nsec);
        assert(a.st_mtim.tv_sec==b.st_mtim.tv_sec && a.st_mtim.tv_nsec==b.st_mtim.tv_nsec);++cases;
    }
    for(unsigned route=0;route<3;++route) {
        time_t before=time(NULL);seed();struct sr_marshal_frame f=frame(4);f.core[1]=0;
        contract_invoke(calls[4],route,&f);assert(!f.status && !f.result[0]);check_errno(EDOM);
        struct stat s;assert(stat(file_a,&s)==0 && s.st_mtim.tv_sec>=before && s.st_mtim.tv_sec<=time(NULL));++cases;
        strcpy((char *)memory+path_at,"");seed();f=frame(4);f.core[1]=0;
        contract_invoke(calls[4],route,&f);assert(!f.status && (int32_t)f.result[0]==-1);check_errno(ENOENT);++cases;
        strcpy((char *)memory+path_at,file_a);
    }
    reset_synthetic();synthetic(4,0);synthetic_errno=EINVAL;synthetic_failure=1;synthetic(4,0);
    reset_synthetic();seed();struct sr_marshal_frame f=frame(4);f.core[1]=0;
    sr_rt_marshal_dispatch_import(&f,calls[4].operation,providers[4]);assert(!f.status && !f.result[0]);++cases;
}

#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
typedef void (*import_call)(unsigned,struct sr_marshal_frame *);
static import_call importer_b;
static unsigned hook_calls,nested_calls;
static struct tm *nested_provider(const time_t *value,struct tm *result) {
    ++nested_calls;return localtime_r(value,result);
}
static void nest(void) {
    struct sr_marshal_frame f=frame(2);f.core[1]=0xa0003;
    importer_b(calls[2].operation,&f);assert(!f.status && f.result[0]==0xa0003);
}
static struct tm *hook_convert(const time_t *value) { ++hook_calls;nest();return convert_provider(value); }
static struct tm *hook_convert_r(const time_t *value,struct tm *out) { ++hook_calls;nest();return convert_r_provider(value,out); }
static time_t hook_make(struct tm *value) { ++hook_calls;nest();return make_provider(value); }
static int hook_times(const char *path,const struct timeval *value) { ++hook_calls;nest();return times_provider(path,value); }
static void test_imports(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);assert(a && b);
    import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    const char *symbols[]={"gmtime","localtime","localtime_r","mktime","utimes"};
    void *hooks[]={(void *)hook_convert,(void *)hook_convert,(void *)hook_convert_r,(void *)hook_make,(void *)hook_times};
    void *original_b=contract_import_patch(b,"localtime_r",(void *)nested_provider);
    for(unsigned which=0;which<5;++which) {
        assert(contract_import_slot(a,symbols[which]) && contract_import_slot(b,symbols[which]));
        void *original=contract_import_patch(a,symbols[which],hooks[which]);
        reset_synthetic();if(which==3)prepare_make();seed();
        struct sr_marshal_frame f=frame(which);unsigned before=hook_calls,nested_before=nested_calls;
        importer_a(calls[which].operation,&f);
        assert(!f.status && hook_calls==before+1 && nested_calls==nested_before+1);check_errno(EDOM);
        if(which<4)check_tm(which==3?input:f.result[0],&synthetic_tm);
        ++cases;
        /* B retains its native slot and A's altered calendar cannot leak. */
        reset_synthetic();if(which==3)prepare_make();seed();f=frame(which);
        importer_b(calls[which].operation,&f);assert(!f.status && hook_calls==before+1);
        if(which<3) {
            time_t value=INT32_MIN;struct tm native;assert(localtime_r(&value,&native));
            if(which==0) { assert(gmtime_r(&value,&native)); }
            check_tm(f.result[0],&native);
        }
        ++cases;
        contract_import_patch(a,symbols[which],NULL);
        reset_synthetic();if(which==3)prepare_make();seed();f=frame(which);nested_before=nested_calls;
        importer_a(calls[which].operation,&f);
        assert(!f.status && hook_calls==before+1 && nested_calls==nested_before);++cases;
        contract_import_patch(a,symbols[which],original);
    }
    contract_import_patch(b,"localtime_r",original_b);dlclose(a);dlclose(b);
    puts("TIME_IMPORTS decision=PASS importers=2 slots=10 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif

static void *other_thread(void *unused) {
    (void)unused;reset_synthetic();synthetic(0,0);return NULL;
}
static void test_shared_lifetime(void) {
    pthread_t thread;assert(pthread_create(&thread,NULL,other_thread,NULL)==0);
    assert(pthread_join(thread,NULL)==0);++cases;
    reset_synthetic();synthetic(2,0);
    uint32_t zone=contract_word(memory+output+40);uint8_t byte=memory[zone];
    memory[zone]='!';seed();guard();struct sr_marshal_frame f=frame(2);
    sr_rt_marshal_dispatch_import(&f,calls[2].operation,providers[2]);
    assert(f.status==SR_TRAP_WINDOW_RANGE);unchanged();memory[zone]=byte;++cases;
    /* Binding to another window must not reuse process-owned guest pointers. */
    uint8_t *other=calloc(1,capacity);assert(other);memcpy(other+input,memory+input,44);
    contract_put(other+context->errno_slot_address,EDOM);seed();f=frame(0);f.window=other;
    unsigned before=provider_calls;
    sr_rt_marshal_dispatch_import(&f,calls[0].operation,providers[0]);
    assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);free(other);++cases;
}

static void test_zone_capacity(void) {
    /* Fill the predeclared intern bound, fail without changing output, reset. */
    for(unsigned i=0;i<=1024;++i) {
        char name[32];snprintf(name,sizeof(name),"capacity-zone-%u",i);
        reset_synthetic();synthetic_tm.tm_zone=name;guard();seed();
        struct sr_marshal_frame f=frame(2);
        sr_rt_marshal_dispatch_import(&f,calls[2].operation,providers[2]);
        assert(!f.status);
        if(!f.result[0]) { check_errno(EOVERFLOW);unchanged();++cases;break; }
        check_tm(output,&synthetic_tm);++cases;assert(i<1024);
    }
    sr_marshal_handles_reset();static_guest=0;
    reset_synthetic();seed();struct sr_marshal_frame f=frame(0);
    sr_rt_marshal_dispatch_import(&f,calls[0].operation,providers[0]);
    assert(!f.status && f.result[0]);static_guest=f.result[0];check_tm(static_guest,&synthetic_tm);++cases;
}
int sr_test_extra_contracts(uint8_t *guest,size_t size,struct sr_thread_context *ctx) {
    memory=guest;capacity=size;context=ctx;assert(size>0xa1000);
    snprintf(file_a,sizeof(file_a),"/tmp/armport-time-a-%ld-XXXXXX",(long)getpid());
    snprintf(file_b,sizeof(file_b),"/tmp/armport-time-b-%ld-XXXXXX",(long)getpid());
    int a=mkstemp(file_a),b=mkstemp(file_b);assert(a>=0 && b>=0);close(a);close(b);
    const char *old=getenv("TZ");char *saved=old?strdup(old):NULL;
    test_calendars();test_synthetic();test_permissions();test_files();
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    test_imports();
#endif
    test_shared_lifetime();test_zone_capacity();assert(unlink(file_a)==0 && unlink(file_b)==0);
    if(saved) { setenv("TZ",saved,1);free(saved); } else unsetenv("TZ");tzset();
    printf("TIME_LIBC decision=PASS cases=%u routes=3 ownership=PASS errno=PASS permissions=PASS\n",cases);
    return 0;
}
