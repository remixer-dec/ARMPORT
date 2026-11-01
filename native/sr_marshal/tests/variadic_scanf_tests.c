#include "contract_fixture.h"
#include "import_fixture.h"
#include <errno.h>
#include <locale.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <unistd.h>
#include <wchar.h>

CONTRACT_DECL(vfscanf);
CONTRACT_DECL(__svfscanf);
static const struct contract_call calls[] = {
    CONTRACT_CALL(VFSCANF, vfscanf), CONTRACT_CALL(SVFSCANF, __svfscanf)};
static uint8_t *memory;
static struct sr_thread_context *context;
static unsigned cases, controls, hooks;
static uint32_t next;
enum { FORMAT = 0x60000, OUTPUT = 0x70000, ARGS = 0x50000 };
static FILE *input(const void *bytes, size_t count) {
    FILE *f = tmpfile(); assert(f);
    assert(fwrite(bytes, 1, count, f) == count); rewind(f); return f;
}
static uint32_t token(FILE *f, unsigned view) {
    if (view) { struct sr_marshal_frame frame = {.window = memory};
        uint32_t result = sr_rt_marshal_file_create(&frame, f); assert(result && !frame.status); return result; }
    uint32_t result = sr_marshal_handle_create(f, SR_HANDLE_FILE, SR_LIFETIME_OWNED); assert(result); return result;
}
static void seed(void) { contract_put(memory + context->errno_slot_address, EDOM); errno = EBUSY; }
static struct sr_marshal_frame frame(uint32_t file, unsigned alignment) {
    next = ARGS + alignment;
    return (struct sr_marshal_frame){.window = memory, .context = context, .guest_sp = 0x1230,
        .core = {file, FORMAT, next, 0xdeadbeef}, .result = {0xabcdef01, 0x12345678}};
}
static void pointer(unsigned offset) { contract_put(memory + next, OUTPUT + offset); next += 4; }
static void compare(FILE *actual, FILE *control, unsigned which, unsigned route,
                    unsigned alignment, unsigned scenario, unsigned view) {
    uint8_t expected[512]; memset(expected, 0xa5, sizeof(expected));
    memset(memory + OUTPUT, 0xa5, sizeof(expected));
    uint32_t t = token(actual, view);
    struct sr_marshal_frame f = frame(t, alignment);
    int expected_result;
    errno = EDOM;
    switch (scenario) {
    case 0:
        strcpy((char *)memory + FORMAT, "%hhd %hd %ld %lld %jd %zd %td%n");
        pointer(0); pointer(4); pointer(8); pointer(16); pointer(24); pointer(32); pointer(36); pointer(40);
        expected_result = fscanf(control, "%hhd %hd %d %lld %lld %d %d%n",
            (signed char *)(expected), (short *)(expected+4), (int *)(expected+8),
            (long long *)(expected+16), (long long *)(expected+24), (int *)(expected+32),
            (int *)(expected+36), (int *)(expected+40)); break;
    case 1:
        strcpy((char *)memory + FORMAT, "%lu %llx %jo %zx %tx %p%n");
        pointer(0); pointer(8); pointer(16); pointer(24); pointer(28); pointer(32); pointer(36);
        expected_result = fscanf(control, "%u %llx %llo %x %x %x%n", (unsigned *)expected,
            (unsigned long long *)(expected+8), (unsigned long long *)(expected+16),
            (unsigned *)(expected+24), (unsigned *)(expected+28), (unsigned *)(expected+32), (int *)(expected+36)); break;
    case 2:
        strcpy((char *)memory + FORMAT, "%f %lf %Lf%n"); pointer(0); pointer(8); pointer(16); pointer(24);
        expected_result = fscanf(control, "%f %lf %lf%n", (float *)expected,
            (double *)(expected+8), (double *)(expected+16), (int *)(expected+24)); break;
    case 3:
        strcpy((char *)memory + FORMAT, "%3s %4[a-z] %2lc %3ls%n");
        pointer(0); pointer(8); pointer(16); pointer(32); pointer(48);
        expected_result = fscanf(control, "%3s %4[a-z] %2lc %3ls%n", expected, expected+8,
            (wchar_t *)(expected+16), (wchar_t *)(expected+32), (int *)(expected+48)); break;
    case 4:
        strcpy((char *)memory + FORMAT, "%3c %d%n"); pointer(0); pointer(8); pointer(12);
        expected_result = fscanf(control, "%3c %d%n", expected, (int *)(expected+8), (int *)(expected+12)); break;
    case 5:
        strcpy((char *)memory + FORMAT, "%d %d%n"); pointer(0); pointer(4); pointer(8);
        expected_result = fscanf(control, "%d %d%n", (int *)expected, (int *)(expected+4), (int *)(expected+8)); break;
    case 6:
        strcpy((char *)memory + FORMAT, "%*2d%hhn%3c%hn%ln%lln%jn%zn%tn");
        pointer(0); pointer(8); pointer(4); pointer(16); pointer(24); pointer(32); pointer(40); pointer(44);
        expected_result = fscanf(control, "%*2d%hhn%3c%hn%n%lln%lln%n%n", (signed char *)expected,
            expected+8, (short *)(expected+4), (int *)(expected+16), (long long *)(expected+24),
            (long long *)(expected+32), (int *)(expected+40), (int *)(expected+44)); break;
    case 7:
        strcpy((char *)memory + FORMAT, "%d%hhn%d%n"); pointer(0); pointer(1); pointer(0); pointer(4);
        expected_result = fscanf(control, "%d%hhn%d%n", (int *)expected, (signed char *)(expected+1),
                                 (int *)expected, (int *)(expected+4)); break;
    case 8:
        strcpy((char *)memory + FORMAT, "%3[]a-]%3[^0-9]%n"); pointer(0); pointer(8); pointer(16);
        expected_result = fscanf(control, "%3[]a-]%3[^0-9]%n", expected, expected+8, (int *)(expected+16)); break;
    default:
        strcpy((char *)memory + FORMAT, "prefix %% %*d%n"); pointer(0);
        expected_result = fscanf(control, "prefix %% %*d%n", (int *)expected); break;
    }
    int expected_errno = errno; long position = ftell(control); int end = feof(control), err = ferror(control);
    seed(); contract_invoke(calls[which], route, &f);
    assert(!f.status && (int32_t)f.result[0] == expected_result && f.result[1] == 0 && errno == EBUSY);
    assert(contract_word(memory + context->errno_slot_address) == (uint32_t)expected_errno);
    assert(!memcmp(memory + OUTPUT, expected, sizeof(expected)));
    assert(ftell(actual) == position && feof(actual) == end && ferror(actual) == err);
    assert(__fsetlocking(actual, FSETLOCKING_QUERY) == FSETLOCKING_INTERNAL);
    assert(!sr_rt_marshal_file_close(actual)); fclose(control); ++cases; ++controls;
}
static void normal(void) {
    static const char *data[] = {
        "-128 -32768 -2147483648 -9223372036854775808 9223372036854775807 -17 -19",
        "4294967295 fedcba9876543210 1777777777777777777777 fedcba98 abcdef01 0x1234abcd",
        "-0 4.9406564584124654e-324 1.7976931348623157e308", "abc abcd \316\251Z end", "A", "42 wrong",
        "12abc", "123 456", "]a-XYZ9", "prefix % 12"};
    for (unsigned which = 0; which < 2; ++which) for (unsigned route = 0; route < 3; ++route)
        for (unsigned align = 0; align <= 4; align += 4) for (unsigned view = 0; view < 2; ++view)
            for (unsigned scenario = 0; scenario < 10; ++scenario) {
                FILE *a = input(data[scenario], strlen(data[scenario]));
                FILE *b = input(data[scenario], strlen(data[scenario]));
                compare(a, b, which, route, align, scenario, view);
            }
    for (unsigned which = 0; which < 2; ++which) for (unsigned route = 0; route < 3; ++route) {
        FILE *a = input("", 0), *b = input("", 0); compare(a,b,which,route,0,5,0);
        const char bytes[] = {'A', 0, 'B'};
        a = input(bytes, sizeof(bytes)); b = input(bytes, sizeof(bytes)); compare(a,b,which,route,0,4,0);
    }
}
static void large(void) {
    for (unsigned which = 0; which < 2; ++which) for (unsigned route = 0; route < 3; ++route) {
        FILE *a = tmpfile(), *b = tmpfile(); assert(a && b);
        for (unsigned i = 0; i < 100; ++i) { fprintf(a, "%u ", i*19); fprintf(b, "%u ", i*19); }
        rewind(a); rewind(b); struct sr_marshal_frame f = frame(token(a,0),0);
        char *fmt = (char *)memory + FORMAT;
        for (unsigned i = 0; i < 100; ++i) { memcpy(fmt+i*2,"%d",2); pointer(i*4); }
        fmt[200] = 0;
        seed(); contract_invoke(calls[which],route,&f); assert(!f.status && f.result[0] == 100);
        for (unsigned i = 0; i < 100; ++i) { int n; assert(fscanf(b,"%d",&n)==1); assert(contract_word(memory+OUTPUT+i*4)==(unsigned)n); }
        assert(!sr_rt_marshal_file_close(a)); fclose(b); ++cases; controls += 100;
    }
}
static void unbounded(void) {
    static const char *formats[] = {"%s%n", "%[a-z]%n", "%ls%n"};
    for (unsigned which = 0; which < 2; ++which) for (unsigned route = 0; route < 2; ++route)
        for (unsigned k = 0; k < 3; ++k) for (unsigned overflow = 0; overflow < 2; ++overflow) {
            FILE *a = input(overflow ? "abcdefghijklmnop" : "abc", overflow ? 16 : 3);
            struct sr_marshal_frame f = frame(token(a,0),0); pointer(0); pointer(128);
            strcpy((char *)memory + FORMAT, formats[k]); memset(memory+OUTPUT,0xa5,132);
            sr_test_write_low = OUTPUT + (k == 2 ? 16 : 8); sr_test_write_high = sr_test_write_low + 1;
            seed(); contract_invoke(calls[which],route,&f);
            if (overflow) {
                assert(f.status == SR_TRAP_IMPORT_UNIMPLEMENTED && f.result[0] == 0xabcdef01);
                assert(contract_word(memory+OUTPUT)==0xa5a5a5a5);
                assert(contract_word(memory+context->errno_slot_address)==EDOM);
            } else {
                assert(!f.status && f.result[0] == 1 && contract_word(memory+OUTPUT+128)==3);
                if (k == 2) assert(contract_word(memory+OUTPUT)=='a' && contract_word(memory+OUTPUT+12)==0);
                else assert(!memcmp(memory+OUTPUT,"abc",4));
            }
            sr_test_write_low = sr_test_write_high = 0;
            assert(!sr_rt_marshal_file_close(a)); ++cases;
        }
}
static void reject(void) {
    static const char *bad[] = {"%", "%m[abc]", "%1$d", "%Ld", "%hs", "%llf", "%0d", "%2147483648d", "%[abc", "%2n", "%lp"};
    for (unsigned which=0;which<2;++which) for(unsigned route=0;route<2;++route)
        for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);++i) {
            FILE *a=input("123",3); struct sr_marshal_frame f=frame(token(a,0),0); pointer(0);
            strcpy((char *)memory+FORMAT,bad[i]); seed(); contract_invoke(calls[which],route,&f);
            assert(f.status && f.result[0]==0xabcdef01 && ftell(a)==0 && errno==EBUSY);
            assert(contract_word(memory+context->errno_slot_address)==EDOM);
            assert(!sr_rt_marshal_file_close(a)); ++cases;
        }
    for(unsigned which=0;which<2;++which) for(unsigned i=0;i<7;++i) {
        FILE *a=input("12",2);struct sr_marshal_frame f=frame(token(a,0),0);pointer(0);
        strcpy((char *)memory+FORMAT,"%d");
        if(i==0)f.core[2]=0;
        if(i==1)f.core[2]++;
        if(i==2)contract_put(memory+ARGS,0);
        if(i==3)contract_put(memory+ARGS,context->errno_slot_address);
        if(i==4){sr_test_write_low=OUTPUT;sr_test_write_high=OUTPUT+4;}
        if(i==5){sr_test_read_low=OUTPUT;sr_test_read_high=OUTPUT+4;}
        if(i==6)f.window=NULL;
        seed();contract_invoke(calls[which],0,&f);assert(f.status==SR_TRAP_WINDOW_RANGE && ftell(a)==0);
        sr_test_write_low=sr_test_write_high=sr_test_read_low=sr_test_read_high=0;
        assert(!sr_rt_marshal_file_close(a));++cases;
    }
}
static atomic_int locked, released;
static void *lock_holder(void *opaque) {
    FILE *file=opaque; flockfile(file);atomic_store(&locked,1);
    while(!atomic_load(&released)) sched_yield();
    funlockfile(file);return NULL;
}
static void locking(void) {
    for(unsigned old=FSETLOCKING_INTERNAL;old<=FSETLOCKING_BYCALLER;++old) {
        FILE *a=input("41",2);struct sr_marshal_frame f=frame(token(a,0),0);pointer(0);strcpy((char *)memory+FORMAT,"%d");
        __fsetlocking(a,old);pthread_t holder;atomic_store(&locked,0);atomic_store(&released,0);
        assert(!pthread_create(&holder,NULL,lock_holder,a));while(!atomic_load(&locked))sched_yield();
        seed();contract_invoke(calls[1],0,&f);assert(!f.status && f.result[0]==1 && contract_word(memory+OUTPUT)==41);
        assert(__fsetlocking(a,FSETLOCKING_QUERY)==(int)old);atomic_store(&released,1);assert(!pthread_join(holder,NULL));
        __fsetlocking(a,FSETLOCKING_INTERNAL);assert(!sr_rt_marshal_file_close(a));++cases;
    }
}
static unsigned hook_mode;
static int scanner_hook(FILE *file,const char *format,va_list arguments) {
    ++hooks;
    if(hook_mode==1){memory[FORMAT]=0;memset(memory+ARGS,0,16);}
    if(hook_mode==4){
        FILE *nested_file=input("77",2);
        struct sr_marshal_frame nested=frame(token(nested_file,0),0);
        pointer(256);strcpy((char *)memory+FORMAT,"%d");
        contract_invoke(calls[1],1,&nested);
        assert(!nested.status && nested.result[0]==1 && contract_word(memory+OUTPUT+256)==77);
        assert(__fsetlocking(nested_file,FSETLOCKING_QUERY)==FSETLOCKING_INTERNAL);
        assert(!sr_rt_marshal_file_close(nested_file));
    }
    int result=vfscanf(file,format,arguments);
    if(hook_mode==2){sr_test_write_low=OUTPUT;sr_test_write_high=OUTPUT+4;}
    if(hook_mode==3){sr_test_write_low=context->errno_slot_address;sr_test_write_high=sr_test_write_low+4;}
    errno=ERANGE;return result;
}
static void importers(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);assert(a&&b);
    void (*invoke_a)(unsigned,struct sr_marshal_frame *)=dlsym(a,"sr_test_contract_import");
    void (*invoke_b)(unsigned,struct sr_marshal_frame *)=dlsym(b,"sr_test_contract_import");assert(invoke_a&&invoke_b);
    for(unsigned which=0;which<2;++which){const char *symbol=which?"__svfscanf":"vfscanf";
        void *old=contract_import_patch(a,symbol,(void *)scanner_hook);
        for(hook_mode=0;hook_mode<5;++hook_mode){
            FILE *file=input("123",3);struct sr_marshal_frame f=frame(token(file,0),0);pointer(0);strcpy((char *)memory+FORMAT,"%d");
            contract_put(memory+OUTPUT,0xa5a5a5a5);unsigned before=hooks;seed();invoke_a(calls[which].operation,&f);
            assert(hooks==before+1 && errno==EBUSY);
            if(hook_mode==2 || hook_mode==3){assert(f.status==SR_TRAP_WINDOW_RANGE && f.result[0]==0xabcdef01);assert(contract_word(memory+OUTPUT)==0xa5a5a5a5);}
            else{assert(!f.status && f.result[0]==1 && contract_word(memory+OUTPUT)==123);assert(contract_word(memory+context->errno_slot_address)==ERANGE);}
            sr_test_write_low=sr_test_write_high=0;assert(__fsetlocking(file,FSETLOCKING_QUERY)==FSETLOCKING_INTERNAL);
            assert(!sr_rt_marshal_file_close(file));++cases;
        }
        for(unsigned null=0;null<2;++null){FILE *file=input("456",3);struct sr_marshal_frame f=frame(token(file,0),0);pointer(0);strcpy((char *)memory+FORMAT,"%d");
            unsigned before=hooks;if(null)contract_import_patch(a,symbol,NULL);seed();(null?invoke_a:invoke_b)(calls[which].operation,&f);
            assert(!f.status && hooks==before && f.result[0]==1 && contract_word(memory+OUTPUT)==456);assert(!sr_rt_marshal_file_close(file));++cases;
        }
        contract_import_patch(a,symbol,old);
    }
    dlclose(a);dlclose(b);puts("VARIADIC_SCANF_IMPORTS decision=PASS importers=2 slots=4");
}
int sr_test_extra_contracts(uint8_t *window,size_t size,struct sr_thread_context *ctx) {
    assert(size>0x180000);memory=window;context=ctx;context->guest_sp=0x1230;
    assert(setlocale(LC_ALL,"C.UTF-8"));alarm(50);
    normal();large();unbounded();reject();locking();importers();alarm(0);
    printf("VARIADIC_SCANF decision=PASS cases=%u native_controls=%u alias=PASS partial=PASS private_locking=PASS guards=PASS\n",cases,controls);return 0;
}
