#include "contract_fixture.h"
#include "import_fixture.h"
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <wchar.h>

CONTRACT_DECL(_fgetwln); CONTRACT_DECL(_fparseln); CONTRACT_DECL(_fileno);
static const struct contract_call calls[]={CONTRACT_CALL(FGETWLN,_fgetwln),
    CONTRACT_CALL(FPARSELN,_fparseln),CONTRACT_CALL(FILENO,_fileno)};
static uint8_t *memory;
static struct sr_thread_context *context;
static unsigned cases,controls,hook_calls,freed_count;
static int allocation_denied;
int sr_test_extra_heap_deny(uint64_t size) { (void)size;return allocation_denied; }
static uint32_t freed[8192];
static const uint32_t size_at=0x80003,line_at=0x80013,delimiter_at=0x80023;
static char *(*reference_parse)(FILE *,size_t *,size_t *,const char *,int);
static wchar_t *(*reference_wide)(FILE *,size_t *);
static int (*reference_fileno)(FILE *);
static void (*reference_reset)(void);
static void (*reference_fail_alloc)(int);
void sr_test_extra_heap_free(uint32_t guest) {
    assert(freed_count<8192);freed[freed_count++]=guest;
}
static int was_freed(uint32_t guest,unsigned begin) {
    for(unsigned i=begin;i<freed_count;++i)if(freed[i]==guest)return 1;
    return 0;
}
static struct sr_marshal_frame frame(uint32_t token) {
    return (struct sr_marshal_frame){.window=memory,.context=context,.guest_sp=0x1230,
        .core={token,size_at,line_at,delimiter_at},.result={0xabcdef01,0x76543210}};
}
static void seed(int flags) {
    contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;
    memset(memory+size_at-1,0xa5,6);memset(memory+line_at-1,0xb6,6);
    contract_put(memory+line_at,UINT32_MAX);contract_put(memory+0x1230,(uint32_t)flags);
}
static void check_errno(int expected) {
    assert(errno==EBUSY && contract_word(memory+context->errno_slot_address)==(uint32_t)expected);
}
static FILE *stream(const void *bytes,size_t count) {
    FILE *f=tmpfile();assert(f);
    if(count)assert(write(fileno(f),bytes,count)==(ssize_t)count);
    assert(lseek(fileno(f),0,SEEK_SET)==0);return f;
}
static uint32_t token(FILE *file) {
    uint32_t t=sr_marshal_handle_create(file,SR_HANDLE_FILE,SR_LIFETIME_OWNED);assert(t);return t;
}
static void close_stream(FILE *file,uint32_t t) {
    assert(sr_rt_marshal_file_close(file)==0);
    assert(!sr_marshal_handle_resolve(t,SR_HANDLE_FILE));
}
static void test_parse_matrix(void) {
    static const char binary[]={'a',0,'b','\\','q','\n'};
    static const char *inputs[]={"","\n","plain","line\nnext\n","# comment\nnext\n",
        "# comment\n# again\n","first\\\nsecond # tail\n","a\\#b\n","a\\q\\\\b\n",
        "a\\","\\\n","# last","x!\ny;tail\n","a\nb\nc","utf8-\xc3\xa9\n",binary};
    static const char delimiters[][3]={{'\\','\\','#'},{0,0,0},{'!','!',';'},{'!','!','!'}};
    for(unsigned route=0;route<3;++route)for(unsigned di=0;di<5;++di)for(int fi=0;fi<19;++fi)
    for(unsigned in=0;in<sizeof(inputs)/sizeof(inputs[0]);++in) {
        int flags=fi<16?fi:fi==16?16:fi==17?-1:INT32_MIN;
        const char *d=di==4?NULL:delimiters[di];size_t n=in==15?sizeof(binary):strlen(inputs[in]);
        FILE *actual=stream(inputs[in],n),*source=stream(inputs[in],n);uint32_t t=token(actual);
        for(unsigned read=0;read<2;++read) {
            size_t expected_size=0xa5a5a5a5,expected_line=UINT32_MAX;
            errno=EDOM;char *expected=reference_parse(source,&expected_size,&expected_line,d,flags);
            int expected_errno=errno;++controls;
            seed(flags);if(d)memcpy(memory+delimiter_at,d,3);
            struct sr_marshal_frame f=frame(t);if(!d)f.core[3]=0;
            contract_invoke(calls[1],route,&f);assert(!f.status && f.result[1]==0);
            check_errno(expected_errno);
            assert(contract_word(memory+size_at)==(uint32_t)expected_size);
            assert(contract_word(memory+line_at)==(uint32_t)expected_line);
            assert(memory[size_at-1]==0xa5 && memory[size_at+4]==0xa5);
            assert(memory[line_at-1]==0xb6 && memory[line_at+4]==0xb6);
            assert((f.result[0]!=0)==(expected!=NULL));
            if(expected) {
                assert(!memcmp(memory+f.result[0],expected,expected_size+1));
                sr_rt_heap_free(f.result[0]);free(expected);
            }
            assert(ftell(actual)==ftell(source));++cases;
        }
        close_stream(actual,t);assert(!fclose(source));reference_reset();
    }
}
static void test_optional_and_alias_slots(void) {
    for(unsigned route=0;route<3;++route)for(unsigned mode=0;mode<5;++mode) {
        FILE *a=stream("first\\\nsecond\n",14),*b=stream("first\\\nsecond\n",14);uint32_t t=token(a);
        size_t size=77,line=UINT32_MAX;size_t *s=mode==0?NULL:&size,*l=mode==1?NULL:&line;
        if(mode==2)s=&line;
        errno=EDOM;char *expected=reference_parse(b,s,l,NULL,15);int error=errno;++controls;
        seed(15);contract_put(memory+size_at,77);struct sr_marshal_frame f=frame(t);f.core[3]=0;
        if(mode==0)f.core[1]=0;
        if(mode==1)f.core[2]=0;
        if(mode==2)f.core[1]=line_at;
        if(mode==3) {f.core[1]=0;f.core[2]=0;}
        /* Source control with both outputs NULL is equivalent to mode0 data. */
        contract_invoke(calls[1],route,&f);assert(!f.status && f.result[0]);check_errno(error);
        assert(!strcmp((char *)memory+f.result[0],expected));
        if(mode==0 || mode==3)assert(contract_word(memory+size_at)==77);
        else if(mode!=2)assert(contract_word(memory+size_at)==size);
        if(mode==1 || mode==3)assert(contract_word(memory+line_at)==UINT32_MAX);
        else assert(contract_word(memory+line_at)==(uint32_t)line);
        free(expected);sr_rt_heap_free(f.result[0]);close_stream(a,t);assert(!fclose(b));reference_reset();++cases;
    }
    /* Independently owned parsed lines survive later reads on the same stream. */
    FILE *a=stream("one\ntwo\n",8);uint32_t t=token(a);seed(0);
    struct sr_marshal_frame f=frame(t);f.core[3]=0;contract_invoke(calls[1],1,&f);assert(!f.status);
    uint32_t first=f.result[0];seed(0);f=frame(t);f.core[3]=0;contract_invoke(calls[1],1,&f);
    assert(!f.status && first!=f.result[0] && !strcmp((char *)memory+first,"one") && !strcmp((char *)memory+f.result[0],"two"));
    sr_rt_heap_free(first);sr_rt_heap_free(f.result[0]);close_stream(a,t);++cases;
}
static void test_wide_lines(void) {
    static const char *inputs[]={"","\n","abc","first\nsecond\n","\xc3\xa9\xf0\x9f\x98\x80\n","a\xffz\n"};
    for(unsigned route=0;route<3;++route)for(unsigned i=0;i<7;++i) {
        char long_line[1028];memset(long_line,'x',sizeof(long_line));long_line[1026]='\n';long_line[1027]=0;
        const char *input=i==6?long_line:inputs[i];
        FILE *a=stream(input,strlen(input)),*b=stream(input,strlen(input));uint32_t t=token(a);
        uint32_t borrowed=0;size_t prior_length=0;unsigned free_start=freed_count;
        for(unsigned read=0;read<3;++read) {
            size_t length=99;errno=EDOM;wchar_t *expected=reference_wide(b,&length);int error=errno;++controls;
            seed(0);struct sr_marshal_frame f=frame(t);contract_invoke(calls[0],route,&f);
            assert(!f.status && f.result[1]==0);check_errno(error);
            assert(contract_word(memory+size_at)==length && (f.result[0]!=0)==(expected!=NULL));
            if(expected) {
                assert(!memcmp(memory+f.result[0],expected,length*4));
                if(borrowed && length<=prior_length)assert(f.result[0]==borrowed);
                if(borrowed && f.result[0]!=borrowed)assert(was_freed(borrowed,free_start));
                borrowed=f.result[0];prior_length=length;
            }
            assert(memory[size_at-1]==0xa5 && memory[size_at+4]==0xa5);++cases;
        }
        close_stream(a,t);if(borrowed)assert(was_freed(borrowed,free_start));
        assert(!fclose(b));reference_reset();
    }
    /* Checked Bionic FILE views work alongside opaque historical tokens. */
    FILE *a=stream("view\n",5);struct sr_marshal_frame f=frame(0);
    uint32_t view=sr_rt_marshal_file_create(&f,a);assert(view && !f.status);
    seed(0);f=frame(view);contract_invoke(calls[0],1,&f);assert(!f.status && f.result[0]);
    uint32_t result=f.result[0];unsigned before=freed_count;
    assert(!sr_rt_marshal_file_release(&f,view) && was_freed(result,before));assert(!fclose(a));++cases;
}
static void unchanged(struct sr_marshal_frame *f,uint32_t trap) {
    assert(f->status==trap && f->result[0]==0xabcdef01 && f->result[1]==0x76543210);
    check_errno(EDOM);assert(contract_word(memory+size_at)==0xa5a5a5a5);++cases;
}
static void test_preflight(void) {
    FILE *file=stream("not consumed\n",13);uint32_t t=token(file);
    for(unsigned op=0;op<2;++op)for(unsigned route=0;route<2;++route)for(unsigned mode=0;mode<12;++mode) {
        seed(15);memcpy(memory+delimiter_at,"\\\\#",3);struct sr_marshal_frame f=frame(t);
        if(mode==0)f.window=NULL;
        if(mode==1)f.window=(uint8_t *)(uintptr_t)1;
        if(mode==2)f.core[0]=0;
        if(mode==3)f.core[1]=UINT32_MAX;
        if(mode==4) {sr_test_write_low=size_at;sr_test_write_high=size_at+4;}
        if(mode==5) {sr_test_read_low=(uint32_t)context->errno_slot_address;sr_test_read_high=sr_test_read_low+4;}
        if(mode==6)f.context=NULL;
        if(mode==7)f.status=SR_TRAP_HANDLE_INVALID;
        if(mode==8)f.core[1]=(uint32_t)context->errno_slot_address;
        if(mode==9) { if(op)f.core[3]=UINT32_MAX;else f.core[1]=0; }
        if(mode==10) {if(op)f.guest_sp=UINT32_MAX;else f.core[1]=0;}
        if(mode==11) {if(op)f.core[2]=size_at+1;else f.core[1]=0;}
        contract_invoke(calls[op],route,&f);
        unchanged(&f,mode==7?SR_TRAP_HANDLE_INVALID:mode==2?SR_TRAP_HANDLE_INVALID:SR_TRAP_WINDOW_RANGE);
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
        assert(ftell(file)==0);
    }
    close_stream(file,t);
}
static wchar_t hook_wide_data[]={0x41,0,0x1f600,0x7777};
static unsigned hook_mode;
static wchar_t *hook_wide(FILE *file,size_t *length) {
    assert(file && errno==EDOM);++hook_calls;errno=EIO;
    *length=hook_mode==1?(1U<<20):3;
    if(hook_mode==2) {sr_test_write_low=size_at;sr_test_write_high=size_at+4;}
    return hook_wide_data;
}
static char *hook_parse(FILE *file,size_t *size,size_t *line,const char *d,int flags) {
    assert(file && errno==EDOM && d && d[0]=='!' && d[1]=='?' && d[2]==';' && flags==INT32_MIN);
    ++hook_calls;errno=EIO;if(line)*line+=2;
    if(hook_mode==3)return NULL; /* Native allocation failure leaves size alone. */
    char *p=malloc(4);assert(p);memcpy(p,"OK\0",3);p[3]=0;
    if(size)*size=hook_mode==1?(1U<<20):2;
    if(hook_mode==2) {sr_test_write_low=size_at;sr_test_write_high=size_at+4;}
    return p;
}
static int hook_fd(FILE *file) {assert(file && errno==EDOM);++hook_calls;errno=EIO;return -17;}
typedef void (*import_call)(unsigned,struct sr_marshal_frame *);
static import_call importer_b;
static uint32_t nested_token;
static int nested_fd(FILE *file) {
    int result=hook_fd(file);int saved=errno;
    struct sr_marshal_frame f=frame(nested_token);errno=EBUSY;
    importer_b(SR_MARSHAL_OP_FILENO,&f);assert(!f.status && f.result[0]==(uint32_t)fileno(file));
    errno=saved;return result;
}
static void test_hooks_and_importers(void) {
    FILE *file=stream("unused\n",7);uint32_t t=token(file);nested_token=t;
    for(unsigned op=0;op<2;++op)for(unsigned mode=0;mode<4;++mode) {
        if(op==0 && mode==3)continue;
        seed(INT32_MIN);memcpy(memory+delimiter_at,"!?;",3);struct sr_marshal_frame f=frame(t);hook_mode=mode;
        sr_rt_marshal_dispatch_import(&f,calls[op].operation,op?(void *)hook_parse:(void *)hook_wide);
        if(mode==1 || mode==2)unchanged(&f,SR_TRAP_WINDOW_RANGE);
        else {
            assert(!f.status);check_errno(EIO);
            if(mode==3) {assert(!f.result[0] && contract_word(memory+size_at)==0xa5a5a5a5);}
            else {assert(f.result[0] && contract_word(memory+size_at)==(op?2:3));
                assert(!memcmp(memory+f.result[0],op?(void *)"OK":(void *)hook_wide_data,op?3:12));
                if(op)sr_rt_heap_free(f.result[0]);}
            ++cases;
        }
        sr_test_write_low=sr_test_write_high=0;
    }
    hook_mode=0;
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);assert(a && b);
    import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    const char *symbols[]={"_fgetwln","_fparseln","_fileno"};
    void *hooks[]={(void *)hook_wide,(void *)hook_parse,(void *)nested_fd};
    for(unsigned op=0;op<3;++op) {
        void *old=contract_import_patch(a,symbols[op],hooks[op]);unsigned before=hook_calls;
        seed(INT32_MIN);memcpy(memory+delimiter_at,"!?;",3);struct sr_marshal_frame f=frame(t);
        importer_a(calls[op].operation,&f);assert(!f.status && hook_calls==before+1);check_errno(EIO);
        if(op==1)sr_rt_heap_free(f.result[0]);
        FILE *other=stream(op==0?"wide\n":"bytes\n",op==0?5:6);uint32_t other_t=token(other);
        seed(INT32_MIN);f=frame(other_t);f.core[3]=0;
        importer_b(calls[op].operation,&f);assert(!f.status && hook_calls==before+1);
        if(op==2)assert(f.result[0]==(uint32_t)reference_fileno(other));else assert(f.result[0]);
        if(op==1)sr_rt_heap_free(f.result[0]);
        close_stream(other,other_t);
        contract_import_patch(a,symbols[op],NULL);
        seed(0);f=frame(t);f.core[3]=0;
        /* _fileno fallback remains usable after every hook and restore. */
        if(op==2) {importer_a(calls[op].operation,&f);assert(!f.status && f.result[0]==(uint32_t)fileno(file));}
        contract_import_patch(a,symbols[op],old);++cases;
    }
    assert(!dlclose(a) && !dlclose(b));close_stream(file,t);
    puts("STDIO_OWNED_IMPORTS decision=PASS importers=2 slots=6 hooks=PASS nested=PASS null_fallback=PASS");
}
static void test_allocation_failures(void) {
    for(unsigned op=0;op<2;++op) {
        FILE *a=stream("failure\n",8),*b=stream("failure\n",8);uint32_t t=token(a);
        size_t size=0xa5a5a5a5,line=UINT32_MAX;
        reference_fail_alloc(1);errno=EDOM;
        void *expected=op?(void *)reference_parse(b,&size,&line,NULL,0):(void *)reference_wide(b,&size);
        int error=errno;reference_fail_alloc(0);assert(!expected && error==ENOMEM);++controls;
        seed(0);struct sr_marshal_frame f=frame(t);f.core[3]=0;allocation_denied=1;
        contract_invoke(calls[op],1,&f);allocation_denied=0;
        assert(!f.status && !f.result[0]);check_errno(error);
        assert(contract_word(memory+size_at)==(uint32_t)size);
        if(op)assert(contract_word(memory+line_at)==(uint32_t)line);
        close_stream(a,t);assert(!fclose(b));reference_reset();++cases;
    }
}
static void test_budget_and_fileno(void) {
    char *large=malloc((1U<<20)+1);assert(large);memset(large,'#',(1U<<20)+1);
    FILE *file=stream(large,(1U<<20)+1);free(large);uint32_t t=token(file);
    seed(0);struct sr_marshal_frame f=frame(t);f.core[3]=0;
    contract_invoke(calls[1],0,&f);assert(!f.status && !f.result[0]);check_errno(EOVERFLOW);
    assert(contract_word(memory+size_at)==0xa5a5a5a5);close_stream(file,t);++cases;
    for(unsigned route=0;route<3;++route) {
        file=stream("",0);t=token(file);seed(0);f=frame(t);
        contract_invoke(calls[2],route,&f);assert(!f.status && f.result[0]==(uint32_t)reference_fileno(file));check_errno(EDOM);
        close_stream(file,t);++cases;
    }
    char backing[16];file=fmemopen(backing,sizeof(backing),"r");assert(file);t=token(file);seed(0);f=frame(t);
    contract_invoke(calls[2],1,&f);assert(!f.status && f.result[0]==UINT32_MAX);check_errno(EBADF);close_stream(file,t);++cases;
}
int sr_test_extra_contracts(uint8_t *window,size_t bytes,struct sr_thread_context *ctx) {
    assert(bytes>=2U*1024U*1024U);memory=window;context=ctx;assert(setlocale(LC_ALL,"C.UTF-8"));
    reference_parse=(void *)dlsym(RTLD_DEFAULT,"sr_ref_fparseln");reference_wide=(void *)dlsym(RTLD_DEFAULT,"sr_ref_fgetwln");
    reference_fileno=(void *)dlsym(RTLD_DEFAULT,"sr_ref_fileno");reference_reset=(void *)dlsym(RTLD_DEFAULT,"sr_ref_reset");
    reference_fail_alloc=(void *)dlsym(RTLD_DEFAULT,"sr_ref_fail_alloc");
    assert(reference_parse && reference_wide && reference_fileno && reference_reset && reference_fail_alloc);alarm(55);
    test_preflight();test_parse_matrix();test_optional_and_alias_slots();test_wide_lines();test_hooks_and_importers();test_allocation_failures();test_budget_and_fileno();
    alarm(0);printf("STDIO_OWNED decision=PASS cases=%u source_controls=%u wide32=PASS ownership=PASS cleanup=PASS errno=PASS permissions=PASS\n",cases,controls);
    return 0;
}
