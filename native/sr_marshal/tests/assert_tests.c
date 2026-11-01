#include "contract_fixture.h"
#include "sr_hle_internal.h"
#include "import_fixture.h"
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

CONTRACT_DECL(__assert);
static const struct contract_call assertion=CONTRACT_CALL(ASSERT,__assert);
typedef void (*assert_provider)(const char *,int,const char *);
typedef void (*import_call)(unsigned,struct sr_marshal_frame *);
static uint8_t *memory;
static struct sr_thread_context *context;
static unsigned cases,source_controls,fatal_routes,provider_calls;
static uint32_t file_address=0x80003,expression_address=0xa0005;
static const char *expected_file,*expected_expression;
static int32_t expected_line;
static int mutate_inputs;
static struct sr_marshal_frame frame(uint32_t file,int32_t line,uint32_t expression) {
    return (struct sr_marshal_frame){.window=memory,.context=context,
        .core={file,(uint32_t)line,expression,0x87654321},.guest_sp=0x1230,
        .result={0xabcdef01,0x76543210}};
}
static void seed(void) {contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;}
static void unchanged(const struct sr_marshal_frame *f,uint32_t trap) {
    assert(f->status==trap && f->result[0]==0xabcdef01 && f->result[1]==0x76543210);
    assert(errno==EBUSY && contract_word(memory+context->errno_slot_address)==EDOM);
    assert(!sr_hle_import_scope_open());++cases;
}
static void returning_assert(const char *file,int line,const char *expression) {
    assert(file && expression && line==expected_line && errno==EBUSY);
    assert(file!=(void *)(memory+file_address) && expression!=(void *)(memory+expression_address));
    assert(!strcmp(file,expected_file) && !strcmp(expression,expected_expression));
    if(mutate_inputs) {
        memory[file_address]='!';memory[expression_address]='?';
        assert(!strcmp(file,expected_file) && !strcmp(expression,expected_expression));
    }
    ++provider_calls;errno=EIO;
}
/* Isolated Bionic source controls and actual generated calls. Read concurrently
 * with the child so an unexpectedly long diagnostic cannot deadlock a pipe. */
static void capture(unsigned route,int32_t line,char *output,size_t capacity) {
    int descriptors[2];assert(!pipe(descriptors));pid_t child=fork();assert(child>=0);
    if(!child) {
        close(descriptors[0]);assert(dup2(descriptors[1],STDERR_FILENO)>=0);close(descriptors[1]);
        struct rlimit limit={0,0};assert(!setrlimit(RLIMIT_CORE,&limit));alarm(4);
        if(route==3) {
            assert_provider source=(assert_provider)dlsym(RTLD_DEFAULT,"__assert");assert(source);
            source((char *)memory+file_address,line,(char *)memory+expression_address);
        } else {
            struct sr_marshal_frame f=frame(file_address,line,expression_address);
            contract_invoke(assertion,route,&f);
        }
        _exit(91);
    }
    close(descriptors[1]);size_t length=0;char buffer[1024];ssize_t count;
    while((count=read(descriptors[0],buffer,sizeof(buffer)))>0) {
        assert(length+(size_t)count<capacity);memcpy(output+length,buffer,(size_t)count);length+=(size_t)count;
    }
    assert(count==0);close(descriptors[0]);output[length]=0;
    int status;assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGABRT);
    ++cases;
}
static void test_source_and_fatal_routes(void) {
    static const int32_t lines[]={0,1,-1,INT32_MIN,INT32_MAX,-735};
    const char *files[]={"source.cpp","","%s%p%n.cpp","utf8-\xc3\xa9.cpp","name\nline.cpp","q\"uote.cpp"};
    const char *expressions[]={"p != NULL","","%n == %s","\xc3\xa9 != 0","a\nb","q == '\"'"};
    for(unsigned i=0;i<6;++i) {
        strcpy((char *)memory+file_address,files[i]);strcpy((char *)memory+expression_address,expressions[i]);
        char reference[1024];capture(3,lines[i],reference,sizeof(reference));++source_controls;
        for(unsigned route=0;route<3;++route) {
            char actual[1024];capture(route,lines[i],actual,sizeof(actual));
            assert(!strcmp(actual,reference));++fatal_routes;
        }
    }
}
static void test_validation_and_returning_hooks(size_t bytes) {
    expected_file="unaligned.cpp";expected_expression="value != 0";expected_line=INT32_MIN;
    strcpy((char *)memory+file_address,expected_file);strcpy((char *)memory+expression_address,expected_expression);
    for(unsigned route=0;route<2;++route) {
        for(unsigned mode=0;mode<9;++mode) {
            struct sr_marshal_frame f=frame(file_address,expected_line,expression_address);seed();
            if(mode==0)f.core[0]=0;
            if(mode==1)f.core[2]=0;
            if(mode==2)f.core[0]=UINT32_MAX;
            if(mode==3)f.core[2]=(uint32_t)bytes;
            if(mode==4) {sr_test_read_low=file_address;sr_test_read_high=file_address+1;}
            if(mode==5) {sr_test_read_low=expression_address;sr_test_read_high=expression_address+1;}
            if(mode==6)f.window=NULL;
            if(mode==7)f.window=(uint8_t *)(uintptr_t)1;
            if(mode==8)f.status=SR_TRAP_HANDLE_INVALID;
            unsigned before=provider_calls;
            if(route==0)sr_rt_marshal_dispatch_import(&f,assertion.operation,(void *)returning_assert);
            else assertion.call(&f);
            assert(provider_calls==before);unchanged(&f,mode==8?SR_TRAP_HANDLE_INVALID:SR_TRAP_WINDOW_RANGE);
            sr_test_read_low=sr_test_read_high=0;
        }
        if(route) continue; /* Returning generated hooks use actual DSO slots below. */
        static const int32_t lines[]={0,1,-1,INT32_MIN,INT32_MAX};
        for(unsigned i=0;i<5;++i) {
            expected_line=lines[i];struct sr_marshal_frame f=frame(file_address,expected_line,expression_address);
            /* These calls must not implicitly require a context/guest errno. */
            f.context=NULL;seed();unsigned before=provider_calls;
            if(route==0)sr_rt_marshal_dispatch_import(&f,assertion.operation,(void *)returning_assert);
            else assertion.call(&f);
            assert(provider_calls==before+1);unchanged(&f,SR_TRAP_IMPORT_UNIMPLEMENTED);
        }
    }
    expected_line=-39;mutate_inputs=1;seed();struct sr_marshal_frame f=frame(file_address,expected_line,expression_address);
    sr_rt_marshal_dispatch_import(&f,assertion.operation,(void *)returning_assert);
    unchanged(&f,SR_TRAP_IMPORT_UNIMPLEMENTED);mutate_inputs=0;
    strcpy((char *)memory+file_address,expected_file);strcpy((char *)memory+expression_address,expected_expression);
    /* A terminating NUL at the exact graph limit is accepted. No NUL in the
     * complete bounded span rejects without calling the native provider. */
    uint32_t saved_file=file_address;file_address=0x100000;
    memset(memory+file_address,'x',1U<<20);seed();f=frame(file_address,0,expression_address);
    unsigned before=provider_calls;sr_rt_marshal_dispatch_import(&f,assertion.operation,(void *)returning_assert);
    assert(provider_calls==before);unchanged(&f,SR_TRAP_WINDOW_RANGE);
    memory[file_address+(1U<<20)-1]=0;expected_file=(char *)memory+file_address;expected_line=7;
    seed();f=frame(file_address,expected_line,expression_address);
    sr_rt_marshal_dispatch_import(&f,assertion.operation,(void *)returning_assert);unchanged(&f,SR_TRAP_IMPORT_UNIMPLEMENTED);
    /* A string spanning two permission granules validates the second granule. */
    file_address=0x8fffe;strcpy((char *)memory+file_address,"ABCD");expected_file="ABCD";
    seed();f=frame(file_address,expected_line,expression_address);
    sr_rt_marshal_dispatch_import(&f,assertion.operation,(void *)returning_assert);unchanged(&f,SR_TRAP_IMPORT_UNIMPLEMENTED);
    seed();f=frame(file_address,expected_line,expression_address);sr_test_read_low=0x90000;sr_test_read_high=0xa0000;
    before=provider_calls;sr_rt_marshal_dispatch_import(&f,assertion.operation,(void *)returning_assert);
    assert(provider_calls==before);unchanged(&f,SR_TRAP_WINDOW_RANGE);sr_test_read_low=sr_test_read_high=0;
    file_address=saved_file;
}
static import_call importer_b;
static unsigned hooks_a,hooks_b;
static void hook_b(const char *file,int line,const char *expression) {
    returning_assert(file,line,expression);++hooks_b;
}
static void hook_a(const char *file,int line,const char *expression) {
    returning_assert(file,line,expression);++hooks_a;
    struct sr_marshal_frame nested=frame(file_address,expected_line,expression_address);errno=EBUSY;
    importer_b(SR_MARSHAL_OP_ASSERT,&nested);
    assert(nested.status==SR_TRAP_IMPORT_UNIMPLEMENTED && errno==EBUSY);
    assert(!strcmp(file,expected_file) && !strcmp(expression,expected_expression));errno=EIO;
}
static void test_importers(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);assert(a && b);
    import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    void *old_a=contract_import_patch(a,"__assert",(void *)hook_a);
    void *old_b=contract_import_patch(b,"__assert",(void *)hook_b);assert(old_a && old_b);
    expected_file="import.cpp";expected_expression="hook == value";expected_line=-735;
    strcpy((char *)memory+file_address,expected_file);strcpy((char *)memory+expression_address,expected_expression);
    seed();struct sr_marshal_frame f=frame(file_address,expected_line,expression_address);
    importer_a(SR_MARSHAL_OP_ASSERT,&f);unchanged(&f,SR_TRAP_IMPORT_UNIMPLEMENTED);assert(hooks_a==1 && hooks_b==1);
    seed();f=frame(file_address,expected_line,expression_address);importer_b(SR_MARSHAL_OP_ASSERT,&f);
    unchanged(&f,SR_TRAP_IMPORT_UNIMPLEMENTED);assert(hooks_a==1 && hooks_b==2);
    contract_import_patch(a,"__assert",old_a);contract_import_patch(b,"__assert",old_b);
    for(unsigned mode=0;mode<3;++mode) {
        if(mode==1)contract_import_patch(a,"__assert",NULL);
        int descriptors[2];assert(!pipe(descriptors));pid_t child=fork();assert(child>=0);
        if(!child) {
            close(descriptors[0]);assert(dup2(descriptors[1],STDERR_FILENO)>=0);close(descriptors[1]);
            struct rlimit limit={0,0};assert(!setrlimit(RLIMIT_CORE,&limit));alarm(4);
            f=frame(file_address,expected_line,expression_address);
            (mode==2?importer_b:importer_a)(SR_MARSHAL_OP_ASSERT,&f);_exit(92);
        }
        close(descriptors[1]);char text[512];ssize_t n=read(descriptors[0],text,sizeof(text)-1);assert(n>0);text[n]=0;
        /* Drain the newline if stdio emitted it separately. */
        char rest[128];while(read(descriptors[0],rest,sizeof(rest))>0) {}close(descriptors[0]);
        int status;assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGABRT);
        assert(strstr(text,"import.cpp:-735: assertion \"hook == value\" failed"));++cases;
    }
    assert(!dlclose(a) && !dlclose(b));
    printf("ASSERT_IMPORTS decision=PASS importers=2 slots=2 nested_hooks=PASS restore=PASS null_fallback=PASS\n");
}
int sr_test_extra_contracts(uint8_t *window,size_t bytes,struct sr_thread_context *ctx) {
    assert(bytes==2U*1024U*1024U);memory=window;context=ctx;alarm(30);
    test_source_and_fatal_routes();test_validation_and_returning_hooks(bytes);test_importers();alarm(0);
    printf("ASSERT_LIBC decision=PASS cases=%u source_controls=%u fatal_routes=%u validation=PASS snapshots=PASS signed_line=PASS errno=PASS\n",cases,source_controls,fatal_routes);
    return 0;
}
