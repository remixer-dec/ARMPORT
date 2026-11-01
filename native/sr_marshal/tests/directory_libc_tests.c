#include "contract_fixture.h"
#include "import_fixture.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

CONTRACT_DECL(opendir); CONTRACT_DECL(readdir); CONTRACT_DECL(closedir);
static const struct contract_call calls[]={CONTRACT_CALL(OPENDIR,opendir),
    CONTRACT_CALL(READDIR,readdir),CONTRACT_CALL(CLOSEDIR,closedir)};
struct arm_dirent { uint64_t inode; int64_t cookie; uint16_t length; uint8_t type; char name[256]; };
_Static_assert(sizeof(struct arm_dirent)==280,"ARM dirent");
static uint8_t *memory;
static struct sr_thread_context *context;
static unsigned cases, provider_calls;
static const uint32_t input=0x60001;
static struct sr_marshal_frame frame(uint32_t a) {
    return (struct sr_marshal_frame){.window=memory,.context=context,
        .core={a,0xdeadbeef,0x87654321,0x12345678},.guest_sp=0x1230};
}
static void seed(void) { contract_put(memory+context->errno_slot_address,EDOM); errno=EBUSY; }
static void check_errno(int expected) {
    assert(contract_word(memory+context->errno_slot_address)==(uint32_t)expected && errno==EBUSY);
}
static uint32_t call(unsigned index,unsigned route,uint32_t a) {
    struct sr_marshal_frame f=frame(a); seed(); contract_invoke(calls[index],route,&f);
    assert(!f.status && !f.result[1]); ++cases; return f.result[0];
}
static void compare_entry(uint32_t at,const struct dirent *native) {
    struct arm_dirent guest;memcpy(&guest,memory+at,sizeof(guest));
    assert(guest.inode==(uint64_t)native->d_ino && guest.cookie==(int64_t)native->d_off);
    assert(guest.length==native->d_reclen && guest.type==native->d_type);
    assert(!strcmp(guest.name,native->d_name));
    for(size_t i=19+strlen(native->d_name)+1;i<280;++i) assert(memory[at+i]==0);
}
static DIR *counted_open(const char *path) { ++provider_calls;return opendir(path); }
static struct dirent *counted_read(DIR *d) { ++provider_calls;return readdir(d); }
static int counted_close(DIR *d) { ++provider_calls;return closedir(d); }
static struct dirent synthetic;
static struct dirent *synthetic_read(DIR *d) { assert(d);++provider_calls;return &synthetic; }
static struct dirent *error_read(DIR *d) { assert(d);++provider_calls;errno=EIO;return NULL; }
static int failure_close(DIR *d) { assert(closedir(d)==0);++provider_calls;errno=EIO;return -1; }
static int reset_fd;
static DIR *capture_open(const char *path) {
    ++provider_calls;DIR *d=opendir(path);assert(d);reset_fd=dirfd(d);return d;
}
static uint32_t reentry_token;
static struct dirent *reentrant_read(DIR *d) {
    struct sr_marshal_frame f=frame(reentry_token);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_CLOSEDIR,(void *)counted_close);
    assert(f.status==SR_TRAP_HANDLE_INVALID);++cases;
    return readdir(d);
}

#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
typedef void (*import_call)(unsigned,struct sr_marshal_frame *);
static import_call importer_b;
static uint32_t nested_token;
static unsigned patched, nested_count;
static void nest(void) {
    struct sr_marshal_frame f=frame(nested_token);
    importer_b(SR_MARSHAL_OP_READDIR,&f);assert(!f.status);++nested_count;
}
static DIR *hook_open(const char *path) { ++patched;nest();return opendir(path); }
static struct dirent *hook_read(DIR *d) {
    ++patched;nest();struct dirent *e=readdir(d);assert(e);synthetic=*e;
    synthetic.d_ino=UINT64_C(0xfedcba9876543210);return &synthetic;
}
static int hook_close(DIR *d) { ++patched;nest();return closedir(d); }
static void test_imports(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);
    assert(a && b);import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    const char *symbols[]={"opendir","readdir","closedir"};
    void *hooks[]={(void *)hook_open,(void *)hook_read,(void *)hook_close};
    nested_token=call(0,0,input);
    for(unsigned i=0;i<3;++i) {
        assert(contract_import_slot(a,symbols[i]) && contract_import_slot(b,symbols[i]));
        uint32_t token=i?call(0,0,input):0;
        void *original=contract_import_patch(a,symbols[i],hooks[i]);
        struct sr_marshal_frame f=frame(i?token:input);seed();importer_a(calls[i].operation,&f);
        assert(!f.status && patched==i+1 && nested_count==i+1);check_errno(EDOM);
        if(i==0) assert(call(2,0,f.result[0])==0);
        if(i==1) { struct arm_dirent e;memcpy(&e,memory+f.result[0],sizeof(e));
            assert(e.inode==UINT64_C(0xfedcba9876543210));assert(call(2,0,token)==0); }
        /* B retains its own provider, even while A is patched. */
        token=i?call(0,0,input):0;f=frame(i?token:input);seed();importer_b(calls[i].operation,&f);
        assert(!f.status && patched==i+1 && nested_count==i+1);
        if(i==0) assert(call(2,0,f.result[0])==0);
        if(i==1) { struct arm_dirent e;memcpy(&e,memory+f.result[0],sizeof(e));
            assert(e.inode!=UINT64_C(0xfedcba9876543210));assert(call(2,0,token)==0); }
        contract_import_patch(a,symbols[i],NULL);
        token=i?call(0,0,input):0;f=frame(i?token:input);seed();importer_a(calls[i].operation,&f);
        assert(!f.status && patched==i+1 && nested_count==i+1);
        if(i==0) assert(call(2,0,f.result[0])==0);
        if(i==1) assert(call(2,0,token)==0);
        contract_import_patch(a,symbols[i],original);++cases;
    }
    assert(call(2,0,nested_token)==0);dlclose(a);dlclose(b);
    puts("DIRECTORY_IMPORTS decision=PASS importers=2 slots=6 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif

/* Concurrent same-stream close is rejected while a provider read is active. */
static pthread_mutex_t overlap_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t overlap_cond=PTHREAD_COND_INITIALIZER;
static int entered,finished;
static struct dirent *blocking_read(DIR *d) {
    pthread_mutex_lock(&overlap_lock);entered=1;pthread_cond_broadcast(&overlap_cond);
    while(!finished) pthread_cond_wait(&overlap_cond,&overlap_lock);
    pthread_mutex_unlock(&overlap_lock);return readdir(d);
}
static void *reader_thread(void *arg) {
    struct sr_marshal_frame f=frame(*(uint32_t *)arg);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_READDIR,(void *)blocking_read);
    assert(!f.status && f.result[0]);return NULL;
}

int sr_test_extra_contracts(uint8_t *bytes,size_t capacity,struct sr_thread_context *ctx) {
    memory=bytes;context=ctx;assert(capacity>=0x90000);
    char directory[]="/tmp/sr-directory-XXXXXX";assert(mkdtemp(directory));
    char file[PATH_MAX],sub[PATH_MAX],link[PATH_MAX],fifo[PATH_MAX],longpath[PATH_MAX];
    assert(snprintf(file,sizeof(file),"%s/file",directory)>0);
    assert(snprintf(sub,sizeof(sub),"%s/sub",directory)>0);
    assert(snprintf(link,sizeof(link),"%s/link",directory)>0);
    assert(snprintf(fifo,sizeof(fifo),"%s/fifo",directory)>0);
    char name[256];memset(name,'n',255);name[255]=0;
    assert(snprintf(longpath,sizeof(longpath),"%s/%s",directory,name)>0);
    int fd=open(file,O_CREAT|O_RDWR|O_EXCL,0600);assert(fd>=0);close(fd);
    fd=open(longpath,O_CREAT|O_RDWR|O_EXCL,0600);assert(fd>=0);close(fd);
    assert(!mkdir(sub,0700) && !symlink(file,link) && !mkfifo(fifo,0600));
    strcpy((char *)memory+input,directory);
    for(unsigned kind=0;kind<4;++kind) {
        if(kind==0) {sr_test_read_low=input;sr_test_read_high=input+1;}
        if(kind==1) {sr_test_write_low=context->errno_slot_address;sr_test_write_high=sr_test_write_low+4;}
        if(kind==2) {sr_test_read_low=context->errno_slot_address;sr_test_read_high=sr_test_read_low+4;}
        struct sr_marshal_frame invalid_frame=frame(kind==3?0:input);
        unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&invalid_frame,SR_MARSHAL_OP_OPENDIR,(void *)counted_open);
        assert(invalid_frame.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);++cases;
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
    }
    for(unsigned route=0;route<3;++route) {
        DIR *oracle=opendir(directory);assert(oracle);
        uint32_t token=call(0,route,input);assert(token);check_errno(EDOM);
        uint32_t snapshot=0;unsigned entries=0,seen=0;
        for(;;) {
            errno=EDOM;struct dirent *native=readdir(oracle);int expected_errno=errno;
            uint32_t at=call(1,route,token);check_errno(expected_errno);
            assert((at!=0)==(native!=NULL));if(!at) break;
            compare_entry(at,native);assert(!snapshot || snapshot==at);snapshot=at;++entries;
            if(!strcmp(native->d_name,"file")) { assert(native->d_type==DT_REG);seen|=1; }
            if(!strcmp(native->d_name,"sub")) { assert(native->d_type==DT_DIR);seen|=2; }
            if(!strcmp(native->d_name,"link")) { assert(native->d_type==DT_LNK);seen|=4; }
            if(!strcmp(native->d_name,"fifo")) { assert(native->d_type==DT_FIFO);seen|=8; }
            if(!strcmp(native->d_name,name)) seen|=16;
        }
        assert(entries==7 && seen==31);uint8_t last[280];memcpy(last,memory+snapshot,280);
        assert(!call(1,route,token));check_errno(EDOM);assert(!memcmp(last,memory+snapshot,280));
        assert(!closedir(oracle));assert(call(2,route,token)==0);check_errno(EDOM);
        struct sr_marshal_frame f=frame(token);unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_READDIR,(void *)counted_read);
        assert(f.status==SR_TRAP_HANDLE_INVALID && provider_calls==before);++cases;
    }
    const char *badpaths[]={file,"/tmp/sr-directory-no-such-path/", ""};
    for(unsigned i=0;i<3;++i) {
        strcpy((char *)memory+input,badpaths[i]);errno=EDOM;assert(!opendir(badpaths[i]));int expected=errno;
        assert(call(0,1,input)==0);check_errno(expected);
    }
    strcpy((char *)memory+input,directory);
    uint32_t token=call(0,0,input),other=call(0,0,input);
    uint32_t snapshot=call(1,0,token),other_snapshot=call(1,0,other);
    assert(snapshot && other_snapshot && snapshot!=other_snapshot);
    uint8_t saved[280];memcpy(saved,memory+snapshot,280);call(1,0,other);
    assert(!memcmp(saved,memory+snapshot,280));++cases;
    /* Permission rejection preserves both borrowed bytes and native cursor. */
    DIR *oracle=opendir(directory);assert(oracle && readdir(oracle));
    for(unsigned kind=0;kind<3;++kind) {
        if(kind==0) {sr_test_write_low=snapshot+279;sr_test_write_high=snapshot+280;}
        if(kind==1) {sr_test_write_low=context->errno_slot_address;sr_test_write_high=sr_test_write_low+4;}
        if(kind==2) {sr_test_read_low=context->errno_slot_address;sr_test_read_high=sr_test_read_low+4;}
        struct sr_marshal_frame f=frame(token);unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_READDIR,(void *)counted_read);
        assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);
        assert(!memcmp(saved,memory+snapshot,280));++cases;
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
    }
    compare_entry(call(1,0,token),readdir(oracle));closedir(oracle);
    /* Write-only borrowed output is permitted by its output contract. */
    sr_test_read_low=snapshot;sr_test_read_high=snapshot+280;
    call(1,0,token);sr_test_read_low=sr_test_read_high=0;
    /* Native synthetic records independently test full-width cookies/inodes. */
    memset(&synthetic,0,sizeof(synthetic));synthetic.d_ino=UINT64_MAX;
    synthetic.d_off=INT64_MIN;synthetic.d_reclen=sizeof(synthetic);synthetic.d_type=DT_UNKNOWN;
    strcpy(synthetic.d_name,"synthetic");seed();struct sr_marshal_frame f=frame(token);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_READDIR,(void *)synthetic_read);
    assert(!f.status && f.result[0]==snapshot);compare_entry(snapshot,&synthetic);check_errno(EDOM);++cases;
    memcpy(saved,memory+snapshot,280);
    for(unsigned kind=0;kind<4;++kind) {
        memset(synthetic.d_name,'x',sizeof(synthetic.d_name));
        synthetic.d_reclen=kind==0?0:kind==1?offsetof(struct dirent,d_name):
            kind==2?offsetof(struct dirent,d_name)+1:sizeof(synthetic);
        seed();f=frame(token);sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_READDIR,(void *)synthetic_read);
        assert(!f.status && !f.result[0]);check_errno(EIO);assert(!memcmp(saved,memory+snapshot,280));++cases;
    }
    seed();f=frame(token);sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_READDIR,(void *)error_read);
    assert(!f.status && !f.result[0]);check_errno(EIO);assert(!memcmp(saved,memory+snapshot,280));++cases;
    uint32_t wrong=sr_marshal_handle_create((void *)1,SR_HANDLE_FILE,SR_LIFETIME_OWNED);assert(wrong);
    uint32_t invalid[]={0,1,wrong,UINT32_MAX};
    for(unsigned i=0;i<4;++i) for(unsigned op=1;op<3;++op) {
        f=frame(invalid[i]);unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,calls[op].operation,op==1?(void *)counted_read:(void *)counted_close);
        assert(f.status==SR_TRAP_HANDLE_INVALID && provider_calls==before);++cases;
    }
    assert(!sr_marshal_handle_release(wrong,SR_HANDLE_FILE));
    f=frame(token);f.window=memory+16;sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_READDIR,(void *)counted_read);
    assert(f.status==SR_TRAP_WINDOW_RANGE);++cases;
    reentry_token=other;f=frame(other);seed();
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_READDIR,(void *)reentrant_read);
    assert(!f.status && f.result[0]);check_errno(EDOM);
    pthread_t worker;assert(!pthread_create(&worker,NULL,reader_thread,&other));
    pthread_mutex_lock(&overlap_lock);while(!entered)pthread_cond_wait(&overlap_cond,&overlap_lock);
    pthread_mutex_unlock(&overlap_lock);f=frame(other);unsigned before=provider_calls;
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_CLOSEDIR,(void *)counted_close);
    assert(f.status==SR_TRAP_HANDLE_INVALID && provider_calls==before);++cases;
    pthread_mutex_lock(&overlap_lock);finished=1;pthread_cond_broadcast(&overlap_cond);pthread_mutex_unlock(&overlap_lock);
    assert(!pthread_join(worker,NULL));assert(!call(2,0,other));
    seed();f=frame(token);sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_CLOSEDIR,(void *)failure_close);
    assert(!f.status && f.result[0]==UINT32_MAX);check_errno(EIO);++cases;
    f=frame(token);before=provider_calls;sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_CLOSEDIR,(void *)counted_close);
    assert(f.status==SR_TRAP_HANDLE_INVALID && provider_calls==before);++cases;
    /* Exhaust the table before opendir: no provider call or resource leak. */
    uint32_t occupied[SR_MARSHAL_HANDLE_CAPACITY];unsigned count=0;
    while((wrong=sr_marshal_handle_create((void *)1,SR_HANDLE_DIR,SR_LIFETIME_OWNED)))occupied[count++]=wrong;
    seed();f=frame(input);before=provider_calls;
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_OPENDIR,(void *)counted_open);
    assert(!f.status && !f.result[0] && provider_calls==before);check_errno(EMFILE);++cases;
    /* Force one slot through every remaining generation while all others stay
     * occupied. Exhaustion must replace generation wrap and stale resurrection. */
    uint32_t retired=occupied[0];assert(!sr_marshal_handle_release(retired,SR_HANDLE_DIR));
    unsigned cycles=0;
    while((wrong=sr_marshal_handle_create((void *)1,SR_HANDLE_DIR,SR_LIFETIME_OWNED))) {
        assert(wrong!=retired && !sr_marshal_handle_resolve(retired,SR_HANDLE_DIR));
        assert(!sr_marshal_handle_release(wrong,SR_HANDLE_DIR));++cycles;assert(cycles<256);
    }
    assert(cycles>0);
    /* An exhausted DIR generation must leave this free slot available to mods,
     * FILE and JNI; another kind cannot resurrect the retired DIR token. */
    wrong=sr_marshal_handle_create((void *)1,SR_HANDLE_FILE,SR_LIFETIME_OWNED);
    assert(wrong && !sr_marshal_handle_resolve(retired,SR_HANDLE_DIR));
    assert(!sr_marshal_handle_release(wrong,SR_HANDLE_FILE));
    assert(!sr_marshal_handle_create((void *)1,SR_HANDLE_DIR,SR_LIFETIME_OWNED));++cases;
    for(unsigned i=1;i<count;++i)assert(!sr_marshal_handle_release(occupied[i],SR_HANDLE_DIR));
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    test_imports();
#endif
    /* Quiescent reset owns cleanup and closes the native descriptor once. */
    f=frame(input);seed();sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_OPENDIR,(void *)capture_open);
    assert(!f.status && f.result[0]);sr_marshal_handles_reset();
    assert(fcntl(reset_fd,F_GETFD)==-1 && errno==EBADF);++cases;
    assert(!unlink(file) && !unlink(longpath) && !unlink(link) && !unlink(fifo) && !rmdir(sub) && !rmdir(directory));
    printf("DIRECTORY_LIBC decision=PASS cases=%u guest_pcs=PASS ownership=PASS layout=PASS errno=PASS permissions=PASS\n",cases);
    return 0;
}
