#include "contract_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

CONTRACT_DECL(access); CONTRACT_DECL(chdir); CONTRACT_DECL(ftruncate);
CONTRACT_DECL(lstat); CONTRACT_DECL(rmdir);
static const struct contract_call calls[] = {
    CONTRACT_CALL(ACCESS, access), CONTRACT_CALL(CHDIR, chdir),
    CONTRACT_CALL(FTRUNCATE, ftruncate), CONTRACT_CALL(LSTAT, lstat),
    CONTRACT_CALL(RMDIR, rmdir),
};

/* Independent typed ARM public layout, checked against unchanged Bionic
 * sys/stat.h in both ABI views by the retained prototype/layout proof. */
struct arm_stat {
    uint64_t device; uint8_t padding0[4]; uint32_t legacy_inode;
    uint32_t mode, links, uid, gid;
    uint64_t rdevice; uint8_t padding3[4]; int64_t size;
    uint32_t block_size; uint64_t blocks;
    struct { int32_t seconds, nanoseconds; } accessed, modified, changed;
    uint64_t inode;
};
_Static_assert(sizeof(struct arm_stat) == 104, "ARM Bionic stat size");
_Static_assert(offsetof(struct arm_stat, size) == 48, "ARM Bionic stat alignment");
_Static_assert(offsetof(struct arm_stat, inode) == 96, "ARM Bionic full inode");
static unsigned cases, provider_calls;
/* Distinct runtime permission granules allow genuinely write-only output. */
static const uint32_t input = 0x60001, output = 0x80003;

static void check_stat(const uint8_t *bytes, const struct stat *native) {
    struct arm_stat guest; memcpy(&guest, bytes, sizeof(guest));
    assert(guest.device == (uint64_t)native->st_dev && guest.rdevice == (uint64_t)native->st_rdev);
    assert(guest.inode == native->st_ino && guest.legacy_inode == (uint32_t)native->st_ino);
    assert(guest.mode == native->st_mode && guest.links == native->st_nlink);
    assert(guest.uid == native->st_uid && guest.gid == native->st_gid);
    assert(guest.size == native->st_size && guest.block_size == (uint64_t)native->st_blksize);
    assert(guest.blocks == (uint64_t)native->st_blocks);
#define CHECK_TIME(guest_field, host_field) \
    assert(guest.guest_field.seconds == (int32_t)(uint32_t)native->host_field.tv_sec && \
           guest.guest_field.nanoseconds == native->host_field.tv_nsec)
    CHECK_TIME(accessed, st_atim); CHECK_TIME(modified, st_mtim); CHECK_TIME(changed, st_ctim);
#undef CHECK_TIME
    const unsigned padding[] = {8,9,10,11,40,41,42,43,44,45,46,47,60,61,62,63};
    for (unsigned i=0; i<sizeof(padding)/sizeof(*padding); ++i) assert(bytes[padding[i]] == 0);
}
static void assert_errno(uint8_t *memory, struct sr_thread_context *context, int expected) {
    assert(contract_word(memory+context->errno_slot_address) == (uint32_t)expected);
    assert(errno == EBUSY);
}
static void seed(uint8_t *memory, struct sr_thread_context *context) {
    contract_put(memory+context->errno_slot_address, EDOM); errno=EBUSY;
}
static struct sr_marshal_frame frame(uint8_t *memory, struct sr_thread_context *context,
                                     uint32_t a, uint32_t b) {
    return (struct sr_marshal_frame){.context=context,.window=memory,
        .core={a,b,0xdeadbeef,0x87654321},.guest_sp=0x1230};
}
static int counted_access(const char *path, int mode) {
    ++provider_calls; return access(path, mode);
}
static int counted_lstat(const char *path, struct stat *s) {
    ++provider_calls; return lstat(path,s);
}
static off_t seen_length;
static int capture_length(int fd, off_t length) {
    assert(fd == -71); ++provider_calls; seen_length=length; return 0;
}
static struct stat synthetic;
static int synthetic_lstat(const char *path, struct stat *s) {
    assert(path); ++provider_calls; *s=synthetic; return 0;
}
static int failing_lstat(const char *path, struct stat *s) {
    (void)path; memset(s,0xff,sizeof(*s)); errno=ENOENT; ++provider_calls; return -1;
}

#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
typedef void (*import_call)(unsigned, struct sr_marshal_frame *);
static import_call importer_b;
static struct sr_marshal_frame nested;
static unsigned nested_calls, patched_calls;
static int hooked_b(const char *path, int mode) {
    ++nested_calls; return access(path,mode);
}
static void nest(void) {
    struct sr_marshal_frame inner=nested;
    importer_b(SR_MARSHAL_OP_ACCESS,&inner);
    assert(!inner.status && inner.result[0]==0);
}
static int hooked_access(const char *path, int mode) {
    ++patched_calls; nest(); return access(path,mode);
}
static int hooked_chdir(const char *path) {
    ++patched_calls; nest(); return chdir(path);
}
static int hooked_rmdir(const char *path) {
    ++patched_calls; nest(); return rmdir(path);
}
static int hooked_ftruncate(int fd, off_t length) {
    ++patched_calls; nest(); return ftruncate(fd,length);
}
static int hooked_lstat(const char *path, struct stat *s) {
    assert((uintptr_t)s % _Alignof(struct stat) == 0);
    ++patched_calls; nest(); int result=lstat(path,s);
    if (!result) s->st_size=731;
    return result;
}
static void test_imports(uint8_t *memory, struct sr_thread_context *context,
                          const char *directory, const char *file, int fd) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);
    assert(a && b);
    import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import"); assert(importer_a && importer_b);
    const char *symbols[]={"access","chdir","ftruncate","lstat","rmdir"};
    void *hooks[]={(void *)hooked_access,(void *)hooked_chdir,(void *)hooked_ftruncate,
                  (void *)hooked_lstat,(void *)hooked_rmdir};
    strcpy((char *)memory+0x64001,file);
    nested=frame(memory,context,0x64001,F_OK);
    void *original_b=contract_import_patch(b,"access",(void *)hooked_b);
    for (unsigned i=0;i<5;++i) {
        assert(contract_import_slot(a,symbols[i]) && contract_import_slot(b,symbols[i]));
        void *original=contract_import_patch(a,symbols[i],hooks[i]);
        char empty[PATH_MAX]; assert(snprintf(empty,sizeof(empty),"%s/hook-empty",directory)>0);
        strcpy((char *)memory+input,i==1?directory:i==4?empty:file);
        /* Fresh directory is part of predeclared test setup, not a filtered cohort. */
        if(i==4) assert(mkdir(empty,0700)==0);
        struct sr_marshal_frame f=frame(memory,context,i==2?(uint32_t)fd:input,i==3?output:i==2?19:F_OK);
        unsigned nested_before=nested_calls;
        seed(memory,context); importer_a(calls[i].operation,&f);
        assert(!f.status && f.result[0]==0 && patched_calls==i+1 && nested_calls==nested_before+1);
        assert_errno(memory,context,EDOM);
        if(i==3) { struct arm_stat s;memcpy(&s,memory+output,sizeof(s));assert(s.size==731); }
        if(i==4) assert(mkdir(empty,0700)==0);
        importer_b(calls[i].operation,&f);
        assert(!f.status && f.result[0]==0 && patched_calls==i+1);
        if(i==3) { struct arm_stat s;memcpy(&s,memory+output,sizeof(s));assert(s.size==19); }
        /* The A slot can disappear and resume its native default independently. */
        if(i==4) assert(mkdir(empty,0700)==0);
        unsigned previous_nested=nested_calls;
        contract_import_patch(a,symbols[i],NULL); importer_a(calls[i].operation,&f);
        assert(!f.status && f.result[0]==0 && patched_calls==i+1 && nested_calls==previous_nested);
        contract_import_patch(a,symbols[i],original);
    }
    contract_import_patch(b,"access",original_b);
    dlclose(a); dlclose(b);
    puts("FILESYSTEM_IMPORTS decision=PASS importers=2 slots=10 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif

int sr_test_extra_contracts(uint8_t *memory, size_t capacity, struct sr_thread_context *context) {
    assert(capacity >= 0x90000 && input/SR_WINDOW_GRANULE != output/SR_WINDOW_GRANULE);
    char directory[]="/tmp/sr-filesystem-XXXXXX";
    assert(mkdtemp(directory));
    int saved_cwd=open(".",O_RDONLY|O_DIRECTORY); assert(saved_cwd>=0);
    char file[PATH_MAX], link[PATH_MAX], missing[PATH_MAX], empty[PATH_MAX];
    assert(snprintf(file,sizeof(file),"%s/file",directory)>0);
    assert(snprintf(link,sizeof(link),"%s/link",directory)>0);
    assert(snprintf(missing,sizeof(missing),"%s/missing",directory)>0);
    assert(snprintf(empty,sizeof(empty),"%s/empty",directory)>0);
    int fd=open(file,O_CREAT|O_RDWR|O_EXCL,0600); assert(fd>=0);
    assert(write(fd,"file contents",13)==13 && symlink(file,link)==0);
    const char *paths[]={file,directory,link,missing,"", "/dev/null"};
    const int modes[]={F_OK,R_OK,W_OK,X_OK,R_OK|W_OK|X_OK,-1,8,INT_MIN};
    for(unsigned route=0;route<3;++route) {
        for(unsigned p=0;p<sizeof(paths)/sizeof(*paths);++p) {
            strcpy((char *)memory+input,paths[p]);
            for(unsigned m=0;m<sizeof(modes)/sizeof(*modes);++m) {
                errno=EDOM; int expected=access(paths[p],modes[m]), error=errno;
                seed(memory,context); struct sr_marshal_frame f=frame(memory,context,input,(uint32_t)modes[m]);
                contract_invoke(calls[0],route,&f);
                assert(!f.status && (int32_t)f.result[0]==expected && !f.result[1]);
                assert_errno(memory,context,error); ++cases;
            }
            struct stat native; errno=EDOM; int expected=lstat(paths[p],&native), error=errno;
            memset(memory+output-1,0xa5,106); seed(memory,context);
            struct sr_marshal_frame f=frame(memory,context,input,output);
            contract_invoke(calls[3],route,&f);
            assert(!f.status && (int32_t)f.result[0]==expected && !f.result[1]);
            assert_errno(memory,context,error);
            if(!expected) check_stat(memory+output,&native);
            else for(unsigned i=0;i<104;++i) assert(memory[output+i]==0xa5);
            assert(memory[output-1]==0xa5 && memory[output+104]==0xa5); ++cases;
        }
        const int32_t lengths[]={-1,INT32_MIN,0,1,4097,INT32_MAX,17};
        for(unsigned l=0;l<sizeof(lengths)/sizeof(*lengths);++l) {
            assert(ftruncate(fd,23)==0);
            errno=EDOM; int expected=ftruncate(fd,(off_t)lengths[l]), error=errno;
            struct stat native; assert(fstat(fd,&native)==0);
            /* Reset the native effect: the adapter must establish the expected
             * extent itself, including preserving it on negative-length errors. */
            assert(ftruncate(fd,23)==0);
            seed(memory,context); struct sr_marshal_frame f=frame(memory,context,(uint32_t)fd,(uint32_t)lengths[l]);
            contract_invoke(calls[2],route,&f);
            assert(!f.status && (int32_t)f.result[0]==expected);
            assert_errno(memory,context,error);
            struct stat actual;assert(fstat(fd,&actual)==0 && actual.st_size==native.st_size); ++cases;
        }
        for(unsigned i=0;i<3;++i) {
            int bad_fd=i==0?-1:i==1?INT_MIN:open(file,O_RDONLY);assert(i<2 || bad_fd>=0);
            errno=EDOM;int expected=ftruncate(bad_fd,0),error=errno;
            seed(memory,context);struct sr_marshal_frame f=frame(memory,context,(uint32_t)bad_fd,0);
            contract_invoke(calls[2],route,&f);assert(!f.status && (int32_t)f.result[0]==expected);
            assert_errno(memory,context,error);if(i==2)close(bad_fd);++cases;
        }
        for(unsigned p=0;p<4;++p) {
            const char *path=paths[p];strcpy((char *)memory+input,path);
            assert(fchdir(saved_cwd)==0);errno=EDOM;int expected=chdir(path),error=errno;
            int direct_cwd=open(".",O_RDONLY|O_DIRECTORY);assert(direct_cwd>=0 && fchdir(saved_cwd)==0);
            seed(memory,context);struct sr_marshal_frame f=frame(memory,context,input,0);
            contract_invoke(calls[1],route,&f);assert(!f.status && (int32_t)f.result[0]==expected);
            assert_errno(memory,context,error);
            struct stat direct,actual;assert(fstat(direct_cwd,&direct)==0 && stat(".",&actual)==0);
            assert(direct.st_dev==actual.st_dev && direct.st_ino==actual.st_ino);
            close(direct_cwd);assert(fchdir(saved_cwd)==0);++cases;
        }
        for(unsigned p=0;p<5;++p) {
            const char *path=p==4?empty:paths[p];strcpy((char *)memory+input,path);
            if(p==4)assert(mkdir(empty,0700)==0);
            errno=EDOM;int expected=rmdir(path),error=errno;
            if(p==4)assert(mkdir(empty,0700)==0);
            seed(memory,context);struct sr_marshal_frame f=frame(memory,context,input,0);
            contract_invoke(calls[4],route,&f);assert(!f.status && (int32_t)f.result[0]==expected);
            assert_errno(memory,context,error);++cases;
        }
    }

    strcpy((char *)memory+input,file);
    /* Signed32 offset widening is checked for all negative/edge shapes without
     * asking a real filesystem to allocate the proposed lengths. */
    const uint32_t bits[]={0,1,INT32_MAX,0x80000000,0xffffffff,0x87654321};
    for(unsigned i=0;i<sizeof(bits)/sizeof(*bits);++i) {
        seed(memory,context);struct sr_marshal_frame f=frame(memory,context,(uint32_t)-71,bits[i]);
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_FTRUNCATE,(void *)capture_length);
        assert(!f.status && seen_length==(off_t)(int32_t)bits[i]);assert_errno(memory,context,EDOM);++cases;
    }
    assert(lstat(file,&synthetic)==0);
    synthetic.st_ino=UINT64_C(0xfedcba9876543210);synthetic.st_size=INT64_C(0x234567890);
    synthetic.st_atim.tv_sec=INT32_MIN;synthetic.st_mtim.tv_sec=INT32_MAX;
    seed(memory,context);struct sr_marshal_frame f=frame(memory,context,input,output);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_LSTAT,(void *)synthetic_lstat);
    assert(!f.status && !f.result[0]);check_stat(memory+output,&synthetic);++cases;
    struct stat valid=synthetic;
    for(unsigned kind=0;kind<9;++kind) {
        synthetic=valid;
        switch(kind) {
        case 0:synthetic.st_atim.tv_sec=(int64_t)INT32_MAX+1;break;
        case 1:synthetic.st_mtim.tv_sec=(int64_t)INT32_MIN-1;break;
        case 2:synthetic.st_ctim.tv_sec=(int64_t)INT32_MAX+1;break;
        case 3:synthetic.st_atim.tv_nsec=-1;break;
        case 4:synthetic.st_mtim.tv_nsec=(int64_t)INT32_MAX+1;break;
        case 5:synthetic.st_ctim.tv_nsec=(int64_t)INT32_MAX+1;break;
        case 6:synthetic.st_blksize=-1;break;
        case 7:synthetic.st_blocks=-1;break;
        case 8:synthetic.st_atim.tv_sec=(int64_t)INT32_MIN-1;break;
        }
        memset(memory+output,0xa5,104);seed(memory,context);f=frame(memory,context,input,output);
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_LSTAT,(void *)synthetic_lstat);
        if(kind<3 || kind==8) {
            /* Timestamp seconds keep their low 32 bits, like the legacy inode. */
            assert(!f.status && !f.result[0]);check_stat(memory+output,&synthetic);
        } else {
            assert(!f.status && f.result[0]==UINT32_MAX);assert_errno(memory,context,EOVERFLOW);
            for(unsigned j=0;j<104;++j)assert(memory[output+j]==0xa5);
        }
        ++cases;
    }
    memset(memory+output,0xa5,104);f=frame(memory,context,input,output);seed(memory,context);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_LSTAT,(void *)failing_lstat);
    assert(!f.status && f.result[0]==UINT32_MAX);assert_errno(memory,context,ENOENT);
    for(unsigned j=0;j<104;++j)assert(memory[output+j]==0xa5);
    ++cases;

    /* Deny input, output, and guest errno independently, before native effects. */
    for(unsigned kind=0;kind<5;++kind) {
        unsigned before=provider_calls;
        if(kind==0){sr_test_read_low=input;sr_test_read_high=input+1;}
        if(kind==1){sr_test_write_low=output+103;sr_test_write_high=output+104;}
        if(kind==2){sr_test_write_low=context->errno_slot_address;sr_test_write_high=sr_test_write_low+4;}
        if(kind==3){sr_test_read_low=context->errno_slot_address;sr_test_read_high=sr_test_read_low+4;}
        f=frame(memory,context,kind==4?0:input,output);
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_LSTAT,(void *)counted_lstat);
        assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);++cases;
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
    }
    /* A read-only path and write-only output are both legal. */
    sr_test_write_low=input;sr_test_write_high=input+1;
    seed(memory,context);f=frame(memory,context,input,F_OK);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_ACCESS,(void *)counted_access);
    assert(!f.status && f.result[0]==0);assert_errno(memory,context,EDOM);++cases;
    sr_test_write_low=sr_test_write_high=0;sr_test_read_low=output;sr_test_read_high=output+104;
    seed(memory,context);f=frame(memory,context,input,output);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_LSTAT,(void *)counted_lstat);
    assert(!f.status && f.result[0]==0);++cases;
    sr_test_read_low=sr_test_read_high=0;
    /* Unterminated final granule and an output crossing the window both trap. */
    memset(memory+capacity-SR_WINDOW_GRANULE,'x',SR_WINDOW_GRANULE);unsigned before=provider_calls;
    f=frame(memory,context,(uint32_t)capacity-1,F_OK);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_ACCESS,(void *)counted_access);
    assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);++cases;
    f=frame(memory,context,input,(uint32_t)capacity-103);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_LSTAT,(void *)counted_lstat);
    assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);++cases;
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    test_imports(memory,context,directory,file,fd);
#endif
    assert(fchdir(saved_cwd)==0);close(saved_cwd);close(fd);
    assert(unlink(link)==0 && unlink(file)==0 && rmdir(directory)==0);
    printf("FILESYSTEM_LIBC decision=PASS cases=%u guest_pcs=PASS stat_layout=PASS errno=PASS permissions=PASS\n",cases);
    return 0;
}
