#include "contract_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
#include "import_fixture.h"
#endif

CONTRACT_DECL(gethostname);CONTRACT_DECL(getpid);CONTRACT_DECL(isatty);
CONTRACT_DECL(sched_yield);CONTRACT_DECL(sysconf);CONTRACT_DECL(pause);CONTRACT_DECL(_exit);
static const struct contract_call calls[]={CONTRACT_CALL(GETHOSTNAME,gethostname),
    CONTRACT_CALL(GETPID,getpid),CONTRACT_CALL(ISATTY,isatty),CONTRACT_CALL(SCHED_YIELD,sched_yield),
    CONTRACT_CALL(SYSCONF,sysconf),CONTRACT_CALL(PAUSE,pause),CONTRACT_CALL(PROCESS_EXIT,_exit)};
static const struct { int guest,native; } queries[]={
#define X(name,value) {value,name},
#include "../sr_marshal_sysconf.inc"
#undef X
};
static uint8_t *memory;static struct sr_thread_context *context;
static const uint32_t output=0x80003;
static unsigned cases,provider_calls;
/* Bind the independent oracle to the retained provider's exact export. glibc
 * fortified inline gethostname would call __gethostname_chk and bypass it. */
extern int oracle_hostname(char *,size_t) __asm__("gethostname");
static struct sr_marshal_frame frame(uint32_t a,uint32_t b) {
    return (struct sr_marshal_frame){.window=memory,.context=context,
        .core={a,b,0xdeadbeef,0x87654321},.guest_sp=0x1230};
}
static void seed(void) {contract_put(memory+context->errno_slot_address,EDOM);errno=EBUSY;}
static void check_errno(int error) {
    assert(contract_word(memory+context->errno_slot_address)==(uint32_t)error && errno==EBUSY);
}
static uint32_t call(unsigned index,unsigned route,uint32_t a,uint32_t b) {
    seed();struct sr_marshal_frame f=frame(a,b);contract_invoke(calls[index],route,&f);
    assert(!f.status && !f.result[1]);++cases;return f.result[0];
}
static long fake_value;static int fake_error;
static long fake_sysconf(int name) {
    assert(name==_SC_PAGESIZE);++provider_calls;if(fake_error)errno=fake_error;return fake_value;
}
static int fake_hostname(char *buf,size_t capacity) {
    assert(capacity==17 && buf && (void *)buf!=(void *)(memory+output));
    memset(buf,'x',capacity);++provider_calls;return 0;
}
static int fail_hostname(char *buf,size_t capacity) {
    assert(buf && capacity==17);memset(buf,'!',capacity);++provider_calls;errno=EIO;return -1;
}
static int counted_hostname(char *buf,size_t capacity) {++provider_calls;return gethostname(buf,capacity);}
static int32_t exit_argument;
static void returning_exit(int code) {++provider_calls;exit_argument=code;errno=EIO;}
static int captured_fd;
static int fake_isatty(int fd) {captured_fd=fd;++provider_calls;return 1;}

static void immediate_exit(int code) {syscall(SYS_exit_group,code);abort();}
static int wait_child(pid_t child) {
    struct timespec start,now;assert(!clock_gettime(CLOCK_MONOTONIC,&start));
    int status;
    for(;;) {
        pid_t found=waitpid(child,&status,WNOHANG);assert(found>=0);
        if(found==child) return status;
        assert(!clock_gettime(CLOCK_MONOTONIC,&now));
        if(now.tv_sec-start.tv_sec>=3) {
            kill(child,SIGKILL);assert(waitpid(child,&status,0)==child);assert(!"isolated child timed out");
        }
        usleep(1000);
    }
}
static volatile sig_atomic_t interrupted;
static void caught(int number) {assert(number==SIGALRM);++interrupted;}
static void start_alarm(void) {
    struct sigaction action={.sa_handler=caught,.sa_flags=SA_RESTART};
    sigemptyset(&action.sa_mask);assert(!sigaction(SIGALRM,&action,NULL));
    sigset_t unblocked;sigemptyset(&unblocked);sigaddset(&unblocked,SIGALRM);
    assert(!pthread_sigmask(SIG_UNBLOCK,&unblocked,NULL));
    struct itimerval timer={.it_interval={0,10000},.it_value={0,10000}};
    assert(!setitimer(ITIMER_REAL,&timer,NULL));
}
static void stop_alarm(void) {struct itimerval timer={0};assert(!setitimer(ITIMER_REAL,&timer,NULL));}
static void test_pause(unsigned route) {
    pid_t child=fork();assert(child>=0);
    if(!child) {
        start_alarm();errno=EDOM;int expected=pause(),error=errno;stop_alarm();
        assert(expected==-1 && error==EINTR && interrupted);
        interrupted=0;start_alarm();uint32_t result=call(5,route,0,0);stop_alarm();
        assert(result==UINT32_MAX && interrupted);check_errno(EINTR);immediate_exit(0);
    }
    int status=wait_child(child);assert(WIFEXITED(status) && WEXITSTATUS(status)==0);++cases;
}
static int exit_pipe;
static atomic_int sibling_ready;
static void at_exit_handler(void) {assert(write(exit_pipe,"atexit",6)==6);}
static void *sibling(void *unused) {
    (void)unused;atomic_store(&sibling_ready,1);
    for(;;) { pause(); }
    return NULL;
}
static void test_exit(unsigned route,int32_t code) {
    int pipes[2];assert(!pipe(pipes));pid_t child=fork();assert(child>=0);
    if(!child) {
        close(pipes[0]);exit_pipe=pipes[1];assert(!atexit(at_exit_handler));
        FILE *stream=fdopen(pipes[1],"w");assert(stream);char buffer[1024];
        assert(!setvbuf(stream,buffer,_IOFBF,sizeof(buffer)));assert(fputs("unflushed",stream)>=0);
        pthread_t thread;assert(!pthread_create(&thread,NULL,sibling,NULL));
        while(!atomic_load(&sibling_ready))sched_yield();
        struct sr_marshal_frame f=frame((uint32_t)code,0);seed();contract_invoke(calls[6],route,&f);
        immediate_exit(99);
    }
    close(pipes[1]);int status=wait_child(child);char byte;
    assert(read(pipes[0],&byte,1)==0);close(pipes[0]);
    assert(WIFEXITED(status) && WEXITSTATUS(status)==(code&255));++cases;
}

#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
typedef void (*import_call)(unsigned,struct sr_marshal_frame *);
static import_call importer_b;
static unsigned *hook_counts;
static pid_t hook_b_pid(void) {++hook_counts[1];return getpid();}
static void nest(void) {
    struct sr_marshal_frame inner=frame(0,0);importer_b(SR_MARSHAL_OP_GETPID,&inner);
    assert(!inner.status && inner.result[0]==(uint32_t)getpid());
}
static int hook_hostname(char *buf,size_t capacity) {
    ++hook_counts[0];nest();assert(capacity>=6);memcpy(buf,"mod-a",6);return 0;
}
static pid_t hook_pid(void) {++hook_counts[0];nest();return getpid()+17;}
static int hook_isatty(int fd) {++hook_counts[0];nest();assert(fd==-71);return 1;}
static int hook_yield(void) {++hook_counts[0];nest();return 0;}
static long hook_sysconf(int name) {++hook_counts[0];nest();assert(name==_SC_PAGESIZE);return 223;}
static int hook_pause(void) {++hook_counts[0];nest();errno=EINTR;return -1;}
static void hook_exit(int status) {++hook_counts[0];nest();immediate_exit(status+17);}
static void import_invoke(import_call importer,unsigned index,struct sr_marshal_frame *f) {
    if(index<5) {importer(calls[index].operation,f);return;}
    pid_t child=fork();assert(child>=0);
    if(!child) {
        if(index==5)start_alarm();
        importer(calls[index].operation,f);
        if(index==5) {stop_alarm();assert(!f->status && f->result[0]==UINT32_MAX);check_errno(EINTR);immediate_exit(0);}
        immediate_exit(99);
    }
    int status=wait_child(child);assert(WIFEXITED(status));
    assert(WEXITSTATUS(status)==(index==5?0:(hook_counts[2]?(71+17):71)));
}
static void test_imports(void) {
    void *a=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_a.so",RTLD_NOW|RTLD_LOCAL);
    void *b=dlopen(SR_TEST_CONTRACT_IMPORT_DIRECTORY "/contract_b.so",RTLD_NOW|RTLD_LOCAL);
    assert(a && b);import_call importer_a=(import_call)dlsym(a,"sr_test_contract_import");
    importer_b=(import_call)dlsym(b,"sr_test_contract_import");assert(importer_a && importer_b);
    hook_counts=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(hook_counts!=MAP_FAILED);
    void *original_b=contract_import_patch(b,"getpid",(void *)hook_b_pid);
    const char *symbols[]={"gethostname","getpid","isatty","sched_yield","sysconf","pause","_exit"};
    void *hooks[]={(void *)hook_hostname,(void *)hook_pid,(void *)hook_isatty,(void *)hook_yield,
        (void *)hook_sysconf,(void *)hook_pause,(void *)hook_exit};
    for(unsigned i=0;i<7;++i) {
        assert(contract_import_slot(a,symbols[i]) && contract_import_slot(b,symbols[i]));
        void *original=contract_import_patch(a,symbols[i],hooks[i]);
        uint32_t argument=i==0?output:i==2?(uint32_t)-71:i==4?0x27:i==6?71:0;
        struct sr_marshal_frame f=frame(argument,256);seed();unsigned before_a=hook_counts[0],before_b=hook_counts[1];
        hook_counts[2]=i==6;import_invoke(importer_a,i,&f);hook_counts[2]=0;
        assert(hook_counts[0]==before_a+1 && hook_counts[1]==before_b+1);
        if(i<5) {
            assert(!f.status);check_errno(EDOM);
            if(i==0)assert(!strcmp((char *)memory+output,"mod-a"));
            if(i==1)assert(f.result[0]==(uint32_t)getpid()+17);
            if(i==2)assert(f.result[0]==1);
            if(i==4)assert(f.result[0]==223);
        }
        /* B and A's NULL slot each retain native behavior independently. */
        for(unsigned mode=0;mode<2;++mode) {
            if(mode)contract_import_patch(a,symbols[i],NULL);
            f=frame(argument,256);seed();before_a=hook_counts[0];
            import_invoke(mode?importer_a:importer_b,i,&f);
            assert(hook_counts[0]==before_a);
            if(i==0)assert(strcmp((char *)memory+output,"mod-a"));
            if(i==1)assert(f.result[0]==(uint32_t)getpid());
            if(i==2)assert(f.result[0]==0);
            if(i==4)assert(f.result[0]==(uint32_t)sysconf(_SC_PAGESIZE));
        }
        contract_import_patch(a,symbols[i],original);++cases;
    }
    contract_import_patch(b,"getpid",original_b);dlclose(a);dlclose(b);assert(!munmap(hook_counts,4096));
    puts("PROCESS_IMPORTS decision=PASS importers=2 slots=14 nested=PASS fallback=PASS mutation_isolation=PASS");
}
#endif

int sr_test_extra_contracts(uint8_t *bytes,size_t capacity,struct sr_thread_context *ctx) {
    memory=bytes;context=ctx;assert(capacity>output+1024);
    for(unsigned route=0;route<3;++route) {
        for(unsigned q=0;q<sizeof(queries)/sizeof(*queries);++q) {
            errno=EDOM;long expected=sysconf(queries[q].native);int error=errno;
            if(queries[q].guest==0x89) {expected=1;error=EDOM;}
            if(queries[q].guest>=0x8a && queries[q].guest<=0x8c) {expected=-1;error=EDOM;}
            if(expected<INT32_MIN || expected>INT32_MAX) {expected=-1;error=EOVERFLOW;}
            uint32_t actual=call(4,route,queries[q].guest,0);check_errno(error);
            if(queries[q].guest==0x63) assert((int32_t)actual>0 && (long)(int32_t)actual<=sysconf(_SC_PHYS_PAGES));
            else assert((int32_t)actual==expected);
        }
        const uint32_t unknown[]={0x56,0x5f,0x9e,UINT32_MAX,INT32_MIN,INT32_MAX};
        for(unsigned i=0;i<sizeof(unknown)/sizeof(*unknown);++i) {
            assert(call(4,route,unknown[i],0)==UINT32_MAX);check_errno(EINVAL);
        }
        assert(call(1,route,0,0)==(uint32_t)getpid());check_errno(EDOM);
        assert(call(3,route,0,0)==0);check_errno(EDOM);
        const unsigned sizes[]={0,1,2,17,64,65,256,1024};
        for(unsigned i=0;i<sizeof(sizes)/sizeof(*sizes);++i) {
            char oracle[1024];memset(oracle,0xa5,sizeof(oracle));errno=EDOM;
            int expected=oracle_hostname(oracle,sizes[i]),error=errno;
            memset(memory+output-1,0xa5,1026);
            assert((int32_t)call(0,route,output,sizes[i])==expected);check_errno(error);
            if(memcmp(memory+output,oracle,sizeof(oracle))) {
                unsigned first=0;while(first<sizeof(oracle) && memory[output+first]==(uint8_t)oracle[first])++first;
                fprintf(stderr,"hostname mismatch route=%u capacity=%u result=%d first_offset=%u actual=%u oracle=%u\n",
                    route,sizes[i],expected,first,memory[output+first],(uint8_t)oracle[first]);
            }
            assert(!memcmp(memory+output,oracle,sizeof(oracle)) && memory[output-1]==0xa5 && memory[output+1024]==0xa5);
        }
        int pipes[2];assert(!pipe(pipes));int null=open("/dev/null",O_RDONLY);assert(null>=0);
        int master=posix_openpt(O_RDWR|O_NOCTTY);assert(master>=0 && !grantpt(master) && !unlockpt(master));
        int slave=open(ptsname(master),O_RDWR|O_NOCTTY);assert(slave>=0);
        const int fds[]={-1,INT32_MIN,pipes[0],pipes[1],null,master,slave};
        for(unsigned i=0;i<sizeof(fds)/sizeof(*fds);++i) {
            errno=EDOM;int expected=isatty(fds[i]),error=errno;
            assert((int32_t)call(2,route,(uint32_t)fds[i],0)==expected);check_errno(error);
        }
        close(pipes[0]);close(pipes[1]);close(null);close(master);close(slave);
        test_pause(route);
        const int32_t codes[]={0,1,255,256,-1,INT32_MIN,INT32_MAX,(int32_t)0x87654321};
        for(unsigned i=0;i<sizeof(codes)/sizeof(*codes);++i)test_exit(route,codes[i]);
    }
    const long values[]={LONG_MIN,(long)INT32_MIN-1,INT32_MIN,-1,0,1,INT32_MAX,(long)INT32_MAX+1,LONG_MAX};
    for(unsigned i=0;i<sizeof(values)/sizeof(*values);++i) for(unsigned err=0;err<2;++err) {
        fake_value=values[i];fake_error=err?EIO:0;seed();struct sr_marshal_frame f=frame(0x27,0);
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_SYSCONF,(void *)fake_sysconf);
        int overflow=fake_value<INT32_MIN || fake_value>INT32_MAX;
        assert(!f.status && (int32_t)f.result[0]==(overflow?-1:fake_value));
        check_errno(overflow?EOVERFLOW:err?EIO:EDOM);++cases;
    }
    for(unsigned i=0;i<4;++i) {
        seed();struct sr_marshal_frame f=frame(0x89+i,0);unsigned before=provider_calls;
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_SYSCONF,(void *)fake_sysconf);
        assert(!f.status && (int32_t)f.result[0]==(i?-1:1) && provider_calls==before);check_errno(EDOM);++cases;
    }
    for(unsigned kind=0;kind<2;++kind) {
        memset(memory+output,0xa5,32);seed();struct sr_marshal_frame f=frame(output,17);
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_GETHOSTNAME,kind?(void *)fail_hostname:(void *)fake_hostname);
        assert(!f.status && f.result[0]==UINT32_MAX);check_errno(EIO);
        for(unsigned i=0;i<32;++i) { assert(memory[output+i]==0xa5); }
        ++cases;
    }
    for(unsigned kind=0;kind<6;++kind) {
        seed();struct sr_marshal_frame f=frame(output,17);unsigned before=provider_calls;
        if(kind==0) {sr_test_write_low=output+16;sr_test_write_high=output+17;}
        if(kind==1) {sr_test_write_low=context->errno_slot_address;sr_test_write_high=sr_test_write_low+4;}
        if(kind==2) {sr_test_read_low=context->errno_slot_address;sr_test_read_high=sr_test_read_low+4;}
        if(kind==3)f.core[0]=0;
        if(kind==4)f.core[0]=(uint32_t)capacity-16;
        if(kind==5)f.core[1]=UINT32_MAX;
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_GETHOSTNAME,(void *)counted_hostname);
        assert(f.status==SR_TRAP_WINDOW_RANGE && provider_calls==before);assert(errno==EBUSY);++cases;
        sr_test_read_low=sr_test_read_high=sr_test_write_low=sr_test_write_high=0;
    }
    sr_test_read_low=output;sr_test_read_high=output+256;
    assert(call(0,0,output,256)==0);check_errno(EDOM);sr_test_read_low=sr_test_read_high=0;
    assert(call(0,0,0,0)==UINT32_MAX);check_errno(ENAMETOOLONG);
    seed();struct sr_marshal_frame f=frame((uint32_t)INT32_MIN,0);
    sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_ISATTY,(void *)fake_isatty);
    assert(!f.status && captured_fd==INT32_MIN && f.result[0]==1);check_errno(EDOM);++cases;
    const uint32_t bad_codes[]={0x87654321,INT32_MIN,INT32_MAX};
    for(unsigned i=0;i<sizeof(bad_codes)/sizeof(*bad_codes);++i) {
        seed();f=frame(bad_codes[i],0);
        sr_rt_marshal_dispatch_import(&f,SR_MARSHAL_OP_PROCESS_EXIT,(void *)returning_exit);
        assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED && exit_argument==(int32_t)bad_codes[i]);
        check_errno(EDOM);++cases;assert(call(1,0,0,0)==(uint32_t)getpid());
    }
#ifdef SR_TEST_CONTRACT_IMPORT_DIRECTORY
    test_imports();
#endif
    printf("PROCESS_LIBC decision=PASS cases=%u sysconf_ids=148 guest_pcs=PASS errno=PASS permissions=PASS pause=PASS process_exit=PASS\n",cases);
    return 0;
}
