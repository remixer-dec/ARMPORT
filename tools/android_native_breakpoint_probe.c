/* Diagnostic only. Observe one instruction in an already installed image.
 * Expected bytes must come from that image; no APK or cache bytes are changed.
 * Tracing changes scheduling, so captured stops are not acceptance evidence. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define LIMIT 1024
struct registers { uint64_t x[31], sp, pc, pstate; };
static pid_t tids[LIMIT];
static unsigned count;
static int add(pid_t tid) {
    for (unsigned i=0;i<count;++i) if(tids[i]==tid) return 1;
    if(count==LIMIT)return 0;
    tids[count++]=tid;return 1;
}
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec+t.tv_nsec/1e9; }
static pid_t find_process(const char *name) {
    DIR *dir=opendir("/proc"); if(!dir)return 0; struct dirent *entry; pid_t result=0;
    while((entry=readdir(dir))) {
        pid_t pid=atoi(entry->d_name);if(pid<=0)continue;
        char path[80],value[256]={0};snprintf(path,sizeof(path),"/proc/%d/cmdline",pid);
        int fd=open(path,O_RDONLY); if(fd<0)continue; ssize_t n=read(fd,value,sizeof(value)-1);close(fd);
        if(n>0&&!strcmp(value,name)){result=pid;break;}
    }
    closedir(dir);return result;
}
static uint64_t image_base(pid_t pid,const char *library) {
    char path[80],line[1024];snprintf(path,sizeof(path),"/proc/%d/maps",pid);
    FILE *maps=fopen(path,"r");if(!maps)return 0;uint64_t result=0;
    while(fgets(line,sizeof(line),maps)) {
        unsigned long long lo,hi,offset;char perms[8],file[768]={0};
        if(sscanf(line,"%llx-%llx %7s %llx %*s %*s %767s",&lo,&hi,perms,&offset,file)==5&&offset==0) {
            const char *leaf=strrchr(file,'/');if(leaf&&!strcmp(leaf+1,library)){result=lo;break;}
        }
    }
    fclose(maps);return result;
}
static int stop(pid_t tid) {
    if(ptrace(PTRACE_INTERRUPT,tid,0,0)<0)return 0;
    int status;return waitpid(tid,&status,__WALL)==tid&&WIFSTOPPED(status);
}
int main(int argc,char **argv) {
    if(argc!=7&&argc!=9){fprintf(stderr,"usage: probe PROCESS LIBRARY OFFSET EXPECTED32 GUEST_POINTER_REG WORD_OFFSET [HOLD_OFFSET EXPECTED32]\n");return 2;}
    uint64_t offset=strtoull(argv[3],0,0);uint32_t expected=strtoul(argv[4],0,0);
    unsigned pointer_reg=strtoul(argv[5],0,0),word_offset=strtoul(argv[6],0,0);
    if(pointer_reg>30||strchr(argv[2],'/')||offset%4||word_offset%4)return 2;
    setbuf(stdout,NULL);double deadline=now()+30;pid_t pid=0;uint64_t base=0;
    while(now()<deadline) {pid=find_process(argv[1]);if(pid&&(base=image_base(pid,argv[2])))break;usleep(100);}
    if(!base){puts("probe=NO_IMAGE");return 3;}
    if(ptrace(PTRACE_SEIZE,pid,0,(void*)(uintptr_t)PTRACE_O_TRACECLONE)<0||!stop(pid)){puts("probe=ATTACH_FAILED");return 3;}
    add(pid);uint64_t address=base+offset,aligned=address&~UINT64_C(7);
    errno=0;unsigned long old=ptrace(PTRACE_PEEKTEXT,pid,(void*)(uintptr_t)aligned,0);
    unsigned shift=(address&4)*8;uint32_t actual=old>>shift;
    if(errno||actual!=expected){printf("probe=EXPECTED_INSTRUCTION_REJECTED\n");ptrace(PTRACE_DETACH,pid,0,0);return 3;}
    unsigned long patched=(old&~(UINT64_C(0xffffffff)<<shift))|(UINT64_C(0xd4200000)<<shift);
    if(ptrace(PTRACE_POKETEXT,pid,(void*)(uintptr_t)aligned,(void*)patched)){ptrace(PTRACE_DETACH,pid,0,0);return 3;}
    char path[80];snprintf(path,sizeof(path),"/proc/%d/mem",pid);int mem=open(path,O_RDONLY);
    printf("probe=ARMED pid=%d library=%s offset=0x%llx\n",pid,argv[2],(unsigned long long)offset);
    uint64_t hold=argc==9?base+strtoull(argv[7],0,0):0,hold_aligned=hold&~UINT64_C(7);unsigned hold_shift=(hold&4)*8;
    unsigned long hold_old=0;pid_t held=0;
    if(hold) {
        errno=0;hold_old=ptrace(PTRACE_PEEKTEXT,pid,(void*)(uintptr_t)hold_aligned,0);
        if(errno||(uint32_t)(hold_old>>hold_shift)!=(uint32_t)strtoul(argv[8],0,0)) {
            ptrace(PTRACE_POKETEXT,pid,(void*)(uintptr_t)aligned,(void*)old);
            ptrace(PTRACE_DETACH,pid,0,0);puts("probe=HOLD_INSTRUCTION_REJECTED");return 3;
        }
        unsigned long h=(hold_old&~(UINT64_C(0xffffffff)<<hold_shift))|(UINT64_C(0xd4200000)<<hold_shift);
        if(ptrace(PTRACE_POKETEXT,pid,(void*)(uintptr_t)hold_aligned,(void*)h)) {
            ptrace(PTRACE_POKETEXT,pid,(void*)(uintptr_t)aligned,(void*)old);
            ptrace(PTRACE_DETACH,pid,0,0);if(mem>=0)close(mem);return 3;
        }
    }
    ptrace(PTRACE_CONT,pid,0,0);int hit=0;pid_t stopped=0;
    while(now()<deadline) {
        int status;pid_t tid=waitpid(-1,&status,__WALL|WNOHANG);if(tid<=0){usleep(100);continue;}
        if(!WIFSTOPPED(status))continue;
        add(tid);unsigned event=(unsigned)status>>16;
        if(event==PTRACE_EVENT_CLONE){unsigned long child=0;ptrace(PTRACE_GETEVENTMSG,tid,0,&child);add(child);}
        struct registers r={0};struct iovec io={&r,sizeof(r)};
        if(WSTOPSIG(status)==SIGTRAP&&!event&&!ptrace(PTRACE_GETREGSET,tid,(void*)NT_PRSTATUS,&io)&&r.pc==address) {
            uint32_t word=0;uint32_t guest=(uint32_t)r.x[pointer_reg];
            ssize_t n=mem<0?-1:pread(mem,&word,sizeof(word),r.x[28]+guest+word_offset);
            printf("probe=HIT tid=%d result_r0=%u guest_pointer=0x%x word=%u readable=%d nzcv=0x%llx\n",tid,(uint32_t)r.x[0],guest,word,n==4,(unsigned long long)(r.pstate>>28&15));
            stopped=tid;hit=1;break;
        }
        if(hold&&WSTOPSIG(status)==SIGTRAP&&!event&&r.pc==hold) {
            held=tid;printf("probe=PUBLICATION_HELD tid=%d\n",tid);continue;
        }
        int deliver=event||WSTOPSIG(status)==SIGSTOP?0:WSTOPSIG(status);
        ptrace(PTRACE_CONT,tid,0,(void*)(uintptr_t)deliver);
    }
    if(!stopped)for(unsigned i=0;i<count;++i)if(stop(tids[i])){stopped=tids[i];break;}
    if(stopped) {
        int restored=ptrace(PTRACE_POKETEXT,stopped,(void*)(uintptr_t)aligned,(void*)old)==0;
        if(hold)restored=restored&&ptrace(PTRACE_POKETEXT,stopped,(void*)(uintptr_t)hold_aligned,(void*)hold_old)==0;
        printf("probe=RESTORE instruction=%s\n",restored?"OK":"FAILED");
        if(!restored)return 4;
        for(unsigned i=0;i<count;++i) {
            if(tids[i]!=stopped&&tids[i]!=held&&!stop(tids[i]))continue;
            ptrace(PTRACE_DETACH,tids[i],0,0);
        }
    }
    if(mem>=0)close(mem);
    if(!hit)puts("probe=TIMEOUT");return hit?0:3;
}
