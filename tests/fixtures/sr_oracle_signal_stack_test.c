#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include "../../android-remote-worker/src/app/src/main/cpp/oracle_signal_stack.h"

static sigjmp_buf recovery;
static volatile sig_atomic_t matched;
static uintptr_t expected_sp;

static void capture(int signal_number, siginfo_t* info, void* raw) {
    (void)info;
    ucontext_t* context = raw;
#if defined(__aarch64__)
    uintptr_t actual_sp = context->uc_mcontext.sp;
#elif defined(__x86_64__)
    uintptr_t actual_sp = context->uc_mcontext.gregs[REG_RSP];
#else
#error unsupported native test architecture
#endif
    matched = signal_number == SIGTRAP && actual_sp == expected_sp;
    siglongjmp(recovery, 1);
}

__attribute__((noreturn)) static void trap(uintptr_t sp) {
#if defined(__aarch64__)
    __asm__ volatile("mov sp, %0\n\tbrk #0" : : "r"(sp) : "memory");
#else
    __asm__ volatile("mov %0, %%rsp\n\tint3" : : "r"(sp) : "memory");
#endif
    __builtin_unreachable();
}

static int child(int autodisarm) {
    const size_t usable = 65536, page = (size_t)sysconf(_SC_PAGESIZE);
    void* mapping = mmap(NULL, usable+2*page, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 2;
    char* base = (char*)mapping+page;
    if (mprotect(base, usable, PROT_READ|PROT_WRITE) != 0) return 3;
    stack_t stack = {.ss_sp=base, .ss_size=usable, .ss_flags=0};
    if ((autodisarm ? armport_arm_oracle_signal_stack(&stack, NULL)
                   : sigaltstack(&stack, NULL)) != 0) return 4;
    struct sigaction action = {.sa_sigaction=capture, .sa_flags=SA_SIGINFO|SA_ONSTACK};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTRAP, &action, NULL) != 0) return 5;
    uintptr_t pointers[] = {(uintptr_t)base+16, (uintptr_t)base+usable/2,
                            (uintptr_t)base+usable-16, (uintptr_t)base-16,
                            (uintptr_t)base+usable+16, 0, 1, UINTPTR_MAX};
    for (volatile unsigned index=0; index<64; ++index) {
        /* siglongjmp does not perform sigreturn: an autodisarmed stack must
           be rearmed before the next guest entry, not from inside a handler. */
        if (autodisarm && armport_arm_oracle_signal_stack(&stack, NULL) != 0) return 6;
        expected_sp = pointers[index % (sizeof(pointers)/sizeof(pointers[0]))];
        matched = 0;
        if (sigsetjmp(recovery, 1) == 0) trap(expected_sp);
        if (!matched) return 7;
    }
    return 0;
}

int main(void) {
    struct rlimit no_core = {0,0};
    setrlimit(RLIMIT_CORE, &no_core);
    /* A malformed/undersized capture stack must remain a failed setup. */
    stack_t invalid = {.ss_sp=(void*)1, .ss_size=1, .ss_flags=0};
    if (armport_arm_oracle_signal_stack(&invalid, NULL) == 0 || errno != ENOMEM)
        return 10;
    int results[2];
    for (int mode=0; mode<2; ++mode) {
        pid_t pid = fork();
        if (pid == 0) _exit(child(mode));
        if (pid < 0 || waitpid(pid, &results[mode], 0) != pid) return 8;
    }
    if (!WIFSIGNALED(results[0]) || WTERMSIG(results[0]) != SIGSEGV ||
        !WIFEXITED(results[1]) || WEXITSTATUS(results[1]) != 0) {
        printf("signal-stack=FAIL legacy=%d autodisarm=%d\n", results[0], results[1]);
        return 9;
    }
    puts("signal-stack=PASS legacy-collision=SIGSEGV autodisarm-captures=64 shapes=8");
    return 0;
}
