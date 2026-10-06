/* Diagnostic only: snapshot ARM guest arguments at a stalled D2/D4 boundary.
 * Ranges come from the exact installed ELF, never from guessed guest PCs.
 * Attaching briefly stops each thread, so this is not acceptance evidence. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <elf.h>

struct range { uint64_t start, end; char name[160]; };
static struct range ranges[2048];
static unsigned range_count;
static uint64_t image_base;
static int memory_fd;

static int read_memory(uint64_t address, void *out, size_t size) {
    return address < INT64_MAX && pread(memory_fd, out, size, (off_t)address) == (ssize_t)size;
}

static void snapshot(pid_t tid) {
    if (ptrace(PTRACE_ATTACH, tid, NULL, NULL) < 0) {
        printf("tid=%d attach=FAILED errno=%d\n", tid, errno); return;
    }
    int status;
    if (waitpid(tid, &status, __WALL) < 0 || !WIFSTOPPED(status)) goto detach;
    struct { uint64_t x[31], sp, pc, pstate; } regs;
    struct iovec io = {&regs, sizeof(regs)};
    if (ptrace(PTRACE_GETREGSET, tid, (void *)NT_PRSTATUS, &io) < 0 ||
        io.iov_len != sizeof(regs)) goto detach;
    uint64_t fp = regs.x[29];
    for (unsigned depth = 0; depth < 24 && fp && !(fp & 15); ++depth) {
        uint64_t frame[2];
        if (!read_memory(fp, frame, sizeof(frame))) break;
        uint64_t pc = frame[1];
        for (unsigned index = 0; index < range_count; ++index) {
            struct range *range = ranges + index;
            if (pc < image_base + range->start || pc >= image_base + range->end) continue;
            /* The helper's caller is the qualified 160-byte thunk frame:
             * args@0, guestSP@16, context@32, window@40, guestLR@88.
             * Its saved FP is at64, not the native FP-chain offset0. */
            uint8_t thunk[160];
            if (!frame[0] || (frame[0] & 15) || !read_memory(frame[0], thunk, sizeof(thunk))) break;
            uint32_t args[4], guest_sp, guest_lr;
            uint64_t context, window;
            memcpy(args, thunk, sizeof(args));
            memcpy(&guest_sp, thunk + 16, 4);
            memcpy(&context, thunk + 32, 8);
            memcpy(&window, thunk + 40, 8);
            memcpy(&guest_lr, thunk + 88, 4);
            uint32_t context_sp;
            if (!read_memory(context + 68, &context_sp, 4) || context_sp != guest_sp ||
                !window || (window & 0xffffU)) break;
            printf("tid=%d boundary=%s guest_lr=0x%08x guest_sp=0x%08x args=%u,%u,%u,%u\n",
                   tid, range->name, guest_lr, guest_sp, args[0], args[1], args[2], args[3]);
            goto detach;
        }
        if (frame[0] <= fp || frame[0] - fp > (1U << 20)) break;
        fp = frame[0];
    }
detach:
    if (ptrace(PTRACE_DETACH, tid, NULL, NULL) < 0)
        printf("tid=%d detach=FAILED errno=%d\n", tid, errno);
}

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: probe PID LIBRARY THUNK_RANGES\n"); return 2; }
    char *end; long pid = strtol(argv[1], &end, 10);
    if (*end || pid <= 0 || pid > INT32_MAX || strchr(argv[2], '/')) return 2;
    FILE *input = fopen(argv[3], "r");
    if (!input) return 2;
    unsigned long long start, stop;
    while (range_count < 2048 && fscanf(input, "%llx %llx %159s", &start, &stop,
                                       ranges[range_count].name) == 3) {
        if (!start || stop <= start) return 2;
        ranges[range_count].start = start; ranges[range_count++].end = stop;
    }
    fclose(input);
    if (!range_count) return 2;
    char path[96], line[1024];
    snprintf(path, sizeof(path), "/proc/%ld/maps", pid);
    input = fopen(path, "r");
    if (!input) return 2;
    while (fgets(line, sizeof(line), input)) {
        unsigned long long low, high, offset; char perms[8], file[768] = "";
        if (sscanf(line, "%llx-%llx %7s %llx %*s %*s %767s", &low, &high, perms, &offset, file) == 5 &&
            !offset && strrchr(file, '/') && !strcmp(strrchr(file, '/') + 1, argv[2])) {
            image_base = low; break;
        }
    }
    fclose(input);
    if (!image_base) return 2;
    snprintf(path, sizeof(path), "/proc/%ld/mem", pid);
    memory_fd = open(path, O_RDONLY | O_CLOEXEC);
    if (memory_fd < 0) return 2;
    snprintf(path, sizeof(path), "/proc/%ld/task", pid);
    DIR *tasks = opendir(path);
    if (!tasks) { close(memory_fd); return 2; }
    struct dirent *entry;
    printf("game_compatibility=DIAGNOSTIC_ONLY library=%s ranges=%u\n", argv[2], range_count);
    while ((entry = readdir(tasks))) {
        long tid = strtol(entry->d_name, &end, 10);
        if (!*end && tid > 0 && tid <= INT32_MAX) snapshot((pid_t)tid);
    }
    closedir(tasks); close(memory_fd);
    return 0;
}
