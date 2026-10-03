#include "sr_hle_internal.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SR_DL_HANDLES 128U

static pthread_mutex_t dl_lock = PTHREAD_MUTEX_INITIALIZER;
static void *dl_handles[SR_DL_HANDLES];

static uint32_t dl_handle_insert(void *pointer) {
    if (pointer == NULL) return 0;
    pthread_mutex_lock(&dl_lock);
    uint32_t result = 0;
    for (uint32_t slot = 1; slot < SR_DL_HANDLES; ++slot) {
        if (dl_handles[slot] == NULL) { dl_handles[slot] = pointer; result = slot; break; }
    }
    pthread_mutex_unlock(&dl_lock);
    return result;
}

static void *dl_handle_get(uint32_t handle, bool remove) {
    if (handle == 0 || handle >= SR_DL_HANDLES) return NULL;
    pthread_mutex_lock(&dl_lock);
    void *result = dl_handles[handle];
    if (remove) dl_handles[handle] = NULL;
    pthread_mutex_unlock(&dl_lock);
    return result;
}

void sr_hle_dlopen(struct sr_hle_frame *frame) {
    char *path = sr_hle_string(frame, frame->core[0]);
    if (path == NULL) return;
    void *host = dlopen(path, (int)frame->core[1]);
    uint32_t handle = dl_handle_insert(host);
    if (host != NULL && handle == 0) { dlclose(host); errno = EMFILE; }
    sr_hle_finish(frame, handle);
    sr_hle_sync_errno(frame, errno);
}

void sr_hle_dlclose(struct sr_hle_frame *frame) {
    void *host = dl_handle_get(frame->core[0], true);
    if (host == NULL) { sr_hle_fail(frame, SR_TRAP_HANDLE_INVALID); return; }
    int result = dlclose(host);
    sr_hle_finish(frame, (uint32_t)result);
    sr_hle_sync_errno(frame, errno);
}

void sr_hle_dlsym(struct sr_hle_frame *frame) {
    void *host = dl_handle_get(frame->core[0], false);
    char *name = sr_hle_string(frame, frame->core[1]);
    if (host == NULL) { sr_hle_fail(frame, SR_TRAP_HANDLE_INVALID); return; }
    if (name == NULL) return;
    void *symbol = dlsym(host, name);
    uint32_t guest = symbol != NULL ? sr_rt_host_to_guest(symbol) : 0;
    if (symbol != NULL && guest == 0) { sr_hle_fail(frame, SR_TRAP_HANDLE_INVALID); return; }
    sr_hle_finish(frame, guest);
    sr_hle_sync_errno(frame, errno);
}

static int open_needs_mode(int flags) {
    int result = (flags & O_CREAT) != 0;
#ifdef O_TMPFILE
    result |= (flags & O_TMPFILE) == O_TMPFILE;
#endif
    return result;
}

void sr_hle_open(struct sr_hle_frame *frame) {
    char *path = sr_hle_string(frame, frame->core[0]);
    if (path == NULL) return;
    int flags = (int)frame->core[1];
    int result = open_needs_mode(flags) ? open(path, flags, (mode_t)frame->core[2]) :
                                         open(path, flags);
    sr_hle_finish(frame, (uint32_t)result); sr_hle_sync_errno(frame, errno);
}

void sr_hle_fcntl(struct sr_hle_frame *frame) {
    int descriptor = (int)frame->core[0], command = (int)frame->core[1];
    int result;
    switch (command) {
    case F_GETFD: case F_GETFL:
        result = fcntl(descriptor, command); break;
    case F_SETFD: case F_SETFL: case F_DUPFD:
#ifdef F_DUPFD_CLOEXEC
    case F_DUPFD_CLOEXEC:
#endif
        result = fcntl(descriptor, command, (int)frame->core[2]); break;
    default:
        sr_hle_fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    sr_hle_finish(frame, (uint32_t)result); sr_hle_sync_errno(frame, errno);
}

void sr_hle_ioctl(struct sr_hle_frame *frame) {
    /* Pointer-bearing ioctl payloads require a declared D4 layout family. */
    unsigned long request = frame->core[1];
#if defined(_IOC_DIR) && defined(_IOC_NONE)
    if (_IOC_DIR(request) != _IOC_NONE) {
        sr_hle_fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
#else
    (void)request;
#endif
    int result = ioctl((int)frame->core[0], request, (unsigned long)frame->core[2]);
    sr_hle_finish(frame, (uint32_t)result); sr_hle_sync_errno(frame, errno);
}

/* Linux ARM EABI numbers admitted by this runtime.  The table is intentionally
 * explicit: adding a number requires defining its pointer/width conversion. */
enum {
    ARM_NR_EXIT = 1, ARM_NR_READ = 3, ARM_NR_WRITE = 4, ARM_NR_CLOSE = 6,
    ARM_NR_GETPID = 20, ARM_NR_KILL = 37, ARM_NR_DUP = 41,
    ARM_NR_GETPPID = 64, ARM_NR_FSYNC = 118, ARM_NR_SCHED_YIELD = 158,
    ARM_NR_FUTEX = 240,
};

long sr_hle_syscall_words(struct sr_hle_frame *frame, uint32_t number,
                          struct sr_hle_cursor *cursor) {
    long result;
    switch (number) {
    case ARM_NR_READ: {
        int fd = (int)sr_hle_cursor_u32(cursor);
        uint32_t guest = sr_hle_cursor_u32(cursor), size = sr_hle_cursor_u32(cursor);
        void *buffer = size == 0 ? NULL : sr_hle_guest(frame, guest, size, true);
        if (size != 0 && buffer == NULL) return -1;
        result = read(fd, buffer, size); break;
    }
    case ARM_NR_WRITE: {
        int fd = (int)sr_hle_cursor_u32(cursor);
        uint32_t guest = sr_hle_cursor_u32(cursor), size = sr_hle_cursor_u32(cursor);
        void *buffer = size == 0 ? NULL : sr_hle_guest(frame, guest, size, false);
        if (size != 0 && buffer == NULL) return -1;
        result = write(fd, buffer, size); break;
    }
    case ARM_NR_CLOSE: result = close((int)sr_hle_cursor_u32(cursor)); break;
    case ARM_NR_GETPID: result = getpid(); break;
    case ARM_NR_KILL:
        result = kill((pid_t)sr_hle_cursor_u32(cursor), (int)sr_hle_cursor_u32(cursor)); break;
    case ARM_NR_DUP: result = dup((int)sr_hle_cursor_u32(cursor)); break;
    case ARM_NR_GETPPID: result = getppid(); break;
    case ARM_NR_FSYNC: result = fsync((int)sr_hle_cursor_u32(cursor)); break;
    case ARM_NR_SCHED_YIELD: result = sched_yield(); break;
    case ARM_NR_FUTEX: {
        uint32_t address = sr_hle_cursor_u32(cursor);
        int operation = (int)sr_hle_cursor_u32(cursor);
        uint32_t value = sr_hle_cursor_u32(cursor);
        uint32_t timeout_guest = sr_hle_cursor_u32(cursor);
        uint32_t address2 = sr_hle_cursor_u32(cursor);
        uint32_t value3 = sr_hle_cursor_u32(cursor);
        uint32_t *word = sr_hle_guest(frame, address, 4, true);
        if (word == NULL) return -1;
        struct timespec timeout, *timeout_pointer = NULL;
        int command = operation & FUTEX_CMD_MASK;
        if (timeout_guest != 0 && (command == FUTEX_WAIT || command == FUTEX_WAIT_BITSET ||
                                   command == FUTEX_LOCK_PI || command == FUTEX_WAIT_REQUEUE_PI)) {
            if (sr_hle_timespec_to_host(frame, timeout_guest, &timeout) != 0) return -1;
            timeout_pointer = &timeout;
        }
        uint32_t *word2 = NULL;
        if (address2 != 0) {
            word2 = sr_hle_guest(frame, address2, 4, true);
            if (word2 == NULL) return -1;
        }
        result = syscall(SYS_futex, word, operation, value, timeout_pointer, word2, value3);
        break;
    }
    case ARM_NR_EXIT:
        /* Exiting a host process from an imported syscall is never admitted. */
        sr_hle_fail(frame, SR_TRAP_SYSCALL_UNSUPPORTED); return -1;
    default:
        sr_hle_fail(frame, SR_TRAP_SYSCALL_UNSUPPORTED); return -1;
    }
    return result;
}

void sr_hle_syscall(struct sr_hle_frame *frame) {
    struct sr_hle_cursor cursor = {.frame = frame, .word = 1};
    long result = sr_hle_syscall_words(frame, frame->core[0], &cursor);
    if (frame->status == SR_HLE_OK) {
        sr_hle_finish(frame, (uint32_t)result);
        sr_hle_sync_errno(frame, errno);
    }
}

static uint32_t spill_register(const struct sr_guest_spill *spill, unsigned reg) {
    if (reg < 4) return (uint32_t)spill->x[reg];
    if (reg < 12) return (uint32_t)spill->x19_x28[reg - 4];
    return 0;
}

int sr_hle_svc_handler(struct sr_thread_context *context, uint32_t immediate,
                       struct sr_guest_spill *spill) {
    if (context == NULL || spill == NULL || (immediate != 0 && immediate != 0x900000U)) return 1;
    struct sr_hle_frame frame = {.guest_sp = (uint32_t)spill->x19_x28[8],
                                 .context = context, .window = sr_rt_window_base()};
    for (unsigned index = 0; index < 4; ++index) frame.core[index] = spill_register(spill, index);
    uint32_t stack_words[3] = {spill_register(spill, 4), spill_register(spill, 5),
                               spill_register(spill, 6)};
    /* SVC uses r7 for EABI, or the legacy immediate minus 0x900000. */
    uint32_t number = immediate == 0 ? spill_register(spill, 7) : immediate - 0x900000U;
    uint32_t stack_guest = frame.guest_sp;
    frame.guest_sp = stack_guest;
    struct sr_hle_cursor cursor = {.frame = &frame};
    /* Present r0-r3 first, then the captured r4-r6 through a private buffer. */
    long result;
    if (number == ARM_NR_READ || number == ARM_NR_WRITE) {
        cursor.word = 0;
        result = sr_hle_syscall_words(&frame, number, &cursor);
    } else {
        (void)stack_words;
        cursor.word = 0;
        result = sr_hle_syscall_words(&frame, number, &cursor);
    }
    if (frame.status != SR_HLE_OK) return 1;
    spill->x[0] = (uint32_t)result;
    sr_hle_sync_errno(&frame, errno);
    return frame.status == SR_HLE_OK ? 0 : 1;
}

int sr_hle_install_svc(void) {
    sr_rt_set_svc_handler(sr_hle_svc_handler);
    return 0;
}
