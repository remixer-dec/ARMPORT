/* Processes, users, time and threads. An Android app cannot usefully start another
 * 32-bit process here, so those calls report the failure the game already handles. */
#include "libc32.h"
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __ANDROID__
typedef int __itimer_which_t;
typedef int __rusage_who_t;
#else
typedef void __pthread_cleanup_t;
#endif

pid_t fork(void) { return refuse(EAGAIN); }
pid_t vfork(void) { return refuse(EAGAIN); }
int execl(const char *path, const char *argument, ...) { (void)path; (void)argument; return refuse(EACCES); }
int execlp(const char *path, const char *argument, ...) { (void)path; (void)argument; return refuse(EACCES); }
int execv(const char *path, char *const *arguments) { (void)path; (void)arguments; return refuse(EACCES); }
int execvp(const char *path, char *const *arguments) { (void)path; (void)arguments; return refuse(EACCES); }
int execve(const char *path, char *const *arguments, char *const *variables) {
    (void)path; (void)arguments; (void)variables;
    return refuse(EACCES);
}
FILE *popen(const char *command, const char *mode) {
    (void)command; (void)mode;
    errno = EAGAIN;
    return NULL;
}
int pclose(FILE *file) { (void)file; return refuse(ECHILD); }
int system(const char *command) { return command == NULL ? 0 : refuse(EAGAIN); }
pid_t wait(int *status) { (void)status; return refuse(ECHILD); }
pid_t waitpid(pid_t process, int *status, int options) {
    (void)process; (void)status; (void)options;
    return refuse(ECHILD);
}

struct passwd *getpwnam(const char *name) { (void)name; return NULL; }
struct group *getgrnam(const char *name) { (void)name; return NULL; }
struct group *getgrgid(gid_t group) { (void)group; return NULL; }

int getresuid(uid_t *real, uid_t *effective, uid_t *saved) {
    *real = getuid();
    *effective = *saved = geteuid();
    return 0;
}

int setresuid(uid_t real, uid_t effective, uid_t saved) {
    const uid_t keep = (uid_t)-1, now = getuid();
    bool same = (real == keep || real == now) && (effective == keep || effective == now) &&
                (saved == keep || saved == now);
    return same ? 0 : refuse(EPERM);
}

int getdtablesize(void) {
    long limit = sysconf(_SC_OPEN_MAX);
    return limit > 0 ? (int)limit : 256;
}

char *getcwd(char *out, size_t capacity) {
    char path[PATH_MAX];
    if (out != NULL && capacity == 0) { errno = EINVAL; return NULL; }
    if (realpath(".", path) == NULL) return NULL;
    size_t size = strlen(path) + 1;
    if (capacity != 0 && size > capacity) { errno = ERANGE; return NULL; }
    if (out == NULL) out = malloc(capacity != 0 ? capacity : size);
    if (out != NULL) memcpy(out, path, size);
    return out;
}

int mkstemp(char *template) {
    static const char letters[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    static unsigned turn;
    size_t size = strlen(template);
    if (size < 6 || strcmp(template + size - 6, "XXXXXX") != 0) return refuse(EINVAL);
    for (unsigned attempt = 0; attempt < 128; ++attempt) {
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        uint32_t seed = (uint32_t)now.tv_nsec ^ (uint32_t)getpid() << 12 ^
                        __atomic_add_fetch(&turn, 1, __ATOMIC_RELAXED) * 2654435761U;
        for (unsigned i = 0; i < 6; ++i) {
            seed = seed * 1664525U + 1013904223U;
            template[size - 6 + i] = letters[(seed >> 16) % (sizeof(letters) - 1)];
        }
        int file = open(template, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (file >= 0 || errno != EEXIST) return file;
    }
    return refuse(EEXIST);
}

ssize_t sendfile(int out, int in, off_t *offset, size_t count) {
    char buffer[8192];
    off_t before = 0;
    if (offset != NULL) {
        before = lseek(in, 0, SEEK_CUR);
        if (before < 0 || lseek(in, *offset, SEEK_SET) < 0) return -1;
    }
    size_t sent = 0;
    bool failed = false;
    while (sent < count && !failed) {
        size_t part = count - sent < sizeof(buffer) ? count - sent : sizeof(buffer);
        ssize_t size = read(in, buffer, part);
        failed = size < 0;
        if (size <= 0) break;
        ssize_t written = 0;
        while (written < size) {
            ssize_t step = write(out, buffer + written, (size_t)(size - written));
            if (step <= 0) { failed = true; break; }
            written += step;
        }
        sent += (size_t)written;
        /* Unsent bytes go back to the file. */
        if (written < size) { int saved = errno; lseek(in, (off_t)(written - size), SEEK_CUR); errno = saved; }
    }
    int saved = errno;
    if (offset != NULL) { *offset += (off_t)sent; lseek(in, before, SEEK_SET); }
    errno = saved;
    return failed && sent == 0 ? -1 : (ssize_t)sent;
}

/* Naming a thread only helps debuggers. */
int prctl(int option, ...) { return option == PR_SET_NAME ? 0 : refuse(EINVAL); }

int setitimer(__itimer_which_t which, const struct itimerval *next, struct itimerval *previous) {
    (void)which;
    if (previous != NULL) memset(previous, 0, sizeof(*previous));
    bool stops = next == NULL || (next->it_value.tv_sec == 0 && next->it_value.tv_usec == 0);
    return stops ? 0 : refuse(EINVAL);
}

clock_t clock(void) {
    struct timespec used;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &used) != 0) return (clock_t)-1;
    return (clock_t)((uint32_t)used.tv_sec * 1000000U + (uint32_t)used.tv_nsec / 1000U);
}

int clock_getres(clockid_t id, struct timespec *resolution) {
    struct timespec now;
    if (clock_gettime(id, &now) != 0) return -1;
    if (resolution != NULL) *resolution = (struct timespec){0, 1};
    return 0;
}

int getrusage(__rusage_who_t who, struct rusage *usage) {
    memset(usage, 0, sizeof(*usage));
    if (who != RUSAGE_SELF) return who == RUSAGE_CHILDREN ? 0 : refuse(EINVAL);
    struct timespec used;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &used) != 0) return -1;
    usage->ru_utime.tv_sec = used.tv_sec;
    usage->ru_utime.tv_usec = used.tv_nsec / 1000;
    return 0;
}

int nanosleep(const struct timespec *request, struct timespec *left) {
    if (request->tv_sec < 0 || request->tv_nsec < 0 || request->tv_nsec > 999999999) return refuse(EINVAL);
    struct timespec now, end;
    clock_gettime(CLOCK_MONOTONIC, &now);
    end.tv_sec = now.tv_sec > LONG_MAX - 1 - request->tv_sec ? LONG_MAX - 1 : now.tv_sec + request->tv_sec;
    end.tv_nsec = now.tv_nsec + request->tv_nsec;
    if (end.tv_nsec > 999999999) { end.tv_nsec -= 1000000000; ++end.tv_sec; }
    for (;;) {
        long seconds = end.tv_sec - now.tv_sec, nanoseconds = end.tv_nsec - now.tv_nsec;
        if (nanoseconds < 0) { nanoseconds += 1000000000; --seconds; }
        if (seconds < 0 || (seconds == 0 && nanoseconds == 0)) return 0;
        unsigned part = seconds > 0 ? 999999U : (unsigned)(nanoseconds + 999) / 1000U;
        if (part > 999999U) part = 999999U;
        int result = usleep(part), error = errno;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (result != 0 && error == EINTR) {
            seconds = end.tv_sec - now.tv_sec; nanoseconds = end.tv_nsec - now.tv_nsec;
            if (nanoseconds < 0) { nanoseconds += 1000000000; --seconds; }
            if (seconds < 0) return 0;
            if (left != NULL) *left = (struct timespec){seconds, nanoseconds};
            return refuse(EINTR);
        }
    }
}

unsigned sleep(unsigned seconds) {
    struct timespec left = {(time_t)(seconds > INT_MAX ? INT_MAX : seconds), 0};
    if (nanosleep(&left, &left) == 0) return 0;
    return (unsigned)left.tv_sec + (left.tv_nsec >= 500000000);
}

#ifdef __ANDROID__
int tkill(int thread, int number) { return (int)syscall(__NR_tkill, thread, number); }
#endif

int pthread_equal(pthread_t a, pthread_t b) { return a == b; }

int pthread_sigmask(int how, const sigset_t *next, sigset_t *previous) {
    int saved = errno, result = sigprocmask(how, next, previous) == 0 ? 0 : errno;
    errno = saved;
    return result;
}

/* An app's threads always run with the default policy. */
static int check_policy(int policy, const struct sched_param *parameters) {
    if (policy != SCHED_OTHER) return EPERM;
    return parameters->sched_priority == 0 ? 0 : EINVAL;
}
int pthread_setschedparam(pthread_t thread, int policy, const struct sched_param *parameters) {
    (void)thread;
    return check_policy(policy, parameters);
}
int pthread_getschedparam(pthread_t thread, int *policy, struct sched_param *parameters) {
    (void)thread;
    *policy = SCHED_OTHER;
    memset(parameters, 0, sizeof(*parameters));
    return 0;
}
/* Android accepts any value here and applies it, or fails to, when the thread starts. */
int pthread_attr_setschedpolicy(pthread_attr_t *attributes, int policy) {
    (void)attributes; (void)policy;
    return 0;
}
int pthread_attr_setschedparam(pthread_attr_t *attributes, const struct sched_param *parameters) {
    (void)attributes; (void)parameters;
    return 0;
}

int __cxa_atexit(void (*function)(void *), void *argument, void *library);
int atexit(void (*function)(void)) {
    return __cxa_atexit((void (*)(void *))(uintptr_t)function, NULL, NULL);
}

/* pthread_cleanup_push() and pthread_cleanup_pop(). Handlers left over when a thread
 * ends run from a key destructor, after the frame that pushed them is gone, so each
 * one is kept on the heap and not in the caller's record. */
struct cleanup { struct cleanup *previous; void (*routine)(void *); void *argument; };
static pthread_key_t cleanup_key;
static pthread_once_t cleanup_once = PTHREAD_ONCE_INIT;

static void run_cleanups(void *top) {
    for (struct cleanup *item = top, *previous; item != NULL; item = previous) {
        previous = item->previous;
        item->routine(item->argument);
        free(item);
    }
}
static void create_cleanup_key(void) { pthread_key_create(&cleanup_key, run_cleanups); }

void __pthread_cleanup_push(__pthread_cleanup_t *record, void (*routine)(void *), void *argument) {
    (void)record;
    pthread_once(&cleanup_once, create_cleanup_key);
    struct cleanup *item = malloc(sizeof(*item));
    if (item == NULL) abort(); /* Losing a handler could leave a lock held for good. */
    *item = (struct cleanup){pthread_getspecific(cleanup_key), routine, argument};
    pthread_setspecific(cleanup_key, item);
}
void __pthread_cleanup_pop(__pthread_cleanup_t *record, int execute) {
    (void)record;
    struct cleanup *item = pthread_getspecific(cleanup_key);
    if (item == NULL) return;
    pthread_setspecific(cleanup_key, item->previous);
    struct cleanup last = *item;
    free(item);
    if (execute) last.routine(last.argument);
}
