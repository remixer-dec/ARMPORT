/* Native checks of the 32-bit system functions. The build renames each one to
 * a32_<name>, so both versions exist here and can be compared. */
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wctype.h>

#define A32(result, name, ...) extern result a32_##name(__VA_ARGS__)
struct sha1 { uint32_t state[5], count[2]; uint8_t buffer[64]; };
A32(void, SHA1Init, struct sha1 *); A32(void, SHA1Update, struct sha1 *, const void *, unsigned);
A32(void, SHA1Final, uint8_t *, struct sha1 *); A32(int, __fpclassifyf, float);
A32(long, atol, const char *); A32(unsigned long long, strtoull, const char *, char **, int);
A32(div_t, div, int, int); A32(char *, strndup, const char *, size_t);
A32(void *, bsearch, const void *, const void *, size_t, size_t, int (*)(const void *, const void *));
A32(int, iswcntrl, wint_t); A32(int, iswlower, wint_t); A32(int, iswprint, wint_t); A32(int, iswpunct, wint_t);
A32(int, inet_pton, int, const char *, void *); A32(const char *, inet_ntop, int, const void *, char *, socklen_t);
A32(int, vasprintf, char **, const char *, va_list); A32(int, fscanf, FILE *, const char *, ...);
A32(int, asprintf, char **, const char *, ...); A32(int, fgetpos, FILE *, fpos_t *); A32(int, fsetpos, FILE *, const fpos_t *);
A32(int, __android_log_vprint, int, const char *, const char *, va_list);
extern char **a32_environ;
A32(char *, getenv, const char *); A32(int, setenv, const char *, const char *, int); A32(int, unsetenv, const char *);
A32(void *, mmap, void *, size_t, int, int, int, off_t); A32(int, munmap, void *, size_t);
A32(void *, mremap, void *, size_t, size_t, int, ...); A32(int, mprotect, void *, size_t, int);
A32(int, madvise, void *, size_t, int);
A32(pid_t, fork, void); A32(int, execl, const char *, const char *, ...); A32(FILE *, popen, const char *, const char *);
A32(pid_t, waitpid, pid_t, int *, int); A32(int, system, const char *); A32(struct passwd *, getpwnam, const char *);
A32(char *, getcwd, char *, size_t); A32(int, mkstemp, char *); A32(ssize_t, sendfile, int, int, off_t *, size_t);
A32(clock_t, clock, void); A32(int, getrusage, int, struct rusage *);
A32(int, nanosleep, const struct timespec *, struct timespec *); A32(unsigned, sleep, unsigned);
A32(int, pthread_sigmask, int, const sigset_t *, sigset_t *); A32(int, setresuid, uid_t, uid_t, uid_t);
A32(void, __pthread_cleanup_push, void *, void (*)(void *), void *); A32(void, __pthread_cleanup_pop, void *, int);

static char logged[1024];
int __android_log_write(int priority, const char *tag, const char *text) {
    return snprintf(logged, sizeof(logged), "%d %s %s", priority, tag, text);
}

static int compare(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static void on_alarm(int number) { (void)number; }

static void text(void) {
    struct sha1 context;
    uint8_t digest[20], million[1000];
    static const uint8_t abc[20] = {0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
                                    0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d};
    static const uint8_t many[20] = {0x34, 0xaa, 0x97, 0x3c, 0xd4, 0xc4, 0xda, 0xa4, 0xf6, 0x1e,
                                     0xeb, 0x2b, 0xdb, 0xad, 0x27, 0x31, 0x65, 0x34, 0x01, 0x6f};
    a32_SHA1Init(&context); a32_SHA1Update(&context, "ab", 2); a32_SHA1Update(&context, "c", 1);
    a32_SHA1Final(digest, &context); assert(!memcmp(digest, abc, 20));
    memset(million, 'a', sizeof(million)); a32_SHA1Init(&context);
    for (int i = 0; i < 1000; ++i) a32_SHA1Update(&context, million, sizeof(million));
    a32_SHA1Final(digest, &context); assert(!memcmp(digest, many, 20));

    assert(a32___fpclassifyf(1.0f / 0.0f) == 1 && a32___fpclassifyf(0.0f / 0.0f) == 2);
    assert(a32___fpclassifyf(1.5f) == 4 && a32___fpclassifyf(1e-42f) == 8 && a32___fpclassifyf(-0.0f) == 16);
    assert(a32_atol(" -42x") == -42 && a32_strtoull("18446744073709551615", NULL, 10) == UINT64_MAX);
    assert(a32_div(-7, 2).quot == -3 && a32_div(-7, 2).rem == -1);
    char *copy = a32_strndup("abcdef", 3); assert(!strcmp(copy, "abc")); free(copy);
    int values[9];
    for (int count = 0; count <= 9; ++count) {
        for (int i = 0; i < count; ++i) values[i] = 2 * i;
        for (int key = -1; key <= 2 * count; ++key) {
            const int *found = a32_bsearch(&key, values, (size_t)count, sizeof(int), compare);
            assert(key >= 0 && key < 2 * count && key % 2 == 0 ? found == values + key / 2 : found == NULL);
        }
    }
    for (wint_t c = 0; c < 128; ++c) {
        assert(!a32_iswcntrl(c) == !iswcntrl(c) && !a32_iswlower(c) == !iswlower(c));
        assert(!a32_iswprint(c) == !iswprint(c) && !a32_iswpunct(c) == !iswpunct(c));
    }

    static const char *const addresses[] = {
        "1.2.3.4", "255.255.255.255", "256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "", "1..2.3", "a.b.c.d",
        "::", "::1", "1::", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1::2::3", ":1", "1:",
        "::ffff:1.2.3.4", "::1.2.3.4", "fe80::1:0:0:1", "1:0:0:2:0:0:0:3", "12345::", "g::", "1:2:3:4:5:6:1.2.3.4",
        "1:2:3:4:5:6:7:1.2.3.4", "1:0:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", ":::", "::ffff:0:1"};
    for (size_t i = 0; i < sizeof(addresses) / sizeof(addresses[0]); ++i)
        for (int family = AF_INET; family != -1; family = family == AF_INET ? AF_INET6 : -1) {
            uint8_t mine[16] = {0}, theirs[16] = {0};
            char a[64] = "", b[64] = "";
            int result = inet_pton(family, addresses[i], theirs);
            if (a32_inet_pton(family, addresses[i], mine) != result || memcmp(mine, theirs, 16)) {
                fprintf(stderr, "inet_pton %s\n", addresses[i]); abort();
            }
            if (result != 1) continue;
            inet_ntop(family, theirs, b, sizeof(b));
            assert(a32_inet_ntop(family, mine, a, sizeof(a)) == a);
            if (strcmp(a, b)) { fprintf(stderr, "inet_ntop %s: %s, expected %s\n", addresses[i], a, b); abort(); }
            assert(a32_inet_ntop(family, mine, a, (socklen_t)strlen(b)) == NULL && errno == ENOSPC);
        }
    assert(a32_inet_pton(99, "1.2.3.4", values) == -1 && errno == EAFNOSUPPORT);
}

static void log_line(const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    a32___android_log_vprint(4, "tag", format, arguments);
    va_end(arguments);
}

static void stdio(void) {
    char *out;
    assert(a32_asprintf(&out, "%d-%s-%.1f", 7, "x", 2.5) == 7 && !strcmp(out, "7-x-2.5")); free(out);
    log_line("%s=%d", "a", 3); assert(!strcmp(logged, "4 tag a=3"));
    FILE *file = tmpfile();
    int a = 0, b = 0;
    fpos_t position;
    fputs("12 34", file); rewind(file);
    assert(a32_fscanf(file, "%d", &a) == 1 && a32_fgetpos(file, &position) == 0);
    assert(a32_fscanf(file, "%d", &b) == 1 && a == 12 && b == 34);
    assert(a32_fsetpos(file, &position) == 0 && a32_fscanf(file, "%d", &a) == 1 && a == 34);
    fclose(file);
}

static void environment(void) {
    assert(a32_environ != NULL && a32_environ[0] == NULL); /* Readable before the first call. */
    assert(!strcmp(a32_getenv("ARMPORT_TEST"), "from the process"));
    assert(a32_setenv("ARMPORT_TEST", "kept", 0) == 0 && !strcmp(a32_getenv("ARMPORT_TEST"), "from the process"));
    assert(a32_setenv("ARMPORT_TEST", "new", 1) == 0 && !strcmp(a32_getenv("ARMPORT_TEST"), "new"));
    assert(!strcmp(getenv("ARMPORT_TEST"), "from the process"));
    char name[32];
    for (int i = 0; i < 200; ++i) { snprintf(name, sizeof(name), "N%d", i); assert(a32_setenv(name, name, 1) == 0); }
    for (int i = 0; i < 200; ++i) { snprintf(name, sizeof(name), "N%d", i); assert(!strcmp(a32_getenv(name), name)); }
    assert(a32_unsetenv("N7") == 0 && a32_getenv("N7") == NULL && a32_getenv("N70") != NULL);
    assert(a32_setenv("a=b", "", 1) == -1 && errno == EINVAL);
    int listed = 0;
    for (char **entry = a32_environ; *entry != NULL; ++entry) listed += (*entry)[0] == 'N' && strchr(*entry, '=') != NULL;
    assert(listed >= 199);
}

static void memory(void) {
    enum { PAGE = 4096, RW = PROT_READ | PROT_WRITE, ANON = MAP_PRIVATE | MAP_ANONYMOUS };
    char *a = a32_mmap(NULL, 3 * PAGE + 1, RW, ANON, -1, 0);
    assert(a != MAP_FAILED && (uintptr_t)a % PAGE == 0);
    for (int i = 0; i < 4 * PAGE; ++i) assert(a[i] == 0);
    memset(a, 1, 4 * PAGE);
    assert(a32_madvise(a + PAGE, PAGE, MADV_DONTNEED) == 0 && a[PAGE - 1] == 1 && a[PAGE] == 0 && a[2 * PAGE] == 1);
    assert(a32_mmap(a + 2 * PAGE, PAGE, RW, ANON | MAP_FIXED, -1, 0) == a + 2 * PAGE && a[2 * PAGE] == 0);
    assert(a32_mprotect(a, 4 * PAGE, PROT_NONE) == 0 && a[0] == 1);
    static char outside[2 * PAGE];
    char *page = (char *)(((uintptr_t)outside + PAGE - 1) & ~(uintptr_t)(PAGE - 1));
    *page = 5;
    assert(a32_mprotect(page, PAGE, PROT_READ) == -1 && errno == EACCES);
    assert(a32_mmap(page, PAGE, RW, ANON | MAP_FIXED, -1, 0) == MAP_FAILED && errno == ENOMEM && *page == 5);
    /* Trimming both ends, as an aligned allocator does, keeps the middle. */
    assert(a32_munmap(a, PAGE) == 0 && a32_munmap(a + 3 * PAGE, PAGE) == 0);
    a[PAGE] = 9;
    assert(a32_mprotect(a, PAGE, RW) == -1 && a32_mprotect(a + PAGE, 2 * PAGE, RW) == 0 && a[PAGE] == 9);
    char *b = a32_mremap(a + PAGE, 2 * PAGE, 5 * PAGE, MREMAP_MAYMOVE);
    assert(b != MAP_FAILED && b[0] == 9 && b[5 * PAGE - 1] == 0 && a32_mremap(b, 5 * PAGE, PAGE, 0) == b);
    assert(a32_mremap(b, PAGE, 2 * PAGE, 0) == MAP_FAILED && errno == ENOMEM && a32_munmap(b, PAGE) == 0);

    char name[] = "/tmp/armport-libc32-XXXXXX", again[] = "/tmp/armport-libc32-XXXXXX", bad[] = "/tmp/x";
    int file = a32_mkstemp(name), other = a32_mkstemp(again);
    assert(file >= 0 && other >= 0 && strcmp(name, again) && a32_mkstemp(bad) == -1 && errno == EINVAL);
    for (int i = 0; i < 5000; ++i) { char c = (char)(i % 251); assert(write(file, &c, 1) == 1); }
    lseek(file, 17, SEEK_SET);
    unsigned char *m = a32_mmap(NULL, 5000 - PAGE, PROT_READ, MAP_PRIVATE, file, PAGE);
    assert((void *)m != MAP_FAILED && lseek(file, 0, SEEK_CUR) == 17);
    for (int i = 0; i < 5000 - PAGE; ++i) assert(m[i] == (PAGE + i) % 251);
    assert(m[5000 - PAGE] == 0 && a32_munmap(m, 5000 - PAGE) == 0);
    assert(a32_mmap(NULL, PAGE, RW, MAP_SHARED, file, 0) == MAP_FAILED && errno == ENODEV);
    assert(a32_mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE, -1, 0) == MAP_FAILED && errno == EBADF);

    off_t offset = 100;
    assert(a32_sendfile(other, file, &offset, 10000) == 4900 && offset == 5000 && lseek(file, 0, SEEK_CUR) == 17);
    unsigned char first;
    assert(lseek(other, 0, SEEK_END) == 4900 && lseek(other, 0, SEEK_SET) == 0 && read(other, &first, 1) == 1 && first == 100);
    close(file); close(other); unlink(name); unlink(again);
}

static int cleaned;
static void cleanup(void *step) { cleaned = cleaned * 10 + (int)(intptr_t)step; }
static void *leaves_handlers(void *unused) {
    char record[16];
    a32___pthread_cleanup_push(record, cleanup, (void *)1);
    a32___pthread_cleanup_push(record, cleanup, (void *)2);
    a32___pthread_cleanup_push(record, cleanup, (void *)3);
    a32___pthread_cleanup_pop(record, 0);
    pthread_exit(unused);
}

static void process(void) {
    assert(a32_fork() == -1 && errno == EAGAIN && a32_execl("/bin/true", "true", NULL) == -1);
    assert(a32_popen("true", "r") == NULL && a32_waitpid(-1, NULL, 0) == -1 && errno == ECHILD);
    assert(a32_system(NULL) == 0 && a32_getpwnam("root") == NULL);
    assert(a32_setresuid((uid_t)-1, getuid(), getuid()) == 0 && a32_setresuid(getuid() + 1, 0, 0) == -1);
    char here[4096], there[4096], *allocated = a32_getcwd(NULL, 0);
    assert(!strcmp(getcwd(here, sizeof(here)), a32_getcwd(there, sizeof(there))) && !strcmp(allocated, here));
    assert(a32_getcwd(there, 1) == NULL && errno == ERANGE); free(allocated);

    struct timespec start, end, left, wait = {0, 30000000};
    clock_gettime(CLOCK_MONOTONIC, &start);
    assert(a32_nanosleep(&wait, NULL) == 0);
    clock_gettime(CLOCK_MONOTONIC, &end);
    assert((end.tv_sec - start.tv_sec) * 1000000000LL + end.tv_nsec - start.tv_nsec >= 30000000);
    wait.tv_nsec = 1000000000; assert(a32_nanosleep(&wait, NULL) == -1 && errno == EINVAL);
    struct sigaction action = {.sa_handler = on_alarm};
    sigaction(SIGALRM, &action, NULL);
    struct itimerval timer = {.it_value = {0, 50000}};
    setitimer(ITIMER_REAL, &timer, NULL);
    wait = (struct timespec){2, 0};
    assert(a32_nanosleep(&wait, &left) == -1 && errno == EINTR && left.tv_sec == 1 && left.tv_nsec > 500000000);
    setitimer(ITIMER_REAL, &timer, NULL); assert(a32_sleep(3) == 3);
    struct rusage usage;
    assert(a32_clock() > 0 && a32_getrusage(RUSAGE_SELF, &usage) == 0);

    errno = 77; assert(a32_pthread_sigmask(99, &(sigset_t){0}, NULL) == EINVAL && errno == 77);
    pthread_t thread;
    pthread_create(&thread, NULL, leaves_handlers, NULL); pthread_join(thread, NULL);
    assert(cleaned == 21);
    a32___pthread_cleanup_push(here, cleanup, (void *)4); a32___pthread_cleanup_pop(here, 1);
    assert(cleaned == 214);
}

int main(void) {
    text(); stdio(); environment(); memory(); process();
    puts("GUEST_LIBC decision=PASS");
    return 0;
}
