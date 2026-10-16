/* Opt-in, bounded GL retention. No logcat transport, rotation or prefix acceptance. */
#ifndef SR_GL_CAPTURE_H
#define SR_GL_CAPTURE_H
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#ifndef SR_GL_CAPTURE_BUDGET
#define SR_GL_CAPTURE_BUDGET (96ULL * 1024ULL * 1024ULL)
#endif
#ifndef SR_GL_CAPTURE_WRITE
#define SR_GL_CAPTURE_WRITE write
#endif
#ifndef SR_GL_CAPTURE_SYNC
#define SR_GL_CAPTURE_SYNC fsync
#endif
static pthread_mutex_t sr_gl_file_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t sr_gl_file_once = PTHREAD_ONCE_INIT;
static int sr_gl_file_fd = -1, sr_gl_status_fd = -1, sr_gl_file_closed;
static const char *sr_gl_file_error = "NONE";
static unsigned long long sr_gl_file_rows, sr_gl_file_attempted, sr_gl_file_bytes;
static char sr_gl_stop_path[512];
static char sr_gl_status_path[512];

static int sr_gl_write_all(int fd, const char *data, size_t size, int body) {
    while (size) {
        ssize_t n = body ? SR_GL_CAPTURE_WRITE(fd, data, size) : write(fd, data, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || (size_t)n > size) return -1;
        if (body) sr_gl_file_bytes += (unsigned long long)n;
        data += n; size -= (size_t)n;
    }
    return 0;
}
static int sr_gl_file_status(const char *state) {
    char row[512], pending[544];
    int n = snprintf(row, sizeof(row),
        "SR_GL_FILE_V1 state=%s reason=%s pid=%ld rows=%llu attempted=%llu bytes=%llu budget=%llu\n",
        state, sr_gl_file_error, (long)getpid(), sr_gl_file_rows,
        sr_gl_file_attempted, sr_gl_file_bytes, (unsigned long long)SR_GL_CAPTURE_BUDGET);
    if (sr_gl_status_fd < 0 || n < 0 || (size_t)n >= sizeof(row)) return -1;
    int final = strcmp(state, "OPEN") != 0;
    int fd = sr_gl_status_fd;
    if (final) {
        if (snprintf(pending, sizeof(pending), "%s.pending", sr_gl_status_path) >= (int)sizeof(pending)) return -1;
        fd = open(pending, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) return -1;
    }
    int failed = sr_gl_write_all(fd, row, (size_t)n, 0) || SR_GL_CAPTURE_SYNC(fd);
    if (final) {
        if (close(fd)) failed = 1;
        /* OPEN remains the visible state unless every acknowledgement write
         * and sync succeeded. Never publish a partially finalized status. */
        if (!failed && rename(pending, sr_gl_status_path)) failed = 1;
    }
    if (failed) return -1;
    return 0;
}
static void sr_gl_file_finish_locked(void) {
    if (sr_gl_file_closed) return;
    if (sr_gl_file_fd >= 0) {
        if (SR_GL_CAPTURE_SYNC(sr_gl_file_fd) && !strcmp(sr_gl_file_error, "NONE")) sr_gl_file_error = "SYNC_FAILED";
        if (close(sr_gl_file_fd) && !strcmp(sr_gl_file_error, "NONE")) sr_gl_file_error = "CLOSE_FAILED";
        sr_gl_file_fd = -1;
    }
    sr_gl_file_closed = 1;
    (void)sr_gl_file_status(strcmp(sr_gl_file_error, "NONE") ? "FAILED" : "COMPLETE");
}
static void *sr_gl_file_watcher(void *unused) {
    (void)unused;
    for (;;) {
        struct timespec delay = {.tv_sec = 0, .tv_nsec = 50000000};
        while (nanosleep(&delay, &delay) && errno == EINTR) {}
        pthread_mutex_lock(&sr_gl_file_lock);
        if (access(sr_gl_stop_path, F_OK) == 0) sr_gl_file_finish_locked();
        int closed = sr_gl_file_closed;
        pthread_mutex_unlock(&sr_gl_file_lock);
        if (closed) return NULL;
    }
}
static void sr_gl_file_initialize(void) {
    char root[256], request[512], session[80], path[512];
#ifdef SR_GL_FILE_TEST
    const char *test_root = getenv("SR_GL_TEST_ROOT");
    if (!test_root || snprintf(root, sizeof(root), "%s", test_root) >= (int)sizeof(root)) return;
#else
    char package[160];
    int command = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (command < 0) return;
    ssize_t count = read(command, package, sizeof(package) - 1);
    close(command);
    if (count <= 0) return;
    package[count] = 0;
    char *suffix = strchr(package, ':'); if (suffix) *suffix = 0;
    for (const char *p = package; *p; ++p)
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '.') return;
    if (!strchr(package, '.') || strstr(package, "..")) return;
    if (snprintf(root, sizeof(root), "/data/user/%u/%s/files/sr-gl-capture",
                 (unsigned)getuid() / 100000u, package) >= (int)sizeof(root)) return;
#endif
    if (snprintf(request, sizeof(request), "%s/request", root) >= (int)sizeof(request)) return;
    int fd = open(request, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return;
    ssize_t n = read(fd, session, sizeof(session) - 1); close(fd);
    if (n <= 1 || n >= (ssize_t)sizeof(session) - 1 || session[n - 1] != '\n') return;
    session[n - 1] = 0;
    for (const char *p = session; *p; ++p)
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-') return;
    if (snprintf(path, sizeof(path), "%s/%s", root, session) >= (int)sizeof(path)) return;
    struct stat st;
    if (lstat(path, &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid()) return;
    if (snprintf(sr_gl_stop_path, sizeof(sr_gl_stop_path), "%s/stop", path) >= (int)sizeof(sr_gl_stop_path)) return;
    char body[512], status[512];
    if (snprintf(body, sizeof(body), "%s/%s.tsv", path, SR_GL_CAPTURE_IMAGE) >= (int)sizeof(body) ||
        snprintf(status, sizeof(status), "%s/%s.status", path, SR_GL_CAPTURE_IMAGE) >= (int)sizeof(status)) return;
    sr_gl_status_fd = open(status, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (sr_gl_status_fd < 0) return;
    memcpy(sr_gl_status_path, status, strlen(status) + 1);
    sr_gl_file_fd = open(body, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (sr_gl_file_fd < 0) { sr_gl_file_error = "OPEN_FAILED"; sr_gl_file_finish_locked(); return; }
    if (sr_gl_file_status("OPEN")) { sr_gl_file_error = "STATUS_FAILED"; sr_gl_file_finish_locked(); return; }
    pthread_t worker;
    int result = pthread_create(&worker, NULL, sr_gl_file_watcher, NULL);
    if (!result) result = pthread_detach(worker);
    if (result) { sr_gl_file_error = "WORKER_FAILED"; sr_gl_file_finish_locked(); }
}
static void sr_gl_capture_record(const char *format, ...) {
    const int saved_errno = errno;
    pthread_once(&sr_gl_file_once, sr_gl_file_initialize);
    pthread_mutex_lock(&sr_gl_file_lock);
    if (sr_gl_file_fd < 0 || sr_gl_file_closed) goto done;
    ++sr_gl_file_attempted;
    char message[1024], row[1200], stamp[32];
    va_list args; va_start(args, format);
    int n = vsnprintf(message, sizeof(message), format, args); va_end(args);
    struct timespec now; struct tm utc;
    if (n < 0 || (size_t)n >= sizeof(message)) { sr_gl_file_error = "ROW_TOO_LARGE"; goto fail; }
    if (clock_gettime(CLOCK_REALTIME, &now) || !gmtime_r(&now.tv_sec, &utc) ||
        !strftime(stamp, sizeof(stamp), "%m-%d %H:%M:%S", &utc)) {
        sr_gl_file_error = "CLOCK_FAILED"; goto fail;
    }
    n = snprintf(row, sizeof(row), "%s.%03ld %ld %ld I armport-sr: %s\n",
        stamp, now.tv_nsec / 1000000, (long)getpid(), (long)syscall(SYS_gettid), message);
    if (n < 0 || (size_t)n >= sizeof(row)) { sr_gl_file_error = "ROW_TOO_LARGE"; goto fail; }
    if ((unsigned long long)n > SR_GL_CAPTURE_BUDGET - sr_gl_file_bytes) { sr_gl_file_error = "STORAGE_LIMIT"; goto fail; }
    if (sr_gl_write_all(sr_gl_file_fd, row, (size_t)n, 1)) { sr_gl_file_error = "WRITE_FAILED"; goto fail; }
    ++sr_gl_file_rows; goto done;
fail:
    sr_gl_file_finish_locked();
done:
    pthread_mutex_unlock(&sr_gl_file_lock);
    errno = saved_errno;
}
#endif
