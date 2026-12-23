/* ARM32 bionic FILE descriptor/status views backed by native streams.
 * Source ABI: android-4.1.1_r1/libc/include/stdio.h (__sFILE, 84 bytes).
 * The C++ basic_file wrapper in the source reads signed _file at offset14.
 * No native pointers or native buffered state are copied into guest memory.
 */
#include "sr_marshal.h"
#include "sr_hle.h"
#include "sr_hle_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define FILE_READ 4U
#define FILE_WRITE 8U
#define FILE_READ_WRITE 16U
#define FILE_EOF 32U
#define FILE_ERROR 64U
#define FILE_APPEND 256U

struct file_view {
    FILE *host;
    struct file_view *next_at_bucket;
    _Atomic uint32_t guest;
    uint16_t flags;
    int16_t descriptor;
    uint8_t process;
};

static struct file_view files[SR_MARSHAL_HANDLE_CAPACITY];
#define FILE_VIEW_BUCKETS 4096U
#define FILE_VIEW_SHARDS 64U
static struct file_view *file_views_by_address[FILE_VIEW_BUCKETS];
static pthread_mutex_t file_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t file_view_locks[FILE_VIEW_SHARDS];
static pthread_once_t file_view_once = PTHREAD_ONCE_INIT;
struct line_buffer { void *host; uint8_t *window; uint32_t guest, capacity; };
static struct line_buffer lines[SR_MARSHAL_HANDLE_CAPACITY];

static void reject(struct sr_marshal_frame *frame, uint32_t reason) {
    if (frame != NULL && !frame->status) frame->status = reason;
}

static void image(const struct file_view *entry, uint8_t bytes[SR_MARSHAL_FILE_BYTES]) {
    memset(bytes, 0, SR_MARSHAL_FILE_BYTES);
    memcpy(bytes + 12, &entry->flags, 2);
    memcpy(bytes + 14, &entry->descriptor, 2);
}

static unsigned file_view_bucket(uint32_t guest) {
    return ((guest >> 2) ^ (guest >> 14)) & (FILE_VIEW_BUCKETS - 1U);
}

static void file_view_initialize(void) {
    for (unsigned i = 0; i < FILE_VIEW_SHARDS; ++i)
        if (pthread_mutex_init(&file_view_locks[i], NULL) != 0) abort();
}

static pthread_mutex_t *lock_file_view(uint32_t guest) {
    pthread_once(&file_view_once, file_view_initialize);
    pthread_mutex_t *lock = &file_view_locks[file_view_bucket(guest) % FILE_VIEW_SHARDS];
    pthread_mutex_lock(lock);
    return lock;
}

/* Hold the address shard while accessing its index. The global lock orders
   registry mutations and reverse lookups by host FILE. */
static struct file_view **address_slot(uint32_t guest) {
    unsigned bucket = file_view_bucket(guest);
    struct file_view **slot = &file_views_by_address[bucket];
    while (*slot != NULL && (*slot)->guest != guest) slot = &(*slot)->next_at_bucket;
    return slot;
}

static struct file_view *find(uint32_t guest) {
    return *address_slot(guest);
}

/* Caller holds file_lock. A stream may have both an old opaque token and a
   checked FILE view; destruction invalidates every representation. */
static void forget(struct sr_marshal_frame *frame, void *host) {
    for (unsigned i = 0; i < SR_MARSHAL_HANDLE_CAPACITY; ++i) {
        if (files[i].host != host) continue;
        pthread_mutex_t *view_lock = lock_file_view(files[i].guest);
        if (frame && frame->window && sr_rt_window_writable(files[i].guest, SR_MARSHAL_FILE_BYTES))
            memset(frame->window + files[i].guest, 0, SR_MARSHAL_FILE_BYTES);
        *address_slot(files[i].guest) = files[i].next_at_bucket;
        files[i].guest = 0;
        files[i].host = NULL;
        pthread_mutex_unlock(view_lock);
    }
    for (unsigned i = 0; i < SR_MARSHAL_HANDLE_CAPACITY; ++i) {
        if (lines[i].host != host) continue;
        if (lines[i].window == sr_rt_window_base()) sr_rt_heap_free(lines[i].guest);
        memset(&lines[i], 0, sizeof(lines[i]));
    }
    sr_marshal_handle_forget(host, SR_HANDLE_FILE);
}

static int validate(struct sr_marshal_frame *frame, const struct file_view *entry) {
    if (frame == NULL || frame->window == NULL ||
        !sr_rt_window_readable(entry->guest, SR_MARSHAL_FILE_BYTES) ||
        !sr_rt_window_writable(entry->guest, SR_MARSHAL_FILE_BYTES)) {
        reject(frame, SR_TRAP_WINDOW_RANGE); return -1;
    }
    uint8_t expected[SR_MARSHAL_FILE_BYTES]; image(entry, expected);
    if (memcmp(frame->window + entry->guest, expected, sizeof(expected)) != 0) {
        reject(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return -1;
    }
    return 0;
}

/* Caller holds the address shard. The view flags are an advisory snapshot (the guest's
   own feof/ferror imports still lock the stream), so read them unlocked: a
   stream locked by a long read elsewhere must not stall every file call. */
static void refresh(struct sr_marshal_frame *frame, struct file_view *entry) {
    entry->flags &= ~(FILE_EOF | FILE_ERROR);
    if (feof_unlocked(entry->host)) entry->flags |= FILE_EOF;
    if (ferror_unlocked(entry->host)) entry->flags |= FILE_ERROR;
    uint8_t bytes[SR_MARSHAL_FILE_BYTES]; image(entry, bytes);
    memcpy(frame->window + entry->guest, bytes, sizeof(bytes));
}

static int bind(struct sr_marshal_frame *frame, uint32_t guest, FILE *host, int process) {
    int fd = fileno(host);
    if (fd < -1 || fd > INT16_MAX) {
        reject(frame, SR_TRAP_HANDLE_INVALID); return -1;
    }
    /* fmemopen/funopen streams have no descriptor. Their native FILE still
       owns all stdio operations; LP32 bionic represents that case with -1.
       Query stream access instead of inventing an fd or probing with I/O. */
    int readable = __freadable(host), writable = __fwritable(host);
    if (!readable && !writable) {
        reject(frame, SR_TRAP_HANDLE_INVALID); return -1;
    }
    uint16_t flags = readable && writable ? FILE_READ_WRITE : readable ? FILE_READ : FILE_WRITE;
    if (fd >= 0) {
        int mode = fcntl(fd, F_GETFL);
        if (mode < 0) { reject(frame, SR_TRAP_HANDLE_INVALID); return -1; }
        if (mode & O_APPEND) flags |= FILE_APPEND;
    }
    for (unsigned i = 0; i < SR_MARSHAL_HANDLE_CAPACITY; ++i) {
        if (files[i].host == NULL) {
            pthread_mutex_t *view_lock = lock_file_view(guest);
            files[i].host = host;
            files[i].next_at_bucket = NULL;
            files[i].guest = guest;
            files[i].flags = flags;
            files[i].descriptor = (int16_t)fd;
            files[i].process = (uint8_t)process;
            *address_slot(guest) = &files[i];
            refresh(frame, &files[i]);
            pthread_mutex_unlock(view_lock);
            return 0;
        }
    }
    reject(frame, SR_TRAP_HANDLE_INVALID); return -1;
}

static uint32_t create(struct sr_marshal_frame *frame, void *host, int owned) {
    uint32_t guest = sr_rt_heap_malloc(SR_MARSHAL_FILE_BYTES);
    if (guest == 0 || frame == NULL || frame->window == NULL ||
        !sr_rt_window_writable(guest, SR_MARSHAL_FILE_BYTES)) {
        if (guest) sr_rt_heap_free(guest);
        if (owned) fclose(host);
        reject(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    int status = bind(frame, guest, host, 0);
    if (status != 0) {
        sr_rt_heap_free(guest);
        if (owned) fclose(host);
        return 0;
    }
    return guest;
}

uint32_t sr_rt_marshal_file_line_reserve(struct sr_marshal_frame *frame,
                                         void *host, uint32_t bytes) {
    if (!frame || frame->status || !host || !bytes || bytes > (UINT32_C(1) << 20) ||
        !frame->window || frame->window != sr_rt_window_base()) {
        reject(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    pthread_mutex_lock(&file_lock);
    struct line_buffer *entry = NULL, *unused = NULL;
    for (unsigned i = 0; i < SR_MARSHAL_HANDLE_CAPACITY; ++i) {
        if (lines[i].host == host && lines[i].window == frame->window) entry = &lines[i];
        if (!lines[i].host && !unused) unused = &lines[i];
    }
    if (!entry) entry = unused;
    uint32_t result = 0;
    if (!entry) { errno = EMFILE; goto done; }
    if (entry->capacity < bytes) {
        uint32_t capacity = (bytes + 2047U) & ~UINT32_C(2047);
        uint32_t allocated = sr_rt_heap_malloc(capacity);
        if (!allocated) { errno = ENOMEM; goto done; }
        if (!sr_rt_window_writable(allocated, capacity)) {
            sr_rt_heap_free(allocated); reject(frame, SR_TRAP_WINDOW_RANGE); goto done;
        }
        if (entry->guest) sr_rt_heap_free(entry->guest);
        *entry = (struct line_buffer){host,frame->window,allocated,capacity};
    }
    if (!sr_rt_window_writable(entry->guest, bytes)) reject(frame, SR_TRAP_WINDOW_RANGE);
    else result = entry->guest;
done:
    pthread_mutex_unlock(&file_lock);
    return result;
}

/* Guest-owned streams: android-4.1.1_r1 __sFILE followed by its __sfileext. */
#define FILE_LINE_BUFFERED 1U
#define FILE_UNBUFFERED 2U
#define FILE_OWNS_BUFFER 0x80U
#define FILE_PLAIN_BUFFER 0x800U
#define FILE_OFFSET_KNOWN 0x1000U
#define FILE_DEFAULT_BUFFER 1024U
#define FILE_EXTENSION_BYTES 28U
enum {
    AT_P = 0, AT_R = 4, AT_W = 8, AT_FLAGS = 12, AT_DESCRIPTOR = 14, AT_BUFFER = 16,
    AT_BUFFER_SIZE = 20, AT_LINE_SIZE = 24, AT_COOKIE = 28, AT_CALLBACKS = 32,
    AT_EXTENSION = 48, AT_UR = 60, AT_UNGET = 64, AT_ONE_BYTE = 67
};

static _Atomic uint32_t guest_stdio;
struct guest_stream { uint32_t guest; struct guest_stream *next; };
static struct guest_stream *guest_streams;

static uint32_t get32(const uint8_t *at) { uint32_t v; memcpy(&v, at, 4); return v; }
static void put32(uint8_t *at, uint32_t v) { memcpy(at, &v, 4); }
static uint16_t get16(const uint8_t *at) { uint16_t v; memcpy(&v, at, 2); return v; }
static void put16(uint8_t *at, uint16_t v) { memcpy(at, &v, 2); }

int sr_rt_marshal_file_adopt_stdio(uint32_t guest_sf) {
    if (guest_sf == 0 || (guest_sf & 3U) != 0) return EINVAL;
    uint32_t previous = 0;
    return atomic_compare_exchange_strong(&guest_stdio, &previous, guest_sf) ||
        previous == guest_sf ? 0 : EEXIST;
}

int sr_marshal_file_guest_owned(struct sr_marshal_frame *frame, uint32_t guest) {
    return atomic_load(&guest_stdio) != 0 && guest != 0 && (guest & 3U) == 0 &&
        (guest & UINT32_C(0xff000000)) != SR_MARSHAL_HANDLE_MAGIC &&
        frame != NULL && frame->window != NULL &&
        sr_rt_window_readable(guest, SR_MARSHAL_FILE_BYTES) &&
        sr_rt_window_writable(guest, SR_MARSHAL_FILE_BYTES);
}

/* Like bionic's __sfp: a stream whose flags the guest's fclose cleared is
   free again. Caller holds file_lock. */
static uint32_t claim_stream(struct sr_marshal_frame *frame) {
    for (struct guest_stream *s = guest_streams; s != NULL; s = s->next)
        if (get16(frame->window + s->guest + AT_FLAGS) == 0) return s->guest;
    struct guest_stream *s = malloc(sizeof(*s));
    uint32_t guest = s ? sr_rt_heap_malloc(SR_MARSHAL_FILE_BYTES + FILE_EXTENSION_BYTES) : 0;
    if (guest == 0 || !sr_rt_window_writable(guest, SR_MARSHAL_FILE_BYTES + FILE_EXTENSION_BYTES)) {
        if (guest) sr_rt_heap_free(guest);
        free(s); errno = ENOMEM; return 0;
    }
    *s = (struct guest_stream){guest, guest_streams};
    guest_streams = s;
    return guest;
}

/* Hand the opened file to the guest and drop the native FILE, so a guest
   close(fd) never closes a descriptor a native stream still owns. */
static uint32_t create_guest_stream(struct sr_marshal_frame *frame, FILE *host, uint32_t table) {
    int readable = __freadable(host), writable = __fwritable(host), source = fileno(host);
    int mode = source < 0 ? -1 : fcntl(source, F_GETFL);
    int inherited = source < 0 ? -1 : fcntl(source, F_GETFD);
    int fd = mode < 0 || inherited < 0 ? -1 :
        fcntl(source, inherited & FD_CLOEXEC ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
    int saved = errno;
    fclose(host);
    errno = saved;
    if (fd < 0) return 0;
    uint32_t guest = 0;
    if (fd > INT16_MAX) errno = EMFILE;
    else if (frame == NULL || frame->window == NULL ||
             !sr_rt_window_readable(table, SR_MARSHAL_FILE_BYTES)) reject(frame, SR_TRAP_WINDOW_RANGE);
    else guest = claim_stream(frame);
    if (guest == 0) { saved = errno; close(fd); errno = saved; return 0; }
    uint16_t flags = readable && writable ? FILE_READ_WRITE : readable ? FILE_READ : FILE_WRITE;
    if (mode & O_APPEND) { flags |= FILE_APPEND; (void)lseek(fd, 0, SEEK_END); }
    uint8_t *at = frame->window + guest;
    memset(at, 0, SR_MARSHAL_FILE_BYTES + FILE_EXTENSION_BYTES);
    put16(at + AT_FLAGS, flags);
    put16(at + AT_DESCRIPTOR, (uint16_t)fd);
    put32(at + AT_COOKIE, guest);
    memcpy(at + AT_CALLBACKS, frame->window + table + AT_CALLBACKS, 16);
    put32(at + AT_EXTENSION, guest + SR_MARSHAL_FILE_BYTES);
    errno = saved;
    return guest;
}

static int write_all(int fd, const uint8_t *bytes, uint32_t count) {
    while (count != 0) {
        ssize_t done = write(fd, bytes, count);
        if (done < 0 && errno == EINTR) continue;
        if (done <= 0) return -1;
        bytes += done; count -= (uint32_t)done;
    }
    return 0;
}

/* Move the descriptor to the stream's logical position: write out pending
   output and give back input the guest buffered but has not consumed. */
static int settle(struct sr_marshal_frame *frame, uint32_t guest) {
    uint8_t *at = frame->window + guest;
    uint16_t flags = get16(at + AT_FLAGS);
    int fd = (int16_t)get16(at + AT_DESCRIPTOR);
    uint32_t base = get32(at + AT_BUFFER), next = get32(at + AT_P), extension = get32(at + AT_EXTENSION);
    int status = 0;
    if ((flags & FILE_WRITE) && base != 0 && next > base) {
        if (!sr_rt_window_readable(base, next - base)) { reject(frame, SR_TRAP_WINDOW_RANGE); return -1; }
        status = write_all(fd, frame->window + base, next - base);
        if (status != 0) flags |= FILE_ERROR;
    }
    if (flags & FILE_READ) {
        int64_t unread = (int32_t)get32(at + AT_R);
        if (extension != 0) {
            if (!sr_rt_window_writable(extension, 8)) { reject(frame, SR_TRAP_WINDOW_RANGE); return -1; }
            uint32_t pushed = get32(frame->window + extension);
            if (pushed != 0) {
                unread += (int32_t)get32(at + AT_UR);
                if (pushed != guest + AT_UNGET) sr_rt_heap_free(pushed);
                put32(frame->window + extension, 0);
            }
        }
        if (unread > 0 && lseek(fd, -unread, SEEK_CUR) < 0) {
            /* A pipe cannot take its buffered input back. */
            reject(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return -1;
        }
    }
    put32(at + AT_P, base); put32(at + AT_R, 0); put32(at + AT_UR, 0);
    put32(at + AT_W, (flags & FILE_WRITE) && !(flags & (FILE_LINE_BUFFERED | FILE_UNBUFFERED)) ?
        get32(at + AT_BUFFER_SIZE) : 0);
    if (flags & FILE_READ_WRITE) {
        /* Neither direction is active; the guest's next access selects one. */
        flags &= ~(FILE_READ | FILE_WRITE);
        put32(at + AT_W, 0); put32(at + AT_LINE_SIZE, 0);
    }
    put16(at + AT_FLAGS, flags & ~FILE_OFFSET_KNOWN);
    return status;
}

void *sr_marshal_file_lend(struct sr_marshal_frame *frame, uint32_t guest) {
    uint16_t flags = get16(frame->window + guest + AT_FLAGS);
    if (flags == 0) { errno = EBADF; return NULL; }
    if (settle(frame, guest) != 0) return NULL;
    int fd = fcntl((int16_t)get16(frame->window + guest + AT_DESCRIPTOR), F_DUPFD_CLOEXEC, 0);
    if (fd < 0) return NULL;
    const char *mode = flags & FILE_READ_WRITE ? (flags & FILE_APPEND ? "a+" : "r+") :
        flags & FILE_READ ? "r" : flags & FILE_APPEND ? "a" : "w";
    FILE *host = fdopen(fd, mode);
    if (host == NULL) { int saved = errno; close(fd); errno = saved; }
    return host;
}

int sr_marshal_file_return(struct sr_marshal_frame *frame, uint32_t guest, void *host) {
    uint8_t *at = frame->window + guest;
    uint16_t set = 0;
    int descriptor = (int16_t)get16(at + AT_DESCRIPTOR), status = 0, saved = errno;
    if (__fwritable(host) && fflush(host) != 0) { status = -1; saved = errno; }
    if (ferror(host)) set |= FILE_ERROR;
    if (feof(host)) set |= FILE_EOF;
    off_t position = ftello(host);
    if (fclose(host) != 0 && status == 0) { status = -1; saved = errno; }
    if (status != 0) set |= FILE_ERROR;
    if (position >= 0) (void)lseek(descriptor, position, SEEK_SET);
    if (sr_rt_window_writable(guest, SR_MARSHAL_FILE_BYTES))
        put16(at + AT_FLAGS, (uint16_t)((get16(at + AT_FLAGS) & ~FILE_EOF) | set));
    else reject(frame, SR_TRAP_WINDOW_RANGE);
    errno = saved;
    return status;
}

int sr_marshal_file_guest_setvbuf(struct sr_marshal_frame *frame, uint32_t guest,
                                  uint32_t buffer, int mode, uint32_t size) {
    uint8_t *at = frame->window + guest;
    if ((mode != _IOFBF && mode != _IOLBF && mode != _IONBF) ||
        (mode != _IONBF && size > INT32_MAX)) return -1;
    if (get16(at + AT_FLAGS) == 0) { errno = EBADF; return -1; }
    int status = settle(frame, guest);
    if (frame->status) return -1;
    uint16_t flags = get16(at + AT_FLAGS);
    if (flags & FILE_OWNS_BUFFER) sr_rt_heap_free(get32(at + AT_BUFFER));
    flags &= ~(FILE_LINE_BUFFERED | FILE_UNBUFFERED | FILE_OWNS_BUFFER | FILE_EOF);
    flags |= FILE_PLAIN_BUFFER;
    if (mode != _IONBF && (buffer == 0 || size == 0)) {
        if (size == 0) size = FILE_DEFAULT_BUFFER;
        buffer = sr_rt_heap_malloc(size);
        if (buffer != 0) flags |= FILE_OWNS_BUFFER;
        else { status = -1; mode = _IONBF; }
    }
    if (mode == _IONBF) { flags |= FILE_UNBUFFERED; buffer = guest + AT_ONE_BYTE; size = 1; }
    if (mode == _IOLBF) flags |= FILE_LINE_BUFFERED;
    put32(at + AT_P, buffer); put32(at + AT_BUFFER, buffer); put32(at + AT_BUFFER_SIZE, size);
    put32(at + AT_LINE_SIZE, mode == _IOLBF && (flags & FILE_WRITE) ? 0U - size : 0);
    put32(at + AT_W, mode == _IOFBF && (flags & FILE_WRITE) ? size : 0);
    put16(at + AT_FLAGS, flags);
    return status;
}

int sr_rt_marshal_cpu_file(const char *path, const char *mode, void **host) {
    FILE *file = NULL;
    const bool answered = sr_hle_open_cpu_file(path, mode, &file);
    *host = file;
    return answered;
}

uint32_t sr_rt_marshal_file_create(struct sr_marshal_frame *frame, void *host) {
    if (host == NULL) return 0;
    const uint32_t table = atomic_load(&guest_stdio);
    pthread_mutex_lock(&file_lock);
    uint32_t guest = table ? create_guest_stream(frame, host, table) : create(frame, host, 1);
    pthread_mutex_unlock(&file_lock);
    return guest;
}

uint32_t sr_rt_marshal_file_borrow(struct sr_marshal_frame *frame, void *host) {
    if (host == NULL) return 0;
    pthread_mutex_lock(&file_lock);
    uint32_t guest = 0;
    for (unsigned i = 0; i < SR_MARSHAL_HANDLE_CAPACITY; ++i) {
        if (files[i].host != host) continue;
        pthread_mutex_t *view_lock = lock_file_view(files[i].guest);
        if (validate(frame, &files[i]) == 0) {
            refresh(frame, &files[i]); guest = files[i].guest;
        }
        pthread_mutex_unlock(view_lock);
        pthread_mutex_unlock(&file_lock);
        return guest;
    }
    /* Old opaque FILE tokens retain their identity. New native streams need
       a checked FILE view because game code may inspect descriptor/status. */
    guest = sr_marshal_handle_find(host, SR_HANDLE_FILE);
    if (!guest) guest = create(frame, host, 0);
    pthread_mutex_unlock(&file_lock);
    return guest;
}

int sr_rt_marshal_file_close(void *host) {
    if (host != NULL) {
        struct sr_marshal_frame frame = {.window=sr_rt_window_base()};
        pthread_mutex_lock(&file_lock);
        forget(&frame, host);
        pthread_mutex_unlock(&file_lock);
    }
    /* fclose destroys the stream even when its final flush fails. */
    return fclose(host);
}

void *sr_marshal_file_resolve_view(struct sr_marshal_frame *frame, uint32_t guest,
                                   struct file_view **view) {
    *view = NULL;
    if (guest == 0) return NULL;
    /* Retain the existing opaque handle contract for old callers/tests. */
    if ((guest & UINT32_C(0xff000000)) == SR_MARSHAL_HANDLE_MAGIC) {
        void *host = sr_marshal_handle_resolve(guest, SR_HANDLE_FILE);
        if (host == NULL) reject(frame, SR_TRAP_HANDLE_INVALID);
        return host;
    }
    pthread_mutex_t *view_lock = lock_file_view(guest);
    struct file_view *entry = find(guest);
    FILE *host = entry != NULL && validate(frame, entry) == 0 ? entry->host : NULL;
    if (entry == NULL) reject(frame, SR_TRAP_HANDLE_INVALID);
    if (host != NULL) *view = entry;
    pthread_mutex_unlock(view_lock);
    return host;
}

void *sr_rt_marshal_file_resolve(struct sr_marshal_frame *frame, uint32_t guest) {
    struct file_view *view;
    return sr_marshal_file_resolve_view(frame, guest, &view);
}

void sr_marshal_file_refresh_view(struct sr_marshal_frame *frame, uint32_t guest,
                                  struct file_view *view) {
    if (view == NULL) return; /* An opaque legacy token has no view. */
    pthread_mutex_t *view_lock = lock_file_view(guest);
    /* A concurrently closed slot can be reused under a different shard.
     * Only its atomic address can be read until identity is confirmed. */
    if (atomic_load_explicit(&view->guest, memory_order_relaxed) != guest)
        reject(frame, SR_TRAP_HANDLE_INVALID);
    else if (validate(frame, view) == 0)
        refresh(frame, view);
    pthread_mutex_unlock(view_lock);
}

void sr_rt_marshal_file_sync(struct sr_marshal_frame *frame, uint32_t guest) {
    if (guest == 0 || (guest & UINT32_C(0xff000000)) == SR_MARSHAL_HANDLE_MAGIC) return;
    pthread_mutex_t *view_lock = lock_file_view(guest);
    struct file_view *entry = find(guest);
    if (entry != NULL && validate(frame, entry) == 0) refresh(frame, entry);
    else if (entry == NULL) reject(frame, SR_TRAP_HANDLE_INVALID);
    pthread_mutex_unlock(view_lock);
}

int sr_rt_marshal_file_release(struct sr_marshal_frame *frame, uint32_t guest) {
    if ((guest & UINT32_C(0xff000000)) == SR_MARSHAL_HANDLE_MAGIC) {
        void *host = sr_marshal_handle_resolve(guest, SR_HANDLE_FILE);
        if (host == NULL || sr_marshal_handle_release(guest, SR_HANDLE_FILE) != 0) {
            reject(frame, SR_TRAP_HANDLE_INVALID); return -1;
        }
        pthread_mutex_lock(&file_lock);
        forget(frame, host);
        pthread_mutex_unlock(&file_lock);
        return 0;
    }
    pthread_mutex_lock(&file_lock);
    pthread_mutex_t *view_lock = lock_file_view(guest);
    struct file_view *entry = find(guest);
    int status = -1;
    FILE *host = NULL;
    if (entry != NULL && validate(frame, entry) == 0) {
        /* Keep the small guest allocation as a tombstone, but reuse the
           registry slot. Closed addresses are never returned by a later open. */
        host = entry->host;
        status = 0;
    } else reject(frame, SR_TRAP_HANDLE_INVALID);
    pthread_mutex_unlock(view_lock);
    if (host != NULL) forget(frame, host);
    pthread_mutex_unlock(&file_lock);
    return status;
}

int sr_rt_marshal_file_prebind(uint8_t *window, uint32_t guest) {
    struct sr_marshal_frame frame = {.window=window};
    uint64_t high = (uint64_t)guest + 3U * SR_MARSHAL_FILE_BYTES;
    if (guest == 0 || high > UINT32_MAX ||
        !sr_rt_window_writable(guest, 3U * SR_MARSHAL_FILE_BYTES)) return EFAULT;
    pthread_mutex_lock(&file_lock);
    for (unsigned i = 0; i < 3 && !frame.status; ++i) {
        uint32_t at = guest + i * SR_MARSHAL_FILE_BYTES;
        pthread_mutex_t *view_lock = lock_file_view(at);
        struct file_view *entry = find(at);
        if (entry != NULL) { if (validate(&frame, entry) == 0) refresh(&frame, entry); }
        pthread_mutex_unlock(view_lock);
        if (entry == NULL) (void)bind(&frame, at, i == 0 ? stdin : i == 1 ? stdout : stderr, 1);
    }
    pthread_mutex_unlock(&file_lock);
    return frame.status ? EINVAL : 0;
}

/* The formatter already renders guest varargs; send those bytes to the
   actual FILE instead of silently redirecting fprintf to stdout. */
int sr_rt_marshal_file_output(struct sr_hle_frame *frame, const char *bytes, size_t length) {
    struct sr_marshal_frame marshal;
    memcpy(&marshal, frame, sizeof(marshal));
    struct file_view *view;
    FILE *host = sr_marshal_file_resolve_view(&marshal, frame->core[0], &view);
    if (host == NULL && !marshal.status) marshal.status = SR_TRAP_HANDLE_INVALID;
    if (marshal.status) { frame->status = marshal.status; return -1; }
    errno = 0;
    size_t written = fwrite(bytes, 1, length, host);
    int saved = errno;
    sr_marshal_file_refresh_view(&marshal, frame->core[0], view);
    sr_rt_marshal_sync_errno(&marshal, saved);
    frame->status = marshal.status;
    return written != length || written > INT_MAX ? -1 : (int)written;
}
