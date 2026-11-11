/* ARM32 bionic FILE descriptor/status views backed by native streams.
 * Source ABI: android-4.1.1_r1/libc/include/stdio.h (__sFILE, 84 bytes).
 * The C++ basic_file wrapper in the source reads signed _file at offset14.
 * No native pointers or native buffered state are copied into guest memory.
 */
#include "sr_marshal.h"
#include "sr_hle.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>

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

uint32_t sr_rt_marshal_file_create(struct sr_marshal_frame *frame, void *host) {
    if (host == NULL) return 0;
    pthread_mutex_lock(&file_lock);
    uint32_t guest = create(frame, host, 1);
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
