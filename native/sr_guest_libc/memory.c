/* Memory mappings for 32-bit code, which cannot hold a pointer the kernel picks.
 * A mapping is a page-aligned heap block; a private file mapping is a copy of the file. */
#include "libc32.h"
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <malloc.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum { PAGE = 4096 };

struct mapping {
    struct mapping *next;
    char *base;
    size_t pages, live;
    bool file;
    uint8_t used[]; /* One byte for each page still mapped. */
};

static struct mapping *mappings;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static size_t page_count(size_t size) { return size / PAGE + (size % PAGE != 0); }

/* The mapping that holds all of [address, address + pages), every page still mapped. */
static struct mapping *owner(const void *address, size_t pages) {
    for (struct mapping *m = mappings; m != NULL; m = m->next) {
        uintptr_t offset = (uintptr_t)address - (uintptr_t)m->base;
        if ((uintptr_t)address < (uintptr_t)m->base || offset / PAGE >= m->pages ||
            m->pages - offset / PAGE < pages) continue;
        for (size_t i = 0; i < pages; ++i)
            if (!m->used[offset / PAGE + i]) return NULL;
        return m;
    }
    return NULL;
}

static bool fill(char *out, size_t size, int file, off_t offset) {
    off_t before = lseek(file, 0, SEEK_CUR);
    if (before < 0 || lseek(file, offset, SEEK_SET) < 0) return false;
    size_t done = 0;
    bool complete = true;
    while (done < size) {
        ssize_t count = read(file, out + done, size - done);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) complete = false;
        if (count <= 0) break;
        done += (size_t)count;
    }
    int saved = errno;
    lseek(file, before, SEEK_SET);
    errno = saved;
    return complete;
}

static void discard(struct mapping *m) {
    struct mapping **link = &mappings;
    while (*link != m) link = &(*link)->next;
    *link = m->next;
    free(m->base);
    free(m);
}

static void *map(void *address, size_t size, int protection, int flags, int file, off_t offset) {
    size_t pages = page_count(size);
    bool anonymous = (flags & MAP_ANONYMOUS) != 0;
    if (size == 0 || pages > SIZE_MAX / PAGE || offset % PAGE != 0) { errno = EINVAL; return MAP_FAILED; }
    /* A copy cannot carry writes back to a file or to another process. */
    if (!anonymous && (flags & MAP_SHARED) != 0 && (protection & PROT_WRITE) != 0) {
        errno = ENODEV; return MAP_FAILED;
    }
    struct mapping *m;
    if ((flags & MAP_FIXED) != 0) {
        /* Only its own pages can be replaced, never a loaded library or a stack. */
        if ((uintptr_t)address % PAGE != 0) { errno = EINVAL; return MAP_FAILED; }
        m = owner(address, pages);
        if (m == NULL) { errno = ENOMEM; return MAP_FAILED; }
        memset(address, 0, pages * PAGE);
        if (!anonymous && !fill(address, size, file, offset)) return MAP_FAILED;
        if (!anonymous) m->file = true;
        return address;
    }
    m = malloc(sizeof(*m) + pages);
    char *base = m != NULL ? memalign(PAGE, pages * PAGE) : NULL;
    if (base == NULL) { free(m); errno = ENOMEM; return MAP_FAILED; }
    memset(base, 0, pages * PAGE);
    if (!anonymous && !fill(base, size, file, offset)) {
        int saved = errno;
        free(base); free(m);
        errno = saved;
        return MAP_FAILED;
    }
    *m = (struct mapping){.next = mappings, .base = base, .pages = pages, .live = pages, .file = !anonymous};
    memset(m->used, 1, pages);
    mappings = m;
    return base;
}

/* The heap takes a block back once its last page is unmapped. */
static void unmap(void *address, size_t size) {
    uintptr_t start = (uintptr_t)address, end = start + page_count(size) * PAGE;
    for (struct mapping *m = mappings, *next; m != NULL; m = next) {
        next = m->next;
        uintptr_t base = (uintptr_t)m->base;
        for (size_t i = 0; i < m->pages; ++i) {
            uintptr_t page = base + i * PAGE;
            if (page >= start && page < end && m->used[i]) { m->used[i] = 0; --m->live; }
        }
        if (m->live == 0) discard(m);
    }
}

void *mmap(void *address, size_t size, int protection, int flags, int file, off_t offset) {
    pthread_mutex_lock(&lock);
    void *result = map(address, size, protection, flags, file, offset);
    pthread_mutex_unlock(&lock);
    return result;
}

int munmap(void *address, size_t size) {
    if ((uintptr_t)address % PAGE != 0 || size == 0) return refuse(EINVAL);
    pthread_mutex_lock(&lock);
    unmap(address, size);
    pthread_mutex_unlock(&lock);
    return 0;
}

void *mremap(void *address, size_t old_size, size_t size, int flags, ...) {
    void *result = MAP_FAILED;
    size_t before = page_count(old_size), after = page_count(size);
    pthread_mutex_lock(&lock);
    if ((uintptr_t)address % PAGE != 0 || size == 0 || (flags & ~MREMAP_MAYMOVE) != 0) errno = EINVAL;
    else if (owner(address, before) == NULL) errno = EFAULT;
    else if (after <= before) {
        if (after < before) unmap((char *)address + after * PAGE, (before - after) * PAGE);
        result = address;
    } else if ((flags & MREMAP_MAYMOVE) == 0) errno = ENOMEM;
    else {
        result = map(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (result != MAP_FAILED) {
            memcpy(result, address, before * PAGE);
            unmap(address, before * PAGE);
        }
    }
    pthread_mutex_unlock(&lock);
    return result;
}

/* Heap pages are always readable and writable. Translated code keeps constants
 * of loaded libraries, so nothing outside these mappings may change. */
int mprotect(void *address, size_t size, int protection) {
    (void)protection;
    if ((uintptr_t)address % PAGE != 0) return refuse(EINVAL);
    pthread_mutex_lock(&lock);
    bool owned = owner(address, page_count(size)) != NULL;
    pthread_mutex_unlock(&lock);
    return owned ? 0 : refuse(EACCES);
}

int madvise(void *address, size_t size, int advice) {
    if ((uintptr_t)address % PAGE != 0) return refuse(EINVAL);
    if (advice != MADV_DONTNEED) return 0;
    pthread_mutex_lock(&lock);
    struct mapping *m = owner(address, page_count(size));
    bool file = m != NULL && m->file;
    if (m != NULL && !file) memset(address, 0, page_count(size) * PAGE);
    pthread_mutex_unlock(&lock);
    return m == NULL ? refuse(ENOMEM) : file ? refuse(EINVAL) : 0;
}

int msync(void *address, size_t size, int flags) {
    (void)flags;
    pthread_mutex_lock(&lock);
    bool owned = owner(address, page_count(size)) != NULL;
    pthread_mutex_unlock(&lock);
    return owned ? 0 : refuse(ENOMEM);
}
