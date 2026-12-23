/* Complete bionic streams for a guest that carries its own stdio. The guest
 * side is modelled by field accesses at the android-4.1.1_r1 __sFILE offsets. */
#include "sr_hle_internal.h"
#include "sr_marshal.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { WINDOW = 1 << 20, TABLE = 0x1000, HEAP = 0x10000 };
static uint8_t window[WINDOW];
static uint32_t next = HEAP, freed;

void *sr_rt_window_base(void) { return window; }
int sr_rt_window_readable(uint32_t at, uint32_t size) { return at >= TABLE && (uint64_t)at + size <= WINDOW; }
int sr_rt_window_writable(uint32_t at, uint32_t size) { return sr_rt_window_readable(at, size); }
uint32_t sr_rt_heap_malloc(uint64_t size) {
    uint32_t at = next; next += ((uint32_t)size + 15U) & ~15U; assert(next <= WINDOW);
    memset(window + at, 0xa5, size); return at;
}
void sr_rt_heap_free(uint32_t at) { assert(at); freed = at; }
uint32_t sr_marshal_handle_find(void *h, enum sr_marshal_handle_kind k) { (void)h; (void)k; return 0; }
void sr_marshal_handle_forget(void *h, enum sr_marshal_handle_kind k) { (void)h; (void)k; }
void *sr_marshal_handle_resolve(uint32_t g, enum sr_marshal_handle_kind k) { (void)g; (void)k; return NULL; }
int sr_marshal_handle_release(uint32_t g, enum sr_marshal_handle_kind k) { (void)g; (void)k; return -1; }
void sr_rt_marshal_sync_errno(struct sr_marshal_frame *f, int e) { (void)f; (void)e; }

static uint32_t get(uint32_t at) { uint32_t v; memcpy(&v, window + at, 4); return v; }
static void put(uint32_t at, uint32_t v) { memcpy(window + at, &v, 4); }
static uint16_t flags(uint32_t f) { uint16_t v; memcpy(&v, window + f + 12, 2); return v; }
static int descriptor(uint32_t f) { int16_t v; memcpy(&v, window + f + 14, 2); return v; }
static struct sr_marshal_frame frame = {.window = window};
static char path[] = "/tmp/sr-guest-stdio-XXXXXX";

static uint32_t open_stream(const char *mode) {
    FILE *host = fopen(path, mode); assert(host);
    uint32_t f = sr_rt_marshal_file_create(&frame, host);
    assert(f && !frame.status && sr_marshal_file_guest_owned(&frame, f));
    return f;
}
static void close_stream(uint32_t f) {      /* what the guest's own fclose does */
    assert(close(descriptor(f)) == 0);
    memset(window + f + 12, 0, 2);
}
static void content(const char *expected) {
    char bytes[64]; int fd = open(path, O_RDONLY); ssize_t n = read(fd, bytes, sizeof(bytes)); close(fd);
    assert(n == (ssize_t)strlen(expected) && memcmp(bytes, expected, (size_t)n) == 0);
}

bool sr_hle_open_cpu_file(const char *path, const char *mode, FILE **file) {
    (void)path; (void)mode; (void)file; return false;
}

int main(void) {
    int fd = mkstemp(path); assert(fd >= 0 && write(fd, "abcdefgh", 8) == 8); close(fd);
    for (unsigned i = 0; i < 4; ++i) put(TABLE + 32 + 4 * i, 0x2000 + 4 * i);
    assert(!sr_marshal_file_guest_owned(&frame, TABLE));
    assert(sr_rt_marshal_file_adopt_stdio(0) == EINVAL && sr_rt_marshal_file_adopt_stdio(TABLE) == 0);
    assert(sr_rt_marshal_file_adopt_stdio(TABLE) == 0 && sr_rt_marshal_file_adopt_stdio(TABLE + 84) == EEXIST);

    /* Every field the guest's stdio dereferences is present. */
    uint32_t f = open_stream("r");
    assert(flags(f) == 4 && fcntl(descriptor(f), F_GETFD) >= 0 && get(f + 28) == f);
    for (unsigned i = 0; i < 4; ++i) assert(get(f + 32 + 4 * i) == 0x2000 + 4 * i);
    uint32_t extension = get(f + 48);
    assert(sr_rt_window_readable(extension, 28));
    for (unsigned i = 0; i < 28; ++i) assert(window[extension + i] == 0);

    /* Buffered and pushed-back input returns to the descriptor before a native read. */
    uint32_t buffer = sr_rt_heap_malloc(16);
    assert(read(descriptor(f), window + buffer, 8) == 8);
    put(f + 16, buffer); put(f + 20, 16);
    put(extension, f + 64); put(f, f + 64); put(f + 4, 1); put(f + 60, 5);
    FILE *lent = sr_marshal_file_lend(&frame, f); assert(lent && !frame.status);
    char word[4]; assert(fscanf(lent, "%2s", word) == 1 && strcmp(word, "cd") == 0);
    assert(sr_marshal_file_return(&frame, f, lent) == 0);
    assert(lseek(descriptor(f), 0, SEEK_CUR) == 4 && get(f + 4) == 0 && get(extension) == 0 && !(flags(f) & 32));
    lent = sr_marshal_file_lend(&frame, f);
    while (fgetc(lent) != EOF) { }
    assert(sr_marshal_file_return(&frame, f, lent) == 0 && (flags(f) & 32));
    close_stream(f);
    assert(sr_marshal_file_lend(&frame, f) == NULL && errno == EBADF);

    /* A closed object is reused; pending output precedes native output. */
    uint32_t w = open_stream("w"); assert(w == f && flags(w) == 8);
    memcpy(window + buffer, "one", 3); put(w, buffer + 3); put(w + 16, buffer); put(w + 20, 16); put(w + 8, 13);
    lent = sr_marshal_file_lend(&frame, w); assert(fputs("two", lent) >= 0);
    assert(sr_marshal_file_return(&frame, w, lent) == 0);
    content("onetwo"); assert(get(w) == buffer && get(w + 8) == 16);
    put(w, buffer + 3);
    assert(sr_marshal_file_guest_setvbuf(&frame, w, 0, _IONBF, 0) == 0);
    content("onetwoone"); assert((flags(w) & 2) && get(w + 16) == w + 67 && get(w + 20) == 1 && get(w + 8) == 0);
    assert(sr_marshal_file_guest_setvbuf(&frame, w, 0, _IOLBF, 64) == 0);
    uint32_t owned = get(w + 16);
    assert((flags(w) & 0x83) == 0x81 && get(w + 24) == (uint32_t)-64 && get(w + 8) == 0);
    assert(sr_marshal_file_guest_setvbuf(&frame, w, buffer, _IOFBF, 16) == 0);
    assert(freed == owned && !(flags(w) & 0x83) && get(w + 16) == buffer && get(w + 8) == 16);
    assert(sr_marshal_file_guest_setvbuf(&frame, w, buffer, 7, 16) == -1);
    close_stream(w);

    /* An update stream is left without an active direction. */
    uint32_t u = open_stream("r+"); assert(flags(u) == 16);
    assert(read(descriptor(u), window + buffer, 9) == 9);
    memset(window + u + 12, 16 | 4, 1); put(u, buffer + 3); put(u + 4, 6); put(u + 16, buffer); put(u + 20, 16);
    lent = sr_marshal_file_lend(&frame, u); assert(fputs("TWO", lent) >= 0);
    assert(sr_marshal_file_return(&frame, u, lent) == 0 && flags(u) == 16);
    content("oneTWOone"); close_stream(u);
    uint32_t a = open_stream("a"); assert(flags(a) == (8 | 0x100) && lseek(descriptor(a), 0, SEEK_CUR) == 9);
    lent = sr_marshal_file_lend(&frame, a); assert(fputs("!", lent) >= 0);
    assert(sr_marshal_file_return(&frame, a, lent) == 0); content("oneTWOone!");
    /* A write failure reaches the guest's error flag. */
    int full = open("/dev/full", O_WRONLY); assert(dup2(full, descriptor(a)) >= 0); close(full);
    lent = sr_marshal_file_lend(&frame, a); (void)fputs("x", lent);
    assert(sr_marshal_file_return(&frame, a, lent) == -1 && errno == ENOSPC && (flags(a) & 64));
    close_stream(a);

    uint32_t x = open_stream("r"), y = open_stream("r"); assert(x != y); close_stream(x); close_stream(y);
    assert(!frame.status); unlink(path);
    puts("GUEST_STDIO decision=PASS");
    return 0;
}
