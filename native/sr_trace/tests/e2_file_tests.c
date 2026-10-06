#define _POSIX_C_SOURCE 200809L
#include "sr_e2_file_effects.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uint8_t window[128] = {[32] = 'a', [33] = 'b', [34] = 'c'};
static int readable(uint32_t address, uint32_t length) {
    return address && address <= sizeof(window) && length <= sizeof(window) - address;
}
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "file-effect line=%d\n", __LINE__); return 1; } } while (0)
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    /* Caller chooses an exclusive file in its own test namespace. */
    int fd = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0);
    const struct sr_e2_meta meta = {0, "caller_selected_write", 3, 1, 0};
    struct sr_e2_call call = {.meta = &meta, .words = {999, 32, 3}};
    const struct sr_e2_memory_view memory = {window, readable};
    struct sr_e2_adapter_replacement out = {.value = {{3, 0}, 0}};
    errno = EDOM;
    CHECK(sr_rt_trace_file_write(&call, &memory, &out, fd));
    CHECK(errno == EDOM && lseek(fd, 0, SEEK_CUR) == 3);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    char bytes[3]; CHECK(read(fd, bytes, 3) == 3 && !memcmp(bytes, "abc", 3));
    call.guest_errno = EDOM; out.value.guest_errno = EDOM;
    CHECK(sr_rt_trace_file_write(&call, &memory, &out, fd) && errno == EDOM);
    CHECK(lseek(fd, 0, SEEK_CUR) == 6);
    call.words[1] = 0;
    CHECK(!sr_rt_trace_file_write(&call, &memory, &out, fd));
    CHECK(lseek(fd, 0, SEEK_CUR) == 6);
    call.words[2] = 0; out.value.result[0] = 0;
    CHECK(sr_rt_trace_file_write(&call, &memory, &out, fd));
    CHECK(lseek(fd, 0, SEEK_CUR) == 6);
    CHECK(close(fd) == 0);
    fd = open(argv[1], O_RDONLY);
    CHECK(fd >= 0);
    call.words[1] = 32; call.words[2] = 3;
    out.value.result[0] = UINT32_MAX; out.value.guest_errno = EBADF;
    errno = ERANGE;
    CHECK(sr_rt_trace_file_write(&call, &memory, &out, fd) && errno == ERANGE);
    out.value.guest_errno = EACCES;
    CHECK(!sr_rt_trace_file_write(&call, &memory, &out, fd));
    CHECK(close(fd) == 0);
    int pipe_fd[2]; CHECK(pipe(pipe_fd) == 0);
    CHECK(!sr_rt_trace_file_write(&call, &memory, &out, pipe_fd[1]));
    close(pipe_fd[0]); close(pipe_fd[1]);
    puts("native-file-effect PASS");
    return 0;
}
