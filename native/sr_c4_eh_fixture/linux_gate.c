/* SR-C4 synthetic gate, linux flavor: run the SR-translated fixture.

   The executable links the SR-B1 code of the fixture, libfmodex.so (whose
   EHABI unwinder the fixture imports) and the SR-C1 support image (which
   answers __gnu_Unwind_Find_exidx), their generated runtime tables, the
   runtime, the D3/D4 natives and the fixture's D2 thunks.  It registers the
   three libraries, calls sr_c4_eh_run(pipe) once through the runtime, and
   prints one canonical JSON record in the same shape as the device child
   (eh_reference.cpp), without the image digests (bound by the builder).

     sr-c4-linux-gate ENTRY LOG    ENTRY = interworking guest address
                                   LOG = log file (kept if the run dies)
*/

#include "sr_runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_LOG (24U * 1024U)

extern const struct sr_runtime_tables sr_support_tables;
extern const struct sr_runtime_tables sr_fmodex_tables;
extern const struct sr_runtime_tables sr_fixture_tables;

static void finish(const char *status, int call_status, uint32_t result,
                   const uint8_t *log, size_t size) {
    static const char hex[] = "0123456789abcdef";
    printf("{\"call_status\":%d,\"log_hex\":\"", call_status);
    for (size_t index = 0; index < size; ++index) {
        putchar(hex[log[index] >> 4]);
        putchar(hex[log[index] & 15U]);
    }
    printf("\",\"return_value\":%u,\"schema\":\"armport_sr_c4_eh_linux_v1\",\"status\":\"%s\"}\n",
           result, status);
    fflush(stdout);
    _exit(0);
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const uint32_t entry = (uint32_t)strtoul(argv[1], NULL, 0);
    sr_rt_log_set_level(SR_LOG_ERROR);
    if (sr_rt_register(&sr_support_tables) != 0 || sr_rt_register(&sr_fmodex_tables) != 0 ||
        sr_rt_register(&sr_fixture_tables) != 0) {
        finish("REGISTER_FAILED", -1, 0, NULL, 0);
    }
    const int log_fd = open(argv[2], O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (log_fd < 0) finish("LOG_OPEN_FAILED", -1, 0, NULL, 0);
    struct sr_guest_call call = {.target = entry, .arguments = {(uint32_t)log_fd, 0, 0, 0}};
    const int status = sr_rt_call_guest(&call);
    static uint8_t log[MAX_LOG];
    size_t size = 0;
    if (lseek(log_fd, 0, SEEK_SET) != 0) finish("LOG_READ_FAILED", status, call.result[0], NULL, 0);
    for (;;) {
        const ssize_t count = read(log_fd, log + size, sizeof(log) - size);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) finish("LOG_READ_FAILED", status, call.result[0], NULL, 0);
        if (count == 0) break;
        size += (size_t)count;
        if (size == sizeof(log)) finish("LOG_OVERSIZE", status, call.result[0], NULL, 0);
    }
    finish(status == SR_CALL_OK ? "OK" : "CALL_FAILED", status, call.result[0], log, size);
}
