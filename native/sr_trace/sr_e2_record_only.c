/* Explicit diagnostic controller: existing E1/E2 recorder, no replay binding. */
#define _GNU_SOURCE 1
#include "sr_e2_recorder.h"
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>

extern const struct sr_e2_record_contract sr_e2_record_contracts[];
extern const struct sr_e2_cursor_import sr_e2_record_imports[];
extern const uint8_t sr_e2_record_ledger[32];
extern const size_t sr_e2_record_count;
static struct sr_e2_cursor *record_cursor;
static struct sr_e2_thread_map record_threads[1025];
static _Atomic int record_frozen;
static int record_socket = -1;
extern const uint32_t sr_e2_entry_errno_seed_enabled __attribute__((weak, visibility("hidden")));
extern const int32_t sr_e2_entry_errno_seed __attribute__((weak, visibility("hidden")));

int sr_rt_trace_record_activity(uint32_t event) {
    int saved = errno;
    struct sr_thread_context *thread = sr_thread_context_current();
    int seeded = event == UINT32_MAX && &sr_e2_entry_errno_seed_enabled && sr_e2_entry_errno_seed_enabled == 1u;
    uint8_t *window = seeded ? sr_rt_window_base() : NULL;
    if (seeded && (!thread || !window || !thread->errno_slot_address || thread->errno_slot_address > UINT32_MAX ||
                  !sr_rt_window_writable((uint32_t)thread->errno_slot_address, 4))) {
        errno = saved; return -1;
    }
    int result = (!thread || !record_cursor || (event != UINT32_MAX && event != UINT32_MAX-1)) ? -1 :
        sr_rt_trace_cursor_event(record_cursor, thread->thread_ordinal, event, seeded ? (uint32_t)sr_e2_entry_errno_seed : 0);
    if (result == 0 && seeded) {
        saved = sr_e2_entry_errno_seed;
        memcpy(window + thread->errno_slot_address, &sr_e2_entry_errno_seed, 4);
    }
    errno = saved;
    return result;
}

static void *record_control(void *unused) {
    (void)unused;
    for (;;) {
        int client = accept4(record_socket, NULL, NULL, SOCK_CLOEXEC);
        if (client < 0) { if (errno == EINTR) continue; return NULL; }
        struct ucred peer; socklen_t length = sizeof(peer);
        struct timeval timeout = {5, 0};
        if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &length) ||
            (peer.uid != getuid() && peer.uid != 0) ||
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) { close(client); continue; }
        char command[80]; size_t size = 0;
        while (size < sizeof(command)-1) {
            ssize_t n = read(client, command+size, 1);
            if (n < 0 && errno == EINTR) continue;
            if (n != 1) break;
            if (command[size++] == '\n') break;
        }
        command[size] = 0;
        const char *reply = "ERR COMMAND\n";
        if (!strcmp(command, "STATUS\n"))
            reply = strcmp(sr_rt_trace_cursor_error(record_cursor), "none") ? "ERR CAPTURE\n" :
                atomic_load(&record_frozen) ? "OK FROZEN\n" : "OK RECORDING\n";
        else if (!strcmp(command, "FREEZE\n")) {
            if (atomic_load(&record_frozen)) reply = "OK FROZEN\n";
            else if (!sr_rt_trace_cursor_event(record_cursor, UINT32_MAX, UINT32_C(0xfffffffc), UINT32_MAX)
                     && !sr_rt_trace_cursor_freeze_recording(record_cursor, 10000)) {
                atomic_store(&record_frozen, 1); reply = "OK FROZEN\n";
            } else reply = "ERR CAPTURE\n";
        } else if (!strncmp(command, "MARK ", 5)) {
            char *end = NULL; errno = 0;
            unsigned long value = strtoul(command+5, &end, 10);
            if (isdigit((unsigned char)command[5]) && !errno && end && !strcmp(end, "\n") && value < UINT32_MAX) {
                reply = !atomic_load(&record_frozen) &&
                    !sr_rt_trace_cursor_event(record_cursor, UINT32_MAX, UINT32_C(0xfffffffc), (uint32_t)value)
                    ? "OK\n" : "ERR STATE\n";
            }
        }
        size_t sent = 0, total = strlen(reply);
        while (sent < total) {
            ssize_t n = send(client, reply+sent, total-sent, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            sent += (size_t)n;
        }
        close(client);
    }
}

/* Also exercised directly by the native implementation tests. No replay data
   or inferred semantic bindings enter this record-only controller. */
int sr_rt_trace_record_open_session(const char *directory, const char *session) {
    if (record_cursor || !directory || !session || strlen(session) < 16 || strlen(session) > 78) return -1;
    for (const char *p = session; *p; ++p)
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-') return -1;
    struct stat st;
    if (lstat(directory, &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid()) return -1;
    char trace[448], payload[448], context[448];
    if (snprintf(trace, sizeof(trace), "%s/calls.trace", directory) >= (int)sizeof(trace) ||
        snprintf(payload, sizeof(payload), "%s/outputs.payload", directory) >= (int)sizeof(payload) ||
        snprintf(context, sizeof(context), "%s/calls.context", directory) >= (int)sizeof(context)) return -1;
    struct sockaddr_un address = {.sun_family=AF_UNIX};
    int n = snprintf(address.sun_path+1, sizeof(address.sun_path)-1, "armport-sr-%s", session);
    if (n < 0 || n >= (int)sizeof(address.sun_path)-1) return -1;
    record_socket = socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0);
    if (record_socket < 0 || bind(record_socket, (struct sockaddr *)&address,
        offsetof(struct sockaddr_un, sun_path)+1+(size_t)n) || listen(record_socket, 4)) goto failed;
    for (unsigned i = 0; i < 1024; ++i) record_threads[i] = (struct sr_e2_thread_map){i+1, i+1};
    record_threads[1024] = (struct sr_e2_thread_map){UINT32_MAX, UINT32_MAX};
    record_cursor = sr_rt_trace_recorder_bind(trace, payload, context, sr_e2_record_ledger,
        sr_e2_record_contracts, sr_e2_record_imports, sr_e2_record_count, NULL, 0, record_threads, 1025);
    if (!record_cursor) goto failed;
    uint32_t entry_value = &sr_e2_entry_errno_seed_enabled && sr_e2_entry_errno_seed_enabled == 1u ?
        (uint32_t)sr_e2_entry_errno_seed : 0;
    if (sr_e2_cursor_arm_activity_value(record_cursor, entry_value)) goto failed;
    pthread_t controller;
    if (pthread_create(&controller, NULL, record_control, NULL)) goto failed;
    pthread_detach(controller);
    return 0;
failed:
    if (record_socket >= 0) { close(record_socket); record_socket = -1; }
    if (record_cursor) (void)sr_rt_trace_cursor_finish(record_cursor);
    return -1;
}

/* A fresh app-owned request directory must be prepared before diagnostic
 * launch. Missing configuration aborts before any guest execution. */
#ifndef SR_E2_RECORD_ONLY_NO_AUTO
__attribute__((constructor(101))) static void record_start(void) {
    char package[160], root[256], request[320], session[80], directory[400];
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) goto failed;
    ssize_t size = read(fd, package, sizeof(package) - 1); close(fd);
    if (size <= 0) goto failed;
    package[size] = 0;
    char *suffix = strchr(package, ':'); if (suffix) *suffix = 0;
    for (const char *p = package; *p; ++p)
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '.') goto failed;
    if (!strchr(package, '.') || strstr(package, "..")) goto failed;
    if (snprintf(root, sizeof(root), "/data/user/%u/%s/files/sr-e2-record",
                 (unsigned)getuid() / 100000u, package) >= (int)sizeof(root) ||
        snprintf(request, sizeof(request), "%s/request", root) >= (int)sizeof(request)) goto failed;
    fd = open(request, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) goto failed;
    size = read(fd, session, sizeof(session) - 1); close(fd);
    if (size <= 1 || size >= (ssize_t)sizeof(session) - 1 || session[size - 1] != '\n') goto failed;
    session[size - 1] = 0;
    for (const char *p = session; *p; ++p)
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-') goto failed;
    if (snprintf(directory, sizeof(directory), "%s/%s", root, session) >= (int)sizeof(directory)) goto failed;
    if (!sr_rt_trace_record_open_session(directory, session)) return;
failed:
    fprintf(stderr, "SR_DIAGNOSTIC_RECORD_SETUP_FAILED\n");
    abort();
}

/* A killed process leaves unfinalized bytes. It cannot masquerade as a
 * complete capture. Controlled diagnostic hosts must quiesce before finish. */
__attribute__((destructor)) static void record_finish(void) {
    if (record_cursor && !atomic_load(&record_frozen) && sr_rt_trace_cursor_finish(record_cursor))
        fprintf(stderr, "SR_DIAGNOSTIC_RECORD_REJECTED\n");
}
#endif
