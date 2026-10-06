#define _POSIX_C_SOURCE 200809L
#include "sr_e2_cursor.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <unistd.h>

static void string(FILE *f, const char *s) {
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (*p == '"' || *p == '\\') fprintf(f, "\\%c", *p);
        else if (*p < 32 || *p >= 127) fprintf(f, "\\u%04x", *p);
        else fputc(*p, f);
    }
    fputc('"', f);
}
static void record(FILE *f, const struct sr_e2_call *c, unsigned present) {
    if (!present) { fputs("null", f); return; }
    fputs("{\"name\":", f); string(f, c->meta->symbol);
    fprintf(f, ",\"thread\":%" PRIu32 ",\"sequence\":%" PRIu64 ",\"import_index\":%" PRIu32 ",\"words\":[",
            c->thread, c->sequence, c->meta->index);
    for (unsigned i = 0; i < c->meta->word_count; ++i) fprintf(f, "%s%" PRIu32, i ? "," : "", c->words[i]);
    fprintf(f, "],\"result\":[%" PRIu32 ",%" PRIu32 "],\"errno\":%" PRId32
        ",\"guest_pc\":%" PRIu32 ",\"guest_sp\":%" PRIu32 ",\"guest_return\":%" PRIu32
        ",\"backtrace_source\":\"canonical_host_frame_chain\",\"backtrace_truncated\":%s,\"guest_backtrace\":[",
        c->result[0], c->result[1], c->guest_errno, c->context.guest_pc, c->guest_sp, c->guest_return,
        c->context.truncated ? "true" : "false");
    for (unsigned i = 0; i < c->context.count; ++i) fprintf(f, "%s%" PRIu32, i ? "," : "", c->context.frames[i]);
    fputs("]}", f);
}
int sr_rt_trace_cursor_write_divergence(struct sr_e2_cursor *s, const char *path) {
    int saved = errno;
    struct sr_e2_divergence d;
    if (!path || sr_rt_trace_cursor_divergence(s, &d) != 1) { errno = saved; return -1; }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) { errno = saved; return -1; }
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); errno = saved; return -1; }
    int known = d.has_candidate && d.candidate.context.guest_pc && d.candidate.context.count;
    fprintf(f, "{\"schema\":\"armport_sr_e2_native_divergence_v1\",\"decision\":\"%s\",\"reason\":",
            known ? "DIVERGENCE" : "CONTEXT_INCOMPLETE");
    string(f, d.reason);
    fputs(",\"candidate\":", f); record(f, &d.candidate, d.has_candidate);
    fputs(",\"reference\":", f); record(f, &d.reference, d.has_reference);
    fputs("}\n", f);
    int ok = !ferror(f) && !fflush(f) && !fsync(fd);
    if (fclose(f)) ok = 0;
    errno = saved; return ok ? 0 : -1;
}
