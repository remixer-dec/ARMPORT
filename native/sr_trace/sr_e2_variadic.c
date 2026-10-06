#include "sr_e2_trace.h"
#include "sr_e1_variadic.h"
#include <errno.h>

__attribute__((visibility("hidden"))) void sr_e2_invoke_words(struct sr_e2_frame *,
    const struct sr_e2_meta *, const uint32_t *, uint64_t, uint32_t, uint64_t,
    void (*)(struct sr_e2_frame *));
static void reject_live(struct sr_e2_frame *f) { f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; }
void sr_rt_trace_invoke_capture(struct sr_e2_frame *f, const struct sr_e2_meta *m,
    const struct sr_e1_meta *capture, uint64_t host, uint32_t guest, uint64_t fp,
    void (*live)(struct sr_e2_frame *)) {
    if (!sr_rt_trace_ready()) { sr_rt_trace_invoke(f, m, host, guest, fp, live); return; }
    if (!f) return;
    int saved = errno;
    uint32_t words[24] = {0}; struct sr_e1_variadic_layout layout;
    struct sr_e1_frame_words source = {f->core, f->window ? f->window + f->guest_sp : NULL};
    if (!f->window || !m || m->word_count != 24 || !capture ||
        !sr_e1_variadic_collect(capture, sr_e1_read_frame_word, &source, f->window, words, &layout)) {
        errno = saved;
        /* Notify the ordinary backend/cursor too: a malformed call must not
           disappear and leave a record-mode prefix finalizable as success.
           Never execute the real API after failed construction. */
        sr_e2_invoke_words(f, m, words, host, guest, fp, reject_live);
        f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; errno = saved; return;
    }
    errno = saved;
    sr_e2_invoke_words(f, m, words, host, guest, fp, live);
}
