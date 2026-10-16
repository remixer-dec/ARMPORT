#ifndef ARMPORT_SR_E1_GL_DIAGNOSTIC_H
#define ARMPORT_SR_E1_GL_DIAGNOSTIC_H
#include <stdbool.h>
#include <stdint.h>
#define SR_E1_GL_LIMIT (64u * 1024u * 1024u)
struct __attribute__((packed)) sr_e1_gl_header {
    char magic[8]; uint8_t ledger[32]; uint32_t version, row_size;
};
struct __attribute__((packed)) sr_e1_gl_row {
    uint32_t symbol, thread;
    uint64_t sequence, timestamp_ns, context;
    uint32_t word_count, result;
    int32_t error_number;
    uint32_t phase, words[9], status, diagnostic;
};
struct sr_e1_gl_api {
    uint32_t (*framebuffer_status)(uint32_t);
    void *(*current_context)(void);
};
struct sr_e1_gl_capture {
    int fd; uint64_t bytes; bool complete, failed;
    struct sr_e1_gl_api api;
};
/* IDs are stable in the separate diagnostic contract, never E1 imports. */
uint32_t sr_e1_gl_symbol(const char *name);
bool sr_e1_gl_query(uint32_t symbol);
bool sr_e1_gl_fill(struct sr_e1_gl_row *row, const struct sr_e1_gl_api *api);
bool sr_e1_gl_open(struct sr_e1_gl_capture *capture, const char *path,
                  const uint8_t ledger[32], struct sr_e1_gl_api api);
bool sr_e1_gl_append(struct sr_e1_gl_capture *capture, struct sr_e1_gl_row *row);
bool sr_e1_gl_finish(struct sr_e1_gl_capture *capture);
#endif
