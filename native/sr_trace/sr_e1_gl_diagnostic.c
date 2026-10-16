#define _GNU_SOURCE 1
#include "sr_e1_gl_diagnostic.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
_Static_assert(sizeof(struct sr_e1_gl_header) == 48, "GL header ABI");
_Static_assert(sizeof(struct sr_e1_gl_row) == 92, "GL row ABI");
static const char *const names[] = {
    "glBindFramebuffer", "glFramebufferTexture2D", "glFramebufferRenderbuffer",
    "glBindRenderbuffer", "glRenderbufferStorage", "glTexImage2D",
    "glCompressedTexImage2D", "glBindTexture", "glActiveTexture",
    "glTexParameteri", "glGenerateMipmap", "eglMakeCurrent"
};
static const uint8_t counts[] = {2,5,4,2,4,9,8,2,1,3,1,4};
uint32_t sr_e1_gl_symbol(const char *name) {
    if (name) for (uint32_t i=0; i<12; ++i) if (!strcmp(name,names[i])) return i+1;
    return 0;
}
bool sr_e1_gl_query(uint32_t symbol) {
    return symbol==1 || symbol==2 || symbol==3 || symbol==5 || symbol==6 || symbol==7 || symbol==11;
}
bool sr_e1_gl_fill(struct sr_e1_gl_row *row, const struct sr_e1_gl_api *api) {
    if (!row || !api || !api->current_context || !api->framebuffer_status ||
        row->symbol<1 || row->symbol>12 || row->word_count!=counts[row->symbol-1]) return false;
    int saved=errno;
    row->context=(uintptr_t)api->current_context();
    row->diagnostic=sr_e1_gl_query(row->symbol);
    row->status=row->diagnostic ? api->framebuffer_status(0x8d40u) : 0;
    /* Void game results have no defined value; never expose scratch r0. */
    if (row->symbol!=12) row->result=0;
    for (uint32_t i=row->word_count; i<9; ++i) row->words[i]=0;
    errno=saved;
    return true;
}
static bool write_all(int fd, const void *value, size_t count) {
    const uint8_t *p=value;
    while (count) {
        ssize_t n=write(fd,p,count);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return false;
        p+=(size_t)n; count-=(size_t)n;
    }
    return true;
}
bool sr_e1_gl_open(struct sr_e1_gl_capture *c, const char *path,
                  const uint8_t ledger[32], struct sr_e1_gl_api api) {
    if (!c || !path || !ledger || !api.current_context || !api.framebuffer_status) return false;
    int saved=errno;
    *c=(struct sr_e1_gl_capture){.fd=-1,.api=api};
    c->fd=open(path,O_RDWR|O_CREAT|O_TRUNC|O_CLOEXEC,0600);
    struct sr_e1_gl_header h={.magic="SRE1GL1",.version=1,.row_size=sizeof(struct sr_e1_gl_row)};
    memcpy(h.ledger,ledger,32);
    bool ok=c->fd>=0 && write_all(c->fd,&h,sizeof(h));
    c->failed=!ok; c->bytes=ok?sizeof(h):0;
    errno=saved; return ok;
}
bool sr_e1_gl_append(struct sr_e1_gl_capture *c, struct sr_e1_gl_row *row) {
    if (!c || c->fd<0 || c->complete || c->failed) return false;
    int saved=errno;
    bool ok=c->bytes<=SR_E1_GL_LIMIT-sizeof(*row) && sr_e1_gl_fill(row,&c->api) &&
            write_all(c->fd,row,sizeof(*row));
    if (ok) c->bytes+=sizeof(*row); else c->failed=true;
    errno=saved; return ok;
}
bool sr_e1_gl_finish(struct sr_e1_gl_capture *c) {
    if (!c || c->fd<0 || c->failed) return false;
    int saved=errno;
    bool ok=fsync(c->fd)==0;
    c->complete=ok; c->failed=!ok;
    errno=saved; return ok;
}
