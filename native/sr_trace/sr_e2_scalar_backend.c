#include "sr_e2_scalar_backend.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_RECORDS 1000000u
#define MAX_DEPTH 128u
struct thread_state {
    uint32_t ordinal;
    pthread_t owner;
    uint64_t next;
    size_t start, count, depth;
    struct sr_e2_call *pending;
};
struct sr_e2_scalar_session {
    struct sr_e2_backend backend;
    pthread_mutex_t lock;
    FILE *file;
    const struct sr_e2_scalar_import *imports;
    const struct sr_e2_scalar_record *reference;
    size_t import_count, record_count, emitted, threads, max_threads, slots;
    struct thread_state *table;
    const char *error;
    int finished;
};
static void put16(uint8_t *p, uint16_t n) { p[0] = n; p[1] = n >> 8; }
static void put32(uint8_t *p, uint32_t n) { for (unsigned i=0; i<4; ++i) p[i] = n >> (i*8); }
static void put64(uint8_t *p, uint64_t n) { for (unsigned i=0; i<8; ++i) p[i] = n >> (i*8); }
static int fail(struct sr_e2_scalar_session *s, const char *reason) {
    if (!s->error) s->error = reason;
    return 0;
}
static int emit(struct sr_e2_scalar_session *s, const struct sr_e2_call *c, int error) {
    uint8_t bytes[48 + 24*4 + 4] = {0};
    unsigned words = error ? 0 : c->meta->word_count;
    unsigned size = 48 + words*4 + 4;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return fail(s, "timestamp");
    put32(bytes, 0x31524553); put16(bytes+4, size);
    bytes[6] = error ? 1 : 0;
    bytes[7] = error ? 1 : 0;
    put32(bytes+8, error ? UINT32_MAX : c->thread);
    put64(bytes+12, error ? 0 : c->sequence);
    put32(bytes+20, error ? 0xfffffffd : c->meta->index);
    bytes[24] = words;
    if (!error) {
        put32(bytes+28, c->result[0]); put32(bytes+32, c->result[1]);
        put32(bytes+36, (uint32_t)c->guest_errno);
        const struct sr_e2_scalar_import *m = &s->imports[c->meta->index];
        for (unsigned i=0; i<words; ++i)
            put32(bytes+48+i*4, (m->argument_mask & (1u<<i)) ? c->words[i] : 0);
    }
    /* E1 RECORD is 48 bytes, independent of native C struct alignment. */
    put64(bytes+40, (uint64_t)ts.tv_sec*1000000000u + (uint64_t)ts.tv_nsec);
    put32(bytes+48+words*4, 0x444e4531);
    if (fwrite(bytes, 1, size, s->file) != size) return fail(s, "write");
    if (!error) ++s->emitted;
    return 1;
}
static struct thread_state *thread(struct sr_e2_scalar_session *s, uint32_t ordinal) {
    if (!ordinal) { fail(s, "zero_thread"); return NULL; }
    size_t slot = ((uint64_t)ordinal * 2654435761u) & (s->slots-1);
    while (s->table[slot].ordinal && s->table[slot].ordinal != ordinal) slot = (slot+1)&(s->slots-1);
    struct thread_state *t = &s->table[slot];
    if (t->ordinal) {
        if (!pthread_equal(t->owner, pthread_self())) { fail(s, "thread_ordinal_reused"); return NULL; }
        return t;
    }
    if (s->threads == s->max_threads) { fail(s, "thread_limit"); return NULL; }
    if (s->reference) {
        size_t lo=0, hi=s->record_count;
        while (lo<hi) { size_t mid=lo+(hi-lo)/2;
            if (s->reference[mid].thread < ordinal) lo=mid+1; else hi=mid; }
        if (lo==s->record_count || s->reference[lo].thread!=ordinal) { fail(s, "unexpected_thread"); return NULL; }
        t->start=lo;
        while (lo<s->record_count && s->reference[lo].thread==ordinal) ++lo;
        t->count=lo-t->start;
    }
    t->pending=calloc(MAX_DEPTH, sizeof(*t->pending));
    if (!t->pending) { fail(s, "allocation"); return NULL; }
    t->ordinal=ordinal; t->owner=pthread_self(); ++s->threads;
    return t;
}
static int arguments_equal(const struct sr_e2_call *a, const uint32_t *words, uint32_t mask) {
    for (unsigned i=0; i<a->meta->word_count; ++i)
        if ((mask & (1u<<i)) && a->words[i]!=words[i]) return 0;
    return 1;
}
static enum sr_e2_action before(const struct sr_e2_call *c, struct sr_e2_replacement *out, void *opaque) {
    struct sr_e2_scalar_session *s=opaque;
    enum sr_e2_action action=SR_E2_ERROR;
    pthread_mutex_lock(&s->lock);
    if (s->error || s->finished) { fail(s, "finished"); goto done; }
    if (c->meta->index>=s->import_count) { fail(s, "import_index"); goto done; }
    const struct sr_e2_scalar_import *m=&s->imports[c->meta->index];
    if (strcmp(c->meta->symbol,m->meta.symbol) || c->meta->word_count!=m->meta.word_count ||
        c->meta->result_words!=m->meta.result_words || c->meta->scalar_replay_safe!=m->meta.scalar_replay_safe) {
        fail(s,"metadata"); goto done;
    }
    struct thread_state *t=thread(s,c->thread);
    if (!t) goto done;
    if (c->sequence!=t->next || t->next>=MAX_RECORDS || t->depth==MAX_DEPTH) { fail(s,"sequence_or_depth"); goto done; }
    if (s->reference) {
        if (t->next>=t->count) { fail(s,"extra_call"); goto done; }
        const struct sr_e2_scalar_record *r=&s->reference[t->start+t->next];
        if (r->index!=c->meta->index || !arguments_equal(c,r->words,m->argument_mask)) { fail(s,"arguments_or_order"); goto done; }
        if (m->replay) { out->result[0]=r->result[0]; out->result[1]=r->result[1]; out->guest_errno=r->guest_errno; action=SR_E2_REPLAY; }
        else action=SR_E2_LIVE;
    } else action=SR_E2_LIVE;
    t->pending[t->depth++]=*c; ++t->next;
done:
    pthread_mutex_unlock(&s->lock);
    return action;
}
static int after(const struct sr_e2_call *c, void *opaque) {
    struct sr_e2_scalar_session *s=opaque;
    int ok=0;
    pthread_mutex_lock(&s->lock);
    if (s->error || s->finished) { fail(s,"finished"); goto done; }
    struct thread_state *t=thread(s,c->thread);
    if (!t || !t->depth) { fail(s,"completion_without_enter"); goto done; }
    const struct sr_e2_call *pending=&t->pending[t->depth-1];
    if (pending->sequence!=c->sequence || pending->meta!=c->meta) { fail(s,"completion_order"); goto done; }
    if (s->reference) {
        const struct sr_e2_scalar_record *r=&s->reference[t->start+c->sequence];
        if (memcmp(c->result,r->result,sizeof(c->result)) || c->guest_errno!=r->guest_errno) { fail(s,"result_or_errno"); goto done; }
    }
    if (s->emitted==MAX_RECORDS) { fail(s,"record_limit"); goto done; }
    ok=emit(s,c,0);
    if (ok) --t->depth;
done:
    pthread_mutex_unlock(&s->lock);
    return ok;
}
struct sr_e2_scalar_session *sr_e2_scalar_open(const char *output, const uint8_t id[32],
    const struct sr_e2_scalar_import *imports, size_t count,
    const struct sr_e2_scalar_record *reference, size_t records, size_t max_threads) {
    if (!output || !id || !imports || !count || count>65536 || !max_threads || max_threads>4096 ||
        records>MAX_RECORDS || (!!reference != !!records)) return NULL;
    for (size_t i=0; i<count; ++i) {
        const struct sr_e2_scalar_import *m=&imports[i];
        if (m->meta.index!=i || !m->meta.symbol || m->meta.word_count>24 || m->meta.result_words>2 ||
            (m->argument_mask>>m->meta.word_count) || (m->replay && !m->meta.scalar_replay_safe)) return NULL;
    }
    for (size_t i=0; i<records; ++i) {
        const struct sr_e2_scalar_record *r=&reference[i];
        if (!r->thread || r->index>=count ||
            (i && r->thread<reference[i-1].thread) ||
            r->sequence!=((i && r->thread==reference[i-1].thread) ? reference[i-1].sequence+1 : 0)) return NULL;
        unsigned width=imports[r->index].meta.result_words;
        if ((width<2 && r->result[1]) || (!width && r->result[0])) return NULL;
    }
    struct sr_e2_scalar_session *s=calloc(1,sizeof(*s));
    if (!s) return NULL;
    s->slots=1; while (s->slots<max_threads*2) s->slots*=2;
    s->table=calloc(s->slots,sizeof(*s->table));
    if (!s->table) { free(s); return NULL; }
    if (pthread_mutex_init(&s->lock,NULL)) { free(s->table); free(s); return NULL; }
    int fd=open(output,O_WRONLY|O_CREAT|O_EXCL,0600);
    if (fd<0) { pthread_mutex_destroy(&s->lock); free(s->table); free(s); return NULL; }
    s->file=fdopen(fd,"wb");
    if (!s->file) { close(fd); pthread_mutex_destroy(&s->lock); free(s->table); free(s); return NULL; }
    s->imports=imports; s->import_count=count; s->reference=reference; s->record_count=records; s->max_threads=max_threads;
    s->backend=(struct sr_e2_backend){before,after,s};
    uint8_t header[64]={0}; memcpy(header,"SRE1TRC",7); put16(header+8,1); put16(header+10,64);
    memcpy(header+16,id,32); put32(header+56,count);
    if (fwrite(header,1,sizeof(header),s->file)!=sizeof(header)) fail(s,"header_write");
    return s;
}
const struct sr_e2_backend *sr_e2_scalar_callbacks(struct sr_e2_scalar_session *s) { return s ? &s->backend : NULL; }
int sr_e2_scalar_finish(struct sr_e2_scalar_session *s) {
    if (!s) return -1;
    pthread_mutex_lock(&s->lock);
    if (s->finished) { pthread_mutex_unlock(&s->lock); return -1; }
    for (size_t i=0; i<s->slots; ++i) if (s->table[i].depth) fail(s,"incomplete_call");
    if (!s->emitted) fail(s,"empty_capture");
    if (s->reference && s->emitted!=s->record_count) fail(s,"missing_call");
    if (s->error) emit(s,NULL,1); /* Reject a seemingly successful partial prefix. */
    if (fflush(s->file)) fail(s,"flush");
    if (fclose(s->file)) fail(s,"close");
    s->finished=1;
    int result=s->error ? -1 : 0;
    pthread_mutex_unlock(&s->lock);
    return result;
}
const char *sr_e2_scalar_error(const struct sr_e2_scalar_session *s) { return s && s->error ? s->error : "none"; }
