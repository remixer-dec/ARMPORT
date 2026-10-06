#define _POSIX_C_SOURCE 200809L
#include "sr_e2_api.h"
#include "sr_e2_verify.h"
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"live-api line=%d\n",__LINE__); return 1; } } while (0)
static uint8_t window[4096];
static struct sr_e2_cursor_import imports[2];
static struct sr_thread_context context={.thread_ordinal=7,.errno_slot_address=64};
static unsigned calls, verified;
static int reject_effect, corrupt;
int sr_rt_window_readable(uint32_t a,uint32_t n) { return a>=4 && a<=sizeof(window) && n<=sizeof(window)-a; }
int sr_rt_window_writable(uint32_t a,uint32_t n) { return sr_rt_window_readable(a,n); }
static int qualify(const struct sr_e2_api_provider *p) { return p->verify_live && !p->apply; }
static int verify(const struct sr_e2_call *c,const struct sr_e2_reference_row *r,
                  const struct sr_e2_memory_view *m,void *opaque) {
    (void)r;(void)m;(void)opaque; ++verified; return c->meta->index || !reject_effect;
}
static void digest(struct sr_e2_reference_buffer *b,const void *bytes) {
    struct sr_e1_sha256 h;sr_e1_sha_init(&h);sr_e1_sha_update(&h,bytes,b->length);sr_e1_sha_final(&h,b->digest);
}
static void scalar(struct sr_e2_frame *f) { ++calls; f->result[0]=f->core[0]+1; }
static int compare(const void *a,const void *b) {
    struct sr_e2_frame frame={.core={9},.context=&context,.window=window};
    sr_rt_trace_invoke(&frame,&imports[1].meta,0,0,0,scalar);
    if(frame.status || frame.result[0]!=10) abort();
    return (*(const unsigned char *)a>*(const unsigned char *)b)-(*(const unsigned char *)a<*(const unsigned char *)b);
}
static void sort(struct sr_e2_frame *f) {
    ++calls;qsort(f->window+f->core[0],f->core[1],f->core[2],compare);
    if(corrupt) f->window[f->core[0]]^=1;
}
static struct sr_e2_api_provider provider(const struct sr_e1_meta *m,uint32_t scalars,uint32_t addresses) {
    return (struct sr_e2_api_provider){.capture=m,.scalar_mask=scalars,.address_mask=addresses,
        .addresses=addresses?sr_rt_trace_address_map_open(32):NULL,.verify_live=1,
        .admit_effect=qualify,.verify_effect=verify};
}
static int callbacks(const char *prefix,int negative) {
    /* One callback for two elements. Its import nests in the OUTER live API;
       the ordinary recorder, sequence namespace and cursor own both calls. */
    const struct sr_e1_meta metas[]={
        {.symbol="sort_contract",.argument_count=4,.buffer_count=2,.trace_policy=1,
         .argument_word={0,1,2,3},.argument_width={1,1,1,1},
         .buffers={{0,1,SR_E1_LEN_ARG_MUL_ARG,1,2,1},{0,2,SR_E1_LEN_ARG_MUL_ARG,1,2,1}}},
        {.symbol="callback_observer",.argument_count=1,.result_words=1,.trace_policy=1,.argument_width={1}}};
    imports[0]=(struct sr_e2_cursor_import){{0,metas[0].symbol,4,0,0},6,1,0,1};
    imports[1]=(struct sr_e2_cursor_import){{1,metas[1].symbol,1,1,0},1,1,0,1};
    struct sr_e2_api_provider providers[]={provider(&metas[0],6,9),provider(&metas[1],1,0)};
    struct sr_e2_record_contract contracts[2];
    for(unsigned i=0;i<2;++i) contracts[i]=(struct sr_e2_record_contract){.capture=metas[i],.api=sr_rt_trace_api_binding(&providers[i])};
    const uint8_t input[]={2,1},output[]={1,2};memcpy(window+128,input,2);
    struct sr_e2_reference_buffer b[]={{.argument=0,.phase=1,.length=2},{.argument=0,.phase=2,.length=2,.bytes=output}};
    digest(&b[0],input);digest(&b[1],output);
    struct sr_e2_reference_payload payload={2,b};
    const struct sr_e2_call ref[]={
        {.meta=&imports[0].meta,.thread=17,.sequence=1,.words={512,2,1,300}},
        {.meta=&imports[1].meta,.thread=17,.sequence=2,.words={9},.result={10,0}}};
    const struct sr_e2_reference_row rows[]={
        {17,0xffffffff,0,0,NULL,NULL},{17,0,0,1,&ref[0],&payload},
        {17,0,0,2,&ref[1],NULL},{17,0xfffffffe,0,3,NULL,NULL}};
    const struct sr_e2_thread_map map={17,7};uint8_t ledger[32]={0};char trace[1024],bytes[1024];
    CHECK(snprintf(trace,sizeof(trace),"%s.trace",prefix)>0 && snprintf(bytes,sizeof(bytes),"%s.payload",prefix)>0);
    CHECK(!sr_rt_trace_ready());
    /* Reject an UNOBSERVED missing contract before files or backend exist. */
    struct sr_e2_api_binding saved=contracts[1].api;contracts[1].api.complete=NULL;
    CHECK(!sr_rt_trace_recorder_bind(trace,bytes,NULL,ledger,contracts,imports,2,rows,4,&map,1));
    CHECK(access(trace,F_OK) && access(bytes,F_OK) && !sr_rt_trace_ready());contracts[1].api=saved;
    struct sr_e2_cursor *cursor=sr_rt_trace_recorder_bind(trace,bytes,NULL,ledger,contracts,imports,2,rows,4,&map,1);
    CHECK(cursor && sr_rt_trace_ready() && !sr_rt_trace_cursor_event(cursor,7,0xffffffff,0));
    if(negative==1) b[1].digest[0]^=1;
    if(negative==2) corrupt=1;
    if(negative==3) reject_effect=1;
    struct sr_e2_frame frame={.core={128,2,1,200},.context=&context,.window=window};
    sr_rt_trace_invoke(&frame,&imports[0].meta,0,0,0,sort);
    if(negative) {
        CHECK(frame.status && sr_rt_trace_cursor_finish(cursor));
        CHECK(negative!=1 || (!calls && !memcmp(window+128,input,2)));
        CHECK(!strcmp(sr_rt_trace_cursor_error(cursor),negative==1?"semantic_prepare":"semantic_complete_or_record"));
    } else {
        CHECK(!frame.status && calls==2 && verified==2 && !memcmp(window+128,output,2));
        CHECK(!sr_rt_trace_cursor_event(cursor,7,0xfffffffe,0) && !sr_rt_trace_cursor_finish(cursor));
    }
    printf("live-api PASS nested_callbacks=1 outcome=%s actual_calls=%u\n",negative?"rejected":"verified",calls);return 0;
}
static sem_t semaphore;
static atomic_int waiter_entered, wait_returned, post_returned;
static void wait_live(struct sr_e2_frame *f) {
    atomic_store(&waiter_entered,1);
    int result; do { result=sem_wait(&semaphore); } while(result && errno==EINTR);
    f->result[0]=result;atomic_store(&wait_returned,!result);
}
static void post_live(struct sr_e2_frame *f) { f->result[0]=sem_post(&semaphore);atomic_store(&post_returned,!f->result[0]); }
static int verify_semaphore(const struct sr_e2_call *c,const struct sr_e2_reference_row *r,
                            const struct sr_e2_memory_view *m,void *opaque) {
    (void)r;(void)m;(void)opaque;return atomic_load(c->meta->index?&post_returned:&wait_returned);
}
static struct sr_e2_cursor *blocking_cursor;
static void *poster(void *unused) {
    (void)unused;while(!atomic_load(&waiter_entered)) sched_yield();
    struct sr_thread_context ctx={.thread_ordinal=8,.errno_slot_address=68};
    struct sr_e2_frame f={.core={128},.context=&ctx,.window=window};
    if(sr_rt_trace_cursor_event(blocking_cursor,8,0xffffffff,0)) return (void *)1;
    sr_rt_trace_invoke(&f,&imports[1].meta,0,0,0,post_live);
    if(f.status || sr_rt_trace_cursor_event(blocking_cursor,8,0xfffffffe,0)) return (void *)1;
    return NULL;
}
static int blocking(const char *prefix) {
    CHECK(!sem_init(&semaphore,0,0));
    const struct sr_e1_meta metas[]={
        {.symbol="wait_contract",.argument_count=1,.result_words=1,.trace_policy=1,.argument_width={1}},
        {.symbol="post_contract",.argument_count=1,.result_words=1,.trace_policy=1,.argument_width={1}}};
    struct sr_e2_api_provider providers[2];struct sr_e2_record_contract contracts[2];
    for(unsigned i=0;i<2;++i) {
        imports[i]=(struct sr_e2_cursor_import){{i,metas[i].symbol,1,1,0},0,1,0,1};
        providers[i]=provider(&metas[i],0,1);providers[i].verify_effect=verify_semaphore;
        contracts[i]=(struct sr_e2_record_contract){.capture=metas[i],.api=sr_rt_trace_api_binding(&providers[i])};
    }
    const struct sr_e2_call ref[]={
        {.meta=&imports[0].meta,.thread=17,.sequence=1,.words={512}},
        {.meta=&imports[1].meta,.thread=18,.sequence=1,.words={512}}};
    const struct sr_e2_reference_row rows[]={
        {17,0xffffffff,0,0,NULL,NULL},{17,0,0,1,&ref[0],NULL},{17,0xfffffffe,0,2,NULL,NULL},
        {18,0xffffffff,0,0,NULL,NULL},{18,0,0,1,&ref[1],NULL},{18,0xfffffffe,0,2,NULL,NULL}};
    const struct sr_e2_thread_map maps[]={{17,7},{18,8}};uint8_t ledger[32]={0};char trace[1024],bytes[1024];
    CHECK(snprintf(trace,sizeof(trace),"%s.trace",prefix)>0 && snprintf(bytes,sizeof(bytes),"%s.payload",prefix)>0);
    blocking_cursor=sr_rt_trace_recorder_bind(trace,bytes,NULL,ledger,contracts,imports,2,rows,6,maps,2);
    CHECK(blocking_cursor && !sr_rt_trace_cursor_event(blocking_cursor,7,0xffffffff,0));
    pthread_t thread;CHECK(!pthread_create(&thread,NULL,poster,NULL));
    struct sr_e2_frame frame={.core={128},.context=&context,.window=window};
    sr_rt_trace_invoke(&frame,&imports[0].meta,0,0,0,wait_live);
    void *result;CHECK(!pthread_join(thread,&result) && !result && !frame.status);
    CHECK(!sr_rt_trace_cursor_event(blocking_cursor,7,0xfffffffe,0) && !sr_rt_trace_cursor_finish(blocking_cursor));
    CHECK(atomic_load(&wait_returned) && atomic_load(&post_returned) && !sem_destroy(&semaphore));
    puts("live-api PASS actual_blocking=1 concurrent_post=1 verified=2");return 0;
}
int main(int argc,char **argv) {
    if(argc!=3) return 64;
    return !strcmp(argv[1],"blocking")?blocking(argv[2]):callbacks(argv[2],atoi(argv[1]));
}
