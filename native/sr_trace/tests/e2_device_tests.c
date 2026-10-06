/* Data-independent SR-E2 diagnostic executable. Not a game/M1 harness. */
#include "sr_e2_scalar_backend.h"
#include "e2_fixture_contract.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static _Thread_local uint8_t window[4096];
static _Thread_local struct sr_thread_context context;
static _Thread_local unsigned pid_calls;
static int replay_mode, live_fault;
static int worker_status;

int sr_rt_window_readable(uint32_t guest, uint32_t bytes) {
    return guest>=4 && guest<=sizeof(window) && bytes<=sizeof(window)-guest;
}
int sr_rt_window_writable(uint32_t guest, uint32_t bytes) { return sr_rt_window_readable(guest,bytes); }
static void result(struct sr_e2_frame *f, uint32_t lo, uint32_t hi, int guest_errno) {
    f->result[0]=lo; f->result[1]=hi;
    memcpy(window+64,&guest_errno,4); errno=EACCES;
}
static void live_pid(struct sr_e2_frame *f) { ++pid_calls; result(f,replay_mode ? 999 : 123,0,7); }
static void live_observe(struct sr_e2_frame *f) {
    if (f->core[0]==99) {
        struct sr_e2_frame inner={.context=&context,.window=window,.guest_sp=1024};
        sr_rt_trace_invoke(&inner,&e2_imports[0].meta,0x1004,0,0,live_pid);
        if (inner.status) { f->status=inner.status; return; }
    }
    result(f,f->core[0]+1+(live_fault ? 1 : 0),0,0);
    __asm__ volatile("movi v4.16b, #0\n movi v5.16b, #0\n movi v6.16b, #0\n movi v7.16b, #0"
                     ::: "v4","v5","v6","v7");
}
static void live_wide(struct sr_e2_frame *f) {
    uint32_t extra[2]; memcpy(extra,window+f->guest_sp,sizeof(extra));
    uint64_t pair=((uint64_t)f->core[3]<<32)|f->core[2];
    pair+=f->core[0]+(uint64_t)extra[0]+extra[1];
    result(f,(uint32_t)pair,(uint32_t)(pair>>32),9);
}
static void live_void(struct sr_e2_frame *f) { result(f,UINT32_MAX,UINT32_MAX,0); }
void sr_e2_fixture_observe(struct sr_e2_frame *f,uint64_t host,uint32_t guest,uint64_t fp) {
    sr_rt_trace_invoke(f,&e2_imports[1].meta,host,guest,fp,live_observe);
}
extern uint32_t sr_e2_fixture_enter(struct sr_thread_context *,uint8_t *);
extern uint32_t sr_e2_arithmetic(uint32_t,uint32_t);
static void initialize(uint32_t ordinal) {
    memset(window,0,sizeof(window));
    context=(struct sr_thread_context){.thread_ordinal=ordinal,.errno_slot_address=64};
}
static int invoke(unsigned index,uint32_t word,void (*live)(struct sr_e2_frame *)) {
    struct sr_e2_frame f={.core={word,0xdeadbeef,0x12345678,0x9abcdef0},
                         .context=&context,.window=window,.guest_sp=1024};
    uint32_t stack[2]={5,6}; memcpy(window+1024,stack,sizeof(stack));
    sr_rt_trace_invoke(&f,&e2_imports[index].meta,0x1004,0x11000004,0,live);
    return f.status ? -1 : 0;
}
static void *worker(void *unused) {
    (void)unused; initialize(23);
    worker_status=invoke(0,0,live_pid) || invoke(1,11,live_observe) ||
                  pid_calls!=(replay_mode ? 0u : 1u);
    return NULL;
}
int main(int argc,char **argv) {
    if (argc!=3) return 2;
    if (strcmp(argv[1],"record") && strcmp(argv[1],"replay") &&
        strcmp(argv[1],"missing") && strcmp(argv[1],"live-fault")) return 2;
    int record=!strcmp(argv[1],"record"), missing=!strcmp(argv[1],"missing");
    replay_mode=!record;
    struct sr_e2_scalar_session *s=sr_e2_scalar_open(argv[2],e2_ledger_id,e2_imports,E2_IMPORT_COUNT,
        record ? NULL : e2_reference,record ? 0 : E2_RECORD_COUNT,4);
    if (!s || sr_rt_trace_bind(sr_e2_scalar_callbacks(s))) return 2;
    initialize(17);
    int bad=invoke(0,0,live_pid);
    if (!bad && sr_e2_fixture_enter(&context,window)!=42) bad=1;
    /* Negative result checks use the C entry so the fixture can finalize its
       failed artifact. The actual assembly route deliberately BRKs on failure;
       do not confuse that correct runtime trap with a normal harness exit. */
    live_fault=!strcmp(argv[1],"live-fault");
    if (!bad && !missing) bad=invoke(2,1,live_wide) || invoke(3,0,live_void) || invoke(1,99,live_observe);
    const uint32_t vectors[][2]={{7,3},{UINT32_MAX,1},{0,2},{0x80000000,0x7fffffff},{91,13},{1,UINT32_MAX}};
    if (!bad && !missing) for (unsigned i=0;i<sizeof(vectors)/sizeof(vectors[0]);++i)
        if (invoke(1,sr_e2_arithmetic(vectors[i][0],vectors[i][1]),live_observe)) { bad=1; break; }
    pthread_t child;
    if (!bad && !missing) {
        if (pthread_create(&child,NULL,worker,NULL) || pthread_join(child,NULL) || worker_status) bad=1;
    }
    if (!bad && pid_calls!=(record ? 2u : 0u)) bad=1;
    int finish=sr_e2_scalar_finish(s);
    printf("native-e2 decision=%s backend=%s mode=%s pid_helpers=%u\n",
           !bad && !finish ? "PASS" : "FAIL",sr_e2_scalar_error(s),argv[1],pid_calls);
    return !bad && !finish ? 0 : 2;
}
