#define _GNU_SOURCE 1
#include "sr_e2_recorder.h"
#include "sr_e1_extent.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"format-recorder line=%d\n",__LINE__); return 1; } } while (0)
const uint32_t sr_e2_record_format_payloads = 1u;
static uint8_t window[4096];
int sr_rt_window_readable(uint32_t a,uint32_t n){return a>=4 && a<=sizeof(window) && n<=sizeof(window)-a;}
int sr_rt_window_writable(uint32_t a,uint32_t n){return sr_rt_window_readable(a,n);}
uint32_t sr_rt_host_to_guest(const void *p){return (uintptr_t)p==0x100 ? 0x1010 : 0;}
static void live(struct sr_e2_frame *f){
    /* The producer must retain the PRE snapshot even if a callee overwrites it. */
    if (window[128]) memcpy(window+128,"%u",3);
    f->result[0]=1;
}
int main(int argc,char **argv){
    CHECK(argc==4);
    struct sr_e2_record_contract contract={.capture={.symbol="__android_log_print",.argument_count=24,
        .buffer_count=1,.trace_policy=SR_E1_TRACE_ALWAYS,.result_words=1,
        .buffers={{2,SR_E1_PHASE_PRE,SR_E1_LEN_CSTRING,0,0,1}},
        .variadic_mode=1,.format_argument=2,.variadic_word=3}};
    for(unsigned i=0;i<24;++i){contract.capture.argument_word[i]=i;contract.capture.argument_width[i]=1;}
    struct sr_e2_cursor_import import={{0,"__android_log_print",24,1,0},0xffffff,SR_E1_TRACE_ALWAYS,0,0};
    const uint8_t id[32]={0};struct sr_e2_thread_map map={1,1};
    struct sr_e2_cursor *cursor=sr_rt_trace_recorder_bind(argv[1],argv[2],argv[3],id,&contract,&import,1,NULL,0,&map,1);
    CHECK(cursor && !sr_rt_trace_cursor_event(cursor,1,UINT32_MAX,0));
    struct sr_thread_context ctx={.thread_ordinal=1,.errno_slot_address=64};
    for(unsigned i=0;i<2;++i){
        memcpy(window+128,i ? "" : "%p",i ? 1 : 3);
        struct sr_e2_frame f={.core={4,256,128,300},.context=&ctx,.window=window,.guest_sp=512};
        errno=19;
        sr_rt_trace_invoke_capture(&f,&import.meta,&contract.capture,0x104,0x1004,0,live);
        CHECK(!f.status && f.result[0]==1 && errno==19);
    }
    CHECK(!sr_rt_trace_cursor_event(cursor,1,UINT32_MAX-1,0));
    CHECK(!sr_rt_trace_cursor_finish(cursor));
    puts("format-recorder PRE snapshots and empty-format coverage PASS");return 0;
}
