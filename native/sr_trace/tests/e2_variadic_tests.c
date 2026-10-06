#define _GNU_SOURCE 1
#include "sr_e2_recorder.h"
#include "sr_e2_api.h"
#include "sr_e2_verify.h"
#include "sr_e1_extent.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"variadic-record line=%d\n",__LINE__); return 1; } } while (0)
static uint8_t window[65536]; static unsigned effects; static int corrupt;
int sr_rt_window_readable(uint32_t a,uint32_t n) { return a>=4 && a<=sizeof(window) && n<=sizeof(window)-a; }
int sr_rt_window_writable(uint32_t a,uint32_t n) { return sr_rt_window_readable(a,n); }
static void word(uint32_t a,uint32_t v) { memcpy(window+a,&v,4); }
static void formatted(struct sr_e2_frame *f) {
    ++effects;
    f->result[0]=snprintf((char *)window+f->core[0],f->core[1],(char *)window+f->core[2],
                         3,"abcdef",4294967305LL,1.25,7u);
    if(corrupt) window[f->core[0]]^=1;
}
static void scanned(struct sr_e2_frame *f) {
    ++effects;
    f->result[0]=sscanf((char *)window+f->core[0],(char *)window+f->core[1],
                       (unsigned *)(window+256),(char *)window+272,(double *)(window+288),(unsigned char *)window+304);
}
static void many(struct sr_e2_frame *f) {
    ++effects;
    f->result[0]=sscanf((char *)window+f->core[0],(char *)window+f->core[1],
      (unsigned *)(window+1024),(unsigned *)(window+1028),(unsigned *)(window+1032),(unsigned *)(window+1036),
      (unsigned *)(window+1040),(unsigned *)(window+1044),(unsigned *)(window+1048),(unsigned *)(window+1052),
      (unsigned *)(window+1056),(unsigned *)(window+1060),(unsigned *)(window+1064));
}
static void partial(struct sr_e2_frame *f) {
    ++effects;(void)sscanf((char *)window+f->core[0],(char *)window+f->core[1],(char *)window+256);
    /* Explicit negative injection: libc assignment counts differ for short
       %c across hosts. Actual behavior is independently checked by the HLE
       vectors. This control exercises an UNCOUNTED write on EVERY host. */
    f->result[0]=0;
}
static int qualify(const struct sr_e2_api_provider *p) {
    /* Component fixture: only the actual bounded printf/scanf above. This
       qualification is NOT a production formatter or whole-M1 admission. */
    return p->verify_live && p->capture->variadic_mode && !p->apply;
}
static int verify(const struct sr_e2_call *c,const struct sr_e2_reference_row *r,
                  const struct sr_e2_memory_view *m,void *opaque) {
    (void)c;(void)r;(void)m;(void)opaque;return effects!=0;
}
static void digest(struct sr_e2_reference_buffer *b,const void *bytes) {
    struct sr_e1_sha256 h;sr_e1_sha_init(&h);sr_e1_sha_update(&h,bytes,b->length);sr_e1_sha_final(&h,b->digest);
}
static int replay(const char *mode,const char *trace,const char *raw,
                  struct sr_e2_record_contract contracts[2],struct sr_e2_cursor_import imports[2]) {
    const char format[]="%.*s|%lld|%.2f|%u", output[]="abc|4294967305|1.25|7";
    const char scan_format[]="%u %3s %lf %hhu", scan_input[]="41 xyz 1.25 bad", text[]="xyz";
    const unsigned integer=41; const double real=1.25;
    struct sr_e2_reference_buffer buffers[]={
        {.argument=2,.phase=1,.length=sizeof(format)-1},
        {.argument=0,.phase=2,.length=sizeof(output),.bytes=(const uint8_t *)output},
        {.argument=4,.phase=1,.length=3},
        {.argument=0,.phase=1,.length=sizeof(scan_input)-1},
        {.argument=1,.phase=1,.length=sizeof(scan_format)-1},
        {.argument=2,.phase=2,.length=4,.bytes=(const uint8_t *)&integer},
        {.argument=3,.phase=2,.length=sizeof(text),.bytes=(const uint8_t *)text},
        {.argument=4,.phase=2,.length=8,.bytes=(const uint8_t *)&real},
        {.argument=5,.phase=2,.length=0}};
    const void *data[]={format,output,"abc",scan_input,scan_format,&integer,text,&real,NULL};
    for(unsigned i=0;i<9;++i) digest(&buffers[i],data[i]);
    struct sr_e2_reference_payload payloads[]={{3,buffers},{6,buffers+3}};
    struct sr_e2_call refs[]={
        {.meta=&imports[0].meta,.thread=17,.sequence=0,
         .words={9000,256,8000,3,10000,0,9,1,0,0x3ff40000,7},.result={sizeof(output)-1,0}},
        {.meta=&imports[1].meta,.thread=17,.sequence=1,
         .words={11000,8000,12000,12016,12032,12048},.result={3,0}}};
    struct sr_e2_reference_row rows[]={{17,0,0,0,&refs[0],&payloads[0]},{17,0,0,1,&refs[1],&payloads[1]}};
    struct sr_e2_api_provider providers[2];
    struct sr_e2_address_map *addresses=sr_rt_trace_address_map_open(32);
    CHECK(addresses);
    for(unsigned i=0;i<2;++i) {
        providers[i]=(struct sr_e2_api_provider){.capture=&contracts[i].capture,.result_type=SR_E1_RESULT_SIGNED,
            .scalar_mask=i?0:2,.address_mask=i?3:5,.addresses=addresses,.verify_live=1,
            .admit_effect=qualify,.verify_effect=verify};
        contracts[i].api=sr_rt_trace_api_binding(&providers[i]);
        imports[i].replay=1;imports[i].argument_mask=providers[i].scalar_mask;
    }
    const struct sr_e2_thread_map map={17,7};uint8_t ledger[32]={0};
    /* The unobserved scan contract still requires whole-table admission. */
    size_t count=!strcmp(mode,"live")?2:1;
    struct sr_e2_cursor *cursor=sr_rt_trace_recorder_bind(trace,raw,NULL,ledger,contracts,imports,2,rows,count,&map,1);
    CHECK(cursor);
    if(!strcmp(mode,"live-scalar")) refs[0].words[10]^=1;
    if(!strcmp(mode,"live-padding")) refs[0].words[5]=1;
    if(!strcmp(mode,"live-digest")) buffers[1].digest[0]^=1;
    if(!strcmp(mode,"live-missing")) payloads[0].buffer_count=2;
    corrupt=!strcmp(mode,"live-corrupt");
    strcpy((char *)window+128,format);strcpy((char *)window+2048,"abcdef");
    word(8192,2048);word(8196,0xdeadbeef);word(8200,9);word(8204,1);word(8208,0);word(8212,0x3ff40000);word(8216,7);
    struct sr_thread_context context={.thread_ordinal=7,.errno_slot_address=64};
    struct sr_e2_frame f={.core={512,256,128,3},.guest_sp=8192,.context=&context,.window=window};
    sr_rt_trace_invoke_capture(&f,&imports[0].meta,&contracts[0].capture,0,0,0,formatted);
    if(strcmp(mode,"live")) {
        CHECK(f.status && effects==(unsigned)corrupt && sr_rt_trace_cursor_finish(cursor));
        printf("variadic-live PASS outcome=rejected actual_effects=%u\n",effects);return 0;
    }
    CHECK(!f.status && !strcmp((char *)window+512,output));
    strcpy((char *)window+128,scan_format);strcpy((char *)window+192,scan_input);
    /* Destinations are deliberately NOT initialized strings before scanf. */
    memset(window+256,0xa5,64);
    f=(struct sr_e2_frame){.core={192,128,256,272},.guest_sp=8192,.context=&context,.window=window};
    word(8192,288);word(8196,304);
    sr_rt_trace_invoke_capture(&f,&imports[1].meta,&contracts[1].capture,0,0,0,scanned);
    CHECK(!f.status && f.result[0]==3 && window[304]==0xa5 && effects==2 && !sr_rt_trace_cursor_finish(cursor));
    puts("variadic-live PASS logical_pointers,aligned_words,real_effects,uninitialized_outputs,exact_bytes");return 0;
}
int main(int argc,char **argv) {
    CHECK(argc==4);
    struct sr_e2_record_contract contracts[2]={0};
    struct sr_e2_cursor_import imports[2]={0};
    for(unsigned i=0;i<2;++i) {
        struct sr_e1_meta *m=&contracts[i].capture;
        m->symbol=i?"scan_contract":"format_contract"; m->argument_count=24;
        m->trace_policy=1; m->result_words=1; m->variadic_mode=i?2:1;
        m->format_argument=i?1:2; m->variadic_word=i?2:3;
        for(unsigned a=0;a<24;++a) {m->argument_word[a]=a;m->argument_width[a]=1;}
        m->buffer_count=2; m->buffers[0]=(struct sr_e1_buffer_rule){i?0:2,1,SR_E1_LEN_CSTRING,0,0,1};
        m->buffers[1]=i?(struct sr_e1_buffer_rule){1,1,SR_E1_LEN_CSTRING,0,0,1}:
            (struct sr_e1_buffer_rule){0,2,SR_E1_LEN_RESULT_NUL_MIN_ARG,1,0,1};
        contracts[i].result_type=SR_E1_RESULT_SIGNED;
        imports[i]=(struct sr_e2_cursor_import){{i,m->symbol,24,1,0},0,1,0,0};
    }
    if(!strncmp(argv[1],"live",4)) return replay(argv[1],argv[2],argv[3],contracts,imports);
    struct sr_e2_thread_map map={7,7}; uint8_t ledger[32]={0};
    struct sr_e2_cursor *cursor=sr_rt_trace_recorder_bind(argv[2],argv[3],NULL,ledger,contracts,imports,2,NULL,0,&map,1);
    CHECK(cursor);
    struct sr_thread_context context={.thread_ordinal=7,.errno_slot_address=64};
    struct sr_e2_frame f={.core={512,256,128,3},.guest_sp=8192,.context=&context,.window=window};
    strcpy((char *)window+128,!strcmp(argv[1],"reject")?"%2$d":"%.*s|%lld|%.2f|%u");
    strcpy((char *)window+2048,"abcdef");
    word(8192,2048);word(8196,0xdeadbeef);word(8200,9);word(8204,1);word(8208,0);word(8212,0x3ff40000);word(8216,7);
    sr_rt_trace_invoke_capture(&f,&imports[0].meta,&contracts[0].capture,0,0,0,formatted);
    if(!strcmp(argv[1],"reject")) {
        CHECK(f.status && !effects && sr_rt_trace_cursor_finish(cursor));
        puts("variadic-record PASS rejected_before_effect terminal_prefix"); return 0;
    }
    CHECK(!f.status && !strcmp((char *)window+512,"abc|4294967305|1.25|7"));
    if(!strcmp(argv[1],"partial")) {
        char expected[3];memset(expected,0xa5,sizeof(expected));(void)sscanf("ab","%3c",expected);
        strcpy((char *)window+128,"%3c");strcpy((char *)window+192,"ab");memset(window+256,0xa5,3);
        f=(struct sr_e2_frame){.core={192,128,256},.guest_sp=8192,.context=&context,.window=window};
        sr_rt_trace_invoke_capture(&f,&imports[1].meta,&contracts[1].capture,0,0,0,partial);
        CHECK(f.status && effects==2 && !memcmp(window+256,expected,sizeof(expected)) && sr_rt_trace_cursor_finish(cursor));
        puts("variadic-record PASS partial_character_rejected_not_invented injected_assignment_count=0");return 0;
    }
    strcpy((char *)window+128,"%u %3s %lf %hhu");strcpy((char *)window+192,"41 xyz 1.25 bad");
    f=(struct sr_e2_frame){.core={192,128,256,272},.guest_sp=8192,.context=&context,.window=window};
    word(8192,288);word(8196,304); window[304]=0xa5;
    sr_rt_trace_invoke_capture(&f,&imports[1].meta,&contracts[1].capture,0,0,0,scanned);
    CHECK(!f.status && f.result[0]==3 && window[304]==0xa5);
    strcpy((char *)window+128,"%u %u %u %u %u %u %u %u %u %u %u");
    strcpy((char *)window+192,"1 2 3 4 5 6 7 8 9 10 11");
    f=(struct sr_e2_frame){.core={192,128,1024,1028},.guest_sp=8192,.context=&context,.window=window};
    for(unsigned i=4;i<13;++i) word(8192+4*(i-4),1024+4*(i-2));
    sr_rt_trace_invoke_capture(&f,&imports[1].meta,&contracts[1].capture,0,0,0,many);
    CHECK(!f.status && f.result[0]==11 && effects==3 && !sr_rt_trace_cursor_finish(cursor));
    puts("variadic-record PASS actual_printf,actual_scanf,complete_tail,dynamic_outputs,unassigned_untouched");
    return 0;
}
