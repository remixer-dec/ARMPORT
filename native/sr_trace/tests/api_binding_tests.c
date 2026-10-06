#define _POSIX_C_SOURCE 200809L
#include "sr_e2_api_effects.h"
#include "sr_e2_verify.h"
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <android/configuration.h>
#endif
#ifdef SR_E2_REAL_EGL
#include <EGL/egl.h>
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"api-binding-check line=%d\n",__LINE__); return 1; } } while (0)
static uint8_t window[4096];
static FILE *stream;
static int alive = 1, queries;
static void *query_display, *query_object;
static const char *object_kind = "Object";
int sr_rt_window_readable(uint32_t a, uint32_t n) { return a >= 4 && a <= sizeof(window) && n <= sizeof(window)-a; }
int sr_rt_window_writable(uint32_t a, uint32_t n) { return sr_rt_window_readable(a,n); }
static int resolve(const char *kind, uint32_t ref, uint32_t guest, void **host, void *opaque) {
    (void)opaque;
    if (!alive) return 0;
    if (!strcmp(kind,"Identity") && ref == 77 && guest == 88) { *host = (void *)1; return 1; }
    if (!strcmp(kind,"FILE") && ref == 77 && guest == 88) { *host = stream; return stream != NULL; }
    if (!strcmp(kind,"Display") && ref == 17 && guest == 18) { *host = query_display; return 1; }
    if (!strcmp(kind,object_kind) && ref == 27 && guest == 28) { *host = query_object; return 1; }
    return 0;
}
static void digest(struct sr_e2_reference_buffer *b, const void *bytes) {
    struct sr_e1_sha256 h; sr_e1_sha_init(&h); sr_e1_sha_update(&h,bytes,b->length); sr_e1_sha_final(&h,b->digest);
}
static void commit(struct sr_e2_call *c, const struct sr_e2_adapter_replacement *out) {
    for (unsigned i=0;i<out->write_count;++i) if (out->writes[i].length)
        memcpy(window+out->writes[i].address,out->writes[i].bytes,out->writes[i].length);
    memcpy(c->result,out->value.result,sizeof(c->result)); c->guest_errno=out->value.guest_errno;
}
static uint32_t local_query(void *display, void *object, int32_t attribute, int32_t *value) {
    ++queries;
    if (display != query_display || object != query_object) return 0;
    if (attribute < 0) return 0;
    *value = attribute * 3 + 7; return 1;
}
static void must_not_run(struct sr_e2_frame *frame) { frame->status=999; }
static int qualified(const struct sr_e2_api_provider *p) { (void)p; return 1; }
static int actual_sum(struct sr_e2_effect_call *c, void *opaque) {
    (void)opaque;
    uint64_t value=((uint64_t)c->call->words[3]<<32|c->call->words[2])+c->call->words[0];
    c->actual=(struct sr_e2_replacement){{(uint32_t)value,(uint32_t)(value>>32)},0}; return 1;
}
static int actual_identity(struct sr_e2_effect_call *c, void *opaque) {
    (void)opaque;c->actual=(struct sr_e2_replacement){{c->call->words[0],0},0};return 1;
}
static void *current(const char *kind,uint32_t guest,void *opaque) {
    (void)opaque;
    if(!alive || guest!=88 || strcmp(kind,"Identity")) return NULL;
    errno=71;return query_object;
}
static int resource_checks(void) {
    query_object=(void *)1;
    struct sr_e2_resource_map *map=sr_rt_trace_resource_map_open(4,current,NULL);
    CHECK(map && !sr_rt_trace_resource_map_open(0,current,NULL));
    CHECK(!sr_rt_trace_resource_map_open(4,NULL,NULL));
    errno=37;CHECK(sr_rt_trace_resource_map_bind(map,"Identity",77,88,query_object) && errno==37);
    CHECK(!sr_rt_trace_resource_map_bind(map,"Identity",77,88,query_object));
    CHECK(!sr_rt_trace_resource_map_bind(map,"Identity",78,88,query_object));
    void *host=NULL;
    CHECK(sr_rt_trace_resource_map_resolve("Identity",77,88,&host,map) && host==query_object && errno==37);
    CHECK(!sr_rt_trace_resource_map_resolve("Other",77,88,&host,map));
    CHECK(!sr_rt_trace_resource_map_resolve("Identity",77,89,&host,map));
    query_object=(void *)2;CHECK(!sr_rt_trace_resource_map_resolve("Identity",77,88,&host,map));
    CHECK(!sr_rt_trace_resource_map_release(map,"Identity",77,89));
    CHECK(sr_rt_trace_resource_map_release(map,"Identity",77,88));
    CHECK(sr_rt_trace_resource_map_bind(map,"Identity",77,88,query_object));
    alive=0;CHECK(!sr_rt_trace_resource_map_resolve("Identity",77,88,&host,map));alive=1;
    CHECK(sr_rt_trace_resource_map_resolve("Identity",0,0,&host,map) && !host);
    CHECK(!sr_rt_trace_resource_map_resolve("Identity",0,88,&host,map));
    puts("shared-api PASS resource_lifetimes=typed,injective,current,reused,null errno=preserved");return 0;
}
static int verified_resource(const struct sr_e2_call *c,const struct sr_e2_reference_row *r,
    const struct sr_e2_memory_view *m,void *opaque) { (void)c;(void)r;(void)m;(void)opaque;return 1; }
static int logical_checks(void) {
    struct sr_e1_meta meta={.symbol="logical_output",.argument_count=1,.argument_width={1},
        .result_words=1,.buffer_count=2,.buffers={{0,1,SR_E1_LEN_FIXED,8,0,1},{0,2,SR_E1_LEN_FIXED,8,0,1}}};
    struct sr_e2_cursor_import import={{0,meta.symbol,1,1,0},0,1,0,1};
    const struct sr_e2_resource_output field={0,0,"Identity"};
    struct sr_e2_api_provider p={.capture=&meta,.address_mask=1,.addresses=sr_rt_trace_address_map_open(8),
        .resolve=resolve,.output_resources=&field,.output_resource_count=1,.verify_live=1,
        .admit_effect=qualified,.verify_effect=verified_resource};
    struct sr_e2_api_binding api=sr_rt_trace_api_binding(&p);CHECK(api.admit(&import,api.opaque));
    uint32_t initial[]={11,22},expected[]={77,123},actual[]={88,123};memcpy(window+128,initial,8);
    struct sr_e2_reference_buffer b[]={{.argument=0,.phase=1,.length=8},{.argument=0,.phase=2,.length=8,.bytes=(uint8_t *)expected}};
    digest(&b[0],initial);digest(&b[1],expected);
    struct sr_e2_reference_payload payload={2,b};
    struct sr_e2_call c={.meta=&import.meta,.words={128}},ref=c;ref.words[0]=512;
    struct sr_e2_reference_row row={.call=&ref,.payload=&payload};struct sr_e2_memory_view memory={window,sr_rt_window_readable};
    struct sr_e2_adapter_replacement out={0};
    CHECK(api.prepare(&c,&row,&memory,&out,api.opaque) && !out.write_count);
    memcpy(window+128,actual,8);CHECK(api.complete(&c,&row,&memory,api.opaque));
    window[132]^=1;CHECK(!api.complete(&c,&row,&memory,api.opaque));window[132]^=1;
    alive=0;CHECK(!api.complete(&c,&row,&memory,api.opaque));alive=1;
    p.verify_live=0;CHECK(!api.admit(&import,api.opaque));p.verify_live=1;
    p.verify_effect=NULL;CHECK(!api.admit(&import,api.opaque));p.verify_effect=verified_resource;
    struct sr_e2_resource_output bad={0,5,"Identity"};p.output_resources=&bad;
    memcpy(window+128,initial,8);CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));
    puts("shared-api PASS logical_output=typed_u32 exact_other_bytes=checked invalid_lifetimes=checked");return 0;
}
static int math_checks(void) {
    const struct sr_e2_f64_effect functions[]={
        {.unary=cos},{.unary=floor},{.integer=ldexp},{.unary=log},
        {.binary=pow},{.unary=rint},{.unary=sin}};
    const double values[]={0.,-0.,1.,-1.,0.5,1.25,-2.,INFINITY,-INFINITY,NAN};
    unsigned vectors=0;
    for(unsigned i=0;i<sizeof(functions)/sizeof(functions[0]);++i) {
        struct sr_e1_meta meta={.symbol="supplied_math",.result_words=2,.argument_count=functions[i].unary?1:2,
            .argument_word={0,2},.argument_width={2,functions[i].integer?1:2}};
        unsigned mask=functions[i].unary?3:functions[i].binary?15:7;
        struct sr_e2_cursor_import import={{0,meta.symbol,functions[i].unary?2:functions[i].binary?4:3,2,0},mask,1,0,1};
        struct sr_e2_api_provider p={.capture=&meta,.scalar_mask=mask,.admit_effect=sr_rt_trace_effect_f64_admit,
            .apply=sr_rt_trace_effect_f64,.effect_context=(void *)&functions[i]};
        struct sr_e2_api_binding api=sr_rt_trace_api_binding(&p);CHECK(api.admit(&import,api.opaque));
        for(unsigned j=0;j<sizeof(values)/sizeof(values[0]);++j) {
            struct sr_e2_call c={.meta=&import.meta,.guest_errno=EDOM};uint64_t bits;memcpy(&bits,&values[j],8);
            c.words[0]=bits;c.words[1]=bits>>32;double second=1.5;memcpy(&bits,&second,8);
            c.words[2]=functions[i].integer?(uint32_t)-2:(uint32_t)bits;c.words[3]=bits>>32;
            errno=c.guest_errno;double expected=functions[i].unary?functions[i].unary(values[j]):
                functions[i].binary?functions[i].binary(values[j],second):functions[i].integer(values[j],-2);
            int error=errno;memcpy(&bits,&expected,8);
            struct sr_e2_call ref=c;ref.result[0]=bits;ref.result[1]=bits>>32;ref.guest_errno=error;
            struct sr_e2_reference_row row={.call=&ref};struct sr_e2_memory_view memory={window,sr_rt_window_readable};
            struct sr_e2_adapter_replacement out={0};errno=37;
            CHECK(api.prepare(&c,&row,&memory,&out,api.opaque) && errno==37);
            commit(&c,&out);CHECK(api.complete(&c,&row,&memory,api.opaque) && errno==37);
            ref.result[0]^=1;CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));++vectors;
        }
        meta.argument_width[0]=1;CHECK(!api.admit(&import,api.opaque));
    }
    printf("shared-api PASS softfp_math_functions=%zu vectors=%u exact_bits_errno=checked\n",sizeof(functions)/sizeof(functions[0]),vectors);return 0;
}
static int contract_checks(void) {
    struct sr_e1_meta meta={.symbol="any_observer",.argument_count=2,.result_words=2,
        .argument_word={0,2},.argument_width={1,2}};
    struct sr_e2_cursor_import import={{0,meta.symbol,4,2,0},13,1,0,1};
    struct sr_e2_api_provider p={.capture=&meta,.scalar_mask=13,.admit_effect=qualified,.apply=actual_sum};
    struct sr_e2_api_binding api=sr_rt_trace_api_binding(&p);
    struct sr_e2_memory_view memory={window,sr_rt_window_readable};
    CHECK(api.admit(&import,api.opaque));
    struct sr_e2_call c={.meta=&import.meta,.words={3,123,UINT32_MAX,7}},ref=c;
    ref.words[1]=456; ref.result[0]=2;ref.result[1]=8;
    struct sr_e2_reference_row row={.call=&ref};struct sr_e2_adapter_replacement out={0};
    CHECK(api.prepare(&c,&row,&memory,&out,api.opaque));commit(&c,&out);CHECK(api.complete(&c,&row,&memory,api.opaque));
    CHECK(c.result[0]==2 && c.result[1]==8);p.scalar_mask|=2;CHECK(!api.admit(&import,api.opaque));p.scalar_mask=13;
    c.words[0]=4;CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));c.words[0]=3;
    meta=(struct sr_e1_meta){.symbol="any_identity",.argument_count=1,.result_words=1,.argument_width={1}};
    import=(struct sr_e2_cursor_import){{0,meta.symbol,1,1,0},0,1,0,1};
    p=(struct sr_e2_api_provider){.capture=&meta,.address_mask=1,.addresses=sr_rt_trace_address_map_open(16),
        .result_mode=SR_E2_RESULT_ARGUMENT,.admit_effect=qualified,.apply=actual_identity};
    api=sr_rt_trace_api_binding(&p);CHECK(api.admit(&import,api.opaque));
    c=(struct sr_e2_call){.meta=&import.meta,.words={88}};ref=c;ref.words[0]=77;ref.result[0]=77;row.call=&ref;
    CHECK(api.prepare(&c,&row,&memory,&out,api.opaque));commit(&c,&out);CHECK(c.result[0]==88 && api.complete(&c,&row,&memory,api.opaque));
    ref.result[0]=78;CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));ref.result[0]=77;
    struct sr_e2_resource_argument resource={0,"Identity"};
    p.address_mask=0;p.resources=&resource;p.resource_count=1;p.resolve=resolve;
    p.result_mode=SR_E2_RESULT_RESOURCE;p.result_kind="Identity";
    CHECK(api.admit(&import,api.opaque));CHECK(api.prepare(&c,&row,&memory,&out,api.opaque));
    commit(&c,&out);CHECK(api.complete(&c,&row,&memory,api.opaque));
    alive=0;CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque) && !api.complete(&c,&row,&memory,api.opaque));alive=1;
    ref.result[1]=1;CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));ref.result[1]=0;
    p.result_kind=NULL;CHECK(!api.admit(&import,api.opaque));p.result_kind="Identity";
    p.apply=NULL;CHECK(!api.admit(&import,api.opaque));
    puts("shared-api PASS contracts=wide_padding,address_result,typed_resource_result negative_controls=checked");return 0;
}
static struct sr_e1_meta capture(unsigned argument, int product) {
    struct sr_e1_meta m = {.symbol="controller_chosen_label",.argument_count=4,.result_words=1,
        .trace_policy=1,.argument_word={0,1,2,3},.argument_width={1,1,1,1},.buffer_count=2};
    for(unsigned i=0;i<2;++i) m.buffers[i]=(struct sr_e1_buffer_rule){argument,i+1,
        product ? SR_E1_LEN_ARG_MUL_ARG : SR_E1_LEN_FIXED,product ? 1 : 4,product ? 2 : 0,1};
    return m;
}
static int file_checks(const char *path) {
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);
    CHECK(fd>=0 && write(fd,"abcdefghijklm",13)==13 && !close(fd));
    const struct sr_e2_resource_argument resource={3,"FILE"};
    struct sr_e1_meta meta=capture(0,1);
    struct sr_e2_cursor_import import={{0,meta.symbol,4,1,0},6,1,0,1};
    struct sr_e2_api_provider provider={.capture=&meta,.scalar_mask=6,.address_mask=1,
        .addresses=sr_rt_trace_address_map_open(128),.resources=&resource,.resource_count=1,.resolve=resolve,
        .admit_effect=sr_rt_trace_effect_fread_admit,.apply=sr_rt_trace_effect_fread};
    struct sr_e2_api_binding api=sr_rt_trace_api_binding(&provider);
    CHECK(api.admit(&import,api.opaque));
    struct sr_e1_meta bad=meta; provider.capture=&bad;
    bad.buffers[1].length_kind=SR_E1_LEN_RESULT_MUL_ARG; CHECK(!api.admit(&import,api.opaque));
    bad=meta; bad.argument_width[1]=2; CHECK(!api.admit(&import,api.opaque));
    bad=meta; bad.buffers[1].phase=1; CHECK(!api.admit(&import,api.opaque));
    bad=meta; provider.address_mask=3; CHECK(!api.admit(&import,api.opaque)); provider.address_mask=1;
    provider.capture=&meta;
    struct sr_e2_memory_view memory={window,sr_rt_window_readable};
    unsigned vectors=0;
    for(unsigned size=0;size<=4;++size) for(unsigned count=0;count<=4;++count) for(unsigned available=0;available<=13;++available) {
        unsigned n=size*count;
        FILE *oracle=fopen(path,"rb"); stream=fopen(path,"rb");
        CHECK(oracle && stream && !fseek(oracle,13-available,SEEK_SET) && !fseek(stream,13-available,SEEK_SET));
        memset(window+128,0xcc,32);
        uint8_t expected[32]; memset(expected,0xcc,sizeof(expected));
        errno=EDOM; size_t result=fread(expected,size,count,oracle); int error=errno;
        struct sr_e2_call c={.meta=&import.meta,.words={n?128:0,size,count,88},.guest_errno=EDOM}, ref=c;
        ref.words[0]=n?512:0; ref.words[3]=77; ref.result[0]=result; ref.guest_errno=error;
        struct sr_e2_reference_buffer buffers[2]={{.argument=0,.phase=1,.length=n},
            {.argument=0,.phase=2,.length=n,.bytes=expected}};
        digest(&buffers[0],window+128); digest(&buffers[1],expected);
        struct sr_e2_reference_payload payload={2,buffers};
        struct sr_e2_reference_row row={.call=&ref,.payload=&payload};
        struct sr_e2_adapter_replacement out={0};
        errno=37;
        buffers[0].digest[0]^=1; CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque)); buffers[0].digest[0]^=1;
        CHECK(ftell(stream)==13-(long)available && errno==37);
        buffers[1].digest[0]^=1; CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque)); buffers[1].digest[0]^=1;
        alive=0; CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque)); alive=1;
        CHECK(ftell(stream)==13-(long)available);
        CHECK(api.prepare(&c,&row,&memory,&out,api.opaque) && errno==37);
        commit(&c,&out); CHECK(api.complete(&c,&row,&memory,api.opaque) && errno==37);
        CHECK(!memcmp(window+128,expected,n) && ftell(stream)==ftell(oracle));
        CHECK(!!feof(stream)==!!feof(oracle) && !!ferror(stream)==!!ferror(oracle));
        if(n) { window[128]^=1; CHECK(!api.complete(&c,&row,&memory,api.opaque)); }
        CHECK(!fclose(oracle) && !fclose(stream)); stream=NULL;
        ++vectors;
    }
    /* Full requested output also detects a corrupted unchanged tail after a
       short read; the real stream has advanced and is deliberately not rolled back. */
    stream=fopen(path,"rb"); CHECK(stream && !fseek(stream,12,SEEK_SET));
    memset(window+128,0xcc,4); uint8_t expected[4]={'m',0xcc,0xcc,0xcd};
    struct sr_e2_call c={.meta=&import.meta,.words={128,2,2,88}}, ref=c;
    ref.words[0]=512; ref.words[3]=77;
    struct sr_e2_reference_buffer buffers[2]={{.argument=0,.phase=1,.length=4}, {.argument=0,.phase=2,.length=4,.bytes=expected}};
    digest(&buffers[0],window+128); digest(&buffers[1],expected);
    struct sr_e2_reference_payload payload={2,buffers}; struct sr_e2_reference_row row={.call=&ref,.payload=&payload};
    struct sr_e2_adapter_replacement out={0};
    CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque) && ftell(stream)==13 && !out.write_count);
    fclose(stream); stream=NULL;
    stream=fopen(path,"rb"); CHECK(stream); c.words[1]=UINT32_MAX;c.words[2]=UINT32_MAX;
    CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque) && !ftell(stream)); fclose(stream);
    int pipes[2]; CHECK(!pipe(pipes)); stream=fdopen(pipes[0],"rb"); CHECK(stream);
    c.words[1]=2; c.words[2]=2; CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));
    fclose(stream); close(pipes[1]); stream=NULL;
    /* Exercise the common recorder/cursor with a real partially read element. */
    stream=fopen(path,"rb"); CHECK(stream && !fseek(stream,10,SEEK_SET));
    memset(window+128,0xcc,4); memcpy(expected,"klm",3); expected[3]=0xcc;
    ref.result[0]=1; ref.thread=17; ref.sequence=1;
    digest(&buffers[0],window+128); digest(&buffers[1],expected);
    struct sr_e2_record_contract contract={.capture=meta,.api=api};
    char trace[1024],bytes[1024];
    CHECK(snprintf(trace,sizeof(trace),"%s.trace",path)>0 && snprintf(bytes,sizeof(bytes),"%s.payload",path)>0);
    uint8_t ledger[32]={0};
    struct sr_e2_recorder *rec=sr_rt_trace_recorder_open(trace,bytes,ledger,&contract,1); CHECK(rec);
    const struct sr_e2_reference_row rows[]={{17,0xffffffff,0,0,NULL,NULL}, {17,0,0,1,&ref,&payload}, {17,0xfffffffe,0,2,NULL,NULL}};
    const struct sr_e2_thread_map map={17,7};
    struct sr_e2_cursor *cursor=sr_rt_trace_recorder_cursor(rec,&import,1,rows,3,&map,1); CHECK(cursor && !sr_rt_trace_ready());
    CHECK(!sr_rt_trace_cursor_bind(cursor) && !sr_rt_trace_cursor_event(cursor,7,0xffffffff,0));
    struct sr_thread_context context={.thread_ordinal=7,.errno_slot_address=64};
    struct sr_e2_frame frame={.core={128,2,2,88},.context=&context,.window=window};
    sr_rt_trace_invoke(&frame,&import.meta,0,0,0,must_not_run);
    CHECK(!frame.status && frame.result[0]==1 && !memcmp(window+128,expected,4));
    CHECK(!sr_rt_trace_cursor_event(cursor,7,0xfffffffe,0) && !sr_rt_trace_cursor_finish(cursor));
    CHECK(ftell(stream)==13 && feof(stream)); fclose(stream); stream=NULL;
    printf("shared-api PASS file_vectors=%u recorder_calls=1 partial_elements=checked tails=checked\n",vectors);
    return 0;
}
static int query_checks(void) {
    struct sr_e1_meta meta=capture(3,0);
    struct sr_e2_cursor_import import={{0,meta.symbol,4,1,0},4,1,0,1};
    struct sr_e2_resource_argument resources[]={{0,"Display"},{1,"Object"}};
    sr_e2_i32_query_fn fn=local_query;
    struct sr_e2_api_provider p={.capture=&meta,.scalar_mask=4,.address_mask=8,
        .addresses=sr_rt_trace_address_map_open(16),.resources=resources,.resource_count=2,.resolve=resolve,
        .admit_effect=sr_rt_trace_effect_i32_query_admit,.apply=sr_rt_trace_effect_i32_query,.effect_context=&fn};
    struct sr_e2_api_binding api=sr_rt_trace_api_binding(&p);
    struct sr_e2_memory_view memory={window,sr_rt_window_readable};
    int attributes[]={0,1,2,3,-1}; unsigned vectors=0;
#ifdef SR_E2_REAL_EGL
    EGLDisplay display=eglGetDisplay(EGL_DEFAULT_DISPLAY); EGLint major,minor,configs;
    CHECK(display!=EGL_NO_DISPLAY && eglInitialize(display,&major,&minor));
    EGLint choices[]={EGL_SURFACE_TYPE,EGL_PBUFFER_BIT,EGL_RENDERABLE_TYPE,EGL_OPENGL_ES2_BIT,EGL_NONE};
    EGLConfig config; CHECK(eglChooseConfig(display,choices,&config,1,&configs) && configs>0);
    EGLint dims[]={EGL_WIDTH,16,EGL_HEIGHT,8,EGL_NONE}; EGLSurface surface=eglCreatePbufferSurface(display,config,dims);
    CHECK(surface!=EGL_NO_SURFACE); query_display=display;
#endif
    for(unsigned kind=0;kind<2;++kind) {
#ifdef SR_E2_REAL_EGL
        query_object=kind?surface:config; object_kind=kind?"EGLSurface":"EGLConfig"; resources[1].kind=object_kind;
        fn=kind?eglQuerySurface:eglGetConfigAttrib;
        attributes[0]=kind?EGL_WIDTH:EGL_RED_SIZE; attributes[1]=kind?EGL_HEIGHT:EGL_GREEN_SIZE;
        attributes[2]=kind?EGL_CONFIG_ID:EGL_BLUE_SIZE; attributes[3]=kind?EGL_RENDER_BUFFER:EGL_CONFIG_ID;
#else
        query_display=(void *)1;query_object=(void *)(uintptr_t)(kind+2);
#endif
        CHECK(api.admit(&import,api.opaque));
        for(unsigned index=0;index<5;++index) {
            int32_t initial=12345, expected=initial; memcpy(window+128,&initial,4);
            errno=EDOM; uint32_t result=fn(query_display,query_object,attributes[index],&expected); int error=errno;
#ifdef SR_E2_REAL_EGL
            EGLint expected_error=eglGetError();
#endif
            struct sr_e2_call c={.meta=&import.meta,.words={18,28,(uint32_t)attributes[index],128},.guest_errno=EDOM},ref=c;
            ref.words[0]=17;ref.words[1]=27;ref.words[3]=512;ref.result[0]=result;ref.guest_errno=error;
            struct sr_e2_reference_buffer b[2]={{.argument=3,.phase=1,.length=4},{.argument=3,.phase=2,.length=4,.bytes=(uint8_t *)&expected}};
            digest(&b[0],&initial);digest(&b[1],&expected);
            struct sr_e2_reference_payload payload={2,b};struct sr_e2_reference_row row={.call=&ref,.payload=&payload};
            struct sr_e2_adapter_replacement out={0};
            int before=queries; alive=0; CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque) && queries==before);alive=1;
            b[1].digest[0]^=1;CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque) && queries==before);b[1].digest[0]^=1;
            errno=37;CHECK(api.prepare(&c,&row,&memory,&out,api.opaque) && errno==37);commit(&c,&out);
            CHECK(api.complete(&c,&row,&memory,api.opaque) && !memcmp(window+128,&expected,4));
#ifdef SR_E2_REAL_EGL
            CHECK(eglGetError()==expected_error);
#endif
            window[128]^=1;CHECK(!api.complete(&c,&row,&memory,api.opaque));++vectors;
        }
    }
    resources[1].argument=0; CHECK(!api.admit(&import,api.opaque)); resources[1].argument=1;
    meta.buffers[1].length_kind=SR_E1_LEN_CSTRING; CHECK(!api.admit(&import,api.opaque));
#ifdef SR_E2_REAL_EGL
    CHECK(eglDestroySurface(display,surface) && eglTerminate(display));
    printf("shared-api PASS query_vectors=%u actual_egl=yes\n",vectors);
#else
    printf("shared-api PASS query_vectors=%u actual_egl=no\n",vectors);
#endif
    return 0;
}

#ifdef __ANDROID__
static void locale_first(void *resource, char *output) { AConfiguration_getCountry(resource, output); }
static void locale_second(void *resource, char *output) { AConfiguration_getLanguage(resource, output); }
#else
static void locale_first(void *resource, char *output) { memcpy(output, resource, 2); }
static void locale_second(void *resource, char *output) { memcpy(output, (char *)resource + 2, 2); }
#endif
static int bytes_query_checks(void) {
    struct sr_e1_meta meta={.symbol="controller_chosen_query",.argument_count=2,.argument_word={0,1},
        .argument_width={1,1},.buffer_count=1,.buffers={{1,2,SR_E1_LEN_FIXED,2,0,1}}};
    struct sr_e2_cursor_import import={{0,meta.symbol,2,0,0},0,1,0,1};
    const struct sr_e2_resource_argument resource={0,"Object"};
    struct sr_e2_bytes_query_effect query={2,locale_first};
    struct sr_e2_api_provider p={.capture=&meta,.address_mask=2,.addresses=sr_rt_trace_address_map_open(8),
        .resources=&resource,.resource_count=1,.resolve=resolve,.admit_effect=sr_rt_trace_effect_bytes_query_admit,
        .apply=sr_rt_trace_effect_bytes_query,.effect_context=&query};
    struct sr_e2_api_binding api=sr_rt_trace_api_binding(&p);
    const char values[][4]={{'U','S','e','n'},{'J','P','j','a'},{0,0,0,0},{'D','E','d','e'}};
#ifdef __ANDROID__
    AConfiguration *configuration=AConfiguration_new();CHECK(configuration);query_object=configuration;
#endif
    unsigned vectors=0;
    for(unsigned i=0;i<4;++i) {
#ifdef __ANDROID__
        AConfiguration_setCountry(configuration,values[i]);AConfiguration_setLanguage(configuration,values[i]+2);
#else
        query_object=(void *)values[i];
#endif
        for(unsigned field=0;field<2;++field) {
            query.invoke=field?locale_second:locale_first;CHECK(api.admit(&import,api.opaque));
            char expected[2];errno=EDOM;query.invoke(query_object,expected);int error=errno;
            struct sr_e2_call c={.meta=&import.meta,.words={28,128},.guest_errno=EDOM},ref=c;
            ref.words[0]=27;ref.words[1]=512;ref.guest_errno=error;
            struct sr_e2_reference_buffer b={.argument=1,.phase=2,.length=2,.bytes=(uint8_t *)expected};digest(&b,expected);
            struct sr_e2_reference_payload payload={1,&b};struct sr_e2_reference_row row={.call=&ref,.payload=&payload};
            struct sr_e2_memory_view memory={window,sr_rt_window_readable};struct sr_e2_adapter_replacement out={0};
            errno=ERANGE;CHECK(api.prepare(&c,&row,&memory,&out,api.opaque) && errno==ERANGE);
            commit(&c,&out);CHECK(!memcmp(window+128,expected,2) && api.complete(&c,&row,&memory,api.opaque));
            alive=0;CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));alive=1;
            b.digest[0]^=1;CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));b.digest[0]^=1;
            ++vectors;
        }
    }
    query.byte_count=3;CHECK(!api.admit(&import,api.opaque));query.byte_count=2;
    query.invoke=NULL;CHECK(!api.admit(&import,api.opaque));
#ifdef __ANDROID__
    AConfiguration_delete(configuration);query_object=NULL;
    printf("shared-api PASS bytes_query_vectors=%u actual_configuration=yes\n",vectors);
#else
    printf("shared-api PASS bytes_query_vectors=%u actual_configuration=no\n",vectors);
#endif
    return 0;
}
int main(int argc,char **argv) {
    if(argc==3 && !strcmp(argv[1],"file")) return file_checks(argv[2]);
    if(argc==2 && !strcmp(argv[1],"query")) return query_checks();
    if(argc==2 && !strcmp(argv[1],"bytes-query")) return bytes_query_checks();
    if(argc==2 && !strcmp(argv[1],"contracts")) return contract_checks();
    if(argc==2 && !strcmp(argv[1],"resources")) return resource_checks();
    if(argc==2 && !strcmp(argv[1],"logical")) return logical_checks();
    if(argc==2 && !strcmp(argv[1],"math")) return math_checks();
    return 2;
}
