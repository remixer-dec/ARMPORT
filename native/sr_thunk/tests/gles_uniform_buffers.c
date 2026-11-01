/* Independent GLES2 providers and a permission model for complete read spans. */
#define _GNU_SOURCE
#include "sr_runtime.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

struct sr_thunk_frame {
    uint32_t core[4], guest_sp, result[2], status;
    struct sr_thread_context *context;
    uint8_t *window;
};
static uint64_t readable[1024], writable[1024];
const struct sr_window_permissions sr_rt_window_permissions={readable,writable};
static uint8_t *window;
static unsigned calls, checks, cases_run, rejections, seen_id;
static uint32_t error, checked_at, checked_bytes, seen_bytes;
static uint8_t payload[512];
static int readable_span(uint32_t address, uint32_t bytes) {
    ++checks; checked_at=address; checked_bytes=bytes;
    if (!bytes || (uint64_t)address+bytes>UINT64_C(0x100000000)) return 0;
    for (uint64_t g=address>>16;g<=((uint64_t)address+bytes-1)>>16;++g)
        if (!((readable[g/64]>>(g%64))&1)) return 0;
    return 1;
}
int sr_rt_window_readable(uint32_t a, uint32_t n) { return readable_span(a,n); }
int sr_rt_window_writable(uint32_t a, uint32_t n) { (void)a; (void)n; assert(0); return 0; }
int sr_rt_capture_host_errno(void) { assert(0); return 0; }
static void grant(unsigned granule, int yes) {
    uint64_t mask=UINT64_C(1)<<(granule%64);
    if (yes) readable[granule/64]|=mask; else readable[granule/64]&=~mask;
}
static void consume(unsigned id, int32_t location, int32_t count, uint8_t transpose,
                    const void *values, unsigned stride) {
    ++calls; seen_id=id;
    if (count<0) { error=0x0501; assert(values==0); return; }
    /* A GLES2 provider rejects transpose; a GLES3 one reads the data. */
    if (transpose) { error=0x0501; assert(!count || values); return; }
    if (location==-1 || !count) { assert(values==0); return; }
    if (location==-2) { error=0x0502; return; }
    assert(count<=3 && values && (unsigned)count*stride<=sizeof(payload));
    seen_bytes=(unsigned)count*stride;
    memcpy(payload,values,seen_bytes);
    __asm__ volatile("movi v4.16b,#0xa5\nmovi v5.16b,#0xb6\n"
                     "movi v6.16b,#0xc7\nmovi v7.16b,#0xd8\n"
                     "mov x10,#0\nmov x15,#0" :::
                     "v4","v5","v6","v7","x10","x15");
}
#define VECTOR(name,type,id,stride) \
    void name(int32_t l,int32_t n,const type *p) { consume(id,l,n,0,p,stride); }
#define MATRIX(name,id,stride) \
    void name(int32_t l,int32_t n,uint8_t t,const float *p) { consume(id,l,n,t,p,stride); }
VECTOR(glUniform1fv,float,0,4)
VECTOR(glUniform2fv,float,1,8)
VECTOR(glUniform3fv,float,2,12)
VECTOR(glUniform4fv,float,3,16)
VECTOR(glUniform1iv,int32_t,4,4)
VECTOR(glUniform2iv,int32_t,5,8)
VECTOR(glUniform3iv,int32_t,6,12)
VECTOR(glUniform4iv,int32_t,7,16)
MATRIX(glUniformMatrix2fv,8,16)
MATRIX(glUniformMatrix3fv,9,36)
MATRIX(glUniformMatrix4fv,10,64)

typedef void (*call)(struct sr_thunk_frame *);
typedef void (*bridge)(void);
struct output { uint32_t result[2],lr,ctx_ok; unsigned char vectors[64]; uint32_t sp,window; };
extern void invoke_window_bridge(bridge,const uint32_t *,struct sr_thread_context *,struct output *,uint8_t *);
#define DECLARE(name) \
    extern void sr_base_##name(struct sr_thunk_frame *),sr_fast_##name(struct sr_thunk_frame *); \
    extern void sr_base_bridge_##name(void),sr_fast_bridge_##name(void)
DECLARE(glUniform1fv); DECLARE(glUniform2fv); DECLARE(glUniform3fv); DECLARE(glUniform4fv);
DECLARE(glUniform1iv); DECLARE(glUniform2iv); DECLARE(glUniform3iv); DECLARE(glUniform4iv);
DECLARE(glUniformMatrix2fv); DECLARE(glUniformMatrix3fv); DECLARE(glUniformMatrix4fv);
struct api { call functions[2]; bridge bridges[2]; unsigned stride, pointer; };
#define API(name,stride,pointer) {{sr_base_##name,sr_fast_##name}, \
    {sr_base_bridge_##name,sr_fast_bridge_##name},stride,pointer}
static const struct api apis[]={
    API(glUniform1fv,4,2), API(glUniform2fv,8,2), API(glUniform3fv,12,2), API(glUniform4fv,16,2),
    API(glUniform1iv,4,2), API(glUniform2iv,8,2), API(glUniform3iv,12,2), API(glUniform4iv,16,2),
    API(glUniformMatrix2fv,16,3), API(glUniformMatrix3fv,36,3), API(glUniformMatrix4fv,64,3),
};
static void check(unsigned id,unsigned variant,int32_t location,int32_t count,uint32_t transpose,
                  uint32_t guest,int no_window,unsigned status,unsigned wanted_calls,uint32_t wanted_error) {
    const struct api *api=&apis[id];
    struct sr_thread_context context={0}; context.errno_slot_address=UINT64_MAX;
    struct sr_thunk_frame f={.context=&context,.window=no_window?0:window};
    f.core[0]=(uint32_t)location; f.core[1]=(uint32_t)count;
    f.core[2]=transpose; f.core[api->pointer]=guest;
    calls=checks=seen_bytes=error=0;
    memset(payload,0,sizeof(payload));
    api->functions[variant](&f); ++cases_run;
    assert(f.status==status && calls==wanted_calls && error==wanted_error);
    if(status)++rejections;
    if(calls)assert(seen_id==id);
    unsigned ignored=count<=0 || location==-1;
    unsigned transposed=api->pointer==3 && (uint8_t)transpose;
    if(!status && !ignored && transposed && !variant)
        assert(checks==1 && checked_at==guest && checked_bytes==(unsigned)count*api->stride);
    if(!status && !ignored && !transposed && location!=-2) {
        assert(seen_bytes==(unsigned)count*api->stride);
        assert(!memcmp(payload,window+guest,seen_bytes));
        if(!variant)assert(checks==1 && checked_at==guest && checked_bytes==seen_bytes);
    }
    if(ignored)assert(checks==0 && seen_bytes==0);
    assert(context.errno_slot_address==UINT64_MAX);
}
int main(void) {
    const uint64_t size=UINT64_C(0x100000000);
    window=mmap(0,size,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    assert(window!=MAP_FAILED);
    assert(!mprotect(window+0x10000,0x20000,PROT_READ|PROT_WRITE));
    assert(!mprotect(window+0xffff0000,0x10000,PROT_READ|PROT_WRITE));
    for(unsigned i=0;i<0x20000;++i)window[0x10000+i]=(uint8_t)(i*37+11);
    for(unsigned i=0;i<0x10000;++i)window[0xffff0000+i]=(uint8_t)(i*13+7);
    assert(!mprotect(window+0x10000,0x20000,PROT_READ));
    assert(!mprotect(window+0xffff0000,0x10000,PROT_READ));
    grant(1,1); grant(2,1); grant(65535,1);
    for(unsigned id=0;id<11;++id)for(unsigned v=0;v<2;++v) {
        check(id,v,3,2,0,0x11000,0,0,1,0);
        check(id,v,3,2,0,0x10003,0,0,1,0);
        check(id,v,3,1,0,0x1fffc,0,0,1,0);
        check(id,v,3,1,0,(uint32_t)(size-apis[id].stride),0,0,1,0);
        check(id,v,3,0,0,UINT32_MAX,0,0,1,0);
        check(id,v,3,-1,0,UINT32_MAX,0,0,1,0x0501);
        check(id,v,3,INT32_MIN,0,0,0,0,1,0x0501);
        check(id,v,-1,INT32_MAX,0,UINT32_MAX,0,0,1,0);
        check(id,v,3,1,0,0,0,SR_TRAP_WINDOW_RANGE,0,0);
        check(id,v,3,1,0,0x30000,0,SR_TRAP_WINDOW_RANGE,0,0);
        grant(2,0);
        check(id,v,3,2,0,0x1fffc,0,SR_TRAP_WINDOW_RANGE,0,0);
        grant(2,1);
        check(id,v,3,INT32_MAX,0,0x11000,0,SR_TRAP_WINDOW_RANGE,0,0);
        check(id,v,3,1,0,UINT32_MAX,0,SR_TRAP_WINDOW_RANGE,0,0);
        check(id,v,3,1,0,0x11000,1,SR_TRAP_WINDOW_RANGE,0,0);
        check(id,v,-2,1,0,0x11000,0,0,1,0x0502);
        check(id,v,3,2,0,0x11000,0,0,1,0);
        grant(1,0);
        check(id,v,3,2,0,0x11000,0,SR_TRAP_WINDOW_RANGE,0,0);
        grant(1,1);
        if(apis[id].pointer==3) {
            check(id,v,3,INT32_MAX,1,UINT32_MAX,0,SR_TRAP_WINDOW_RANGE,0,0);
            check(id,v,3,2,1,0x11000,0,0,1,0x0501);
            check(id,v,3,1,0x100,0x11000,0,0,1,0);
        }
        /* Exercise the actual guest PCS entry and hostile native clobbers. */
        uint32_t core[4]={3,2,0,0}; core[apis[id].pointer]=0x11000;
        struct sr_thread_context context={0}; struct output output={0};
        calls=0;
        invoke_window_bridge(apis[id].bridges[v],core,&context,&output,window);
        ++cases_run;
        assert(calls==1 && output.lr==0xabcd && output.ctx_ok==1);
        assert(!output.result[0] && !output.result[1] && output.sp==0x1230);
        assert(output.window==(uint32_t)(uintptr_t)window && context.guest_sp==0x1230);
        for(unsigned j=0;j<64;++j)assert(output.vectors[j]==(unsigned char)(0x14+(j/16)*0x11));
    }
    printf("uniform_apis=11 cases=%u rejected=%u validation=PASS\n",cases_run,rejections);
    assert(!munmap(window,size));
    return 0;
}
