/* Independent providers: each test declares its expected pixel storage size.
 * Provider writes and the permission model do not import the generator tables. */
#define _GNU_SOURCE
#include "sr_runtime.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

struct sr_thunk_frame {
    uint32_t core[4], guest_sp, result[2], status;
    struct sr_thread_context *context;
    uint8_t *window;
};
static uint64_t readable[1024], writable[1024];
const struct sr_window_permissions sr_rt_window_permissions={readable,writable};
static uint8_t *window;
static const char *version, *extensions;
static int32_t alignment, length, skip_rows, skip_pixels, binding;
static uint32_t wanted_pointer, wanted_format, wanted_type, expected_bpp, error;
static unsigned calls, queries, checks, cases_run, rejections, revoke_permissions, provider_invalid;
static void grant(uint64_t *bits, unsigned granule, int yes) {
    uint64_t mask=UINT64_C(1)<<(granule%64);
    if(yes)bits[granule/64]|=mask; else bits[granule/64]&=~mask;
}
static int allowed(uint64_t *bits,uint32_t at,uint32_t n) {
    ++checks;
    if(!n || (uint64_t)at+n>UINT64_C(0x100000000))return 0;
    for(uint64_t g=at>>16;g<=((uint64_t)at+n-1)>>16;++g)
        if(!((bits[g/64]>>(g%64))&1))return 0;
    return 1;
}
int sr_rt_window_readable(uint32_t a,uint32_t n) { return allowed(readable,a,n); }
int sr_rt_window_writable(uint32_t a,uint32_t n) { return allowed(writable,a,n); }
int sr_rt_capture_host_errno(void) { assert(0); return 0; }
const unsigned char *glGetString(uint32_t name) {
    ++queries;
    assert(name==0x1f02 || name==0x1f03);
    return (const unsigned char *)(name==0x1f02?version:extensions);
}
void glGetIntegerv(uint32_t name,int32_t *out) {
    ++queries;
    int es3=version && !strncmp(version,"OpenGL ES 3.",12);
    switch(name) {
    case 0x88ed:
        assert(es3 || !strcmp(extensions,"GL_NV_pixel_buffer_object")); *out=binding; break;
    case 0x0d05: *out=alignment; break;
    case 0x0d02: case 0x0d03: case 0x0d04:
        assert(es3 || strstr(extensions,"GL_NV_pack_subimage ") || !strcmp(extensions,"GL_NV_pack_subimage"));
        *out=name==0x0d02?length:name==0x0d03?skip_rows:skip_pixels; break;
    default: assert(0);
    }
    if(revoke_permissions)grant(writable,1,0);
}
void glReadPixels(int32_t x,int32_t y,int32_t width,int32_t height,
                  uint32_t format,uint32_t type,void *pixels) {
    ++calls;
    assert(x==-3 && y==7 && format==wanted_format && type==wanted_type);
    if(binding) { assert((uintptr_t)pixels==wanted_pointer); return; }
    if(width<0 || height<0) { error=0x0501; assert(!pixels); return; }
    if(!width || !height) { assert(!pixels); return; }
    if(provider_invalid) { error=0x0502; return; }
    assert(pixels==window+wanted_pointer);
    /* Straight byte writes allow raw unaligned layouts, as required by GLES. */
    uint64_t stride=((uint64_t)(length?length:width)*expected_bpp+alignment-1)/alignment*alignment;
    for(int32_t row=0;row<height;++row) {
        uint8_t *at=(uint8_t *)pixels+((uint64_t)skip_rows+row)*stride+(uint64_t)skip_pixels*expected_bpp;
        for(uint32_t i=0;i<(uint32_t)width*expected_bpp;++i)at[i]=(uint8_t)(17+row*31+i);
    }
    __asm__ volatile("movi v4.16b,#0xa5\nmovi v5.16b,#0xb6\n"
                     "movi v6.16b,#0xc7\nmovi v7.16b,#0xd8\n"
                     "mov x10,#0\nmov x15,#0" :::
                     "v4","v5","v6","v7","x10","x15");
}
typedef void (*call)(struct sr_thunk_frame *);
extern void sr_base_glReadPixels(struct sr_thunk_frame *),sr_fast_glReadPixels(struct sr_thunk_frame *);
extern void sr_base_bridge_glReadPixels(void),sr_fast_bridge_glReadPixels(void);
struct output { uint32_t result[2],lr,ctx_ok; unsigned char vectors[64]; uint32_t sp,window; };
extern void invoke_window_bridge(void (*)(void),const uint32_t *,struct sr_thread_context *,struct output *,uint8_t *);
static unsigned expected_trap;
static void trapped(int signal,siginfo_t *info,void *raw) {
    (void)info;
    const ucontext_t *context=raw;
    uint32_t instruction=*(const uint32_t *)context->uc_mcontext.pc;
    _exit(signal==SIGTRAP && instruction==(0xd4200000u|(expected_trap<<5))?0:1);
}
static void defaults(void) {
    version="OpenGL ES 2.0 fixture"; extensions="";
    alignment=4; length=skip_rows=skip_pixels=binding=0;
    wanted_format=0x1908; wanted_type=0x1401; expected_bpp=4;
    revoke_permissions=provider_invalid=0;
    grant(writable,1,1);grant(writable,2,1);grant(writable,65535,1);
}
static void stack_arguments(uint32_t at) {
    uint32_t words[]={wanted_format,wanted_type,at};
    memcpy(window+0x1230,words,sizeof(words));
}
static void check(call fn,int32_t w,int32_t h,uint32_t at,unsigned status,unsigned expected_calls) {
    struct sr_thread_context context={0}; context.errno_slot_address=UINT64_MAX;
    struct sr_thunk_frame f={.core={-3,7,(uint32_t)w,(uint32_t)h},.guest_sp=0x1230,
                             .window=window,.context=&context};
    wanted_pointer=at; stack_arguments(at);
    memset(window+0x10000,0xcd,0x20000);
    memset(window+0xffff0000,0xcd,0x10000);
    calls=queries=checks=0;error=0x0500;
    fn(&f);++cases_run;
    if(f.status!=status || calls!=expected_calls) {
        fprintf(stderr,"case=%u at=%x size=%dx%d state=%d,%d,%d,%d format=%x type=%x status=%u/%u calls=%u/%u\n",
                cases_run,at,w,h,alignment,length,skip_rows,skip_pixels,wanted_format,wanted_type,
                f.status,status,calls,expected_calls);assert(0);
    }
    if(status)++rejections;
    assert(error==((expected_calls && (w<0 || h<0))?0x0501:
                   (expected_calls && provider_invalid)?0x0502:0x0500));
    /* Verify every byte: row gaps, skipped data, and final padding remain intact. */
    int writes=!status && calls && w>0 && h>0 && !binding && !provider_invalid;
    uint64_t stride=alignment>0?((uint64_t)(length?length:w)*expected_bpp+alignment-1)/alignment*alignment:0;
    for(unsigned region=0;region<2;++region) {
        uint64_t begin=region?0xffff0000:0x10000, count=region?0x10000:0x20000;
        for(uint64_t pos=begin;pos<begin+count;++pos) {
            uint8_t expected=0xcd;
            if(writes)for(int32_t row=0;row<h;++row) {
                uint64_t start=(uint64_t)at+((uint64_t)skip_rows+row)*stride+(uint64_t)skip_pixels*expected_bpp;
                if(pos>=start && pos<start+(uint64_t)w*expected_bpp)
                    expected=(uint8_t)(17+row*31+pos-start);
            }
            assert(window[pos]==expected);
        }
    }
}
int main(void) {
    uint64_t size=UINT64_C(0x100000000);
    window=mmap(0,size,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    assert(window!=MAP_FAILED);
    assert(!mprotect(window,0x30000,PROT_READ|PROT_WRITE));
    assert(!mprotect(window+0xffff0000,0x10000,PROT_READ|PROT_WRITE));
    grant(readable,0,1); /* Pixel destinations have write permission only. */
    const struct {uint32_t format,type,bytes;} shapes[]={
        {0x1908,0x1401,4},{0x1907,0x1401,3},{0x1906,0x1401,1},
        {0x1909,0x1401,1},{0x190a,0x1401,2},{0x1903,0x1401,1},{0x8227,0x1401,2},
        {0x80e1,0x1401,4},{0x80e1,0x8365,2},{0x80e1,0x8366,2},
        {0x1908,0x8033,2},{0x1908,0x8034,2},{0x1907,0x8363,2},
        {0x1907,0x8364,2},{0x1907,0x8032,1},{0x1907,0x8362,1},
        {0x1908,0x8035,4},{0x1908,0x8367,4},{0x1908,0x8036,4},{0x1908,0x8368,4},
        {0x1907,0x8c3b,4},{0x1907,0x8c3e,4},{0x84f9,0x84fa,4},{0x84f9,0x8dad,8},
        {0x1902,0x1403,2},{0x1901,0x1401,1},{0x8d94,0x1404,4},
        {0x8228,0x1405,8},{0x8d98,0x1402,6},{0x8d99,0x1400,4},
        {0x1908,0x1406,16},{0x1908,0x140b,8},{0x1908,0x8d61,8},
    };
    call functions[]={sr_base_glReadPixels,sr_fast_glReadPixels};
    for(unsigned variant=0;variant<2;++variant) {
        call fn=functions[variant];
        for(unsigned shape=0;shape<sizeof(shapes)/sizeof(*shapes);++shape)
            for(int pack=1;pack<=8;pack*=2) {
                defaults();alignment=pack;
                wanted_format=shapes[shape].format;wanted_type=shapes[shape].type;expected_bpp=shapes[shape].bytes;
                check(fn,3,2,0x11003,0,1);
                uint32_t stride=(3*expected_bpp+pack-1)/pack*pack;
                check(fn,3,2,(uint32_t)(size-stride-3*expected_bpp),0,1);
            }
        defaults(); check(fn,1,1,0,SR_TRAP_WINDOW_RANGE,0);
        check(fn,1,1,UINT32_MAX,SR_TRAP_WINDOW_RANGE,0);
        check(fn,INT32_MAX,INT32_MAX,0x11000,SR_TRAP_WINDOW_RANGE,0);
        wanted_type=0x1406;expected_bpp=16;
        check(fn,INT32_MAX,INT32_MAX,0x11000,SR_TRAP_WINDOW_RANGE,0);
        defaults();check(fn,1,2,0x1fffe,0,1);
        grant(writable,2,0);check(fn,1,2,0x1fffe,SR_TRAP_WINDOW_RANGE,0);
        defaults();check(fn,1,1,0x30000,SR_TRAP_WINDOW_RANGE,0);
        check(fn,-1,2,UINT32_MAX,0,1);check(fn,2,-1,0,0,1);
        check(fn,0,2,UINT32_MAX,0,1);check(fn,2,0,0,0,1);
        version="OpenGL ES 3.2 fixture";
        length=5;skip_rows=1;skip_pixels=2;alignment=8;
        check(fn,2,3,0x11001,0,1);
        length=1;skip_rows=skip_pixels=0; /* Overlapping rows. */
        check(fn,3,3,0x11001,0,1);
        length=0;skip_rows=INT32_MAX;
        check(fn,1,1,0x11000,SR_TRAP_WINDOW_RANGE,0);
        skip_rows=0;skip_pixels=INT32_MAX;
        check(fn,1,1,0x11000,SR_TRAP_WINDOW_RANGE,0);
        skip_pixels=0;length=INT32_MAX;wanted_type=0x1406;expected_bpp=16;
        check(fn,1,1,0x11000,0,1); /* Unused giant row stride. */
        check(fn,1,2,0x11000,SR_TRAP_WINDOW_RANGE,0);
        defaults();extensions="GL_NV_pack_subimage";
        length=0x8000; /* Skipped prefix and middle row gap need no permissions. */
        skip_rows=1;skip_pixels=0;grant(writable,2,0);
        check(fn,1,1,0x10000,SR_TRAP_WINDOW_RANGE,0);
        skip_rows=0;length=0x4000;
        check(fn,1,2,0x11000,SR_TRAP_WINDOW_RANGE,0);
        /* Two small touched rows, huge unmapped gap, then last guest granule. */
        length=0x3fff8000; /* stride=0xfffe0000 */
        check(fn,1,2,0x11000,0,1);
        length=0x4000;skip_rows=2;grant(writable,1,0);grant(writable,2,1);
        check(fn,1,1,1,0,1); /* Skips the unpermitted base. */
        defaults();extensions="XGL_NV_pack_subimage GL_NV_pack_subimage_suffix";
        check(fn,2,2,0x11000,0,1); /* Exact extension tokens only. */
        defaults();extensions="GL_NV_pack_subimage GL_other";length=7;skip_pixels=1;
        check(fn,2,2,0x11000,0,1);
        defaults();extensions="GL_NV_pixel_buffer_object";binding=17;
        check(fn,2,2,0,0,1);check(fn,INT32_MAX,INT32_MAX,UINT32_MAX,0,1);
        wanted_format=wanted_type=0xffffffff;
        check(fn,1,1,0xffffffff,0,1); /* Driver owns PBO bounds and enum errors. */
        defaults();version="OpenGL ES 3.0 fixture";binding=-1;
        check(fn,1,1,0x12345678,0,1);
        defaults();revoke_permissions=1;check(fn,2,2,0x11000,SR_TRAP_WINDOW_RANGE,0);
        defaults();provider_invalid=1;check(fn,2,2,0x11000,0,1);
        defaults();wanted_format=0xdead;check(fn,1,1,0x11000,SR_TRAP_IMPORT_UNIMPLEMENTED,0);
        defaults();wanted_type=0xbeef;check(fn,1,1,0x11000,SR_TRAP_IMPORT_UNIMPLEMENTED,0);
        defaults();alignment=3;check(fn,1,1,0x11000,SR_TRAP_IMPORT_UNIMPLEMENTED,0);
        defaults();version="OpenGL ES 3.0 fixture";length=-1;
        check(fn,1,1,0x11000,SR_TRAP_IMPORT_UNIMPLEMENTED,0);
        defaults();version=0;check(fn,1,1,0x11000,SR_TRAP_IMPORT_UNIMPLEMENTED,0);
        defaults();version="4.6 desktop";check(fn,1,1,0x11000,SR_TRAP_IMPORT_UNIMPLEMENTED,0);
        defaults();extensions=0;check(fn,1,1,0x11000,SR_TRAP_IMPORT_UNIMPLEMENTED,0);
        defaults();grant(readable,0,0);check(fn,1,1,0x11000,SR_TRAP_WINDOW_RANGE,0);
        assert(!queries);grant(readable,0,1);
        /* Real seven-argument guest PCS entry, including checked stack words. */
        defaults();wanted_pointer=0x11000;stack_arguments(wanted_pointer);
        uint32_t core[]={-3,7,2,2}; struct output output={0};
        struct sr_thread_context context={0};calls=0;
        invoke_window_bridge(variant?sr_fast_bridge_glReadPixels:sr_base_bridge_glReadPixels,
                             core,&context,&output,window);++cases_run;
        assert(calls==1 && output.lr==0xabcd && output.ctx_ok==1);
        assert(!output.result[0] && !output.result[1] && output.sp==0x1230);
        assert(context.guest_sp==0x1230 && output.window==(uint32_t)(uintptr_t)window);
        for(unsigned i=0;i<64;++i)assert(output.vectors[i]==(uint8_t)(0x14+(i/16)*0x11));
        /* Actual assembly rejection reasons must match the checked C contract. */
        for(unsigned unsupported=0;unsupported<2;++unsupported) {
            pid_t child=fork();assert(child>=0);
            if(!child) {
                struct sigaction action={.sa_sigaction=trapped,.sa_flags=SA_SIGINFO};
                sigemptyset(&action.sa_mask);assert(!sigaction(SIGTRAP,&action,0));
                if(unsupported)wanted_format=0xdead;
                expected_trap=unsupported?SR_TRAP_IMPORT_UNIMPLEMENTED:SR_TRAP_WINDOW_RANGE;
                stack_arguments(unsupported?0x11000:0);
                invoke_window_bridge(variant?sr_fast_bridge_glReadPixels:sr_base_bridge_glReadPixels,
                                     core,&context,&output,window);
                _exit(1);
            }
            int status=0;assert(waitpid(child,&status,0)==child);
            assert(WIFEXITED(status) && WEXITSTATUS(status)==0);++cases_run;++rejections;
        }
    }
    printf("pixel_shapes=%zu cases=%u rejected=%u validation=PASS\n",sizeof(shapes)/sizeof(*shapes),cases_run,rejections);
    assert(!munmap(window,size));return 0;
}
