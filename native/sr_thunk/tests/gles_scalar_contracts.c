/* Independent native ABI providers. Keep signatures independent of the Python
 * catalog; header assignment checks establish the GLES API side separately. */
#include "sr_runtime.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>

static uint32_t seen[4], calls;
static uint32_t bits(float value) {
    uint32_t word;
    memcpy(&word, &value, 4);
    return word;
}
static void touch(void) {
    ++calls;
    __asm__ volatile("movi v4.16b,#0xa5\nmovi v5.16b,#0xb6\n"
                     "movi v6.16b,#0xc7\nmovi v7.16b,#0xd8\n"
                     "mov x10,#0\nmov x15,#0" :::
                     "v4", "v5", "v6", "v7", "x10", "x15");
}
void glBlendColor(float r, float g, float b, float a) {
    seen[0]=bits(r); seen[1]=bits(g); seen[2]=bits(b); seen[3]=bits(a); touch();
}
void glBlendEquationSeparate(uint32_t rgb, uint32_t alpha) {
    seen[0]=rgb; seen[1]=alpha; touch();
}
void glBlendFuncSeparate(uint32_t sr, uint32_t dr, uint32_t sa, uint32_t da) {
    seen[0]=sr; seen[1]=dr; seen[2]=sa; seen[3]=da; touch();
}
void glClearDepthf(float depth) { seen[0]=bits(depth); touch(); }
void glClearStencil(int32_t value) { seen[0]=(uint32_t)value; touch(); }
void glColorMask(uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    seen[0]=r; seen[1]=g; seen[2]=b; seen[3]=a; touch();
}
void glDepthRangef(float near_value, float far_value) {
    seen[0]=bits(near_value); seen[1]=bits(far_value); touch();
}
void glDisableVertexAttribArray(uint32_t index) { seen[0]=index; touch(); }
void glFinish(void) { touch(); }
void glFrontFace(uint32_t mode) { seen[0]=mode; touch(); }
uint32_t glGetError(void) { touch(); return 0x0502; }
void glPolygonOffset(float factor, float units) {
    seen[0]=bits(factor); seen[1]=bits(units); touch();
}
void glStencilFunc(uint32_t func, int32_t ref, uint32_t mask) {
    seen[0]=func; seen[1]=(uint32_t)ref; seen[2]=mask; touch();
}
void glStencilFuncSeparate(uint32_t face, uint32_t func, int32_t ref, uint32_t mask) {
    seen[0]=face; seen[1]=func; seen[2]=(uint32_t)ref; seen[3]=mask; touch();
}
void glStencilMask(uint32_t mask) { seen[0]=mask; touch(); }
void glStencilOp(uint32_t fail, uint32_t zfail, uint32_t zpass) {
    seen[0]=fail; seen[1]=zfail; seen[2]=zpass; touch();
}
void glStencilOpSeparate(uint32_t face, uint32_t fail, uint32_t zfail, uint32_t zpass) {
    seen[0]=face; seen[1]=fail; seen[2]=zfail; seen[3]=zpass; touch();
}

/* Scalar calls must not inspect guest memory or synchronize host errno. */
int sr_rt_window_readable(uint32_t a, uint32_t n) { (void)a; (void)n; assert(0); return 0; }
int sr_rt_window_writable(uint32_t a, uint32_t n) { (void)a; (void)n; assert(0); return 0; }
int sr_rt_capture_host_errno(void) { assert(0); return 0; }

typedef void (*bridge)(void);
struct output {
    uint32_t result[2], lr, ctx_ok;
    unsigned char vectors[64];
    uint32_t sp, window;
};
extern void invoke_bridge(bridge, const uint32_t *, struct sr_thread_context *, struct output *);
#define DECLARE(name) extern void sr_thunk_##name(void), sr_full_##name(void)
DECLARE(glBlendColor);
DECLARE(glBlendEquationSeparate);
DECLARE(glBlendFuncSeparate);
DECLARE(glClearDepthf);
DECLARE(glClearStencil);
DECLARE(glColorMask);
DECLARE(glDepthRangef);
DECLARE(glDisableVertexAttribArray);
DECLARE(glFinish);
DECLARE(glFrontFace);
DECLARE(glGetError);
DECLARE(glPolygonOffset);
DECLARE(glStencilFunc);
DECLARE(glStencilFuncSeparate);
DECLARE(glStencilMask);
DECLARE(glStencilOp);
DECLARE(glStencilOpSeparate);

struct test_case { bridge thin, full; unsigned argc, boolean_args; uint32_t result; };
#define CASE(name, argc, boolean_args, result) {sr_thunk_##name, sr_full_##name, argc, boolean_args, result}
static const struct test_case cases[] = {
    CASE(glBlendColor,4,0,0), CASE(glBlendEquationSeparate,2,0,0),
    CASE(glBlendFuncSeparate,4,0,0), CASE(glClearDepthf,1,0,0),
    CASE(glClearStencil,1,0,0), CASE(glColorMask,4,1,0),
    CASE(glDepthRangef,2,0,0), CASE(glDisableVertexAttribArray,1,0,0),
    CASE(glFinish,0,0,0), CASE(glFrontFace,1,0,0), CASE(glGetError,0,0,0x0502),
    CASE(glPolygonOffset,2,0,0), CASE(glStencilFunc,3,0,0),
    CASE(glStencilFuncSeparate,4,0,0), CASE(glStencilMask,1,0,0),
    CASE(glStencilOp,3,0,0), CASE(glStencilOpSeparate,4,0,0),
};
static const uint32_t vectors[][4] = {
    {0,0,0,0}, {1,2,3,4}, {0xffffffff,0xfffffffe,0xfffffffd,0xfffffffc},
    {0x80000000,0,0x3f800000,0xbf800000},
    {0x7f800000,0xff800000,0x7fc12345,0xffc54321},
    {1,0x007fffff,0x00800000,0x7f7fffff},
    {0xdeadbe81,0xcafeba00,0xabcd1201,0x123456ff},
    {0x0302,0x0303,0x8006,0x8892},
};

int main(void) {
    for (unsigned i=0; i<sizeof(cases)/sizeof(cases[0]); ++i) {
        const struct test_case *c=&cases[i];
        for (unsigned v=0; v<sizeof(vectors)/sizeof(vectors[0]); ++v) {
            struct sr_thread_context context={0};
            struct output a={0}, b={0};
            uint32_t reference[4];
            context.errno_slot_address=UINT64_MAX;
            memset(seen,0,sizeof(seen));
            invoke_bridge(c->full,vectors[v],&context,&a);
            memcpy(reference,seen,sizeof(seen));
            memset(seen,0,sizeof(seen));
            invoke_bridge(c->thin,vectors[v],&context,&b);
            assert(memcmp(reference,seen,sizeof(seen))==0);
            for (unsigned j=0;j<4;++j) {
                uint32_t expected=j<c->argc ? vectors[v][j] : 0;
                if(c->boolean_args)expected&=255;
                assert(seen[j]==expected);
            }
            assert(memcmp(&a,&b,sizeof(a))==0 && b.lr==0xabcd && b.ctx_ok==1);
            assert(b.result[0]==c->result && b.result[1]==0);
            assert(b.sp==0x1230 && b.window==0x5670 && context.guest_sp==0x1230);
            assert(context.errno_slot_address==UINT64_MAX);
            for(unsigned j=0;j<64;++j)
                assert(b.vectors[j]==(unsigned char)(0x14+(j/16)*0x11));
        }
    }
    assert(calls==2*(sizeof(cases)/sizeof(cases[0]))*(sizeof(vectors)/sizeof(vectors[0])));
    return 0;
}
