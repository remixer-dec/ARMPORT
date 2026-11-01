/* Compare native and guest-PCS readbacks in a standalone real GLES2 context.
 * Device labels are diagnostic. No game GL state/errors are touched. */
#include "sr_runtime.h"
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t window[0x20000];
int sr_rt_window_readable(uint32_t at,uint32_t n) {
    return at && n && (uint64_t)at+n<=sizeof(window);
}
int sr_rt_window_writable(uint32_t at,uint32_t n) { return sr_rt_window_readable(at,n); }
int sr_rt_capture_host_errno(void) { abort(); }
extern void sr_thunk_glReadPixels(void);
struct output { uint32_t result[2],lr,ctx_ok; uint8_t vectors[64]; uint32_t sp,window; };
extern void invoke_window_bridge(void (*)(void),const uint32_t *,struct sr_thread_context *,struct output *,uint8_t *);
static unsigned cases;
static void invoke(GLsizei w,GLsizei h,GLenum format,GLenum type) {
    struct sr_thread_context context={0};context.errno_slot_address=UINT64_MAX;
    struct output out={0}; uint32_t core[]={0,0,(uint32_t)w,(uint32_t)h};
    uint32_t stack[]={format,type,0x10000};memcpy(window+0x1230,stack,sizeof(stack));
    invoke_window_bridge(sr_thunk_glReadPixels,core,&context,&out,window);
    if(out.lr!=0xabcd || !out.ctx_ok || out.sp!=0x1230 || context.guest_sp!=0x1230 ||
       out.window!=(uint32_t)(uintptr_t)window)abort();
    for(unsigned i=0;i<64;++i)if(out.vectors[i]!=(uint8_t)(0x14+(i/16)*0x11))abort();
}
static void compare(GLsizei w,GLsizei h,GLenum format,GLenum type,int prior_error) {
    uint8_t reference[1024];memset(reference,0xcd,sizeof(reference));
    memset(window+0x10000,0xcd,sizeof(reference));
    if(glGetError()!=GL_NO_ERROR)abort();
    if(prior_error)glEnable(0xffffffffu);
    glReadPixels(0,0,w,h,format,type,reference);GLenum expected=glGetError();
    if(prior_error)glEnable(0xffffffffu);
    invoke(w,h,format,type);GLenum actual=glGetError();
    if(expected!=actual || memcmp(reference,window+0x10000,sizeof(reference))) {
        fprintf(stderr,"case=%u format=0x%x type=0x%x native_error=0x%x bridge_error=0x%x\n",
                cases,format,type,expected,actual);exit(1);
    }
    ++cases;
}
int main(void) {
    EGLDisplay display=eglGetDisplay(EGL_DEFAULT_DISPLAY); EGLConfig config;
    EGLint major,minor,count;
    const EGLint attributes[]={EGL_SURFACE_TYPE,EGL_PBUFFER_BIT,EGL_RENDERABLE_TYPE,EGL_OPENGL_ES2_BIT,
        EGL_RED_SIZE,8,EGL_GREEN_SIZE,8,EGL_BLUE_SIZE,8,EGL_ALPHA_SIZE,8,EGL_NONE};
    const EGLint surface_attributes[]={EGL_WIDTH,4,EGL_HEIGHT,4,EGL_NONE};
    const EGLint context_attributes[]={EGL_CONTEXT_CLIENT_VERSION,2,EGL_NONE};
    if(display==EGL_NO_DISPLAY || !eglInitialize(display,&major,&minor) ||
       !eglBindAPI(EGL_OPENGL_ES_API) || !eglChooseConfig(display,attributes,&config,1,&count) || !count) {
        fprintf(stderr,"EGL setup failed: 0x%x\n",eglGetError());return 1;
    }
    EGLSurface surface=eglCreatePbufferSurface(display,config,surface_attributes);
    EGLContext context=eglCreateContext(display,config,EGL_NO_CONTEXT,context_attributes);
    if(surface==EGL_NO_SURFACE || context==EGL_NO_CONTEXT || !eglMakeCurrent(display,surface,surface,context)) {
        fprintf(stderr,"EGL current context failed: 0x%x\n",eglGetError());return 1;
    }
    printf("vendor=%s\nrenderer=%s\nversion=%s\n",glGetString(GL_VENDOR),glGetString(GL_RENDERER),glGetString(GL_VERSION));
    /* Distinct exact colors make row order and partial writes observable. */
    glEnable(GL_SCISSOR_TEST);
    for(int row=0;row<4;++row) {
        glScissor(0,row,4,1);glClearColor((GLfloat)(row&1),(GLfloat)((row>>1)&1),0,1);
        glClear(GL_COLOR_BUFFER_BIT);
    }
    glDisable(GL_SCISSOR_TEST);
    GLint format=0,type=0;
    glGetIntegerv(GL_IMPLEMENTATION_COLOR_READ_FORMAT,&format);
    glGetIntegerv(GL_IMPLEMENTATION_COLOR_READ_TYPE,&type);
    for(int alignment=1;alignment<=8;alignment*=2) {
        glPixelStorei(GL_PACK_ALIGNMENT,alignment);
        compare(3,2,GL_RGBA,GL_UNSIGNED_BYTE,0);
        compare(3,2,(GLenum)format,(GLenum)type,0);
        compare(3,2,GL_RGBA,GL_UNSIGNED_BYTE,1);
    }
    compare(0,2,GL_RGBA,GL_UNSIGNED_BYTE,0);
    compare(-1,2,GL_RGBA,GL_UNSIGNED_BYTE,0);
    if(glGetError()!=GL_NO_ERROR)abort();
    eglMakeCurrent(display,EGL_NO_SURFACE,EGL_NO_SURFACE,EGL_NO_CONTEXT);
    eglDestroyContext(display,context);eglDestroySurface(display,surface);eglTerminate(display);
    printf("category=PIXEL_READBACK cases=%u decision=PASS\n",cases);return 0;
}
