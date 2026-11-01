/* Standalone GLES2 diagnostic. The same source runs on Mali, PowerVR and
 * other GLES2 drivers. It never runs inside or consumes errors from a game. */
#include "sr_runtime.h"
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t window[0x20000];
int sr_rt_window_readable(uint32_t address,uint32_t bytes) {
    return address && bytes && (uint64_t)address+bytes<=sizeof(window);
}
int sr_rt_window_writable(uint32_t address,uint32_t bytes) {
    (void)address; (void)bytes; fputs("unexpected guest write\n",stderr); abort();
}
int sr_rt_capture_host_errno(void) { fputs("unexpected errno synchronization\n",stderr); abort(); }
typedef void (*bridge)(void);
struct output { uint32_t result[2],lr,ctx_ok; uint8_t vectors[64]; uint32_t sp,window; };
extern void invoke_window_bridge(bridge,const uint32_t *,struct sr_thread_context *,struct output *,uint8_t *);
static unsigned invocations;
static uint32_t invoke(bridge function,int32_t location,int32_t count,unsigned pointer,unsigned transpose) {
    struct sr_thread_context context={0}; context.errno_slot_address=UINT64_MAX;
    struct output output={0}; uint32_t core[4]={(uint32_t)location,(uint32_t)count,transpose,0};
    core[pointer]=0x10000;
    invoke_window_bridge(function,core,&context,&output,window); ++invocations;
    if(output.lr!=0xabcd || !output.ctx_ok || output.sp!=0x1230 ||
       output.window!=(uint32_t)(uintptr_t)window || context.guest_sp!=0x1230)abort();
    for(unsigned i=0;i<64;++i)if(output.vectors[i]!=(uint8_t)(0x14+(i/16)*0x11))abort();
    return output.result[0];
}
extern void sr_thunk_glGetError(void);
static void error_is(const char *stage,GLenum expected) {
    GLenum error=invoke(sr_thunk_glGetError,0,0,3,0);
    if(error!=expected) {
        fprintf(stderr,"stage=%s error=0x%x expected=0x%x\n",stage,error,expected); exit(1);
    }
}
static GLuint shader(GLenum type,const char *source) {
    GLuint object=glCreateShader(type); GLint ok=0;
    glShaderSource(object,1,&source,0); glCompileShader(object);
    glGetShaderiv(object,GL_COMPILE_STATUS,&ok);
    if(!ok) { char log[2048]; glGetShaderInfoLog(object,sizeof(log),0,log); fprintf(stderr,"shader=%s\n",log); exit(1); }
    return object;
}
static const char *vertex_source=
    "precision highp float; precision highp int;\n"
    "uniform float uf1[2]; uniform vec2 uf2[2]; uniform vec3 uf3[2]; uniform vec4 uf4[2];\n"
    "uniform int ui1[2]; uniform ivec2 ui2[2]; uniform ivec3 ui3[2]; uniform ivec4 ui4[2];\n"
    "uniform mat2 um2[2]; uniform mat3 um3[2]; uniform mat4 um4[2];\n"
    "void main(){float s=0.;for(int i=0;i<2;i++){\n"
    "s+=uf1[i]+dot(uf2[i],vec2(1.))+dot(uf3[i],vec3(1.))+dot(uf4[i],vec4(1.));\n"
    "s+=float(ui1[i])+dot(vec2(ui2[i]),vec2(1.))+dot(vec3(ui3[i]),vec3(1.))+dot(vec4(ui4[i]),vec4(1.));\n"
    "s+=dot(um2[i][0]+um2[i][1],vec2(1.));\n"
    "s+=dot(um3[i][0]+um3[i][1]+um3[i][2],vec3(1.));\n"
    "s+=dot(um4[i][0]+um4[i][1]+um4[i][2]+um4[i][3],vec4(1.));}\n"
    "gl_Position=vec4(s,0.,0.,1.);}";
#define DECLARE(name) extern void sr_thunk_##name(void)
DECLARE(glUniform1fv); DECLARE(glUniform2fv); DECLARE(glUniform3fv); DECLARE(glUniform4fv);
DECLARE(glUniform1iv); DECLARE(glUniform2iv); DECLARE(glUniform3iv); DECLARE(glUniform4iv);
DECLARE(glUniformMatrix2fv); DECLARE(glUniformMatrix3fv); DECLARE(glUniformMatrix4fv);
struct api { const char *uniform; bridge function; unsigned components,integer,pointer; };
#define API(name,uniform,components,integer,pointer) {uniform,sr_thunk_##name,components,integer,pointer}
static const struct api apis[]={
    API(glUniform1fv,"uf1",1,0,2), API(glUniform2fv,"uf2",2,0,2),
    API(glUniform3fv,"uf3",3,0,2), API(glUniform4fv,"uf4",4,0,2),
    API(glUniform1iv,"ui1",1,1,2), API(glUniform2iv,"ui2",2,1,2),
    API(glUniform3iv,"ui3",3,1,2), API(glUniform4iv,"ui4",4,1,2),
    API(glUniformMatrix2fv,"um2",4,0,3), API(glUniformMatrix3fv,"um3",9,0,3),
    API(glUniformMatrix4fv,"um4",16,0,3),
};
int main(void) {
    EGLDisplay display=eglGetDisplay(EGL_DEFAULT_DISPLAY);
    EGLint major,minor,configs;
    const EGLint attributes[]={EGL_SURFACE_TYPE,EGL_PBUFFER_BIT,EGL_RENDERABLE_TYPE,EGL_OPENGL_ES2_BIT,
        EGL_RED_SIZE,8,EGL_GREEN_SIZE,8,EGL_BLUE_SIZE,8,EGL_NONE};
    const EGLint surface_attributes[]={EGL_WIDTH,1,EGL_HEIGHT,1,EGL_NONE};
    const EGLint context_attributes[]={EGL_CONTEXT_CLIENT_VERSION,2,EGL_NONE};
    EGLConfig config;
    if(display==EGL_NO_DISPLAY || !eglInitialize(display,&major,&minor) ||
       !eglBindAPI(EGL_OPENGL_ES_API) || !eglChooseConfig(display,attributes,&config,1,&configs) || !configs) {
        fprintf(stderr,"EGL context setup failed: 0x%x\n",eglGetError()); return 1;
    }
    EGLSurface surface=eglCreatePbufferSurface(display,config,surface_attributes);
    EGLContext context=eglCreateContext(display,config,EGL_NO_CONTEXT,context_attributes);
    if(surface==EGL_NO_SURFACE || context==EGL_NO_CONTEXT || !eglMakeCurrent(display,surface,surface,context)) {
        fprintf(stderr,"EGL current context failed: 0x%x\n",eglGetError()); return 1;
    }
    const char *version=(const char *)glGetString(GL_VERSION);
    printf("vendor=%s\nrenderer=%s\nversion=%s\n",glGetString(GL_VENDOR),glGetString(GL_RENDERER),version);
    /* A version-2 request may yield an ES3-compatible context, where transpose
     * is valid and the driver reads the data (ES 3.0 removed the restriction). */
    const int es2=version && !strncmp(version,"OpenGL ES 2.",12);
    printf("transpose_contract=%s\n",es2?"es2_invalid_value":"es3_transposed_store");
    GLuint vertex=shader(GL_VERTEX_SHADER,vertex_source);
    GLuint fragment=shader(GL_FRAGMENT_SHADER,"precision mediump float;void main(){gl_FragColor=vec4(1.);}");
    GLuint program=glCreateProgram(); GLint ok=0;
    glAttachShader(program,vertex); glAttachShader(program,fragment); glLinkProgram(program);
    glGetProgramiv(program,GL_LINK_STATUS,&ok);
    if(!ok) { char log[2048]; glGetProgramInfoLog(program,sizeof(log),0,log); fprintf(stderr,"link=%s\n",log); return 1; }
    glUseProgram(program); error_is("setup",GL_NO_ERROR);
    unsigned cases=0;
    for(unsigned id=0;id<sizeof(apis)/sizeof(apis[0]);++id) {
        const struct api *api=&apis[id]; GLint integers[32]; GLfloat floats[32]; char name[32];
        for(unsigned j=0;j<2*api->components;++j) { integers[j]=(GLint)j-7; floats[j]=((GLint)j-7)*0.25f; }
        memcpy(window+0x10000,api->integer?(void *)integers:(void *)floats,8*api->components);
        snprintf(name,sizeof(name),"%s[0]",api->uniform);
        GLint location=glGetUniformLocation(program,name);
        if(location<0) { fprintf(stderr,"inactive uniform=%s\n",name); return 1; }
        invoke(api->function,location,2,api->pointer,0); error_is(name,GL_NO_ERROR); ++cases;
        for(unsigned element=0;element<2;++element) {
            snprintf(name,sizeof(name),"%s[%u]",api->uniform,element);
            GLint at=glGetUniformLocation(program,name);
            if(at<0)return 1;
            if(api->integer) {
                GLint actual[16]; glGetUniformiv(program,at,actual);
                if(memcmp(actual,integers+element*api->components,4*api->components))return 1;
            } else {
                GLfloat actual[16]; glGetUniformfv(program,at,actual);
                if(memcmp(actual,floats+element*api->components,4*api->components))return 1;
            }
        }
        invoke(api->function,location,0,api->pointer,0); error_is("zero-count",GL_NO_ERROR); ++cases;
        invoke(api->function,location,-1,api->pointer,0); error_is("negative-count",GL_INVALID_VALUE); ++cases;
        invoke(api->function,-1,2,api->pointer,0); error_is("ignored-location",GL_NO_ERROR); ++cases;
        if(api->pointer==3) {
            invoke(api->function,location,2,api->pointer,1);
            error_is("transpose",es2?GL_INVALID_VALUE:GL_NO_ERROR); ++cases;
            if(!es2) {
                unsigned n=api->components==4?2:api->components==9?3:4;
                for(unsigned element=0;element<2;++element) {
                    snprintf(name,sizeof(name),"%s[%u]",api->uniform,element);
                    GLint at=glGetUniformLocation(program,name);
                    GLfloat actual[16];
                    if(at<0)return 1;
                    glGetUniformfv(program,at,actual);
                    const GLfloat *source=floats+element*api->components;
                    for(unsigned row=0;row<n;++row)for(unsigned column=0;column<n;++column)
                        if(actual[column*n+row]!=source[row*n+column]) {
                            fprintf(stderr,"stage=transpose uniform=%s element=%u differs\n",api->uniform,element);
                            return 1;
                        }
                }
                error_is("transpose-readback",GL_NO_ERROR);
            }
        }
    }
    glDeleteProgram(program); glDeleteShader(vertex); glDeleteShader(fragment);
    error_is("cleanup",GL_NO_ERROR);
    eglMakeCurrent(display,EGL_NO_SURFACE,EGL_NO_SURFACE,EGL_NO_CONTEXT);
    eglDestroyContext(display,context); eglDestroySurface(display,surface); eglTerminate(display);
    printf("uniform_apis=11 cases=%u bridge_invocations=%u decision=PASS\n",cases,invocations);
    return 0;
}
