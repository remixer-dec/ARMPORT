/* Independent native GLES providers and the real SR window permission maps.
 * The source data is patterned; the WRITE_ONLY mapping starts poisoned, so
 * preservation cannot accidentally pass by reading the write-only mapping. */
#include "sr_marshal.h"
#include "sr_hle_internal.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define ARRAY 0x8892u
#define ELEMENT 0x8893u
#define WRITE_ONLY 0x88b9u
#define MAP_READ 1u
#define MAX_BYTES 70000u
static unsigned cases, writes, reads, unmaps, snapshots, hook_calls;
static int read_failure, corrupt_read, corrupt_write, native_map_failure, fail_delete, fail_data;
static uint32_t error;
static const char *extensions="GL_OES_mapbuffer GL_EXT_map_buffer_range";
static const char *version="OpenGL ES 2.0 independent";
static const char *renderer="Mali provider";
struct object {
    uint8_t data[MAX_BYTES], *write;
    int32_t size, phase;
    int exists;
};
struct group { struct object objects[8]; uint32_t markers[4]; };
struct context { struct group *group; uint32_t array, element, extra; };
static struct group groups[32];
static struct context native_contexts[64];
static unsigned next_group=1, next_context=1;
static _Thread_local struct context *current;
static void *display=(void *)0x1234;
static uint8_t *window;
static uint32_t scratch=0x10000;
static _Thread_local struct sr_marshal_frame frame;

static struct object *bound(uint32_t target) {
    assert(current);
    uint32_t name=target==ARRAY?current->array:target==ELEMENT?current->element:current->extra;
    assert(name<8);
    return &current->group->objects[name];
}
const unsigned char *glGetString(uint32_t name) {
    if (!current) return NULL;
    switch(name) {
    case 0x1f00: return (const unsigned char *)"independent vendor";
    case 0x1f01: return (const unsigned char *)renderer;
    case 0x1f02: return (const unsigned char *)version;
    case 0x1f03: return (const unsigned char *)extensions;
    case 0x8b8c: return (const unsigned char *)"OpenGL ES GLSL ES 1.00";
    default: error=0x500; return NULL;
    }
}
void *eglGetCurrentContext(void) { return current; }
void *eglGetCurrentDisplay(void) { return current?display:NULL; }
void glGetIntegerv(uint32_t query,int32_t *value) {
    assert(current);
    switch(query) {
    case 0x8894: *value=(int32_t)current->array; break;
    case 0x8895: *value=(int32_t)current->element; break;
    case 0x88ed: case 0x88ef: case 0x8f36: case 0x8f37: case 0x8c8f: case 0x8a28:
        assert(!strncmp(version,"OpenGL ES 3.",12)); *value=(int32_t)current->extra; break;
    default: assert(0);
    }
}
void glGetBufferParameteriv(uint32_t target,uint32_t name,int32_t *value) {
    struct object *o=bound(target);
    assert(o->exists);
    if(name==0x8764)*value=o->size;
    else if(name==0x88bc)*value=o->phase!=0;
    else assert(0);
}
void glGetBufferPointervOES(uint32_t target,uint32_t name,void **pointer) {
    struct object *o=bound(target);
    if(name!=0x88bd || !o->exists){error=0x500;return;}
    *pointer=o->phase==2?o->write:o->phase==1?o->data:NULL;
}
static void *read_range(uint32_t target,intptr_t offset,intptr_t length,uint32_t access) {
    struct object *o=bound(target);
    assert(o->exists && !o->phase && offset==0 && length==o->size && access==MAP_READ);
    ++reads;
    if(read_failure){error=0x505;return NULL;}
    o->phase=1; ++snapshots; return o->data;
}
void *glMapBufferOES(uint32_t target,uint32_t access) {
    struct object *o=bound(target);
    ++writes;
    if(access!=WRITE_ONLY){error=0x500;return NULL;}
    if(!o->exists || o->phase || !o->size){error=0x502;return NULL;}
    if(native_map_failure){error=0x505;return NULL;}
    assert(o->size>0 && o->size<=(int32_t)MAX_BYTES);
    if(!o->write){
        o->write=mmap(NULL,MAX_BYTES,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
        assert(o->write!=MAP_FAILED);
    }
    memset(o->write,0xcc,(size_t)o->size); o->phase=2; return o->write;
}
unsigned char glUnmapBufferOES(uint32_t target) {
    struct object *o=bound(target); ++unmaps;
    if(!o->exists || !o->phase){error=0x502;return 0;}
    int old=o->phase; o->phase=0;
    if(old==1)return !corrupt_read;
    memcpy(o->data,o->write,(size_t)o->size); return !corrupt_write;
}
typedef void (*gl_proc)(void);
gl_proc eglGetProcAddress(const char *name) {
    if(!strcmp(name,"glMapBufferRangeEXT") || !strcmp(name,"glMapBufferRange")) return (gl_proc)read_range;
    if(!strcmp(name,"glUnmapBuffer"))return (gl_proc)glUnmapBufferOES;
    assert(0);return NULL;
}
void glBufferData(uint32_t target,intptr_t size,const void *data,uint32_t usage) {
    struct object *o=bound(target);
    if(size<0 || (usage!=0x88e0 && usage!=0x88e4 && usage!=0x88e8) || fail_data){error=0x500;return;}
    assert(size<=(intptr_t)MAX_BYTES && o->exists);
    o->phase=0;o->size=(int32_t)size;
    if(data)memcpy(o->data,data,(size_t)size);else memset(o->data,0xa7,(size_t)size);
}
void glBufferSubData(uint32_t target,intptr_t offset,intptr_t size,const void *data) {
    struct object *o=bound(target);
    if(offset<0 || size<0 || offset+size>o->size){error=0x501;return;}
    if(o->phase || !o->exists){error=0x502;return;}
    if(size)memcpy(o->data+offset,data,(size_t)size);
}
void glDeleteBuffers(int32_t count,const uint32_t *names) {
    if(count<0 || fail_delete){error=0x501;return;}
    for(int32_t i=0;i<count;++i){
        assert(names[i]<8); if(!names[i])continue;
        struct object *o=&current->group->objects[names[i]];
        o->phase=0;o->exists=0;
        if(current->array==names[i])current->array=0;
        if(current->element==names[i])current->element=0;
    }
}
/* The bridge may bind only its own reserved names, and must restore the binding. */
static uint32_t bound_marker, binds;
static int refuse_markers;
void glBindBuffer(uint32_t target,uint32_t name) {
    assert(target==ARRAY && current); ++binds;
    if(name<8){current->array=name;bound_marker=0;return;}
    assert(name>=0x7ff00000u && name<0x7fffffffu && !bound_marker); bound_marker=name;
    if(refuse_markers)return;
    for(unsigned i=0;i<4;++i)if(!current->group->markers[i]){current->group->markers[i]=name;return;}
    assert(0);
}
unsigned char glIsBuffer(uint32_t name) {
    assert(!bound_marker);
    if(name<8)return current->group->objects[name].exists;
    for(unsigned i=0;i<4;++i)if(current->group->markers[i]==name)return 1;
    return 0;
}
void *eglCreateContext(void *d,void *config,void *share,const int32_t *attributes) {
    (void)config; assert(d==display && !attributes && next_context<64);
    struct context *c=&native_contexts[next_context++];
    c->group=share?((struct context *)share)->group:&groups[next_group++];return c;
}
uint32_t eglMakeCurrent(void *d,void *draw,void *read,void *c) {
    (void)draw;(void)read;assert(d==display); current=c;return 1;
}
uint32_t eglDestroyContext(void *d,void *c) { assert(d==display && c);return 1; }
uint32_t eglTerminate(void *d) { assert(d==display);return 1; }

/* Focused adapter: the generated caller supplies its actual GOT target. The
 * shared import-scope implementation is production code. The complete marshal
 * switch is exercised separately by tests.test_sr_marshal. */
void sr_rt_marshal_dispatch_import(struct sr_marshal_frame *f,uint32_t operation,void *target) {
    const char *symbol=NULL;
    switch(operation){
#define NAME(n,s) case SR_MARSHAL_OP_##n: symbol=#s;break;
        SR_MARSHAL_IMPORTS(NAME)
#undef NAME
    default:assert(0);
    }
    struct sr_host_import_scope scope={.symbol=symbol,.target=target};
    sr_hle_import_enter(&scope);sr_marshal_gl_dispatch(f,operation);sr_hle_import_leave(&scope);
}
void *sr_rt_marshal_handle_resolve(struct sr_marshal_frame *f,uint32_t guest,uint32_t kind) {
    (void)f;return sr_marshal_handle_resolve(guest,(enum sr_marshal_handle_kind)kind);
}
uint32_t sr_rt_marshal_handle_create(struct sr_marshal_frame *f,void *host,uint32_t kind,uint32_t lifetime) {
    (void)f;return sr_marshal_handle_create(host,(enum sr_marshal_handle_kind)kind,(enum sr_marshal_lifetime)lifetime);
}
int sr_rt_marshal_handle_release(struct sr_marshal_frame *f,uint32_t guest,uint32_t kind) {
    (void)f;return sr_marshal_handle_release(guest,(enum sr_marshal_handle_kind)kind);
}
void *sr_rt_marshal_guest_i32_list(struct sr_marshal_frame *f,uint32_t guest,int32_t end) {
    (void)f;(void)end;assert(!guest);return NULL;
}
int sr_rt_capture_host_errno(void) { return errno; }
void sr_rt_marshal_sync_errno(struct sr_marshal_frame *f,int value) {(void)f;(void)value;}

#define CALL(n) extern void sr_marshal_hostcall_##n(struct sr_marshal_frame *)
CALL(glGetString);CALL(glMapBufferOES);CALL(glUnmapBufferOES);CALL(glGetBufferPointervOES);
CALL(glBufferData);CALL(glBufferSubData);CALL(glDeleteBuffers);CALL(eglCreateContext);CALL(eglDestroyContext);
CALL(eglMakeCurrent);CALL(eglTerminate);
static uint32_t call(void (*fn)(struct sr_marshal_frame *),uint32_t a,uint32_t b,uint32_t c,uint32_t d) {
    frame=(struct sr_marshal_frame){.window=window,.core={a,b,c,d}};fn(&frame);++cases;
    return frame.result[0];
}
static uint32_t map(uint32_t target) {
    uint32_t guest=call(sr_marshal_hostcall_glMapBufferOES,target,WRITE_ONLY,0,0);
    assert(!frame.status && guest && sr_rt_window_writable(guest,1));return guest;
}
static void unmap(uint32_t target,uint32_t guest) {
    assert(call(sr_marshal_hostcall_glUnmapBufferOES,target,0,0,0)==1 && !frame.status);
    assert(!sr_rt_window_readable(guest,1));
}
static void seed(uint32_t object,int32_t size) {
    struct object *o=&current->group->objects[object];o->size=size;o->exists=1;o->phase=0;
    for(int32_t i=0;i<size;++i)o->data[i]=(uint8_t)(i*13+7);
}
static uint32_t context(uint32_t share) {
    uint32_t d=sr_marshal_handle_create(display,SR_HANDLE_EGL_DISPLAY,SR_LIFETIME_BORROWED);
    uint32_t c=call(sr_marshal_hostcall_eglCreateContext,d,0,share,0);assert(c && !frame.status);return c;
}
static void make_current(uint32_t c) {
    uint32_t d=sr_marshal_handle_find(display,SR_HANDLE_EGL_DISPLAY);
    if(!d)d=sr_marshal_handle_create(display,SR_HANDLE_EGL_DISPLAY,SR_LIFETIME_BORROWED);
    assert(call(sr_marshal_hostcall_eglMakeCurrent,d,0,0,c)==1 && !frame.status);
}
static void destroy(uint32_t c) {
    uint32_t d=sr_marshal_handle_find(display,SR_HANDLE_EGL_DISPLAY);
    assert(call(sr_marshal_hostcall_eglDestroyContext,d,c,0,0)==1 && !frame.status);
}
static const unsigned char *hooked_string(uint32_t name) {
    assert(name==0x1f01);++hook_calls;return (const unsigned char *)"caller hook renderer";
}
static void hooked_data(uint32_t target,intptr_t size,const void *data,uint32_t usage) {
    assert(!sr_rt_gl_external_buffer_write(current->array));
    glBufferData(target,size,data,usage);
    if(size>0)bound(target)->data[0]^=0x79; /* transformed by a native mod */
}
static void *hooked_map(uint32_t target,uint32_t access) {
    assert(!sr_rt_gl_external_buffer_write(current->array));
    return glMapBufferOES(target,access);
}
extern int sr_window_reserve(void);
extern void sr_thunk_glGetString(void),sr_thunk_glMapBufferOES(void),sr_thunk_glUnmapBufferOES(void);
struct output { uint32_t result[2],lr,ctx_ok; uint8_t vectors[64]; uint32_t sp,window; };
extern void invoke_window_bridge(void (*)(void),const uint32_t *,struct sr_thread_context *,struct output *,uint8_t *);
static void abi(void (*fn)(void),uint32_t a,uint32_t b,struct output *out) {
    uint32_t args[]={a,b,0,0};struct sr_thread_context ctx={0};
    invoke_window_bridge(fn,args,&ctx,out,window);
    assert(out->ctx_ok && out->lr==0xabcd && out->sp==0x1230);
    for(unsigned i=0;i<64;++i)assert(out->vectors[i]==0x14+(i/16)*0x11);
    assert(!out->result[1]);++cases;
}
static void inaccessible(uint32_t guest,int write) {
    pid_t pid=fork();assert(pid>=0);
    if(!pid){
        volatile uint8_t *p=window+guest;
        if(write)*p=3;else (void)*p;
        _exit(0);
    }
    int status=0;assert(waitpid(pid,&status,0)==pid);
    assert(WIFSIGNALED(status) && (WTERMSIG(status)==SIGSEGV || WTERMSIG(status)==SIGBUS));++cases;
}
struct thread_input { uint32_t context, guest; };
static void *shared_worker(void *raw) {
    struct thread_input *input=raw;
    make_current(input->context);current->array=1;
    window[input->guest+5]=0x5a;unmap(ARRAY,input->guest);
    make_current(0);return NULL;
}
static void frontend(unsigned event,uintptr_t d,uintptr_t c,uintptr_t share,uint32_t status) {
    assert(sr_rt_gl_frontend_event(event,d,c,share)==status);++cases;
}
static void *frontend_exit_worker(void *raw) {
    uint32_t *guest=raw;
    current=eglCreateContext(display,NULL,NULL,NULL);
    frontend(SR_GL_CONTEXT_CREATE,81,301,0,0);
    frontend(SR_GL_CONTEXT_CURRENT,81,301,0,0);
    current->array=1;seed(1,32);
    call(sr_marshal_hostcall_glBufferData,ARRAY,32,0,0x88e4);
    *guest=map(ARRAY);
    frontend(SR_GL_CONTEXT_DESTROY,81,301,0,0);
    assert(sr_rt_window_readable(*guest,1));
    return NULL; /* implicit EGL thread release, including pending destruction */
}
static void fallback_and_frontend(void) {
    const uintptr_t d=71, root=101, child=102, other=103;
    struct context *parent=eglCreateContext(display,NULL,NULL,NULL);
    struct context *shared=eglCreateContext(display,NULL,parent,NULL);
    struct context *isolated=eglCreateContext(display,NULL,NULL,NULL);
    frontend(SR_GL_CONTEXT_CREATE,d,root,0,0);
    frontend(SR_GL_CONTEXT_CREATE,d,root,0,SR_TRAP_IMPORT_UNIMPLEMENTED);
    frontend(SR_GL_CONTEXT_CREATE,d,child,root,0); /* parent never current */
    frontend(SR_GL_CONTEXT_CREATE,d,other,999,SR_TRAP_IMPORT_UNIMPLEMENTED);
    frontend(SR_GL_CONTEXT_CREATE,d+1,other,root,SR_TRAP_IMPORT_UNIMPLEMENTED);
    frontend(SR_GL_CONTEXT_CREATE,d,other,0,0);
    current=shared;
    frontend(SR_GL_CONTEXT_CURRENT,d,child,0,0);
    frontend(SR_GL_CONTEXT_CURRENT,d,0,0,SR_TRAP_IMPORT_UNIMPLEMENTED);
    current->array=1;seed(1,32);
    extensions="GL_OES_mapbuffer";
    unsigned old_reads=reads,old_maps=writes;
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_maps && reads==old_reads);
    struct sr_host_import_scope changed={.symbol="glBufferData",.target=(void *)hooked_data};
    sr_hle_import_enter(&changed);frame=(struct sr_marshal_frame){.window=window,.core={ARRAY,32,0,0x88e4}};
    sr_marshal_gl_dispatch(&frame,SR_MARSHAL_OP_GL_BUFFER_DATA_TRACKED);sr_hle_import_leave(&changed);++cases;
    assert(!frame.status);
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_maps); /* no stale proof published */
    call(sr_marshal_hostcall_glBufferData,ARRAY,32,0,0x88e4);
    changed=(struct sr_host_import_scope){.symbol="glMapBufferOES",.target=(void *)hooked_map};
    sr_hle_import_enter(&changed);frame=(struct sr_marshal_frame){.window=window,.core={ARRAY,WRITE_ONLY}};
    sr_marshal_gl_dispatch(&frame,SR_MARSHAL_OP_GL_MAP_BUFFER_OES);sr_hle_import_leave(&changed);++cases;
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && !frame.result[0] && !bound(ARRAY)->phase);
    old_maps=writes;
    /* Partial updates do not invent unknown contents. A complete SubData
     * upload can establish a shadow without observing the earlier allocation. */
    memset(window+scratch,0x4c,32);
    call(sr_marshal_hostcall_glBufferSubData,ARRAY,0,16,scratch);
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_maps);
    call(sr_marshal_hostcall_glBufferSubData,ARRAY,0,32,scratch);
    uint32_t uploaded=map(ARRAY);assert(!memcmp(window+uploaded,window+scratch,32));unmap(ARRAY,uploaded);
    call(sr_marshal_hostcall_glBufferData,ARRAY,SR_GUEST_STAGING_HI-SR_GUEST_STAGING_LO+1u,0,0x88e4);
    assert(frame.status==SR_TRAP_WINDOW_RANGE && bound(ARRAY)->size==32);
    /* Track complete uploads, NULL stores and byte updates through the actual
     * generated importer. No read-capable API may be used on this provider. */
    for(unsigned i=0;i<7;++i){
        const int32_t sizes[]={1,3,16,65535,65536,65537,70000};
        int32_t n=sizes[i];
        call(sr_marshal_hostcall_glBufferData,ARRAY,(uint32_t)n,0,0x88e0+(i%3)*4);
        assert(!frame.status);
        for(int32_t j=0;j<n;++j)assert(!bound(ARRAY)->data[j]);
        uint32_t guest=map(ARRAY);
        assert(reads==old_reads && bound(ARRAY)->phase==2);
        window[guest]=0x33;window[guest+(uint32_t)n-1]=0x88;
        unmap(ARRAY,guest);
        assert(bound(ARRAY)->data[n-1]==0x88);
        guest=map(ARRAY);
        assert(!memcmp(window+guest,bound(ARRAY)->data,(size_t)n));unmap(ARRAY,guest);
    }
    for(unsigned i=0;i<32;++i)window[scratch+i]=(uint8_t)(9*i+3);
    call(sr_marshal_hostcall_glBufferData,ARRAY,32,scratch,0x88e4);assert(!frame.status);
    uint8_t expected[32];memcpy(expected,window+scratch,32);
    memset(window+scratch,0x5b,5);memset(expected+7,0x5b,5);
    call(sr_marshal_hostcall_glBufferSubData,ARRAY,7,5,scratch);assert(!frame.status);
    uint32_t guest=map(ARRAY);
    assert(!memcmp(window+guest,expected,32));
    /* Updating a mapped buffer is a native INVALID_OPERATION; shadow survives. */
    call(sr_marshal_hostcall_glBufferSubData,ARRAY,0,5,scratch);
    assert(!frame.status && error==0x502);unmap(ARRAY,guest);
    error=0x501;guest=map(ARRAY);assert(error==0x501);unmap(ARRAY,guest);
    call(sr_marshal_hostcall_glBufferSubData,ARRAY,31,2,scratch);
    assert(!frame.status && error==0x501);
    call(sr_marshal_hostcall_glBufferSubData,ARRAY,UINT32_MAX,0,0);
    assert(!frame.status && error==0x501);
    call(sr_marshal_hostcall_glBufferSubData,ARRAY,0,UINT32_MAX,0);
    assert(!frame.status && error==0x501);
    call(sr_marshal_hostcall_glBufferSubData,ARRAY,0,2,0);
    assert(frame.status==SR_TRAP_WINDOW_RANGE);
    call(sr_marshal_hostcall_glBufferSubData,ARRAY,0,32,scratch+SR_WINDOW_GRANULE-16);
    assert(frame.status==SR_TRAP_WINDOW_RANGE);
    guest=map(ARRAY);assert(!memcmp(window+guest,expected,32));unmap(ARRAY,guest);
    /* Failed replacement/deletion preserve the complete shadow. */
    fail_data=1;call(sr_marshal_hostcall_glBufferData,ARRAY,16,0,0x88e4);fail_data=0;
    guest=map(ARRAY);assert(!memcmp(window+guest,expected,32));unmap(ARRAY,guest);
    uint32_t name=1;memcpy(window+scratch,&name,4);
    fail_delete=1;call(sr_marshal_hostcall_glDeleteBuffers,1,scratch,0,0);fail_delete=0;
    guest=map(ARRAY);unmap(ARRAY,guest);
    /* A separate context models immutable GPU-writer capabilities. An exact
     * advertised writer permanently disqualifies that share group. */
    current=isolated;frontend(SR_GL_CONTEXT_CURRENT,d,other,0,0);current->array=1;seed(1,32);
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED); /* no shadow in isolated group */
    extensions="GL_OES_mapbuffer GL_EXT_transform_feedback_suffix";
    call(sr_marshal_hostcall_glBufferData,ARRAY,32,0,0x88e4);
    uint32_t isolated_guest=map(ARRAY);unmap(ARRAY,isolated_guest);
    extensions="GL_OES_mapbuffer GL_EXT_transform_feedback";old_maps=writes;
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_maps);
    extensions="GL_OES_mapbuffer";
    current=shared;frontend(SR_GL_CONTEXT_CURRENT,d,child,0,0);
    /* Native frontends explicitly invalidate before any external writer. */
    guest=map(ARRAY);assert(!sr_rt_gl_external_buffer_write(1));++cases;
    assert(!sr_rt_window_readable(guest,1));
    call(sr_marshal_hostcall_glUnmapBufferOES,ARRAY,0,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED);
    assert(glUnmapBufferOES(ARRAY));
    old_maps=writes;call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_maps);
    call(sr_marshal_hostcall_glBufferData,ARRAY,32,0,0x88e4);guest=map(ARRAY);
    current=parent;frontend(SR_GL_CONTEXT_CURRENT,d,root,0,0);current->array=1;
    window[guest+9]=0x49;unmap(ARRAY,guest);assert(bound(ARRAY)->data[9]==0x49);
    frontend(SR_GL_CONTEXT_DESTROY,d,child,0,0);
    current=isolated;frontend(SR_GL_CONTEXT_CURRENT,d,other,0,0);current->array=1;seed(1,32);
    old_maps=writes;call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_maps); /* isolated shadow */
    current=parent;frontend(SR_GL_CONTEXT_CURRENT,d,root,0,0);
    guest=map(ARRAY);corrupt_write=1;
    call(sr_marshal_hostcall_glUnmapBufferOES,ARRAY,0,0,0);assert(!frame.status && !frame.result[0]);corrupt_write=0;
    old_maps=writes;call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_maps);
    call(sr_marshal_hostcall_glBufferData,ARRAY,32,0,0x88e4);guest=map(ARRAY);
    frontend(SR_GL_CONTEXT_TERMINATE,d,0,0,0);
    assert(sr_rt_window_readable(guest,1));
    current=NULL;frontend(SR_GL_CONTEXT_CURRENT,d,0,0,0);
    assert(!sr_rt_window_readable(guest,1));
    frontend(SR_GL_CONTEXT_DESTROY,d,root,0,SR_TRAP_IMPORT_UNIMPLEMENTED);
    assert(reads==old_reads);
    uint32_t expired=0;pthread_t exiting;
    assert(!pthread_create(&exiting,NULL,frontend_exit_worker,&expired));
    assert(!pthread_join(exiting,NULL));assert(expired && !sr_rt_window_readable(expired,1));++cases;
    /* Binding a GLES3 sharing peer disqualifies the whole group, including
     * subsequent ES2 use. CPU shadows cannot prove GPU-written contents. */
    parent=eglCreateContext(display,NULL,NULL,NULL);shared=eglCreateContext(display,NULL,parent,NULL);
    frontend(SR_GL_CONTEXT_CREATE,91,401,0,0);frontend(SR_GL_CONTEXT_CREATE,91,402,401,0);
    current=parent;frontend(SR_GL_CONTEXT_CURRENT,91,401,0,0);current->array=1;seed(1,32);
    call(sr_marshal_hostcall_glBufferData,ARRAY,32,0,0x88e4);uploaded=map(ARRAY);unmap(ARRAY,uploaded);
    current=shared;version="OpenGL ES 3.0 independent";frontend(SR_GL_CONTEXT_CURRENT,91,402,0,0);
    current=parent;version="OpenGL ES 2.0 independent";frontend(SR_GL_CONTEXT_CURRENT,91,401,0,0);
    old_maps=writes;call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_maps);
    frontend(SR_GL_CONTEXT_DESTROY,91,402,0,0);frontend(SR_GL_CONTEXT_DESTROY,91,401,0,0);
    current=NULL;frontend(SR_GL_CONTEXT_CURRENT,91,0,0,0);
    extensions="GL_OES_mapbuffer GL_EXT_map_buffer_range";
}
/* Contexts from the game's own Java code: no EGL call reports them. */
static void upload(uint32_t bytes) {
    seed(1,0);current->array=1;
    call(sr_marshal_hostcall_glBufferData,ARRAY,bytes,0,0x88e4);
    assert(!frame.status && current->array==1 && bound(ARRAY)->size==(int32_t)bytes);
}
static void *adopting_worker(void *raw) {
    struct thread_input *input=raw;
    current=&native_contexts[input->context];current->array=1;
    window[input->guest+5]=0x5b;unmap(ARRAY,input->guest);return NULL;
}
static void unreported_contexts(void) {
    extensions="GL_OES_mapbuffer"; /* mapping needs the tracked upload copy */
    struct context *first=eglCreateContext(display,NULL,NULL,NULL);
    struct context *peer=eglCreateContext(display,NULL,first,NULL);
    struct context *other=eglCreateContext(display,NULL,NULL,NULL);
    current=first;error=0x501;upload(32);assert(error==0x501);
    unsigned once=binds;upload(32);assert(binds==once);
    uint32_t guest=map(ARRAY);window[guest+2]=0x31;unmap(ARRAY,guest);assert(bound(ARRAY)->data[2]==0x31);
    /* An unrelated context has its own object 1. */
    guest=map(ARRAY);current=other;upload(16);
    uint32_t second=map(ARRAY);assert(second!=guest && sr_rt_window_readable(guest,1));
    unmap(ARRAY,second);assert(sr_rt_window_readable(guest,1));
    /* A sharing context on another thread sees the same mapping. */
    struct thread_input input={(uint32_t)(peer-native_contexts),guest};pthread_t worker;
    assert(!pthread_create(&worker,NULL,adopting_worker,&input));assert(!pthread_join(worker,NULL));
    current=first;assert(bound(ARRAY)->data[5]==0x5b && !sr_rt_window_readable(guest,1));
    /* Pause and resume: the driver returns a new context at the same address. */
    guest=map(ARRAY);first->group=&groups[next_group++];first->array=0;
    upload(32);assert(!sr_rt_window_readable(guest,1));
    seed(1,32);first->group=&groups[next_group++];first->array=1;seed(1,32);
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED); /* old contents are not reused */
    /* A reported context may share with an unreported parent. */
    upload(32);guest=map(ARRAY);
    struct context *child=eglCreateContext(display,NULL,first,NULL);
    assert(!sr_rt_gl_context_event(SR_GL_CONTEXT_CREATE,display,child,first));
    current=child;current->array=1;unmap(ARRAY,guest);
    current=eglCreateContext(display,NULL,NULL,NULL);
    struct context *late=eglCreateContext(display,NULL,current,NULL);
    assert(!sr_rt_gl_context_event(SR_GL_CONTEXT_CREATE,display,late,current));
    upload(32);guest=map(ARRAY);current=late;current->array=1;unmap(ARRAY,guest);
    /* Without a marker nothing proves the contents, but uploads still work. */
    current=eglCreateContext(display,NULL,NULL,NULL);refuse_markers=1;upload(32);refuse_markers=0;
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED);
    extensions="GL_OES_mapbuffer GL_EXT_map_buffer_range";guest=map(ARRAY);unmap(ARRAY,guest);
    assert(!sr_rt_gl_context_event(SR_GL_CONTEXT_TERMINATE,display,NULL,NULL));
    current=NULL;assert(!sr_rt_gl_context_event(SR_GL_CONTEXT_CURRENT,display,NULL,NULL));
    /* A frontend that reports its contexts must not skip one. */
    frontend(SR_GL_CONTEXT_CREATE,71,501,0,0);
    current=eglCreateContext(display,NULL,NULL,NULL);current->array=1;seed(1,8);
    call(sr_marshal_hostcall_glBufferData,ARRAY,8,0,0x88e4);assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED);
    frontend(SR_GL_CONTEXT_DESTROY,71,501,0,0);current=NULL;
}
int main(void) {
    /* Frontend creation can precede SR window initialization. */
    frontend(SR_GL_CONTEXT_CREATE,9,9,0,0);frontend(SR_GL_CONTEXT_DESTROY,9,9,0,0);
    assert(!sr_window_reserve());window=sr_rt_window_base();assert(window);
    assert(!sr_rt_window_commit(scratch,scratch+SR_WINDOW_GRANULE,SR_PROT_READ_WRITE));
    sr_marshal_handles_reset();
    current=eglCreateContext(display,NULL,NULL,NULL);current->array=1;seed(1,8);
    assert(sr_rt_gl_context_event(99,display,current,NULL)==SR_TRAP_IMPORT_UNIMPLEMENTED);
    assert(!sr_rt_gl_context_event(SR_GL_CONTEXT_CREATE,display,current,NULL));
    uint32_t host_guest=map(ARRAY);unmap(ARRAY,host_guest);
    assert(!sr_rt_gl_context_event(SR_GL_CONTEXT_DESTROY,display,current,NULL));
    current=NULL;assert(!sr_rt_gl_context_event(SR_GL_CONTEXT_CURRENT,display,NULL,NULL));
    uint32_t c1=context(0);make_current(c1);current->array=1;
    uint32_t vendor=call(sr_marshal_hostcall_glGetString,0x1f00,0,0,0);
    uint32_t render=call(sr_marshal_hostcall_glGetString,0x1f01,0,0,0);
    assert(vendor!=render && !strcmp((char *)window+vendor,"independent vendor"));
    assert(!strcmp((char *)window+render,renderer) && !sr_rt_window_writable(render,1));
    inaccessible(render,1);
    assert(call(sr_marshal_hostcall_glGetString,0x1f01,0,0,0)==render);
    renderer="PowerVR provider";
    uint32_t power=call(sr_marshal_hostcall_glGetString,0x1f01,0,0,0);
    assert(power!=render && !strcmp((char *)window+render,"Mali provider"));
    const char *usual=extensions;
    extensions="GL_HIDDEN_a GL_HIDDEN_ab GL_HIDDEN_b GL_OES_mapbuffer GL_HIDDEN_a";
    uint32_t visible=call(sr_marshal_hostcall_glGetString,0x1f03,0,0,0);
    assert(!strcmp((char *)window+visible,"GL_HIDDEN_ab GL_OES_mapbuffer "));
    extensions=usual;
    assert(!call(sr_marshal_hostcall_glGetString,0xbad,0,0,0) && !frame.status && error==0x500);
    struct sr_host_import_scope scope={.symbol="glGetString",.target=(void *)hooked_string};
    sr_hle_import_enter(&scope);frame=(struct sr_marshal_frame){.window=window,.core={0x1f01}};
    sr_marshal_gl_dispatch(&frame,SR_MARSHAL_OP_GL_GET_STRING);sr_hle_import_leave(&scope);
    assert(hook_calls==1 && !strcmp((char *)window+frame.result[0],"caller hook renderer"));++cases;
    const int32_t sizes[]={1,3,16,65535,65536,65537,70000};
    for(unsigned i=0;i<sizeof(sizes)/sizeof(*sizes);++i){
        seed(1,sizes[i]);error=0x501;
        uint32_t guest=map(ARRAY);assert(error==0x501);
        struct object *o=bound(ARRAY);
        assert(!memcmp(window+guest,o->data,(size_t)o->size));
        window[guest]=0;window[guest+(uint32_t)o->size-1]=0x42;
        uint8_t *expected=malloc((size_t)o->size);assert(expected);
        memcpy(expected,o->data,(size_t)o->size);expected[0]=0;expected[o->size-1]=0x42;
        unmap(ARRAY,guest);assert(!memcmp(o->data,expected,(size_t)o->size));free(expected);
        inaccessible(guest,0);
    }
    /* The same object may be mapped and unmapped through different targets. */
    seed(1,32);uint32_t guest=map(ARRAY);current->element=1;
    assert(!call(sr_marshal_hostcall_glGetBufferPointervOES,ELEMENT,0x88bd,scratch,0) && !frame.status);
    uint32_t got=0;memcpy(&got,window+scratch,4);assert(got==guest);
    assert(!call(sr_marshal_hostcall_glMapBufferOES,ELEMENT,WRITE_ONLY,0,0) && !frame.status && error==0x502);
    window[guest+4]=0x99;unmap(ELEMENT,guest);assert(bound(ARRAY)->data[4]==0x99);
    call(sr_marshal_hostcall_glGetBufferPointervOES,ARRAY,0x88bd,scratch,0);
    memcpy(&got,window+scratch,4);assert(!got && !frame.status);
    guest=map(ARRAY);
    memset(window+scratch,0xa5,8);
    call(sr_marshal_hostcall_glGetBufferPointervOES,ARRAY,0x88bd,scratch+1,0);
    memcpy(&got,window+scratch+1,4);
    assert(!frame.status && got==guest && window[scratch]==0xa5 && window[scratch+5]==0xa5);
    call(sr_marshal_hostcall_glGetBufferPointervOES,ARRAY,0x88bd,0xfffffffdu,0);
    assert(frame.status==SR_TRAP_WINDOW_RANGE);
    assert(!sr_rt_window_commit(guest,guest+SR_WINDOW_GRANULE,SR_PROT_READ));
    unmap(ARRAY,guest);
    guest=map(ARRAY);corrupt_write=1;
    assert(!call(sr_marshal_hostcall_glUnmapBufferOES,ARRAY,0,0,0) && !frame.status);
    assert(!sr_rt_window_readable(guest,1));corrupt_write=0;
    unsigned old_writes=writes;
    extensions="GL_OES_mapbuffer GL_EXT_map_buffer_range_suffix";
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_writes);
    extensions="GL_OES_mapbuffer_suffix GL_EXT_map_buffer_range";
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_writes);
    extensions="GL_OES_mapbuffer";version="OpenGL ES 3.2 independent";
    guest=map(ARRAY);unmap(ARRAY,guest);
    const uint32_t targets[]={0x88eb,0x88ec,0x8f36,0x8f37,0x8c8e,0x8a11};
    current->extra=1;
    for(unsigned i=0;i<sizeof(targets)/sizeof(*targets);++i){guest=map(targets[i]);unmap(targets[i],guest);}
    version="OpenGL ES 2.0 independent";extensions="GL_OES_mapbuffer GL_EXT_map_buffer_range";
    call(sr_marshal_hostcall_glMapBufferOES,0xbad,WRITE_ONLY,0,0);assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED);
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,0x88b8,0,0);assert(!frame.status && !frame.result[0] && error==0x500);
    seed(1,0);call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);assert(!frame.status && !frame.result[0]);
    seed(1,32);read_failure=1;call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && !bound(ARRAY)->phase);read_failure=0;
    corrupt_read=1;call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && !bound(ARRAY)->phase);corrupt_read=0;
    native_map_failure=1;call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(!frame.status && !frame.result[0] && !bound(ARRAY)->phase);native_map_failure=0;
    old_writes=writes;
    bound(ARRAY)->size=-1;
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED && writes==old_writes);
    bound(ARRAY)->size=(int32_t)(SR_GUEST_STAGING_HI-SR_GUEST_STAGING_LO+1u);
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);
    assert(frame.status==SR_TRAP_WINDOW_RANGE && writes==old_writes);
    seed(1,32);
    guest=map(ARRAY);window[guest+1]=0x28;
    assert(!sr_rt_window_commit(guest,guest+SR_WINDOW_GRANULE,SR_PROT_NONE));
    old_writes=unmaps;call(sr_marshal_hostcall_glUnmapBufferOES,ARRAY,0,0,0);
    assert(frame.status==SR_TRAP_WINDOW_RANGE && unmaps==old_writes && bound(ARRAY)->phase==2);
    assert(!sr_rt_window_commit(guest,guest+SR_WINDOW_GRANULE,SR_PROT_READ_WRITE));unmap(ARRAY,guest);
    guest=map(ARRAY);fail_data=1;
    call(sr_marshal_hostcall_glBufferData,ARRAY,16,0,0x88e4);assert(!frame.status && sr_rt_window_readable(guest,1));fail_data=0;
    call(sr_marshal_hostcall_glBufferData,ARRAY,16,0,0x88e4);assert(!frame.status && !sr_rt_window_readable(guest,1));
    call(sr_marshal_hostcall_glBufferData,ARRAY,32,scratch+SR_WINDOW_GRANULE-16,0x88e4);
    assert(frame.status==SR_TRAP_WINDOW_RANGE && bound(ARRAY)->size==16);
    guest=map(ARRAY);uint32_t names[]={0,1,1};memcpy(window+scratch,names,sizeof(names));fail_delete=1;
    call(sr_marshal_hostcall_glDeleteBuffers,3,scratch,0,0);assert(!frame.status && sr_rt_window_readable(guest,1));fail_delete=0;
    call(sr_marshal_hostcall_glDeleteBuffers,3,scratch,0,0);assert(!frame.status && !sr_rt_window_readable(guest,1));
    current->array=1;seed(1,32);
    uint32_t shared=context(c1),isolated=context(0);
    guest=map(ARRAY);
    struct thread_input input={shared,guest};pthread_t worker;
    assert(!pthread_create(&worker,NULL,shared_worker,&input));assert(!pthread_join(worker,NULL));
    assert(!sr_rt_window_readable(guest,1) && bound(ARRAY)->data[5]==0x5a);
    guest=map(ARRAY);make_current(isolated);current->array=1;seed(1,32);
    uint32_t independent=map(ARRAY);window[independent+3]=0x11;
    make_current(shared);current->array=1;
    window[guest+3]=0x22;unmap(ARRAY,guest);assert(bound(ARRAY)->data[3]==0x22);
    make_current(isolated);assert(sr_rt_window_readable(independent,1));unmap(ARRAY,independent);
    make_current(c1);guest=map(ARRAY);
    destroy(c1);assert(sr_rt_window_readable(guest,1)); /* current deletion is deferred */
    make_current(shared);assert(sr_rt_window_readable(guest,1)); /* group still lives */
    destroy(shared);assert(sr_rt_window_readable(guest,1));
    make_current(isolated);assert(!sr_rt_window_readable(guest,1));
    seed(1,32);struct output out={0};
    abi(sr_thunk_glGetString,0x1f01,0,&out);assert(!strcmp((char *)window+out.result[0],renderer));
    abi(sr_thunk_glMapBufferOES,ARRAY,WRITE_ONLY,&out);guest=out.result[0];assert(guest);
    window[guest+2]=0x77;abi(sr_thunk_glUnmapBufferOES,ARRAY,0,&out);assert(out.result[0]==1 && !sr_rt_window_readable(guest,1));
    guest=map(ARRAY);uint32_t d=sr_marshal_handle_find(display,SR_HANDLE_EGL_DISPLAY);
    call(sr_marshal_hostcall_eglTerminate,d,0,0,0);assert(!frame.status && sr_rt_window_readable(guest,1));
    make_current(0);assert(!sr_rt_window_readable(guest,1));
    assert(!strcmp((char *)window+vendor,"independent vendor") && !strcmp((char *)window+power,"PowerVR provider"));
    call(sr_marshal_hostcall_glMapBufferOES,ARRAY,WRITE_ONLY,0,0);assert(frame.status==SR_TRAP_IMPORT_UNIMPLEMENTED);
    assert(!call(sr_marshal_hostcall_glGetString,0x1f01,0,0,0) && !frame.status);
    fallback_and_frontend();
    unreported_contexts();
    printf("category=GL_OWNED_POINTERS cases=%u snapshots=%u native_maps=%u native_unmaps=%u decision=PASS\n",cases,snapshots,writes,unmaps);
    return 0;
}
