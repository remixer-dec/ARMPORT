#ifndef ARMPORT_SR_MARSHAL_H
#define ARMPORT_SR_MARSHAL_H

/* SR-D4 declared struct/handle boundary machinery.  Guest-visible values are
 * always uint32_t tokens or offsets; host pointers stay in this runtime. */

#include <stddef.h>
#include <stdint.h>

#include "sr_runtime.h"

#if defined(__cplusplus)
extern "C" {
#endif

#define SR_MARSHAL_HANDLE_CAPACITY 4096U
#define SR_MARSHAL_HANDLE_MAGIC UINT32_C(0xD4000000)
#define SR_MARSHAL_HANDLE_INDEX_MASK UINT32_C(0x00000fff)
#define SR_MARSHAL_HANDLE_GENERATION_SHIFT 12U
#define SR_MARSHAL_HANDLE_GENERATION_MASK UINT32_C(0x000ff000)

enum sr_marshal_handle_kind {
    SR_HANDLE_INVALID = 0,
    SR_HANDLE_AASSET_MANAGER,
    SR_HANDLE_ACONFIGURATION,
    SR_HANDLE_AINPUT_EVENT,
    SR_HANDLE_AINPUT_QUEUE,
    SR_HANDLE_ALOOPER,
    SR_HANDLE_ANATIVE_ACTIVITY,
    SR_HANDLE_ANATIVE_WINDOW,
    SR_HANDLE_ASTORAGE_MANAGER,
    SR_HANDLE_EGL_CONFIG,
    SR_HANDLE_EGL_CONTEXT,
    SR_HANDLE_EGL_DISPLAY,
    SR_HANDLE_EGL_NATIVE_DISPLAY,
    SR_HANDLE_EGL_NATIVE_WINDOW,
    SR_HANDLE_EGL_SURFACE,
    SR_HANDLE_FILE,
    SR_HANDLE_JNI_ENV,
    SR_HANDLE_JAVA_VM,
    SR_HANDLE_JOBJECT,
    SR_HANDLE_JCLASS,
    SR_HANDLE_JSTRING,
    SR_HANDLE_JMETHOD_ID,
    SR_HANDLE_JFIELD_ID,
    SR_HANDLE_HOSTENT,
    SR_HANDLE_PASSWD,
};

enum sr_marshal_lifetime {
    SR_LIFETIME_BORROWED = 1,
    SR_LIFETIME_OWNED = 2,
    SR_LIFETIME_JNI_LOCAL = 3,
    SR_LIFETIME_JNI_GLOBAL = 4,
    SR_LIFETIME_PROCESS = 5,
};

/* Identical to the 48-byte SR-D2 frame built by direct/native/marshal entry
 * stubs.  It is named separately so D4 sources do not depend on D3 internals. */
struct sr_marshal_frame {
    uint32_t core[4];
    uint32_t guest_sp;
    uint32_t result[2];
    uint32_t status;
    struct sr_thread_context *context;
    uint8_t *window;
};

#if defined(__cplusplus)
static_assert(sizeof(struct sr_marshal_frame) == 48, "SR-D2/D4 thunk frame ABI");
#else
_Static_assert(sizeof(struct sr_marshal_frame) == 48, "SR-D2/D4 thunk frame ABI");
#endif

/* Reset is used before runtime publication and by the isolated Linux gate. */
void sr_marshal_handles_reset(void);
uint32_t sr_marshal_handle_create(void *host, enum sr_marshal_handle_kind kind,
                                  enum sr_marshal_lifetime lifetime);
/* Owned backing references keep guest JNI scope independently of native JNI
 * local tables. Cleanup runs once, outside the handle lock, on retirement. */
typedef void (*sr_marshal_handle_cleanup)(void *context, void *host);
uint32_t sr_marshal_handle_create_managed(void *host, enum sr_marshal_handle_kind kind,
    enum sr_marshal_lifetime lifetime, sr_marshal_handle_cleanup cleanup, void *context);
int sr_marshal_handle_release_jni(uint32_t guest, enum sr_marshal_handle_kind kind,
    enum sr_marshal_lifetime lifetime, sr_marshal_handle_cleanup fallback, void *context);
void *sr_marshal_handle_resolve(uint32_t guest, enum sr_marshal_handle_kind kind);
uint32_t sr_marshal_handle_find(void *host, enum sr_marshal_handle_kind kind);
void sr_marshal_handle_forget(void *host, enum sr_marshal_handle_kind kind);
int sr_marshal_handle_release(uint32_t guest, enum sr_marshal_handle_kind kind);
uint32_t sr_marshal_handle_global(uint32_t local, enum sr_marshal_handle_kind kind);
void sr_marshal_local_frame_push(void);
void sr_marshal_local_frame_pop(void);
uint32_t sr_marshal_stdio_handle(unsigned descriptor);
size_t sr_marshal_handle_live_count(void);

/* Legacy bionic ILP32 FILE views. Only descriptor/status inspection and
 * marshalled stdio are supported; native FILE pointers/buffers never escape.
 * Guest mutation of the view is rejected at the next boundary. */
#define SR_MARSHAL_FILE_BYTES 84U
SR_API uint32_t sr_rt_marshal_file_create(struct sr_marshal_frame *, void *host);
SR_API uint32_t sr_rt_marshal_file_borrow(struct sr_marshal_frame *, void *host);
SR_API int sr_rt_marshal_file_close(void *host);
SR_API void *sr_rt_marshal_file_resolve(struct sr_marshal_frame *, uint32_t guest);
SR_API void sr_rt_marshal_file_sync(struct sr_marshal_frame *, uint32_t guest);
SR_API int sr_rt_marshal_file_release(struct sr_marshal_frame *, uint32_t guest);
SR_API int sr_rt_marshal_file_prebind(uint8_t *window, uint32_t guest);

enum sr_marshal_field_role {
    SR_FIELD_SIGNED = 1,
    SR_FIELD_UNSIGNED = 2,
    SR_FIELD_POINTER = 3,
    SR_FIELD_HANDLE = 4,
    SR_FIELD_CALLBACK = 5,
};

struct sr_marshal_field {
    uint16_t source_offset;
    uint16_t target_offset;
    uint8_t source_width;
    uint8_t target_width;
    uint8_t role;
    uint8_t reserved;
};

struct sr_marshal_family {
    const char *name;
    uint16_t source_size;
    uint16_t target_size;
    uint16_t field_count;
    uint16_t flags;
    const struct sr_marshal_field *fields;
};

#define SR_FAMILY_OPAQUE_COPY 1U
#define SR_FAMILY_BOUNDED_COPY 2U

struct sr_marshal_pointer_ops {
    void *opaque;
    int (*to_host)(void *opaque, uint32_t guest, uint8_t role, uint64_t *host);
    int (*to_guest)(void *opaque, uint64_t host, uint8_t role, uint32_t *guest);
};

const struct sr_marshal_family *sr_marshal_family_find(const char *name);
size_t sr_marshal_family_count(void);
int sr_marshal_wide_to_host(const struct sr_marshal_family *family,
                            const void *guest, size_t guest_size,
                            void *host, size_t host_size,
                            const struct sr_marshal_pointer_ops *pointers);
int sr_marshal_wide_to_guest(const struct sr_marshal_family *family,
                             const void *host, size_t host_size,
                             void *guest, size_t guest_size,
                             const struct sr_marshal_pointer_ops *pointers);

/* Canonical logical snapshots contain source-offset/role/value triples.  Raw
 * host addresses are converted through pointer_ops before comparison. */
struct sr_marshal_logical_field {
    uint16_t source_offset;
    uint8_t role;
    uint8_t reserved;
    uint64_t value;
};

struct sr_marshal_logical_snapshot {
    const char *family;
    uint16_t field_count;
    uint16_t reserved;
    struct sr_marshal_logical_field fields[24];
};

int sr_marshal_logical_snapshot(const struct sr_marshal_family *family,
                                int target_side, const void *bytes, size_t size,
                                const struct sr_marshal_pointer_ops *pointers,
                                struct sr_marshal_logical_snapshot *snapshot);

/* The shipped JNI census uses slot 230.  Lifecycle slots are populated for
 * correct local/global reference mirroring around reverse JNI entries. */
#define SR_JNI_SLOT_NEW_GLOBAL_REF 21U
#define SR_JNI_SLOT_DELETE_GLOBAL_REF 22U
#define SR_JNI_SLOT_DELETE_LOCAL_REF 23U
#define SR_JNI_SLOT_NEW_LOCAL_REF 25U
#define SR_JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS 230U
#define SR_JNI_TABLE_SLOTS 233U
#define SR_JAVA_VM_TABLE_SLOTS 8U

struct sr_jni_guest_table_layout {
    uint32_t env_object;
    uint32_t env_table;
    uint32_t vm_object;
    uint32_t vm_table;
};

int sr_marshal_jni_tables(void *guest_bytes, size_t byte_count,
                          uint32_t guest_base,
                          const uint32_t env_trampolines[SR_JNI_TABLE_SLOTS],
                          const uint32_t vm_trampolines[SR_JAVA_VM_TABLE_SLOTS],
                          struct sr_jni_guest_table_layout *layout);

struct sr_marshal_direct_buffer {
    void *host;
    uint8_t *guest;
    size_t size;
    int copy_out;
};

int sr_marshal_direct_buffer_begin(struct sr_marshal_direct_buffer *buffer,
                                   void *host, size_t size,
                                   void *guest_staging, size_t capacity,
                                   int copy_in, int copy_out);
int sr_marshal_direct_buffer_end(struct sr_marshal_direct_buffer *buffer);

#define SR_ACTIVITY_CALLBACK_COUNT 16U
struct sr_activity_callback_state {
    uint32_t installed[SR_ACTIVITY_CALLBACK_COUNT];
    uint64_t generation;
};

/* Detects guest callback-table writes at a boundary crossing.  changed_mask
 * names exactly the slots for which the host must install a typed reverse
 * thunk. */
int sr_marshal_activity_callbacks_refresh(struct sr_activity_callback_state *state,
                                          const uint32_t guest_slots[SR_ACTIVITY_CALLBACK_COUNT],
                                          uint32_t *changed_mask);

enum sr_marshal_callback_kind {
    SR_CALLBACK_ALOOPER = 1,
    SR_CALLBACK_STORAGE = 2,
    SR_CALLBACK_QSORT = 3,
};

#define SR_MARSHAL_IMPORTS(X) \
    X(ACCEPT, accept) \
    X(BIND, bind) \
    X(CLOCK_GETTIME, clock_gettime) \
    X(CONNECT, connect) \
    X(EGL_GET_CONFIGS, eglGetConfigs) \
    X(FGETS, fgets) \
    X(FREAD, fread) \
    X(FWRITE, fwrite) \
    X(GETTIMEOFDAY, gettimeofday) \
    X(FREEADDRINFO, freeaddrinfo) \
    X(GETADDRINFO, getaddrinfo) \
    X(GETHOSTBYADDR, gethostbyaddr) \
    X(GETHOSTBYNAME, gethostbyname) \
    X(GETPEERNAME, getpeername) \
    X(GETPWUID, getpwuid) \
    X(GETSOCKNAME, getsockname) \
    X(MBRTOWC, mbrtowc) \
    X(GMTIME_R, gmtime_r) \
    X(PTHREAD_ATTR_DESTROY, pthread_attr_destroy) \
    X(PTHREAD_ATTR_INIT, pthread_attr_init) \
    X(PTHREAD_ATTR_SETDETACHSTATE, pthread_attr_setdetachstate) \
    X(PTHREAD_ATTR_SETSTACKSIZE, pthread_attr_setstacksize) \
    X(PTHREAD_COND_BROADCAST, pthread_cond_broadcast) \
    X(PTHREAD_COND_DESTROY, pthread_cond_destroy) \
    X(PTHREAD_COND_INIT, pthread_cond_init) \
    X(PTHREAD_COND_SIGNAL, pthread_cond_signal) \
    X(PTHREAD_COND_TIMEDWAIT, pthread_cond_timedwait) \
    X(PTHREAD_COND_WAIT, pthread_cond_wait) \
    X(PTHREAD_GETSPECIFIC, pthread_getspecific) \
    X(PTHREAD_JOIN, pthread_join) \
    X(PTHREAD_KEY_CREATE, pthread_key_create) \
    X(PTHREAD_KEY_DELETE, pthread_key_delete) \
    X(PTHREAD_KILL, pthread_kill) \
    X(PTHREAD_MUTEX_DESTROY, pthread_mutex_destroy) \
    X(PTHREAD_MUTEX_INIT, pthread_mutex_init) \
    X(PTHREAD_MUTEX_LOCK, pthread_mutex_lock) \
    X(PTHREAD_MUTEX_TRYLOCK, pthread_mutex_trylock) \
    X(PTHREAD_MUTEX_UNLOCK, pthread_mutex_unlock) \
    X(PTHREAD_MUTEXATTR_INIT, pthread_mutexattr_init) \
    X(PTHREAD_MUTEXATTR_SETTYPE, pthread_mutexattr_settype) \
    X(PTHREAD_ONCE, pthread_once) \
    X(PTHREAD_SETSPECIFIC, pthread_setspecific) \
    X(POLL, poll) \
    X(QSORT, qsort) \
    X(RECVMSG, recvmsg) \
    X(SELECT, select) \
    X(SEM_DESTROY, sem_destroy) \
    X(SEM_INIT, sem_init) \
    X(SEM_POST, sem_post) \
    X(SEM_WAIT, sem_wait) \
    X(SENDMSG, sendmsg) \
    X(SETVBUF, setvbuf) \
    X(STRFTIME, strftime) \
    X(WRITEV, writev) \
    X(WCRTOMB, wcrtomb) \
    X(WCSFTIME, wcsftime) \
    X(LSEEK, lseek) \
    X(STRTOL, strtol) \
    X(STRTOUL, strtoul) \
    X(TIME, time) \
    X(PTHREAD_SELF, pthread_self) \
    X(GL_SHADER_SOURCE, glShaderSource)

enum sr_marshal_operation {
    SR_MARSHAL_OP_ZERO = 0,
#define SR_MARSHAL_ENUM(name, symbol) SR_MARSHAL_OP_##name,
    SR_MARSHAL_IMPORTS(SR_MARSHAL_ENUM)
#undef SR_MARSHAL_ENUM
};

/* Process-owner bridge used by generated per-importer host-call bodies. */
SR_API void *sr_rt_marshal_guest_pointer(struct sr_marshal_frame *frame,
                                         uint32_t guest, int write, int string);
SR_API void *sr_rt_marshal_guest_span(struct sr_marshal_frame *frame,
                                      uint32_t guest, size_t size, int write);
SR_API void *sr_rt_marshal_guest_i32_list(struct sr_marshal_frame *frame,
                                          uint32_t guest, int32_t terminator);
SR_API uint32_t sr_rt_marshal_return_pointer(struct sr_marshal_frame *frame,
                                      const void *host, int returned_string);
SR_API uint32_t sr_rt_marshal_return_error_string(struct sr_marshal_frame *frame,
                                                  const char *host);
SR_API void *sr_rt_marshal_pointer_slot_in(struct sr_marshal_frame *frame,
                                          uint32_t guest, int read_input);
SR_API void sr_rt_marshal_pointer_slot_out(struct sr_marshal_frame *frame,
                                          uint32_t guest, const void *host);
SR_API void *sr_rt_marshal_handle_resolve(struct sr_marshal_frame *frame,
                                          uint32_t guest, uint32_t kind);
SR_API uint32_t sr_rt_marshal_handle_create(struct sr_marshal_frame *frame,
                                            void *host, uint32_t kind,
                                            uint32_t lifetime);
SR_API int sr_rt_marshal_handle_release(struct sr_marshal_frame *frame,
                                        uint32_t guest, uint32_t kind);
SR_API int sr_rt_marshal_wide_in(struct sr_marshal_frame *frame, const char *family,
                                 uint32_t guest, void *host, size_t host_size);
SR_API int sr_rt_marshal_wide_out(struct sr_marshal_frame *frame, const char *family,
                                  const void *host, size_t host_size, uint32_t guest);
SR_API void *sr_rt_marshal_callback_bind(struct sr_marshal_frame *frame,
                                         uint32_t target, uint32_t guest_data,
                                         uint32_t kind);
SR_API void sr_rt_marshal_sync_errno(struct sr_marshal_frame *frame, int value);
SR_API void sr_rt_marshal_dispatch(struct sr_marshal_frame *frame,
                                   uint32_t operation);
/* Generated importer reads its native GOT on every invocation. The target
 * receives host ABI arguments, and is never a guest pointer or trampoline. */
SR_API void sr_rt_marshal_dispatch_import(struct sr_marshal_frame *frame,
                                          uint32_t operation, void *target);

#if defined(__cplusplus)
}
#endif

#endif
