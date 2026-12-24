#ifndef ARMPORT_SR_HLE_H
#define ARMPORT_SR_HLE_H

/* SR-D3 ARM32-ABI boundary helpers.  The assembly frame is deliberately the
 * same 48-byte record emitted by SR-D2; no host pointer is guest-visible. */

#include "sr_runtime.h"

#include <stddef.h>
#include <stdint.h>
#include <time.h>

struct sr_hle_frame {
    uint32_t core[4];
    uint32_t guest_sp;
    uint32_t result[2];
    uint32_t status;
    struct sr_thread_context *context;
    uint8_t *window;
};

_Static_assert(sizeof(struct sr_hle_frame) == 48, "SR-D2/D3 thunk frame ABI");

/* Generated for games that find system functions with dlsym; ends with a null name. */
struct sr_hle_host_lookup { const char *name; void (*bridge)(void); };
extern const struct sr_hle_host_lookup sr_hle_host_lookups[]
    __attribute__((weak, visibility("hidden")));

/* Generated for games with C#: what their assemblies declare with DllImport.
 * Mono turns a failed lookup into an exception by compiling a method that
 * throws it. Its ahead-of-time mode cannot compile and stops the process, so
 * dlopen and dlsym return something callable that raises the exception.
 * Lists end with a null name; library names have no "lib" and no ".so". */
struct sr_hle_managed_code {
    const char *const *libraries, *const *functions;
    uint32_t get_corlib, make_exception, raise_exception;  /* in the game's libmono */
    void (*missing_library)(void), (*missing_function)(void);
};
extern const struct sr_hle_managed_code sr_hle_managed_code
    __attribute__((weak, visibility("hidden")));
/* Called by those two with an empty frame: result[0] is the exception and
 * result[1] the code that raises it. */
SR_API void sr_rt_hle_missing_import(struct sr_hle_frame *frame, uint32_t library);

/* Generated for a game whose profile has "unity_touch_drag" (sr_unity_drag.c). */
struct sr_hle_touch_drag {
    uint32_t slot, get_touch, delta_time, fixed_delta_time, time;  /* in the game's libunity */
    uint32_t position, delta;  /* offsets in UnityEngine.Touch */
    uint32_t result_first;     /* the touch's address is the first argument, not the second */
    float speed;
    void (*bridge)(void);
};
extern const struct sr_hle_touch_drag sr_hle_touch_drag
    __attribute__((weak, visibility("hidden")));
SR_API void sr_rt_hle_unity_touch(struct sr_hle_frame *frame);
SR_API int sr_rt_hle_touch_drag(const struct sr_runtime_tables *tables);

/* Generated for a game whose profile has "game_text" (sr_unity_text.c). */
enum sr_hle_text_kind { SR_HLE_TEXT_STRING, SR_HLE_TEXT_CONTENT, SR_HLE_TEXT_RESULT };
struct sr_hle_text_function {
    uint32_t slot, original;   /* in the game's libunity */
    uint32_t argument, words;  /* which argument has the text, and how many there are */
    uint32_t kind;             /* a string, a GUIContent, or the returned string */
    void (*bridge)(void);
};
struct sr_hle_game_text {
    const struct sr_hle_text_function *functions;
    uint32_t count;
    uint32_t get_domain, new_string, keep, release;  /* in the game's libmono */
};
extern const struct sr_hle_game_text sr_hle_game_text
    __attribute__((weak, visibility("hidden")));
SR_API void sr_rt_hle_unity_text(struct sr_hle_frame *frame, uint32_t number);
SR_API int sr_rt_hle_game_text(const struct sr_runtime_tables *tables);

/* These are contract outcomes consumed by the generated thunk epilogue. */
#define SR_HLE_OK 0U
#define SR_HLE_FORMAT_UNSUPPORTED SR_TRAP_IMPORT_UNIMPLEMENTED

/* Optional host setup before guest entry. Pins an app-owned directory for
 * unlinked, read-only snapshots when Android denies anonymous-file reopening. */
__attribute__((visibility("hidden")))
int sr_rt_hle_set_private_directory(const char *path);

SR_API int sr_rt_hle_thread_create(uint32_t *token, uint32_t entry,
                                    uint32_t stack_size, uint32_t argument);

enum sr_hle_operation {
    SR_HLE_OP_ANDROID_LOG_PRINT = 1,
    SR_HLE_OP_ERRNO = 2,
    SR_HLE_OP_CALLOC = 3,
    SR_HLE_OP_DLCLOSE = 4,
    SR_HLE_OP_DLOPEN = 5,
    SR_HLE_OP_DLSYM = 6,
    SR_HLE_OP_FCNTL = 7,
    SR_HLE_OP_FPRINTF = 8,
    SR_HLE_OP_FREE = 9,
    SR_HLE_OP_IOCTL = 10,
    SR_HLE_OP_MALLOC = 11,
    SR_HLE_OP_OPEN = 12,
    SR_HLE_OP_PRINTF = 13,
    SR_HLE_OP_PTHREAD_CREATE = 14,
    SR_HLE_OP_REALLOC = 15,
    SR_HLE_OP_SIGACTION = 16,
    SR_HLE_OP_SIGLONGJMP = 17,
    SR_HLE_OP_SNPRINTF = 18,
    SR_HLE_OP_SPRINTF = 19,
    SR_HLE_OP_SSCANF = 20,
    SR_HLE_OP_SYSCALL = 21,
    SR_HLE_OP_VSNPRINTF = 22,
    SR_HLE_OP_VSPRINTF = 23,
    SR_HLE_OP_EGLGETPROCADDRESS = 24,
};

/* Every accepted D1 HLE_NATIVE symbol has one hidden helper with this ABI. */
#define SR_HLE_HELPER(name) void sr_hle_##name(struct sr_hle_frame *frame)
SR_HLE_HELPER(__android_log_print);
SR_HLE_HELPER(__errno);
SR_HLE_HELPER(calloc);
SR_HLE_HELPER(dlclose);
SR_HLE_HELPER(dlopen);
SR_HLE_HELPER(dlsym);
SR_HLE_HELPER(eglGetProcAddress);
SR_HLE_HELPER(fcntl);
SR_HLE_HELPER(fprintf);
SR_HLE_HELPER(free);
SR_HLE_HELPER(ioctl);
SR_HLE_HELPER(malloc);
SR_HLE_HELPER(open);
SR_HLE_HELPER(printf);
SR_HLE_HELPER(pthread_create);
SR_HLE_HELPER(realloc);
SR_HLE_HELPER(sigaction);
SR_HLE_HELPER(siglongjmp);
SR_HLE_HELPER(snprintf);
SR_HLE_HELPER(sprintf);
SR_HLE_HELPER(sscanf);
SR_HLE_HELPER(syscall);
SR_HLE_HELPER(vsnprintf);
SR_HLE_HELPER(vsprintf);
#undef SR_HLE_HELPER

/* Reusable families used by generated D3/D4 adapters. */
int32_t sr_hle_strtol32(struct sr_hle_frame *frame, uint32_t text,
                        uint32_t end_pointer, int base, int is_unsigned);
int sr_hle_timeval_to_host(struct sr_hle_frame *frame, uint32_t guest,
                           int64_t *seconds, int64_t *microseconds);
int sr_hle_timeval_from_host(struct sr_hle_frame *frame, uint32_t guest,
                             int64_t seconds, int64_t microseconds);
int sr_hle_timespec_to_host(struct sr_hle_frame *frame, uint32_t guest,
                            struct timespec *value);
int sr_hle_timespec_from_host(struct sr_hle_frame *frame, uint32_t guest,
                              const struct timespec *value);
int sr_hle_tm_to_host(struct sr_hle_frame *frame, uint32_t guest, struct tm *value);
int sr_hle_tm_from_host(struct sr_hle_frame *frame, uint32_t guest,
                        const struct tm *value);
int sr_hle_lseek32(struct sr_hle_frame *frame, int descriptor, int32_t offset,
                   int whence, int32_t *result);
int sr_hle_time32(struct sr_hle_frame *frame, uint32_t result_guest, int32_t *result);
double sr_hle_difftime32(int32_t later, int32_t earlier);
int sr_hle_clock_gettime32(struct sr_hle_frame *frame, int clock_id, uint32_t result_guest);
int sr_hle_gettimeofday32(struct sr_hle_frame *frame, uint32_t result_guest);
int sr_hle_select32(struct sr_hle_frame *frame, int count, uint32_t read_guest,
                    uint32_t write_guest, uint32_t except_guest, uint32_t timeout_guest);
int sr_hle_gmtime_r32(struct sr_hle_frame *frame, uint32_t time_guest, uint32_t tm_guest);
uint32_t sr_hle_strftime32(struct sr_hle_frame *frame, uint32_t output_guest,
                           uint32_t capacity, uint32_t format_guest, uint32_t tm_guest);

/* Side-table interfaces.  Guest objects are keys, never host object storage. */
int sr_hle_pthread_key_create(uint32_t *guest_key, uint32_t guest_destructor);
int sr_hle_pthread_key_delete(uint32_t guest_key);
uint32_t sr_hle_pthread_getspecific(uint32_t guest_key);
int sr_hle_pthread_setspecific(uint32_t guest_key, uint32_t guest_value);
int sr_hle_mutex_init(uint32_t guest_object, uint32_t guest_attribute);
int sr_hle_mutex_lock(uint32_t guest_object, uint32_t initializer);
int sr_hle_mutex_trylock(uint32_t guest_object, uint32_t initializer);
int sr_hle_mutex_unlock(uint32_t guest_object, uint32_t initializer);
int sr_hle_mutex_destroy(uint32_t guest_object);
int sr_hle_cond_wait(uint32_t guest_cond, uint32_t cond_initializer,
                     uint32_t guest_mutex, uint32_t mutex_initializer,
                     const struct timespec *deadline);
int sr_hle_cond_init(uint32_t guest_object, uint32_t guest_attribute);
int sr_hle_cond_signal(uint32_t guest_object, uint32_t initializer, int broadcast);
int sr_hle_cond_destroy(uint32_t guest_object);
/* The checked guest word owns the lifetime of these native objects. */
enum sr_hle_mutex_action {
    SR_HLE_MUTEX_INIT, SR_HLE_MUTEX_DESTROY, SR_HLE_MUTEX_LOCK,
    SR_HLE_MUTEX_TRYLOCK, SR_HLE_MUTEX_UNLOCK,
};
enum sr_hle_cond_action {
    SR_HLE_COND_INIT, SR_HLE_COND_DESTROY, SR_HLE_COND_SIGNAL, SR_HLE_COND_BROADCAST,
};
int sr_hle_mutex_word(uint32_t guest, uint32_t *word, enum sr_hle_mutex_action, uint32_t attribute);
int sr_hle_cond_word(uint32_t guest, uint32_t *word, enum sr_hle_cond_action, uint32_t attribute);
int sr_hle_cond_wait_words(uint32_t cond, uint32_t *cond_word, uint32_t mutex, uint32_t *mutex_word,
                           const struct timespec *deadline);
int sr_hle_once_word(uint32_t guest, uint32_t *word, uint32_t guest_callback);
int sr_hle_attr_init(uint32_t guest_object);
int sr_hle_attr_setdetachstate(uint32_t guest_object, int state);
int sr_hle_attr_setstacksize(uint32_t guest_object, uint32_t stack_size);
int sr_hle_attr_destroy(uint32_t guest_object);
int sr_hle_attr_getdetachstate(uint32_t guest_object, int *state);
int sr_hle_attr_getstack(uint32_t guest_object, uint32_t *low, uint32_t *size);
int sr_hle_getattr_np(uint32_t guest_thread, uint32_t guest_object);
int sr_hle_mutexattr_init(uint32_t guest_object);
int sr_hle_mutexattr_settype(uint32_t guest_object, int type);
int sr_hle_mutexattr_destroy(uint32_t guest_object);
int sr_hle_once(uint32_t guest_object, uint32_t guest_callback);
int sr_hle_pthread_join(uint32_t guest_thread, uint32_t *guest_result);
int sr_hle_pthread_detach(uint32_t guest_thread);
int sr_hle_pthread_kill(uint32_t guest_thread, int signal_number);
SR_API uint32_t sr_rt_hle_pthread_self(void);
SR_API void *sr_rt_hle_thread_current(uint32_t token);
int sr_hle_sem_init(uint32_t guest_object, int process_shared, unsigned value);
int sr_hle_sem_wait(uint32_t guest_object);
int sr_hle_sem_post(uint32_t guest_object);
int sr_hle_sem_destroy(uint32_t guest_object);
int sr_hle_sem_getvalue(uint32_t guest_object, int *value);
int sr_hle_sem_timedwait(uint32_t guest_object, const struct timespec *deadline);
int sr_hle_sem_trywait(uint32_t guest_object);
int sr_hle_sigsuspend(uint32_t guest_mask);

/* SVC installs this handler; direct syscall() uses the same table. */
int sr_hle_install_svc(void);
int sr_hle_svc_handler(struct sr_thread_context *context, uint32_t immediate,
                       struct sr_guest_spill *spill);

#endif
