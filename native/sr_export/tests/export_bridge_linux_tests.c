#include "sr_export.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <errno.h>
#include <time.h>

#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "SR-D5 bridge check failed at line %d\n", __LINE__); return 1; \
} } while (0)

#define WINDOW_SIZE (16U * 1024U * 1024U)
#define IMAGE_BASE UINT32_C(0x00010000)

static uint8_t *window;
static uint32_t heap_next = UINT32_C(0x00900000);
static unsigned callback_calls;
static unsigned record_activity_events;
static unsigned private_directory_calls;
int sr_rt_hle_set_private_directory(const char *path) {
    CHECK(path!=NULL && strcmp(path,"/test/internal")==0);
    ++private_directory_calls;return 0;
}
void sr_rt_log(int level,const char *format,...) { (void)level;(void)format; }
int sr_rt_trace_record_activity(uint32_t event) {
    if (event != (record_activity_events == 0 ? UINT32_MAX : UINT32_MAX-1)) return -1;
    ++record_activity_events; return 0;
}
static unsigned local_ref_calls;
static unsigned delete_ref_calls;
static unsigned method_calls, lookup_calls, utf_releases;
static uint32_t activity_env, activity_vm;
static uint32_t window_token, queue_token;
static int native_window, native_queue;
static int class_object, method_object, field_object, returned_object;
static void *host_env, *host_vm;
static _Thread_local void *thread_env;
static _Thread_local int detached;
static _Thread_local int local_class;
static unsigned global_retains, global_releases, pause_calls;
static uint32_t activity_self;
static int pause_id;
static void *current_env(void) { return thread_env ? thread_env : host_env; }
static int activity_jni_checks(uint32_t activity);
static pthread_mutex_t creation_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t creation_cond = PTHREAD_COND_INITIALIZER;
static pthread_t creation_worker;
static uint32_t creation_activity, creation_running;
static int creation_entered, creation_done, creation_waited, creation_observed;
static void *creation_query(void *unused) {
    (void)unused;
    pthread_mutex_lock(&creation_lock);
    creation_entered = 1;
    pthread_cond_signal(&creation_cond);
    pthread_mutex_unlock(&creation_lock);
    creation_waited = sr_rt_export_activity_wait_created(creation_activity);
    pthread_mutex_lock(&creation_lock);
    creation_observed = creation_running;
    creation_done = 1;
    pthread_cond_signal(&creation_cond);
    pthread_mutex_unlock(&creation_lock);
    return NULL;
}
static int exercise_creation(uint32_t activity) {
    /* Independent source lifecycle: worker ready before creator publishes
       running. The bridge must wait without modifying the source value. */
    CHECK(sr_rt_export_activity_wait_created(activity) == 0); /* creator */
    CHECK(sr_rt_export_activity_wait_created(0) == -EINVAL);
    CHECK(sr_rt_export_activity_wait_created(0x80000) == 0); /* unrelated */
    creation_activity = activity;
    CHECK(pthread_create(&creation_worker, NULL, creation_query, NULL) == 0);
    pthread_mutex_lock(&creation_lock);
    while (!creation_entered) pthread_cond_wait(&creation_cond, &creation_lock);
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_nsec += 50000000;
    if (deadline.tv_nsec >= 1000000000) { ++deadline.tv_sec; deadline.tv_nsec -= 1000000000; }
    int error = 0;
    while (!creation_done && !error)
        error = pthread_cond_timedwait(&creation_cond, &creation_lock, &deadline);
    CHECK(error == ETIMEDOUT && !creation_done && creation_running == 0);
    creation_running = 1;
    pthread_mutex_unlock(&creation_lock);
    return 0;
}
static int instance_field_checks(uint32_t clazz, uint32_t object, uint32_t method);
static unsigned field_reads, field_writes, field_lookups;
union field_value {
    void *l; uint8_t z; int8_t b; uint16_t c; int16_t s; int32_t i;
    int64_t j; float f; double d;
};
static union field_value field_values[9];
static int field_ids[9];
static const char field_types[] = "LZBCSIJFD";
static const char array_types[] = "ZBCSIJFD";
static int array_classes[9];
struct fake_array { int32_t length; union { uint64_t alignment; uint8_t bytes[64]; } data; };
static struct fake_array arrays[9];
static unsigned array_reads, array_writes, array_lengths;
static uint8_t java_exception;
static int array_checks(uint32_t object, uint32_t method);
static int void_empty_id, void_args_id;
static unsigned void_calls;
static int void_checks(uint32_t clazz, uint32_t object);

static const struct sr_image_descriptor image = {
    .name = "libfmodex.so", .guest_base = IMAGE_BASE, .span = 0x10000,
};
static const struct sr_runtime_tables tables = {
    .library_name = "libfmodex.so", .image_count = 1, .images = &image,
};
static const struct sr_d5_jni_slot slots[] = {
    {21, 0x801880}, {22, 0x801888}, {23, 0x801890},
    {25, 0x801898}, {230, 0x8018a0},
};
static const struct sr_d5_jni_slot activity_slots[] = {
    {6, 0x801900}, {21, 0x801908}, {23, 0x801910}, {25, 0x801918},
    {33, 0x801920}, {34, 0x801928}, {35, 0x801930}, {36, 0x801938},
    {144, 0x801940}, {145, 0x801948}, {169, 0x801950}, {170, 0x801958},
    {260, 0x801960}, {261, 0x801968}, {262, 0x801970}, {263, 0x801978},
    {94, 0x801980}, {95, 0x801988}, {96, 0x801990}, {97, 0x801998},
    {98, 0x8019a0}, {99, 0x8019a8}, {100, 0x8019b0}, {101, 0x8019b8},
    {102, 0x8019c0}, {103, 0x8019c8}, {104, 0x8019d0}, {105, 0x8019d8},
    {106, 0x8019e0}, {107, 0x8019e8}, {108, 0x8019f0}, {109, 0x8019f8},
    {110, 0x801a00}, {111, 0x801a08}, {112, 0x801a10},
    {171, 0x801a18}, {199, 0x801a20}, {200, 0x801a28}, {201, 0x801a30},
    {202, 0x801a38}, {203, 0x801a40}, {204, 0x801a48}, {205, 0x801a50},
    {206, 0x801a58}, {207, 0x801a60}, {208, 0x801a68}, {209, 0x801a70},
    {210, 0x801a78}, {211, 0x801a80}, {212, 0x801a88}, {213, 0x801a90},
    {214, 0x801a98},
    {61, 0x801aa0}, {62, 0x801aa8}, {63, 0x801ab0},
};

void *sr_rt_window_base(void) { return window; }
int sr_rt_window_readable(uint32_t address, uint32_t size) {
    return (uint64_t)address + size <= WINDOW_SIZE;
}
int sr_rt_window_writable(uint32_t address, uint32_t size) {
    return sr_rt_window_readable(address, size);
}
uint32_t sr_rt_heap_malloc(uint64_t size) {
    uint32_t result = (heap_next + 15U) & ~15U;
    if (size == 0) size = 1;
    if (size > UINT32_MAX || (uint64_t)result + size > WINDOW_SIZE) return 0;
    heap_next = result + (uint32_t)size;
    return result;
}
void sr_rt_heap_free(uint32_t address) { (void)address; }
int sr_rt_enter(const struct sr_runtime_tables *value) { return value == &tables ? 0 : -1; }

static void put32(uint32_t address, uint32_t value) {
    memcpy(window + address, &value, 4);
}

int sr_rt_call_guest(struct sr_guest_call *call) {
    if (call->target == IMAGE_BASE + 0x100) {
        struct sr_marshal_frame frame = {.window = window};
        frame.core[0] = call->arguments[0];
        frame.core[1] = call->arguments[1];
        sr_rt_export_jni_dispatch(&frame, SR_JNI_SLOT_NEW_LOCAL_REF);
        if (frame.status != 0 || frame.result[0] == 0) return SR_CALL_INDIRECT_MISS;
        frame.core[1] = frame.result[0];
        sr_rt_export_jni_dispatch(&frame, SR_JNI_SLOT_DELETE_LOCAL_REF);
        if (frame.status != 0) return SR_CALL_INDIRECT_MISS;
        call->result[0] = call->arguments[2] + 100;
        return SR_CALL_OK;
    }
    if (call->target == IMAGE_BASE + 0x200) {
        struct sr_marshal_frame frame = {.window = window};
        frame.core[0] = call->arguments[0];
        frame.core[1] = call->arguments[2];
        sr_rt_export_jni_dispatch(&frame, SR_JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS);
        if (frame.status != 0 || frame.result[0] == 0) return SR_CALL_INDIRECT_MISS;
        window[frame.result[0] + 3] ^= 0x5a;
        call->result[0] = 202;
        return SR_CALL_OK;
    }
    if (call->target == IMAGE_BASE + 0x300) {
        CHECK(record_activity_events == 1);
        if (exercise_creation(call->arguments[0])) return SR_CALL_INDIRECT_MISS;
        if (activity_jni_checks(call->arguments[0]) != 0) return SR_CALL_INDIRECT_MISS;
        uint32_t callbacks;
        memcpy(&callbacks, window + call->arguments[0], 4);
        put32(callbacks, IMAGE_BASE + 0x400);
        for (unsigned i = 7; i <= 12; ++i)
            put32(callbacks + i * 4, IMAGE_BASE + 0x410 + (i - 7) * 0x10);
        put32(callbacks + 5 * 4, IMAGE_BASE + 0x470);
        put32(call->arguments[0] + 28, 0x123400);
        call->result[0] = 0;
        return SR_CALL_OK;
    }
    if (call->target == IMAGE_BASE + 0x400) {
        struct sr_marshal_frame frame = {.window = window, .core = {activity_env, 0x70000}};
        sr_rt_export_jni_dispatch(&frame, 6);
        CHECK(frame.status == 0 && frame.result[0] != 0);
        ++callback_calls;
        return SR_CALL_OK;
    }
    if (call->target >= IMAGE_BASE + 0x410 && call->target <= IMAGE_BASE + 0x460) {
        unsigned index = (call->target - IMAGE_BASE - 0x410) / 0x10;
        uint32_t token = call->arguments[1];
        enum sr_marshal_handle_kind kind = index < 4 ? SR_HANDLE_ANATIVE_WINDOW : SR_HANDLE_AINPUT_QUEUE;
        void *expected = index < 4 ? (void *)&native_window : (void *)&native_queue;
        CHECK(sr_marshal_handle_resolve(token, kind) == expected);
        if (index == 0) window_token = token;
        else if (index == 4) queue_token = token;
        else CHECK(token == (index < 4 ? window_token : queue_token));
        return SR_CALL_OK;
    }
    if (call->target == IMAGE_BASE + 0x470) return SR_CALL_OK;
    return SR_CALL_INDIRECT_MISS;
}

struct fake_buffer { uint8_t bytes[12]; };

static void *fake_address(void *env, void *object) {
    (void)env;
    return ((struct fake_buffer *)object)->bytes;
}
static int64_t fake_capacity(void *env, void *object) {
    (void)env; (void)object; return 12;
}
static void *fake_new_local(void *env, void *object) {
    (void)env; ++local_ref_calls; return object;
}
static void fake_delete_local(void *env, void *object) {
    (void)env; (void)object; ++delete_ref_calls;
}

static void *fake_new_global(void *env, void *object) {
    if (env != current_env()) abort();
    ++global_retains;
    return object == &local_class ? &class_object : object;
}
static void fake_delete_global(void *env, void *object) {
    if (env != current_env() || object == &local_class) abort();
    if (sr_marshal_handle_live_count() < 3) abort(); /* cleanup is outside the lock */
    ++global_releases;
}
static void *fake_object_class(void *env, void *object) {
    if (env != current_env() || object == NULL) abort();
    return &local_class; /* This reference is only valid on the creating thread. */
}
static int32_t fake_get_vm(void *env, void **vm) {
    if (env != current_env()) abort();
    *vm = host_vm; return 0;
}

static void *fake_find_class(void *env, const char *name) {
    if (env != current_env()) abort();
    if (strcmp(name, "[Ljava/lang/Object;") == 0) return &array_classes[8];
    if (name[0] == '[' && name[1] != 0 && name[2] == 0) {
        const char *type = strchr(array_types, name[1]);
        if (type != NULL) return &array_classes[type - array_types];
    }
    if (strcmp(name, "example/Activity") != 0) abort();
    return &class_object;
}
static uint8_t fake_instance(void *env, void *object, void *clazz) {
    if (env != current_env()) abort();
    for (unsigned i = 0; i < 9; ++i)
        if (clazz == &array_classes[i]) return object == &arrays[i];
    abort();
}
static uint8_t fake_exception(void *env) {
    if (env != current_env()) abort();
    return java_exception;
}
static int32_t fake_array_length(void *env, void *object) {
    if (env != current_env() || java_exception) abort();
    for (unsigned i = 0; i < 9; ++i) if (object == &arrays[i]) {
        ++array_lengths; return arrays[i].length;
    }
    abort();
}
#define ARRAY_HOST_REGION(index, native_type, label) \
    static void fake_array_get_##label(void *env, void *object, int32_t start, int32_t count, native_type *buf) { \
        if (env != current_env() || object != &arrays[index] || java_exception || \
            (uintptr_t)buf % _Alignof(native_type)) abort(); \
        ++array_reads; \
        if (start < 0 || count < 0 || (int64_t)start + count > arrays[index].length) { java_exception = 1; return; } \
        memcpy(buf, arrays[index].data.bytes + start * sizeof(native_type), count * sizeof(native_type)); \
    } \
    static void fake_array_set_##label(void *env, void *object, int32_t start, int32_t count, native_type *buf) { \
        if (env != current_env() || object != &arrays[index] || java_exception || \
            (uintptr_t)buf % _Alignof(native_type)) abort(); \
        ++array_writes; \
        if (start < 0 || count < 0 || (int64_t)start + count > arrays[index].length) { java_exception = 1; return; } \
        memcpy(arrays[index].data.bytes + start * sizeof(native_type), buf, count * sizeof(native_type)); \
    }
ARRAY_HOST_REGION(0, uint8_t, z)
ARRAY_HOST_REGION(1, int8_t, b)
ARRAY_HOST_REGION(2, uint16_t, c)
ARRAY_HOST_REGION(3, int16_t, s)
ARRAY_HOST_REGION(4, int32_t, i)
ARRAY_HOST_REGION(5, int64_t, j)
ARRAY_HOST_REGION(6, float, f)
ARRAY_HOST_REGION(7, double, d)
#undef ARRAY_HOST_REGION
static void *fake_lookup(void *env, void *clazz, const char *name, const char *descriptor) {
    if (env != current_env() || clazz != &class_object || *name == 0 || *descriptor == 0) abort();
    ++lookup_calls;
    if (strcmp(descriptor, "(I") == 0) return NULL; /* the VM raises NoSuchMethodError */
    if (strcmp(name, "pause_app") == 0) return &pause_id;
    if (strcmp(name, "void_empty") == 0) return &void_empty_id;
    if (strcmp(name, "void_args") == 0) return &void_args_id;
    return strcmp(name, "FIELD") == 0 ? &field_object : &method_object;
}
union test_jvalue { uint64_t bits; int32_t i; int64_t j; float f; double d; void *l; };
static void *fake_call_a(void *env, void *object, void *method, const union test_jvalue *args) {
    if (env != current_env() || object == NULL || method != &method_object) abort();
    if (args[0].i != -123 || args[1].j != INT64_C(0x1234567887654321) ||
        args[2].f != 1.25f || args[3].d != -2.5 || args[4].l != &class_object) abort();
    ++method_calls;
    return &returned_object;
}
static void fake_void_a(void *env, void *object, void *method, const union test_jvalue *args) {
    if (env != current_env()) abort();
    if (method == &pause_id) { if (object == NULL) abort(); ++pause_calls; return; }
    if (object != &returned_object) abort();
    if (method == &void_args_id) {
        if (args[0].i != -123 || args[1].j != INT64_C(0x1234567887654321) ||
            args[2].f != 1.25f || args[3].d != -2.5 || args[4].l != &class_object) abort();
    } else if (method != &void_empty_id) abort();
    ++void_calls;
    if (method == &void_empty_id) java_exception = 1;
}
static void *fake_static_field(void *env, void *clazz, void *field) {
    if (env != current_env() || clazz != &class_object || field != &field_object) abort();
    return &returned_object;
}
static void *fake_field_lookup(void *env, void *clazz, const char *name, const char *sig) {
    if (env != current_env() || clazz != &class_object) abort();
    ++field_lookups;
    if (strcmp(name, "missing") == 0) return NULL;
    const char *malformed[] = {"V", "II", "L;", "[", "[V", "Lbroken", "(I)I"};
    for (unsigned i = 0; i < sizeof(malformed) / sizeof(*malformed); ++i)
        if (strcmp(sig, malformed[i]) == 0) return NULL;
    const char *type = strchr(field_types, *sig == '[' ? 'L' : *sig);
    if (type == NULL) abort();
    return &field_ids[type - field_types];
}
#define FIELD_HOST_ACCESS(index, member, native_type) \
    static native_type fake_get_##member(void *env, void *object, void *field) { \
        if (env != current_env() || object != &returned_object || field != &field_ids[index]) abort(); \
        ++field_reads; return field_values[index].member; \
    } \
    static void fake_set_##member(void *env, void *object, void *field, native_type value) { \
        if (env != current_env() || object != &returned_object || field != &field_ids[index]) abort(); \
        ++field_writes; field_values[index].member = value; \
    }
FIELD_HOST_ACCESS(0, l, void *)
FIELD_HOST_ACCESS(1, z, uint8_t)
FIELD_HOST_ACCESS(2, b, int8_t)
FIELD_HOST_ACCESS(3, c, uint16_t)
FIELD_HOST_ACCESS(4, s, int16_t)
FIELD_HOST_ACCESS(5, i, int32_t)
FIELD_HOST_ACCESS(6, j, int64_t)
FIELD_HOST_ACCESS(7, f, float)
FIELD_HOST_ACCESS(8, d, double)
#undef FIELD_HOST_ACCESS
static const char *fake_utf(void *env, void *string, uint8_t *copy) {
    (void)copy;
    if (env != current_env() || string != &returned_object) abort();
    return "independent UTF bytes";
}
static void fake_release_utf(void *env, void *string, const char *bytes) {
    if (env != current_env() || string != &returned_object || strcmp(bytes, "independent UTF bytes") != 0) abort();
    ++utf_releases;
}
static int32_t fake_get_env(void *vm, void **env, int32_t version) {
    (void)vm;
    if (version != 0x10006) { *env = NULL; return -3; }
    if (detached) { *env = NULL; return -2; }
    *env = current_env();
    return 0;
}
static int32_t fake_attach(void *vm, void **env, void *args) {
    (void)vm; (void)args;
    detached = 0;
    *env = current_env();
    return 0;
}
static int32_t fake_detach(void *vm) { (void)vm; detached = 1; return 0; }

static uint32_t get32(uint32_t address) { uint32_t value; memcpy(&value, window + address, 4); return value; }
static void put64(uint32_t address, uint64_t value) { memcpy(window + address, &value, 8); }

static int void_checks(uint32_t clazz, uint32_t object) {
    struct sr_marshal_frame f = {.window = window, .core = {activity_env, clazz, 0x77000, 0x77100}};
    strcpy((char *)window + 0x77000, "void_empty"); strcpy((char *)window + 0x77100, "()V");
    sr_rt_export_jni_dispatch(&f, 33); CHECK(f.status == 0 && f.result[0] != 0);
    uint32_t empty = f.result[0];
    for (unsigned slot = 61; slot <= 63; ++slot) {
        f.core[1] = object; f.core[2] = empty; f.core[3] = 0;
        sr_rt_export_jni_dispatch(&f, slot);
        CHECK(f.status == 0 && java_exception); java_exception = 0;
    }
    strcpy((char *)window + 0x77000, "void_args");
    strcpy((char *)window + 0x77100, "(IJFD[Ljava/lang/Object;)V");
    f.core[1] = clazz; f.core[2] = 0x77000; f.core[3] = 0x77100;
    sr_rt_export_jni_dispatch(&f, 33); CHECK(f.status == 0);
    uint32_t args = f.result[0]; f.core[1] = object; f.core[2] = args;
    f.core[3] = 0x73000; /* the method's own type decides, not the call's */
    sr_rt_export_jni_dispatch(&f, 36);
    CHECK(f.status == 0 && f.result[0] == 0 && void_calls == 4); --void_calls;
    f.core[3] = (uint32_t)-123; f.guest_sp = 0x71000;
    sr_rt_export_jni_dispatch(&f, 61); CHECK(f.status == 0);
    f.core[3] = 0x72004; sr_rt_export_jni_dispatch(&f, 62); CHECK(f.status == 0);
    f.core[3] = 0x73000; sr_rt_export_jni_dispatch(&f, 63); CHECK(f.status == 0 && void_calls == 6);
    unsigned calls = void_calls;
    uint32_t bad[] = {clazz, UINT32_MAX,
        sr_marshal_handle_create(&void_args_id, SR_HANDLE_JMETHOD_ID, SR_LIFETIME_PROCESS)};
    for (unsigned i = 0; i < 3; ++i) {
        f.core[2] = bad[i]; sr_rt_export_jni_dispatch(&f, 63);
        CHECK(f.status == SR_TRAP_HANDLE_INVALID && void_calls == calls); f.status = 0;
    }
    f.core[2] = args; f.core[1] = 0; sr_rt_export_jni_dispatch(&f, 63);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && void_calls == calls); f.status = 0;
    f.core[1] = object; f.core[3] = UINT32_MAX - 4; sr_rt_export_jni_dispatch(&f, 63);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && void_calls == calls); f.status = 0;
    f.core[3] = 0; sr_rt_export_jni_dispatch(&f, 62);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && void_calls == calls); f.status = 0;
    f.guest_sp = UINT32_MAX; f.core[3] = (uint32_t)-123; sr_rt_export_jni_dispatch(&f, 61);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && void_calls == calls);
    return 0;
}

static int array_checks(uint32_t object, uint32_t method) {
    static const unsigned widths[] = {1, 1, 2, 2, 4, 8, 4, 8};
    uint32_t tokens[9];
    struct sr_marshal_frame f = {.window = window, .core = {activity_env}, .guest_sp = 0x75000};
    for (unsigned i = 0; i < 9; ++i) {
        arrays[i].length = 4;
        tokens[i] = sr_marshal_handle_create(&arrays[i], SR_HANDLE_JOBJECT, SR_LIFETIME_JNI_LOCAL);
        CHECK(tokens[i] != 0);
        f.core[1] = tokens[i]; sr_rt_export_jni_dispatch(&f, 171);
        CHECK(f.status == 0 && f.result[0] == 4);
        if (i == 8) continue;
        unsigned size = 3 * widths[i];
        for (unsigned j = 0; j < size; ++j) window[0x76001 + j] = (uint8_t)(j * 13 + i);
        put32(0x75000, 0x76001); f.core[2] = 1; f.core[3] = 3;
        sr_rt_export_jni_dispatch(&f, 207 + i);
        CHECK(f.status == 0 && !java_exception &&
              memcmp(arrays[i].data.bytes + widths[i], window + 0x76001, size) == 0);
        memset(window + 0x76101, 0xa5, size + 1); put32(0x75000, 0x76101);
        sr_rt_export_jni_dispatch(&f, 199 + i);
        CHECK(f.status == 0 && !java_exception && window[0x76101 + size] == 0xa5 &&
              memcmp(window + 0x76101, window + 0x76001, size) == 0);
        f.core[2] = 4; f.core[3] = 0;
        sr_rt_export_jni_dispatch(&f, 199 + i); CHECK(f.status == 0 && !java_exception);
    }
    unsigned reads = array_reads, writes = array_writes, lengths = array_lengths;
    /* Only genuine arrays and matching primitive element types reach the VM. */
    uint32_t bad[] = {0, object, method, UINT32_MAX};
    for (unsigned i = 0; i < 4; ++i) {
        f.core[1] = bad[i]; sr_rt_export_jni_dispatch(&f, 171);
        CHECK(f.status == SR_TRAP_HANDLE_INVALID && array_lengths == lengths); f.status = 0;
    }
    f.core[1] = tokens[6]; f.core[2] = 0; f.core[3] = 1;
    sr_rt_export_jni_dispatch(&f, 203);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && array_reads == reads); f.status = 0;
    f.core[1] = tokens[8]; sr_rt_export_jni_dispatch(&f, 203);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && array_reads == reads); f.status = 0;
    f.core[1] = tokens[4]; put32(0x75000, WINDOW_SIZE - 2);
    sr_rt_export_jni_dispatch(&f, 203);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && array_reads == reads); f.status = 0;
    sr_rt_export_jni_dispatch(&f, 211);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && array_writes == writes); f.status = 0;
    put32(0x75000, UINT32_MAX - 1); sr_rt_export_jni_dispatch(&f, 203);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && array_reads == reads); f.status = 0;
    put32(0x75000, 0); sr_rt_export_jni_dispatch(&f, 203);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && array_reads == reads); f.status = 0;
    f.guest_sp = UINT32_MAX; sr_rt_export_jni_dispatch(&f, 203);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && array_reads == reads); f.status = 0;
    f.guest_sp = 0x75000; put32(0x75000, 0x76101);
    /* Bad Java ranges retain VM exceptions; destination bytes stay untouched. */
    int32_t ranges[][2] = {{-1, 1}, {0, -1}, {3, 2}, {INT32_MAX, INT32_MAX}};
    for (unsigned i = 0; i < 4; ++i) {
        f.core[2] = (uint32_t)ranges[i][0]; f.core[3] = (uint32_t)ranges[i][1];
        window[0x76101] = 0xcc; sr_rt_export_jni_dispatch(&f, 203);
        CHECK(f.status == 0 && java_exception && window[0x76101] == 0xcc);
        lengths = array_lengths; reads = array_reads;
        sr_rt_export_jni_dispatch(&f, 203); sr_rt_export_jni_dispatch(&f, 171);
        CHECK(f.status == 0 && java_exception && array_reads == reads && array_lengths == lengths);
        java_exception = 0;
        sr_rt_export_jni_dispatch(&f, 211); CHECK(f.status == 0 && java_exception);
        java_exception = 0;
    }
    arrays[4].length = 0; f.core[2] = f.core[3] = 0;
    sr_rt_export_jni_dispatch(&f, 171); CHECK(f.status == 0 && f.result[0] == 0);
    sr_rt_export_jni_dispatch(&f, 203); CHECK(f.status == 0 && !java_exception);
    /* The buffer of an empty range may be null or anything else. */
    const uint32_t unused[] = {0, UINT32_MAX - 1};
    for (unsigned i = 0; i < 2; ++i) {
        put32(0x75000, unused[i]);
        sr_rt_export_jni_dispatch(&f, 203); CHECK(f.status == 0 && !java_exception);
        sr_rt_export_jni_dispatch(&f, 211); CHECK(f.status == 0 && !java_exception);
    }
    return 0;
}

static int instance_field_checks(uint32_t clazz, uint32_t object, uint32_t method) {
    const char *signatures[] = {"[I", "Z", "B", "C", "S", "I", "J", "F", "D"};
    const uint64_t values[] = {clazz, 1, UINT64_C(0xffffff81), 0xffe1, UINT64_C(0xffff8001),
        UINT64_C(0x80001234), UINT64_C(0xfedcba9876543210), UINT64_C(0x80000000),
        UINT64_C(0xc004000000000000)};
    uint32_t ids[9];
    strcpy((char *)window + 0x75000, "field");
    struct sr_marshal_frame f = {.window = window, .core = {activity_env, clazz, 0x75000, 0x75100},
                                .guest_sp = 0x75200};
    for (unsigned i = 0; i < 9; ++i) {
        strcpy((char *)window + 0x75100, signatures[i]);
        f.core[1] = clazz; f.core[2] = 0x75000; f.core[3] = 0x75100;
        sr_rt_export_jni_dispatch(&f, 94);
        CHECK(f.status == 0 && f.result[0] != 0);
        ids[i] = f.result[0];
        sr_rt_export_jni_dispatch(&f, 94);
        CHECK(f.status == 0 && f.result[0] == ids[i]);
        f.core[1] = object; f.core[2] = ids[i]; f.core[3] = (uint32_t)values[i];
        put64(f.guest_sp, values[i]);
        if (i == 6 || i == 8) f.core[3] = 0xdeadbeef; /* wide argument skips r3 */
        sr_rt_export_jni_dispatch(&f, 104 + i);
        CHECK(f.status == 0 && field_writes == i + 1);
        sr_rt_export_jni_dispatch(&f, 95 + i);
        CHECK(f.status == 0 && field_reads == i + 1);
        if (i == 0) CHECK(sr_marshal_handle_resolve(f.result[0], SR_HANDLE_JOBJECT) == &class_object);
        else {
            CHECK(f.result[0] == (uint32_t)values[i]);
            CHECK(f.result[1] == ((i == 6 || i == 8) ? (uint32_t)(values[i] >> 32) : 0));
        }
    }
    CHECK(field_values[2].b == -127 && field_values[3].c == 0xffe1 &&
          field_values[4].s == -32767 && field_values[5].i == (int32_t)0x80001234 &&
          field_values[6].j == (int64_t)UINT64_C(0xfedcba9876543210) && field_values[8].d == -2.5);
    /* Object-null and distinct descriptors generalize beyond primitive fields. */
    f.core[1] = object; f.core[2] = ids[0]; f.core[3] = 0;
    sr_rt_export_jni_dispatch(&f, 104); CHECK(f.status == 0 && field_values[0].l == NULL);
    sr_rt_export_jni_dispatch(&f, 95); CHECK(f.status == 0 && f.result[0] == 0);
    /* Type/kind/static mismatches and bad stack spans fail before host effects. */
    unsigned reads = field_reads, writes = field_writes;
    f.core[2] = ids[5]; sr_rt_export_jni_dispatch(&f, 96); /* read as the int it is */
    CHECK(f.status == 0 && f.result[0] == UINT32_C(0x80001234) && field_reads == ++reads);
    sr_rt_export_jni_dispatch(&f, 110);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && field_writes == writes); f.status = 0;
    f.core[2] = method; sr_rt_export_jni_dispatch(&f, 100);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && field_reads == reads); f.status = 0;
    f.core[2] = sr_marshal_handle_create(&field_ids[0], SR_HANDLE_JFIELD_ID, SR_LIFETIME_PROCESS);
    sr_rt_export_jni_dispatch(&f, 95);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && field_reads == reads); f.status = 0;
    f.core[2] = ids[0]; f.core[3] = method; sr_rt_export_jni_dispatch(&f, 104);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && field_writes == writes); f.status = 0;
    f.core[1] = 0; sr_rt_export_jni_dispatch(&f, 95);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && field_reads == reads); f.status = 0;
    f.core[1] = object; f.core[2] = ids[6]; f.guest_sp = WINDOW_SIZE - 4;
    sr_rt_export_jni_dispatch(&f, 110);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && field_writes == writes); f.status = 0;
    f.core[1] = clazz; f.core[2] = ids[0]; sr_rt_export_jni_dispatch(&f, 145);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID); f.status = 0;
    f.core[2] = 0x75000; f.core[3] = 0x75100;
    unsigned lookups = field_lookups;
    const char *bad[] = {"V", "II", "L;", "[", "[V", "Lbroken", "(I)I"};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        strcpy((char *)window + 0x75100, bad[i]); sr_rt_export_jni_dispatch(&f, 94);
        CHECK(f.status == 0 && f.result[0] == 0 && field_lookups == lookups + i + 1);
    }
    /* Static fields of every type are part of the universal surface. */
    strcpy((char *)window + 0x75100, "I"); sr_rt_export_jni_dispatch(&f, 144);
    CHECK(f.status == 0 && f.result[0] != 0); f.status = 0;
    strcpy((char *)window + 0x75000, "missing"); sr_rt_export_jni_dispatch(&f, 94);
    CHECK(f.status == 0 && f.result[0] == 0);
    return 0;
}

static int activity_jni_checks(uint32_t activity) {
    activity_self = get32(activity + 12);
    activity_env = get32(activity + 8);
    activity_vm = get32(activity + 4);
    CHECK(sr_rt_window_readable(activity_env, 4) && sr_rt_window_readable(activity_vm, 4));
    uint32_t env_table = get32(activity_env), vm_table = get32(activity_vm);
    CHECK(get32(env_table + 6 * 4) == activity_slots[0].guest_address);
    CHECK(get32(vm_table + 6 * 4) == activity_slots[14].guest_address);
    CHECK(get32(env_table + 146 * 4) == 0 && get32(vm_table + 3 * 4) == 0);
    CHECK(get32(activity + 24) == 24);
    CHECK(strcmp((char *)window + get32(activity + 16), "/test/internal") == 0);
    CHECK(strcmp((char *)window + get32(activity + 20), "/test/external") == 0);
    CHECK(strcmp((char *)window + get32(activity + 36), "/test/obb") == 0);
    CHECK(sr_marshal_handle_resolve(get32(activity + 32), SR_HANDLE_AASSET_MANAGER) != NULL);
    strcpy((char *)window + 0x70000, "example/Activity");
    strcpy((char *)window + 0x70100, "method");
    strcpy((char *)window + 0x70200, "(IJFD[Ljava/lang/Object;)Ljava/lang/Object;");
    struct sr_marshal_frame f = {.window = window, .core = {activity_env, 0x70000}};
    sr_rt_export_jni_dispatch(&f, 6);
    CHECK(f.status == 0);
    uint32_t clazz = f.result[0];
    CHECK(sr_marshal_handle_resolve(clazz, SR_HANDLE_JCLASS) == &class_object);
    f.core[1] = clazz; f.core[2] = 0x70100; f.core[3] = 0x70200;
    sr_rt_export_jni_dispatch(&f, 33);
    CHECK(f.status == 0 && f.result[0] != 0);
    uint32_t method = f.result[0];
    f.core[1] = get32(activity + 12); f.core[2] = method; f.core[3] = (uint32_t)-123;
    f.guest_sp = 0x71000;
    put64(0x71000, UINT64_C(0x1234567887654321));
    double promoted = 1.25, d = -2.5;
    memcpy(window + 0x71008, &promoted, 8);
    memcpy(window + 0x71010, &d, 8);
    put32(0x71018, clazz);
    sr_rt_export_jni_dispatch(&f, 34);
    CHECK(f.status == 0 && sr_marshal_handle_resolve(f.result[0], SR_HANDLE_JOBJECT) == &returned_object);
    uint32_t object = f.result[0];
    /* V consumes an ARM32 pointer and aligns promoted 64-bit values. */
    put32(0x72004, (uint32_t)-123);
    put64(0x72008, UINT64_C(0x1234567887654321));
    memcpy(window + 0x72010, &promoted, 8); memcpy(window + 0x72018, &d, 8);
    put32(0x72020, clazz);
    f.core[3] = 0x72004;
    sr_rt_export_jni_dispatch(&f, 35); CHECK(f.status == 0);
    /* A unions retain eight-byte strides and convert object tokens to LP64. */
    put32(0x73000, (uint32_t)-123); put64(0x73008, UINT64_C(0x1234567887654321));
    float fl = 1.25f; memcpy(window + 0x73010, &fl, 4);
    memcpy(window + 0x73018, &d, 8); put32(0x73020, clazz);
    f.core[3] = 0x73000;
    sr_rt_export_jni_dispatch(&f, 36); CHECK(f.status == 0 && method_calls == 3);
    /* Bad stack, wrong method kind, malformed signatures, and unsupported slots
       fail before making a host call. */
    f.core[3] = WINDOW_SIZE - 4; sr_rt_export_jni_dispatch(&f, 36);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && method_calls == 3); f.status = 0;
    f.core[2] = clazz; sr_rt_export_jni_dispatch(&f, 34);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && method_calls == 3); f.status = 0;
    strcpy((char *)window + 0x70300, "(I");
    f.core[1] = clazz; f.core[2] = 0x70100; f.core[3] = 0x70300;
    unsigned lookups = lookup_calls; sr_rt_export_jni_dispatch(&f, 33);
    CHECK(f.status == 0 && f.result[0] == 0 && lookup_calls == lookups + 1);
    strcpy((char *)window + 0x70300, "(I)V");
    sr_rt_export_jni_dispatch(&f, 33); CHECK(f.status == 0);
    strcpy((char *)window + 0x70100, "FIELD"); strcpy((char *)window + 0x70200, "Ljava/lang/Object;");
    f.core[1] = clazz; f.core[2] = 0x70100; f.core[3] = 0x70200;
    sr_rt_export_jni_dispatch(&f, 144); CHECK(f.status == 0);
    f.core[2] = f.result[0]; sr_rt_export_jni_dispatch(&f, 145);
    CHECK(f.status == 0 && sr_marshal_handle_resolve(f.result[0], SR_HANDLE_JOBJECT) == &returned_object);
    uint32_t static_field = f.core[2];
    CHECK(instance_field_checks(clazz, object, method) == 0);
    f.core[1] = object; f.core[2] = static_field; sr_rt_export_jni_dispatch(&f, 95);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID); f.status = 0;
    f.core[1] = object; f.core[2] = 0x74000;
    sr_rt_export_jni_dispatch(&f, 169); CHECK(f.status == 0 && window[0x74000] == 1);
    uint32_t utf = f.result[0];
    CHECK(strcmp((char *)window + utf, "independent UTF bytes") == 0);
    f.core[2] = utf + 1; sr_rt_export_jni_dispatch(&f, 170);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID && utf_releases == 1); f.status = 0;
    f.core[2] = utf; sr_rt_export_jni_dispatch(&f, 170);
    CHECK(f.status == 0 && utf_releases == 1);
    sr_rt_export_jni_dispatch(&f, 170); CHECK(f.status == SR_TRAP_HANDLE_INVALID); f.status = 0;
    f.core[2] = 0; sr_rt_export_jni_dispatch(&f, 170); CHECK(f.status == 0);
    /* A null string has no characters. */
    f.core[1] = 0; f.result[0] = 1; sr_rt_export_jni_dispatch(&f, 169);
    CHECK(f.status == 0 && f.result[0] == 0);
    f.core[1] = object;
    /* A game that never releases its strings only leaks them. */
    f.core[2] = 0;
    for (unsigned i = 0; i < 100; ++i) { sr_rt_export_jni_dispatch(&f, 169); CHECK(f.status == 0); }
    sr_rt_export_jni_dispatch(&f, 146); CHECK(f.status == SR_TRAP_HANDLE_INVALID); f.status = 0;
    f.core[0] = activity_env + 4; f.core[1] = 0x70000;
    sr_rt_export_jni_dispatch(&f, 6); CHECK(f.status == SR_TRAP_HANDLE_INVALID); f.status = 0;
    f.core[0] = activity_env; f.core[1] = WINDOW_SIZE - 4;
    memset(window + WINDOW_SIZE - 4, 'X', 4);
    sr_rt_export_jni_dispatch(&f, 6); CHECK(f.status == SR_TRAP_HANDLE_INVALID);
    /* A nested FMOD JNI export must restore the activity's binding. */
    CHECK(sr_rt_export_jni(&tables, 0x100, SR_D5_JNI_INFO, host_env,
                           &returned_object, 8, slots, 5) == 108);
    f = (struct sr_marshal_frame){.window = window, .core = {activity_env, 0x70000}};
    sr_rt_export_jni_dispatch(&f, 6); CHECK(f.status == 0);
    f.core[0] = activity_vm; f.core[1] = 0x74000; f.core[2] = 0x10006;
    sr_rt_export_jni_dispatch(&f, 262);
    CHECK(f.status == 0 && f.result[0] == 0 && get32(0x74000) == activity_env);
    f.core[2] = 0x777;
    sr_rt_export_jni_dispatch(&f, 262);
    CHECK(f.status == 0 && (int32_t)f.result[0] == -3 && get32(0x74000) == 0);
    CHECK(array_checks(object, method) == 0);
    CHECK(void_checks(clazz, object) == 0);
    return 0;
}

/* Both attached threads receive the same guest facade, but native JNI must
 * always see the actual caller's environment and global reference backing. */
static void *jni_consumer(void *arg) {
    uint32_t clazz = *(uint32_t *)arg;
    void **table = *(void ***)host_env;
    thread_env = &table; detached = 1;
    struct sr_marshal_frame f = {.window=window, .core={activity_env, clazz, 0x78000, 0x78100}};
    sr_rt_export_jni_dispatch(&f, 33);
    if (f.status != SR_TRAP_HANDLE_INVALID) return (void *)1;
    f.status=0; f.core[0]=activity_vm; f.core[1]=0x78200; f.core[2]=0;
    sr_rt_export_jni_dispatch(&f, 263);
    if (f.status || f.result[0] || get32(0x78200)!=activity_env) return (void *)1;
    strcpy((char *)window+0x78000,"pause_app"); strcpy((char *)window+0x78100,"()V");
    f.core[0]=activity_env+4; f.core[1]=clazz; f.core[2]=0x78000; f.core[3]=0x78100;
    sr_rt_export_jni_dispatch(&f,33);
    if (f.status!=SR_TRAP_HANDLE_INVALID) return (void *)1;
    f.status=0; f.core[0]=activity_env;
    sr_rt_export_jni_dispatch(&f,33);
    if (f.status || !f.result[0]) return (void *)1;
    f.core[1]=activity_self; f.core[2]=f.result[0];
    sr_rt_export_jni_dispatch(&f,61);
    if (f.status || pause_calls!=1) return (void *)1;
    f.core[0]=activity_vm;
    sr_rt_export_jni_dispatch(&f,261);
    if (f.status || f.result[0]) return (void *)1;
    return NULL;
}

static void *jni_worker(void *arg) {
    (void)arg;
    void **table = *(void ***)host_env;
    thread_env = &table; detached = 1;
    struct sr_marshal_frame f = {.window = window, .core = {activity_vm, 0x75000, 0}};
    sr_rt_export_jni_dispatch(&f, 260);
    if (f.status != 0 || f.result[0] != 0) return (void *)1;
    uint32_t env = get32(0x75000);
    if (env == 0 || env != activity_env) return (void *)1;
    f.core[0] = env; f.core[1] = 0x70000;
    sr_rt_export_jni_dispatch(&f, 6); if (f.status != 0) return (void *)1;
    f.core[1]=activity_self; sr_rt_export_jni_dispatch(&f,31);
    if (f.status || !f.result[0]) return (void *)1;
    uint32_t clazz=f.result[0];
    f.core[1]=clazz; sr_rt_export_jni_dispatch(&f,21);
    if (f.status || !f.result[0]) return (void *)1;
    uint32_t global=f.result[0];
    f.core[1]=global; sr_rt_export_jni_dispatch(&f,23);
    if (f.status || sr_marshal_handle_resolve(global,SR_HANDLE_JCLASS)==NULL) return (void *)1;
    sr_rt_export_jni_dispatch(&f,22);
    if (f.status || sr_marshal_handle_resolve(global,SR_HANDLE_JCLASS)!=NULL) return (void *)1;
    sr_rt_export_jni_dispatch(&f,22); /* deleting twice is harmless */
    if (f.status) return (void *)1;
    pthread_t consumer; void *result;
    if (pthread_create(&consumer,NULL,jni_consumer,&clazz) ||
        pthread_join(consumer,&result) || result) return (void *)1;
    if (sr_marshal_handle_resolve(clazz,SR_HANDLE_JCLASS)!=&class_object) return (void *)1;
    /* Local/global deletes cannot retire the other kind of reference. */
    f.core[1]=clazz; sr_rt_export_jni_dispatch(&f,22);
    if (f.status || sr_marshal_handle_resolve(clazz,SR_HANDLE_JCLASS)==NULL) return (void *)1;
    f.core[0] = activity_vm; sr_rt_export_jni_dispatch(&f, 261);
    if (sr_marshal_handle_resolve(clazz,SR_HANDLE_JCLASS)!=NULL) return (void *)1;
    if (f.status != 0 || f.result[0] != 0) return (void *)1;
    f.core[0] = env; f.core[1] = 0x70000;
    sr_rt_export_jni_dispatch(&f, 6);
    return f.status == SR_TRAP_HANDLE_INVALID ? NULL : (void *)1;
}

struct host_activity;
struct host_callbacks {
    void (*onStart)(struct host_activity *);
    void (*slots[15])(void);
};
struct host_activity {
    struct host_callbacks *callbacks;
    void *vm, *env, *clazz;
    const char *internal_data, *external_data;
    int32_t sdk_version;
    void *instance, *asset_manager;
    const char *obb_path;
};

static void resource_callback(struct host_callbacks *callbacks, unsigned slot,
                              struct host_activity *activity, void *resource) {
    void (*callback)(struct host_activity *, void *) =
        (void (*)(struct host_activity *, void *))callbacks->slots[slot - 1];
    callback(activity, resource);
}

static void *resource_worker(void *unused) {
    (void)unused;
    return sr_marshal_handle_resolve(window_token, SR_HANDLE_ANATIVE_WINDOW) == &native_window &&
           sr_marshal_handle_resolve(queue_token, SR_HANDLE_AINPUT_QUEUE) == &native_queue ? NULL : (void *)1;
}

int main(void) {
    window = calloc(1, WINDOW_SIZE);
    CHECK(window != NULL);
    sr_marshal_handles_reset();
    void *jni[232] = {0};
    jni[21] = (void *)fake_new_global;
    jni[22] = (void *)fake_delete_global;
    jni[23] = (void *)fake_delete_local;
    jni[31] = (void *)fake_object_class;
    jni[219] = (void *)fake_get_vm;
    void *vm_functions[8] = {0};
    vm_functions[4] = vm_functions[7] = (void *)fake_attach;
    vm_functions[5] = (void *)fake_detach; vm_functions[6] = (void *)fake_get_env;
    void **vm_table = vm_functions;
    host_vm = &vm_table;
    jni[25] = (void *)fake_new_local;
    jni[230] = (void *)fake_address;
    jni[231] = (void *)fake_capacity;
    void **jni_pointer = jni;
    void *env = &jni_pointer;
    host_env = env;
    struct fake_buffer buffer = {{0, 1, 2, 3, 4}};
    CHECK(sr_rt_export_jni(&tables, 0x100, SR_D5_JNI_INFO, env, &buffer, 7,
                           slots, 5) == 107);
    CHECK(local_ref_calls == 1 && delete_ref_calls == 1 && global_retains == 1 && global_releases == 1);
    CHECK(sr_rt_export_jni(&tables, 0x200, SR_D5_JNI_PROCESS, env, &buffer,
                           (uintptr_t)&buffer, slots, 5) == 202);
    CHECK(buffer.bytes[3] == (uint8_t)(3 ^ 0x5a));
    CHECK(sr_marshal_handle_live_count() == 3);

    struct host_callbacks callbacks = {0};
    jni[6] = (void *)fake_find_class;

    jni[33] = (void *)fake_lookup;
    jni[34] = jni[35] = jni[36] = (void *)fake_call_a;
    jni[61] = jni[62] = jni[63] = (void *)fake_void_a;
    jni[144] = (void *)fake_lookup; jni[145] = (void *)fake_static_field;
    jni[94] = (void *)fake_field_lookup;
    void *getters[] = {(void *)fake_get_l, (void *)fake_get_z, (void *)fake_get_b,
        (void *)fake_get_c, (void *)fake_get_s, (void *)fake_get_i, (void *)fake_get_j,
        (void *)fake_get_f, (void *)fake_get_d};
    void *setters[] = {(void *)fake_set_l, (void *)fake_set_z, (void *)fake_set_b,
        (void *)fake_set_c, (void *)fake_set_s, (void *)fake_set_i, (void *)fake_set_j,
        (void *)fake_set_f, (void *)fake_set_d};
    for (unsigned i = 0; i < 9; ++i) { jni[95 + i] = getters[i]; jni[104 + i] = setters[i]; }
    jni[169] = (void *)fake_utf; jni[170] = (void *)fake_release_utf;
    jni[32] = (void *)fake_instance; jni[171] = (void *)fake_array_length;
    jni[228] = (void *)fake_exception;
    void *region_get[] = {(void *)fake_array_get_z, (void *)fake_array_get_b,
        (void *)fake_array_get_c, (void *)fake_array_get_s, (void *)fake_array_get_i,
        (void *)fake_array_get_j, (void *)fake_array_get_f, (void *)fake_array_get_d};
    void *region_set[] = {(void *)fake_array_set_z, (void *)fake_array_set_b,
        (void *)fake_array_set_c, (void *)fake_array_set_s, (void *)fake_array_set_i,
        (void *)fake_array_set_j, (void *)fake_array_set_f, (void *)fake_array_set_d};
    for (unsigned i = 0; i < 8; ++i) { jni[199 + i] = region_get[i]; jni[207 + i] = region_set[i]; }
    struct host_activity activity = {
        .callbacks = &callbacks, .vm = &vm_table, .env = env,
        .clazz = &buffer, .asset_manager = &callbacks,
        .internal_data = "/test/internal", .external_data = "/test/external",
        .obb_path = "/test/obb", .sdk_version = 24,
    };
    const uint8_t saved[] = {1, 2, 3, 4};
    sr_rt_export_activity_jni(&tables, 0x300, &activity, saved, sizeof(saved),
                              activity_slots, sizeof(activity_slots) / sizeof(activity_slots[0]));
    CHECK(record_activity_events == 2);
    CHECK(private_directory_calls==1);
    CHECK(pthread_join(creation_worker, NULL) == 0);
    CHECK(creation_waited == 1 && creation_observed == 1);
    creation_running = 0; /* later source shutdown must remain stopped */
    CHECK(sr_rt_export_activity_wait_created(creation_activity) == 0 && creation_running == 0);
    CHECK(activity.instance == window + 0x123400);
    CHECK(callbacks.onStart != NULL);
    callbacks.onStart(&activity);
    CHECK(callback_calls == 1);
    pthread_t worker; void *worker_result;
    CHECK(pthread_create(&worker, NULL, jni_worker, NULL) == 0);
    CHECK(pthread_join(worker, &worker_result) == 0 && worker_result == NULL);
    size_t before_resources = sr_marshal_handle_live_count();
    resource_callback(&callbacks, 7, &activity, &native_window);
    resource_callback(&callbacks, 11, &activity, &native_queue);
    CHECK(sr_marshal_handle_live_count() == before_resources + 2);
    CHECK(pthread_create(&worker, NULL, resource_worker, NULL) == 0);
    CHECK(pthread_join(worker, &worker_result) == 0 && worker_result == NULL);
    uint32_t first_window = window_token, first_queue = queue_token;
    resource_callback(&callbacks, 8, &activity, &native_window);
    resource_callback(&callbacks, 9, &activity, &native_window);
    CHECK(window_token == first_window);
    CHECK(sr_marshal_handle_resolve(queue_token, SR_HANDLE_ANATIVE_WINDOW) == NULL);
    resource_callback(&callbacks, 10, &activity, &native_window);
    resource_callback(&callbacks, 12, &activity, &native_queue);
    CHECK(sr_marshal_handle_resolve(first_window, SR_HANDLE_ANATIVE_WINDOW) == NULL);
    CHECK(sr_marshal_handle_resolve(first_queue, SR_HANDLE_AINPUT_QUEUE) == NULL);
    CHECK(sr_marshal_handle_live_count() == before_resources);
    resource_callback(&callbacks, 7, &activity, &native_window);
    resource_callback(&callbacks, 11, &activity, &native_queue);
    CHECK(window_token != first_window && queue_token != first_queue);
    /* The game may keep both pointers and use them outside any native entry. */
    struct sr_marshal_frame outside = {.window = window, .core = {activity_env, 0x70000}};
    sr_rt_export_jni_dispatch(&outside, 6);
    CHECK(outside.status == 0 && outside.result[0] != 0);
    outside.core[1] = outside.result[0]; sr_rt_export_jni_dispatch(&outside, 23);
    CHECK(outside.status == 0);
    ((void (*)(struct host_activity *))callbacks.slots[4])(&activity);
    /* They outlive the activity. */
    outside.core[0] = activity_vm; outside.core[1] = 0x74000; outside.core[2] = 0x10006;
    sr_rt_export_jni_dispatch(&outside, 262);
    CHECK(outside.status == 0 && outside.result[0] == 0 && get32(0x74000) == activity_env);
    CHECK(sr_marshal_handle_resolve(window_token, SR_HANDLE_ANATIVE_WINDOW) == NULL);
    CHECK(sr_marshal_handle_resolve(queue_token, SR_HANDLE_AINPUT_QUEUE) == NULL);
    CHECK(global_retains == global_releases && pause_calls == 1);
    free(window);
    puts("SR-D5 runtime bridge gate PASS: cases=7 (includes cross-thread JNI handoff)");
    return 0;
}
