/* SR-D5 host-to-guest entry, NativeActivity, callback, and JNI bridge. */

#include "sr_export.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#if defined(__ANDROID__)
#include <android/native_activity.h>
#include <android/log.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#endif

#define SR_D5_ACTIVITY_CAPACITY 16U
#define SR_D5_ACTIVITY_BYTES 40U
#define SR_D5_CALLBACK_BYTES 64U
#define SR_D5_JNI_BYTES 1024U

/* Only a record-only diagnostic owner supplies this lifecycle observer. */
extern int sr_rt_trace_record_activity(uint32_t) __attribute__((weak));
/* Export-only hosts need no HLE provider. Integrated hosts pin their private
 * storage before initializers or guest worker threads can open virtual files. */
extern int sr_rt_hle_set_private_directory(const char *) __attribute__((weak));

struct sr_d5_host_activity;

struct sr_d5_host_callbacks {
    void (*onStart)(struct sr_d5_host_activity *);
    void (*onResume)(struct sr_d5_host_activity *);
    void *(*onSaveInstanceState)(struct sr_d5_host_activity *, size_t *);
    void (*onPause)(struct sr_d5_host_activity *);
    void (*onStop)(struct sr_d5_host_activity *);
    void (*onDestroy)(struct sr_d5_host_activity *);
    void (*onWindowFocusChanged)(struct sr_d5_host_activity *, int);
    void (*onNativeWindowCreated)(struct sr_d5_host_activity *, void *);
    void (*onNativeWindowResized)(struct sr_d5_host_activity *, void *);
    void (*onNativeWindowRedrawNeeded)(struct sr_d5_host_activity *, void *);
    void (*onNativeWindowDestroyed)(struct sr_d5_host_activity *, void *);
    void (*onInputQueueCreated)(struct sr_d5_host_activity *, void *);
    void (*onInputQueueDestroyed)(struct sr_d5_host_activity *, void *);
    void (*onContentRectChanged)(struct sr_d5_host_activity *, const void *);
    void (*onConfigurationChanged)(struct sr_d5_host_activity *);
    void (*onLowMemory)(struct sr_d5_host_activity *);
};

struct sr_d5_host_activity {
    struct sr_d5_host_callbacks *callbacks;
    void *vm;
    void *env;
    void *clazz;
    const char *internal_data;
    const char *external_data;
    int32_t sdk_version;
    void *instance;
    void *asset_manager;
    const char *obb_path;
};

_Static_assert(sizeof(struct sr_d5_host_activity) == 80,
               "ANativeActivity LP64 layout");
#if defined(__ANDROID__)
#define CHECK_ACTIVITY_FIELD(ours, ndk) \
    _Static_assert(offsetof(struct sr_d5_host_activity, ours) == offsetof(ANativeActivity, ndk), \
                   "ANativeActivity field " #ndk)
CHECK_ACTIVITY_FIELD(callbacks, callbacks);
CHECK_ACTIVITY_FIELD(vm, vm);
CHECK_ACTIVITY_FIELD(env, env);
CHECK_ACTIVITY_FIELD(clazz, clazz);
CHECK_ACTIVITY_FIELD(internal_data, internalDataPath);
CHECK_ACTIVITY_FIELD(external_data, externalDataPath);
CHECK_ACTIVITY_FIELD(sdk_version, sdkVersion);
CHECK_ACTIVITY_FIELD(instance, instance);
CHECK_ACTIVITY_FIELD(asset_manager, assetManager);
CHECK_ACTIVITY_FIELD(obb_path, obbPath);
#undef CHECK_ACTIVITY_FIELD
#endif
_Static_assert(sizeof(struct sr_d5_host_callbacks) == 128,
               "ANativeActivityCallbacks LP64 layout");

#if defined(__ANDROID__)
/* LICENSE Exhibit B: every application containing this code shows the ARMPORT
 * attribution once, as a toast. An empty file in the app's private files
 * directory records the display; it is written only after show() succeeds. */
/* Recent Android versions cut a toast after two lines. The copyright notice in
 * the license covers ARMPORT, not the application, so it is not shown here. */
static const char sr_attribution_text[] =
    "Ported to ARM64 with ARMPORT\ngithub.com/remixer-dec/ARMPORT";
static const char sr_attribution_state[] = "armport-attribution-shown";
static int sr_attribution_done;

static int sr_attribution_failed(JNIEnv *env) {
    if (!(*env)->ExceptionCheck(env)) return 0;
    (*env)->ExceptionClear(env);
    return 1;
}

/* Library loads without an activity use the process Application. */
static jobject sr_attribution_context(JNIEnv *env, jobject context) {
    if (context != NULL) return context;
    jclass thread = (*env)->FindClass(env, "android/app/ActivityThread");
    jmethodID current = thread == NULL ? NULL : (*env)->GetStaticMethodID(
        env, thread, "currentApplication", "()Landroid/app/Application;");
    jobject application = current == NULL ? NULL
        : (*env)->CallStaticObjectMethod(env, thread, current);
    return sr_attribution_failed(env) ? NULL : application;
}

static int sr_attribution_path(JNIEnv *env, jobject context, const char *files_dir,
                               char *path, size_t size) {
    if (files_dir != NULL)
        return snprintf(path, size, "%s/%s", files_dir, sr_attribution_state) < (int)size ? 0 : -1;
    jclass type = (*env)->GetObjectClass(env, context);
    jmethodID files = (*env)->GetMethodID(env, type, "getFilesDir", "()Ljava/io/File;");
    jobject directory = files == NULL ? NULL : (*env)->CallObjectMethod(env, context, files);
    if (sr_attribution_failed(env) || directory == NULL) return -1;
    jclass file = (*env)->GetObjectClass(env, directory);
    jmethodID absolute = (*env)->GetMethodID(env, file, "getAbsolutePath", "()Ljava/lang/String;");
    jstring name = absolute == NULL ? NULL : (*env)->CallObjectMethod(env, directory, absolute);
    if (sr_attribution_failed(env) || name == NULL) return -1;
    const char *chars = (*env)->GetStringUTFChars(env, name, NULL);
    if (chars == NULL) return sr_attribution_failed(env), -1;
    int written = snprintf(path, size, "%s/%s", chars, sr_attribution_state);
    (*env)->ReleaseStringUTFChars(env, name, chars);
    return written < (int)size ? 0 : -1;
}

/* Toast needs a Looper on the calling thread; the main thread has one. */
static int sr_attribution_toast(JNIEnv *env, jobject context) {
    jclass looper = (*env)->FindClass(env, "android/os/Looper");
    jmethodID mine = looper == NULL ? NULL : (*env)->GetStaticMethodID(
        env, looper, "myLooper", "()Landroid/os/Looper;");
    jobject current = mine == NULL ? NULL : (*env)->CallStaticObjectMethod(env, looper, mine);
    if (sr_attribution_failed(env) || current == NULL) return -1;
    jclass toast = (*env)->FindClass(env, "android/widget/Toast");
    jmethodID make = toast == NULL ? NULL : (*env)->GetStaticMethodID(env, toast, "makeText",
        "(Landroid/content/Context;Ljava/lang/CharSequence;I)Landroid/widget/Toast;");
    jmethodID show = make == NULL ? NULL : (*env)->GetMethodID(env, toast, "show", "()V");
    jstring text = show == NULL ? NULL : (*env)->NewStringUTF(env, sr_attribution_text);
    jobject shown = text == NULL ? NULL : (*env)->CallStaticObjectMethod(
        env, toast, make, context, text, (jint)1 /* Toast.LENGTH_LONG */);
    if (sr_attribution_failed(env) || shown == NULL) return -1;
    (*env)->CallVoidMethod(env, shown, show);
    return sr_attribution_failed(env) ? -1 : 0;
}

/* Context and files directory are optional; failures retry at the next entry. */
static void sr_attribution_show(void *env_pointer, void *context, const char *files_dir) {
    JNIEnv *env = env_pointer;
    if (env == NULL || __atomic_load_n(&sr_attribution_done, __ATOMIC_ACQUIRE) ||
        (*env)->ExceptionCheck(env) || (*env)->PushLocalFrame(env, 16) != 0) return;
    char path[PATH_MAX];
    jobject owner = sr_attribution_context(env, context);
    if (owner != NULL && sr_attribution_path(env, owner, files_dir, path, sizeof(path)) == 0 &&
        (access(path, F_OK) == 0 || sr_attribution_toast(env, owner) == 0)) {
        int descriptor = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (descriptor >= 0) close(descriptor);
        __atomic_store_n(&sr_attribution_done, 1, __ATOMIC_RELEASE);
    }
    (*env)->PopLocalFrame(env, NULL);
}
#else
static void sr_attribution_show(void *env, void *context, const char *files_dir) {
    (void)env; (void)context; (void)files_dir;
}
#endif

struct sr_d5_activity_state {
    struct sr_d5_host_activity *host;
    const struct sr_runtime_tables *tables;
    uint32_t guest_activity;
    uint32_t guest_callbacks;
    uint32_t allocation;
    uint32_t clazz_handle;
    uint32_t asset_handle;
    uint32_t window_handle;
    uint32_t queue_handle;
    struct sr_activity_callback_state callbacks;
    int live;
    int creating;
    pthread_t creator;
};

static struct sr_d5_activity_state sr_d5_activities[SR_D5_ACTIVITY_CAPACITY];
static pthread_mutex_t sr_d5_activity_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sr_d5_activity_created = PTHREAD_COND_INITIALIZER;

int sr_rt_export_activity_wait_created(uint32_t guest_activity) {
    if (guest_activity == 0) return -EINVAL;
    pthread_mutex_lock(&sr_d5_activity_lock);
    struct sr_d5_activity_state *state = NULL;
    for (unsigned i = 0; i < SR_D5_ACTIVITY_CAPACITY; ++i) {
        if (sr_d5_activities[i].live && sr_d5_activities[i].guest_activity == guest_activity) {
            state = &sr_d5_activities[i];
            break;
        }
    }
    int waited = 0;
    if (state != NULL && state->creating && !pthread_equal(state->creator, pthread_self())) {
        while (state->live && state->guest_activity == guest_activity && state->creating) {
            int error = pthread_cond_wait(&sr_d5_activity_created, &sr_d5_activity_lock);
            if (error != 0) { waited = -error; break; }
            waited = 1;
        }
        if (!state->live || state->guest_activity != guest_activity) waited = -ECANCELED;
    }
    pthread_mutex_unlock(&sr_d5_activity_lock);
    return waited;
}

/* Android has one JavaVM per process and game code keeps its pointers in
 * globals, so every entry hands out the same JavaVM and JNIEnv. They are
 * published once and never freed; calls use the calling thread's own env. */
static struct {
    void *vm;
    uint32_t guest_env, guest_vm;
    int ready, bound;
} sr_d5_process;
static pthread_mutex_t sr_d5_process_lock = PTHREAD_MUTEX_INITIALIZER;

struct sr_d5_jni_state {
    void *env;
    void *vm;
    uint32_t direct_token;
    uint32_t direct_guest;
    unsigned attached;
};

static _Thread_local struct sr_d5_jni_state sr_d5_jni;
static int sr_d5_jni_prepare(void *, const struct sr_d5_jni_slot *, uint32_t);

static void sr_d5_fail(void) {
    abort();
}

static uint8_t *sr_d5_window(void) {
    return (uint8_t *)sr_rt_window_base();
}

static uint32_t sr_d5_image_base(const struct sr_runtime_tables *tables) {
    if (tables == NULL || tables->images == NULL || tables->image_count == 0)
        return 0;
    for (uint32_t index = 0; index < tables->image_count; ++index) {
        if (tables->images[index].name != NULL && tables->library_name != NULL &&
            strcmp(tables->images[index].name, tables->library_name) == 0)
            return tables->images[index].guest_base;
    }
    return tables->image_count == 1 ? tables->images[0].guest_base : 0;
}

static int sr_d5_call(const struct sr_runtime_tables *tables, uint32_t rva,
                      const uint32_t arguments[4], uint32_t result[2]) {
    int status = sr_rt_enter(tables);
    if (status != 0) return status;
    uint32_t base = sr_d5_image_base(tables);
    if (base == 0 || rva > UINT32_MAX - base) return EOVERFLOW;
    struct sr_guest_call call = {.target = base + rva};
    memcpy(call.arguments, arguments, sizeof(call.arguments));
    status = sr_rt_call_guest(&call);
    if (status == SR_CALL_OK && result != NULL)
        memcpy(result, call.result, sizeof(call.result));
    return status;
}

static int sr_d5_call_target(const struct sr_runtime_tables *tables, uint32_t target,
                             const uint32_t arguments[4], uint32_t result[2]) {
    int status = sr_rt_enter(tables);
    if (status != 0) return status;
    struct sr_guest_call call = {.target = target};
    memcpy(call.arguments, arguments, sizeof(call.arguments));
    status = sr_rt_call_guest(&call);
    if (status == SR_CALL_OK && result != NULL)
        memcpy(result, call.result, sizeof(call.result));
    return status;
}

static void sr_d5_put32(uint8_t *bytes, size_t offset, uint32_t value) {
    memcpy(bytes + offset, &value, sizeof(value));
}

static uint32_t sr_d5_get32(const uint8_t *bytes, size_t offset) {
    uint32_t value;
    memcpy(&value, bytes + offset, sizeof(value));
    return value;
}

static uint32_t sr_d5_host_guest_pointer(const void *host) {
    if (host == NULL) return 0;
    uintptr_t base = (uintptr_t)sr_d5_window();
    uintptr_t value = (uintptr_t)host;
    if (base == 0 || value < base || value - base > UINT32_MAX) return 0;
    uint32_t guest = (uint32_t)(value - base);
    return sr_rt_window_readable(guest, 1) ? guest : 0;
}

static struct sr_d5_activity_state *sr_d5_activity_find(
        struct sr_d5_host_activity *activity) {
    struct sr_d5_activity_state *result = NULL;
    pthread_mutex_lock(&sr_d5_activity_lock);
    for (unsigned index = 0; index < SR_D5_ACTIVITY_CAPACITY; ++index) {
        if (sr_d5_activities[index].live && sr_d5_activities[index].host == activity) {
            result = &sr_d5_activities[index];
            break;
        }
    }
    pthread_mutex_unlock(&sr_d5_activity_lock);
    return result;
}

static struct sr_d5_activity_state *sr_d5_activity_create(
        struct sr_d5_host_activity *activity,
        const struct sr_runtime_tables *tables) {
    pthread_mutex_lock(&sr_d5_activity_lock);
    struct sr_d5_activity_state *state = NULL;
    for (unsigned index = 0; index < SR_D5_ACTIVITY_CAPACITY; ++index) {
        if (!sr_d5_activities[index].live) {
            state = &sr_d5_activities[index];
            memset(state, 0, sizeof(*state));
            state->host = activity;
            state->tables = tables;
            state->live = 1;
            break;
        }
    }
    pthread_mutex_unlock(&sr_d5_activity_lock);
    return state;
}

static int sr_d5_activity_guest_copy(struct sr_d5_activity_state *state) {
    struct sr_d5_host_activity *activity = state->host;
    const char *paths[] = {activity->internal_data, activity->external_data, activity->obb_path};
    uint64_t bytes = SR_D5_ACTIVITY_BYTES + SR_D5_CALLBACK_BYTES;
    for (unsigned i = 0; i < 3; ++i)
        if (paths[i] != NULL) bytes += strlen(paths[i]) + 1;
    if (bytes > UINT32_MAX) return EOVERFLOW;
    state->allocation = sr_rt_heap_malloc(bytes);
    if (state->allocation == 0) return ENOMEM;
    state->guest_activity = state->allocation;
    state->guest_callbacks = state->allocation + SR_D5_ACTIVITY_BYTES;
    uint8_t *window = sr_d5_window();
    if (window == NULL || !sr_rt_window_writable(state->allocation, (uint32_t)bytes))
        return ERANGE;
    uint8_t *guest = window + state->guest_activity;
    memset(guest, 0, (size_t)bytes);
    state->clazz_handle = sr_marshal_handle_create(
        activity->clazz, SR_HANDLE_JOBJECT, SR_LIFETIME_BORROWED);
    state->asset_handle = sr_marshal_handle_create(
        activity->asset_manager, SR_HANDLE_AASSET_MANAGER, SR_LIFETIME_BORROWED);
    if ((activity->clazz != NULL && state->clazz_handle == 0) ||
        (activity->asset_manager != NULL && state->asset_handle == 0)) return ENOMEM;
    sr_d5_put32(guest, 0, state->guest_callbacks);
    sr_d5_put32(guest, 4, sr_d5_process.guest_vm);
    sr_d5_put32(guest, 8, sr_d5_process.guest_env);
    sr_d5_put32(guest, 12, state->clazz_handle);
    sr_d5_put32(guest, 24, (uint32_t)activity->sdk_version);
    sr_d5_put32(guest, 28, sr_d5_host_guest_pointer(activity->instance));
    sr_d5_put32(guest, 32, state->asset_handle);
    uint32_t cursor = state->guest_callbacks + SR_D5_CALLBACK_BYTES;
    const unsigned offsets[] = {16, 20, 36};
    for (unsigned i = 0; i < 3; ++i) {
        if (paths[i] == NULL) continue;
        size_t size = strlen(paths[i]) + 1;
        memcpy(window + cursor, paths[i], size);
        sr_d5_put32(guest, offsets[i], cursor);
        cursor += (uint32_t)size;
    }
    return 0;
}

static void *sr_d5_on_save_state(struct sr_d5_host_activity *, size_t *);
static void sr_d5_on_content_rect(struct sr_d5_host_activity *, const void *);
static void sr_d5_callback_simple(struct sr_d5_host_activity *, unsigned,
                                  uintptr_t, enum sr_marshal_handle_kind);
static void sr_d5_on_start(struct sr_d5_host_activity *a) { sr_d5_callback_simple(a, 0, 0, SR_HANDLE_INVALID); }
static void sr_d5_on_resume(struct sr_d5_host_activity *a) { sr_d5_callback_simple(a, 1, 0, SR_HANDLE_INVALID); }
static void sr_d5_on_pause(struct sr_d5_host_activity *a) { sr_d5_callback_simple(a, 3, 0, SR_HANDLE_INVALID); }
static void sr_d5_on_stop(struct sr_d5_host_activity *a) { sr_d5_callback_simple(a, 4, 0, SR_HANDLE_INVALID); }
static void sr_d5_on_destroy(struct sr_d5_host_activity *a) { sr_d5_callback_simple(a, 5, 0, SR_HANDLE_INVALID); }
static void sr_d5_on_focus(struct sr_d5_host_activity *a, int focus) { sr_d5_callback_simple(a, 6, (uint32_t)focus, SR_HANDLE_INVALID); }
static void sr_d5_on_window_created(struct sr_d5_host_activity *a, void *w) { sr_d5_callback_simple(a, 7, (uintptr_t)w, SR_HANDLE_ANATIVE_WINDOW); }
static void sr_d5_on_window_resized(struct sr_d5_host_activity *a, void *w) { sr_d5_callback_simple(a, 8, (uintptr_t)w, SR_HANDLE_ANATIVE_WINDOW); }
static void sr_d5_on_window_redraw(struct sr_d5_host_activity *a, void *w) { sr_d5_callback_simple(a, 9, (uintptr_t)w, SR_HANDLE_ANATIVE_WINDOW); }
static void sr_d5_on_window_destroyed(struct sr_d5_host_activity *a, void *w) { sr_d5_callback_simple(a, 10, (uintptr_t)w, SR_HANDLE_ANATIVE_WINDOW); }
static void sr_d5_on_queue_created(struct sr_d5_host_activity *a, void *q) { sr_d5_callback_simple(a, 11, (uintptr_t)q, SR_HANDLE_AINPUT_QUEUE); }
static void sr_d5_on_queue_destroyed(struct sr_d5_host_activity *a, void *q) { sr_d5_callback_simple(a, 12, (uintptr_t)q, SR_HANDLE_AINPUT_QUEUE); }
static void sr_d5_on_configuration(struct sr_d5_host_activity *a) { sr_d5_callback_simple(a, 14, 0, SR_HANDLE_INVALID); }
static void sr_d5_on_low_memory(struct sr_d5_host_activity *a) { sr_d5_callback_simple(a, 15, 0, SR_HANDLE_INVALID); }

static void sr_d5_activity_refresh(struct sr_d5_activity_state *state) {
    uint8_t *window = sr_d5_window();
    uint32_t instance = sr_d5_get32(window + state->guest_activity, 28);
    if (instance != 0 && !sr_rt_window_readable(instance, 1)) sr_d5_fail();
    state->host->instance = instance == 0 ? NULL : window + instance;
    uint32_t slots[SR_ACTIVITY_CALLBACK_COUNT];
    if (window == NULL || !sr_rt_window_readable(state->guest_callbacks, sizeof(slots)))
        sr_d5_fail();
    memcpy(slots, window + state->guest_callbacks, sizeof(slots));
    uint32_t changed = 0;
    if (sr_marshal_activity_callbacks_refresh(&state->callbacks, slots, &changed) != 0)
        sr_d5_fail();
    if (changed == 0) return;
    struct sr_d5_host_callbacks *host = state->host->callbacks;
    if (host == NULL) sr_d5_fail();
#define INSTALL(index, member, function) host->member = slots[index] == 0 ? NULL : function
    INSTALL(0, onStart, sr_d5_on_start);
    INSTALL(1, onResume, sr_d5_on_resume);
    host->onSaveInstanceState = slots[2] == 0 ? NULL : sr_d5_on_save_state;
    INSTALL(3, onPause, sr_d5_on_pause);
    INSTALL(4, onStop, sr_d5_on_stop);
    INSTALL(5, onDestroy, sr_d5_on_destroy);
    INSTALL(6, onWindowFocusChanged, sr_d5_on_focus);
    INSTALL(7, onNativeWindowCreated, sr_d5_on_window_created);
    INSTALL(8, onNativeWindowResized, sr_d5_on_window_resized);
    INSTALL(9, onNativeWindowRedrawNeeded, sr_d5_on_window_redraw);
    INSTALL(10, onNativeWindowDestroyed, sr_d5_on_window_destroyed);
    INSTALL(11, onInputQueueCreated, sr_d5_on_queue_created);
    INSTALL(12, onInputQueueDestroyed, sr_d5_on_queue_destroyed);
    host->onContentRectChanged = slots[13] == 0 ? NULL : sr_d5_on_content_rect;
    INSTALL(14, onConfigurationChanged, sr_d5_on_configuration);
    INSTALL(15, onLowMemory, sr_d5_on_low_memory);
#undef INSTALL
}

static int sr_d5_activity_invoke(struct sr_d5_activity_state *state,
                                 unsigned index, uint32_t argument,
                                 uint32_t result[2]) {
    if (index >= SR_ACTIVITY_CALLBACK_COUNT) return EINVAL;
    uint32_t target = state->callbacks.installed[index];
    if (target == 0) return 0;
    uint32_t arguments[4] = {state->guest_activity, argument, 0, 0};
    struct sr_d5_jni_state previous = sr_d5_jni;
    sr_d5_jni = (struct sr_d5_jni_state){.env = state->host->env, .vm = state->host->vm};
    sr_marshal_local_frame_push();
    int status = sr_d5_call_target(state->tables, target, arguments, result);
#if defined(__ANDROID__)
    if (status != 0)
        __android_log_print(ANDROID_LOG_ERROR, "armport-sr",
            "NativeActivity callback failed: index=%u target=0x%08x status=%d",
            index, target, status);
#endif
    sr_marshal_local_frame_pop();
    sr_d5_jni = previous;
    if (status == 0) sr_d5_activity_refresh(state);
    return status;
}

static void sr_d5_callback_simple(struct sr_d5_host_activity *activity, unsigned index,
                                  uintptr_t raw, enum sr_marshal_handle_kind kind) {
    struct sr_d5_activity_state *state = sr_d5_activity_find(activity);
    if (state == NULL) sr_d5_fail();
    uint32_t argument = raw;
    uint32_t *resource = NULL;
    int resource_destroyed = 0;
    if (kind != SR_HANDLE_INVALID) {
        unsigned created;
        if (kind == SR_HANDLE_ANATIVE_WINDOW) {
            resource = &state->window_handle; created = 7;
            resource_destroyed = index == 10;
        } else if (kind == SR_HANDLE_AINPUT_QUEUE) {
            resource = &state->queue_handle; created = 11;
            resource_destroyed = index == 12;
        } else sr_d5_fail();
        if (raw == 0) sr_d5_fail();
        if (*resource == 0) {
            if (index != created) sr_d5_fail();
            *resource = sr_marshal_handle_create((void *)raw, kind, SR_LIFETIME_BORROWED);
            if (*resource == 0) sr_d5_fail();
        } else if (sr_marshal_handle_resolve(*resource, kind) != (void *)raw) sr_d5_fail();
        // android_app retains these pointers and shares them with its worker.
        // Resize/redraw keep identity; destruction revokes after guest cleanup.
        argument = *resource;
    }
    uint32_t result[2];
    if (sr_d5_activity_invoke(state, index, argument, result) != 0) sr_d5_fail();
    if (resource_destroyed) {
        if (sr_marshal_handle_release(argument, kind) != 0) sr_d5_fail();
        *resource = 0;
    }
    if (index == 5) {
        if (state->window_handle != 0)
            (void)sr_marshal_handle_release(state->window_handle, SR_HANDLE_ANATIVE_WINDOW);
        if (state->queue_handle != 0)
            (void)sr_marshal_handle_release(state->queue_handle, SR_HANDLE_AINPUT_QUEUE);
        (void)sr_marshal_handle_release(state->clazz_handle, SR_HANDLE_JOBJECT);
        (void)sr_marshal_handle_release(state->asset_handle, SR_HANDLE_AASSET_MANAGER);
        sr_rt_heap_free(state->allocation);
        pthread_mutex_lock(&sr_d5_activity_lock);
        memset(state, 0, sizeof(*state));
        pthread_cond_broadcast(&sr_d5_activity_created);
        pthread_mutex_unlock(&sr_d5_activity_lock);
    }
}

static void *sr_d5_on_save_state(struct sr_d5_host_activity *activity, size_t *out_size) {
    struct sr_d5_activity_state *state = sr_d5_activity_find(activity);
    if (state == NULL || out_size == NULL) sr_d5_fail();
    uint32_t guest_size = sr_rt_heap_malloc(4);
    if (guest_size == 0) sr_d5_fail();
    memset(sr_d5_window() + guest_size, 0, 4);
    uint32_t result[2] = {0, 0};
    if (sr_d5_activity_invoke(state, 2, guest_size, result) != 0) sr_d5_fail();
    uint32_t size = sr_d5_get32(sr_d5_window(), guest_size);
    sr_rt_heap_free(guest_size);
    if (result[0] == 0 || size == 0) {
        if (result[0] != 0) sr_rt_heap_free(result[0]);
        *out_size = 0;
        return NULL;
    }
    if (!sr_rt_window_readable(result[0], size)) sr_d5_fail();
    void *host = malloc(size);
    if (host == NULL) sr_d5_fail();
    memcpy(host, sr_d5_window() + result[0], size);
    sr_rt_heap_free(result[0]);
    *out_size = size;
    return host;
}

static void sr_d5_on_content_rect(struct sr_d5_host_activity *activity,
                                  const void *rect) {
    struct sr_d5_activity_state *state = sr_d5_activity_find(activity);
    if (state == NULL || rect == NULL) sr_d5_fail();
    uint32_t guest = sr_rt_heap_malloc(16);
    if (guest == 0) sr_d5_fail();
    memcpy(sr_d5_window() + guest, rect, 16);
    uint32_t result[2];
    if (sr_d5_activity_invoke(state, 13, guest, result) != 0) sr_d5_fail();
    sr_rt_heap_free(guest);
}

void sr_rt_export_activity(const struct sr_runtime_tables *tables,
                           uint32_t target_rva, void *activity_pointer,
                           const void *saved_state, size_t saved_state_size) {
    sr_rt_export_activity_jni(tables, target_rva, activity_pointer,
                              saved_state, saved_state_size, NULL, 0);
}

void sr_rt_export_activity_jni(const struct sr_runtime_tables *tables,
                           uint32_t target_rva, void *activity_pointer,
                           const void *saved_state, size_t saved_state_size,
                           const struct sr_d5_jni_slot *slots, uint32_t slot_count) {
    struct sr_d5_host_activity *activity = activity_pointer;
    if (activity != NULL)
        sr_attribution_show(activity->env, activity->clazz, activity->internal_data);
    if (activity!=NULL && activity->internal_data!=NULL && sr_rt_hle_set_private_directory) {
        int error=sr_rt_hle_set_private_directory(activity->internal_data);
        if (error) sr_rt_log(SR_LOG_WARN,"HLE private snapshot directory unavailable: error=%d",error);
    }
    if (activity == NULL || activity->callbacks == NULL || saved_state_size > UINT32_MAX ||
        (saved_state_size != 0 && saved_state == NULL) || sr_rt_enter(tables) != 0)
        sr_d5_fail();
    struct sr_d5_activity_state *state = sr_d5_activity_create(activity, tables);
    struct sr_d5_jni_state previous = sr_d5_jni;
    if (state == NULL || slot_count > SR_JNI_TABLE_SLOTS + SR_JAVA_VM_TABLE_SLOTS ||
        (slot_count != 0 && slots == NULL)) sr_d5_fail();
    if (sr_d5_jni_prepare(activity->env, slots, slot_count) != 0) sr_d5_fail();
    if (sr_d5_activity_guest_copy(state) != 0) sr_d5_fail();
    pthread_mutex_lock(&sr_d5_activity_lock);
    state->creator = pthread_self();
    state->creating = 1;
    pthread_mutex_unlock(&sr_d5_activity_lock);
    sr_marshal_local_frame_push();
    uint32_t guest_state = 0;
    if (saved_state_size != 0) {
        guest_state = sr_rt_heap_malloc(saved_state_size);
        if (guest_state == 0 || !sr_rt_window_writable(guest_state, saved_state_size))
            sr_d5_fail();
        memcpy(sr_d5_window() + guest_state, saved_state, saved_state_size);
    }
    uint32_t arguments[4] = {
        state->guest_activity, guest_state, (uint32_t)saved_state_size, 0,
    };
    uint32_t result[2];
    if (sr_rt_trace_record_activity && sr_rt_trace_record_activity(UINT32_C(0xffffffff))) sr_d5_fail();
    if (sr_d5_call(tables, target_rva, arguments, result) != 0) sr_d5_fail();
    if (sr_rt_trace_record_activity && sr_rt_trace_record_activity(UINT32_C(0xfffffffe))) sr_d5_fail();
#if defined(__ANDROID__)
    /* Record the actual guest return, rather than treating am start as proof. */
    __android_log_write(ANDROID_LOG_INFO, "armport-sr", "NativeActivity guest onCreate returned");
#endif
    sr_marshal_local_frame_pop();
    sr_d5_jni = previous;
    if (guest_state != 0) sr_rt_heap_free(guest_state);
    sr_d5_activity_refresh(state);
    pthread_mutex_lock(&sr_d5_activity_lock);
    state->creating = 0;
    pthread_cond_broadcast(&sr_d5_activity_created);
    pthread_mutex_unlock(&sr_d5_activity_lock);
}

static void *sr_d5_jni_function(void *env, uint32_t slot) {
    if (env == NULL) return NULL;
    void *const *table = *(void *const *const *)env;
    return table == NULL ? NULL : table[slot];
}

/* A guest JNI reference can be retained by game code and used on another
 * attached game thread. Its backing must not be a slot in the creating host
 * thread's local table. Guest local/global lifetimes remain distinct. */
static void sr_d5_jni_delete_global(void *vm, void *object) {
    void *env = NULL;
    int32_t (*get_env)(void *, void **, int32_t) = sr_d5_jni_function(vm, 6);
    int32_t (*attach)(void *, void **, void *) = sr_d5_jni_function(vm, 4);
    int32_t (*detach)(void *) = sr_d5_jni_function(vm, 5);
    if (get_env == NULL) sr_d5_fail();
    int32_t status = get_env(vm, &env, 0x10006);
    int temporary = status == -2; /* JNI_EDETACHED, e.g. local cleanup at detach. */
    if (temporary && (attach == NULL || detach == NULL || attach(vm, &env, NULL) != 0))
        sr_d5_fail();
    if ((!temporary && status != 0) || env == NULL) sr_d5_fail();
    void (*destroy)(void *, void *) = sr_d5_jni_function(env, 22);
    if (destroy == NULL) sr_d5_fail();
    destroy(env, object);
    if (temporary && detach(vm) != 0) sr_d5_fail();
}

static uint32_t sr_d5_jni_local(void *object, enum sr_marshal_handle_kind kind) {
    if (object == NULL) return 0;
    void *env = sr_d5_jni.env;
    void *(*retain)(void *, void *) = sr_d5_jni_function(env, 21);
    void (*release)(void *, void *) = sr_d5_jni_function(env, 23);
    if (retain == NULL || release == NULL || sr_d5_jni.vm == NULL) return 0;
    void *backing = retain(env, object);
    release(env, object);
    if (backing == NULL) return 0;
    uint32_t token = sr_marshal_handle_create_managed(backing, kind, SR_LIFETIME_JNI_LOCAL,
        sr_d5_jni_delete_global, sr_d5_jni.vm);
    if (token == 0) sr_d5_jni_delete_global(sr_d5_jni.vm, backing);
    return token;
}

static void *sr_d5_jni_resolve(uint32_t token,
                               enum sr_marshal_handle_kind *resolved_kind) {
    static const enum sr_marshal_handle_kind kinds[] = {
        SR_HANDLE_JOBJECT, SR_HANDLE_JCLASS, SR_HANDLE_JSTRING,
    };
    if (token == 0) {
        if (resolved_kind != NULL) *resolved_kind = SR_HANDLE_JOBJECT;
        return NULL;
    }
    for (unsigned index = 0; index < sizeof(kinds) / sizeof(kinds[0]); ++index) {
        void *host = sr_marshal_handle_resolve(token, kinds[index]);
        if (host != NULL) {
            if (resolved_kind != NULL) *resolved_kind = kinds[index];
            return host;
        }
    }
    return NULL;
}

static int sr_d5_jni_prepare(void *env, const struct sr_d5_jni_slot *slots,
                             uint32_t slot_count) {
    void *vm = NULL;
    int32_t (*get_vm)(void *, void **) = sr_d5_jni_function(env, 219);
    if (get_vm == NULL || get_vm(env, &vm) != 0 || vm == NULL) return EINVAL;
    uint32_t env_slots[SR_JNI_TABLE_SLOTS] = {0};
    uint32_t vm_slots[SR_JAVA_VM_TABLE_SLOTS] = {0};
    for (uint32_t index = 0; index < slot_count; ++index) {
        uint32_t slot = slots[index].slot;
        if (slots[index].guest_address == 0) return EINVAL;
        if (slot < SR_JNI_TABLE_SLOTS) {
            if (env_slots[slot] != 0) return EINVAL;
            env_slots[slot] = slots[index].guest_address;
        } else if (slot >= 259 && slot <= 263) {
            if (vm_slots[slot - 256] != 0) return EINVAL;
            vm_slots[slot - 256] = slots[index].guest_address;
        } else return EINVAL;
    }
    int status = 0;
    pthread_mutex_lock(&sr_d5_process_lock);
    if (!sr_d5_process.ready) {
        uint32_t allocation = sr_rt_heap_malloc(SR_D5_JNI_BYTES);
        struct sr_jni_guest_table_layout layout;
        status = allocation == 0 ? ENOMEM :
            sr_marshal_jni_tables(sr_d5_window() + allocation, SR_D5_JNI_BYTES, allocation,
                                  env_slots, vm_slots, &layout);
        if (status == 0) {
            sr_d5_process.vm = vm;
            sr_d5_process.guest_env = layout.env_object;
            sr_d5_process.guest_vm = layout.vm_object;
            __atomic_store_n(&sr_d5_process.ready, 1, __ATOMIC_RELEASE);
        } else if (allocation != 0) sr_rt_heap_free(allocation);
    } else {
        /* A library built with more JNI functions than the first one adds them. */
        uint8_t *window = sr_d5_window();
        uint8_t *env_table = window + sr_d5_get32(window + sr_d5_process.guest_env, 0);
        uint8_t *vm_table = window + sr_d5_get32(window + sr_d5_process.guest_vm, 0);
        for (uint32_t slot = 0; slot < SR_JNI_TABLE_SLOTS; ++slot)
            if (env_slots[slot] != 0 && sr_d5_get32(env_table, 4U * slot) == 0)
                sr_d5_put32(env_table, 4U * slot, env_slots[slot]);
        for (uint32_t slot = 0; slot < SR_JAVA_VM_TABLE_SLOTS; ++slot)
            if (vm_slots[slot] != 0 && sr_d5_get32(vm_table, 4U * slot) == 0)
                sr_d5_put32(vm_table, 4U * slot, vm_slots[slot]);
    }
    pthread_mutex_unlock(&sr_d5_process_lock);
    if (status == 0) sr_d5_jni = (struct sr_d5_jni_state){.env = env, .vm = vm};
    return status;
}

int32_t sr_rt_export_jni(const struct sr_runtime_tables *tables,
                         uint32_t target_rva, enum sr_d5_jni_entry_kind kind,
                         void *env, void *object, uintptr_t value,
                         const struct sr_d5_jni_slot *slots, uint32_t slot_count) {
    if (kind != SR_D5_JNI_INFO && kind != SR_D5_JNI_PROCESS) return -1;
    if (sr_rt_enter(tables) != 0) return -1;
    struct sr_d5_jni_state previous = sr_d5_jni;
    sr_marshal_local_frame_push();
    void *direct_host = NULL;
    uint32_t direct_guest = 0;
    size_t direct_size = 0;
    uint32_t self = sr_marshal_handle_create(
        object, SR_HANDLE_JOBJECT, SR_LIFETIME_JNI_LOCAL);
    if (object != NULL && self == 0) goto failure;
    if (sr_d5_jni_prepare(env, slots, slot_count) != 0) goto failure;
    uint32_t third = (uint32_t)value;
    if (kind == SR_D5_JNI_PROCESS) {
        void *buffer = (void *)value;
        uint32_t token = sr_marshal_handle_create(
            buffer, SR_HANDLE_JOBJECT, SR_LIFETIME_JNI_LOCAL);
        if (buffer != NULL && token == 0) goto failure;
        third = token;
        typedef void *(*address_fn)(void *, void *);
        typedef int64_t (*capacity_fn)(void *, void *);
        address_fn address = (address_fn)sr_d5_jni_function(env, 230);
        capacity_fn capacity = (capacity_fn)sr_d5_jni_function(env, 231);
        if (buffer != NULL && (address == NULL || capacity == NULL)) goto failure;
        if (buffer != NULL) {
            int64_t count = capacity(env, buffer);
            direct_host = address(env, buffer);
            if (count < 0 || (uint64_t)count > UINT32_MAX ||
                (count != 0 && direct_host == NULL)) goto failure;
            direct_size = (size_t)count;
            if (direct_size != 0) {
                direct_guest = sr_rt_heap_malloc(direct_size);
                if (direct_guest == 0 || !sr_rt_window_writable(direct_guest, direct_size))
                    goto failure;
                memcpy(sr_d5_window() + direct_guest, direct_host, direct_size);
            }
            sr_d5_jni.direct_token = token;
            sr_d5_jni.direct_guest = direct_guest;
        }
    }
    {
        uint32_t arguments[4] = {sr_d5_process.guest_env, self, third, 0};
        uint32_t result[2] = {0, 0};
        int status = sr_d5_call(tables, target_rva, arguments, result);
        if (status != 0) goto failure;
        if (direct_size != 0)
            memcpy(direct_host, sr_d5_window() + direct_guest, direct_size);
        if (direct_guest != 0) sr_rt_heap_free(direct_guest);
        sr_d5_jni = previous;
        sr_marshal_local_frame_pop();
        return (int32_t)result[0];
    }
failure:
    if (direct_guest != 0) sr_rt_heap_free(direct_guest);
    sr_d5_jni = previous;
    sr_marshal_local_frame_pop();
    return -1;
}

/* JNI arguments are decoded from ARM32 words, never passed as an LP64 va_list.
 * JNI's A calls consume the same eight-byte jvalue union on both architectures. */
union sr_d5_jvalue {
    uint8_t z; int8_t b; uint16_t c; int16_t s; int32_t i;
    int64_t j; float f; double d; void *l;
};
_Static_assert(sizeof(union sr_d5_jvalue) == 8, "JNI jvalue ABI");
#define SR_D5_METHOD_ARGS 32U
struct sr_d5_method {
    void *host;
    uint32_t token;
    uint8_t count;
    char result;
    char arguments[SR_D5_METHOD_ARGS];
};
#define SR_D5_MEMBER_CAPACITY 4096U
static struct sr_d5_method sr_d5_methods[SR_D5_MEMBER_CAPACITY];
static pthread_mutex_t sr_d5_method_lock = PTHREAD_MUTEX_INITIALIZER;

/* Field IDs retain their lookup type and instance/static mode. A field handle
 * is never an untyped host pointer that can be passed to an arbitrary accessor. */
struct sr_d5_field { void *host; uint32_t token; char type; uint8_t is_static; };
static struct sr_d5_field sr_d5_fields[SR_D5_MEMBER_CAPACITY];
static pthread_mutex_t sr_d5_field_lock = PTHREAD_MUTEX_INITIALIZER;

static uint32_t sr_d5_field_token(void *host, char type, uint8_t is_static) {
    uint32_t token = 0;
    pthread_mutex_lock(&sr_d5_field_lock);
    for (unsigned i = 0; i < SR_D5_MEMBER_CAPACITY; ++i) {
        struct sr_d5_field *record = &sr_d5_fields[i];
        if (record->token != 0) {
            if (record->host == host && record->type == type && record->is_static == is_static) {
                token = record->token;
                break;
            }
            continue;
        }
        *record = (struct sr_d5_field){.host = host, .type = type, .is_static = is_static};
        token = sr_marshal_handle_create(record, SR_HANDLE_JFIELD_ID, SR_LIFETIME_PROCESS);
        record->token = token;
        break;
    }
    pthread_mutex_unlock(&sr_d5_field_lock);
    return token;
}

/* Android does not compare the accessor with the field's type. */
static const struct sr_d5_field *sr_d5_field_resolve(uint32_t token, uint8_t is_static) {
    const struct sr_d5_field *field = sr_marshal_handle_resolve(token, SR_HANDLE_JFIELD_ID);
    uintptr_t address = (uintptr_t)field, base = (uintptr_t)sr_d5_fields;
    if (address < base || address - base >= sizeof(sr_d5_fields) ||
        (address - base) % sizeof(*field) != 0) return NULL;
    return field->token == token && field->host != NULL &&
           field->is_static == is_static ? field : NULL;
}

static const char *sr_d5_guest_string(uint32_t address) {
    if (address == 0) return NULL;
    for (uint64_t at = address; at <= UINT32_MAX;) {
        uint32_t span = SR_WINDOW_GRANULE - ((uint32_t)at & (SR_WINDOW_GRANULE - 1));
        if (!sr_rt_window_readable((uint32_t)at, span)) return NULL;
        if (memchr(sr_d5_window() + at, 0, span) != NULL)
            return (const char *)sr_d5_window() + address;
        at += span;
    }
    return NULL;
}

static int sr_d5_descriptor_type(const char **cursor, char *type, int result) {
    const char *p = *cursor;
    char value = *p++;
    if (value == '[') {
        while (*p == '[') ++p;
        char component;
        if (sr_d5_descriptor_type(&p, &component, 0) != 0) return EINVAL;
        value = 'L';
    } else if (value == 'L') {
        const char *start = p;
        while (*p != 0 && *p != ';') ++p;
        if (*p != ';' || p == start) return EINVAL;
        ++p;
    } else if (value == 0 || strchr("ZBCSIJFD", value) == NULL) {
        if (!result || value != 'V') return EINVAL;
    }
    *type = value;
    *cursor = p;
    return 0;
}

static int sr_d5_method_descriptor(const char *descriptor, struct sr_d5_method *method) {
    if (descriptor == NULL || *descriptor++ != '(') return EINVAL;
    while (*descriptor != ')') {
        if (method->count == SR_D5_METHOD_ARGS ||
            sr_d5_descriptor_type(&descriptor, &method->arguments[method->count], 0) != 0)
            return EINVAL;
        ++method->count;
    }
    ++descriptor;
    if (sr_d5_descriptor_type(&descriptor, &method->result, 1) != 0 || *descriptor != 0)
        return EINVAL;
    return 0;
}

static uint32_t sr_d5_method_token(void *host, const struct sr_d5_method *parsed) {
    uint32_t token = 0;
    pthread_mutex_lock(&sr_d5_method_lock);
    for (unsigned i = 0; i < SR_D5_MEMBER_CAPACITY; ++i) {
        struct sr_d5_method *record = &sr_d5_methods[i];
        if (record->token != 0) {
            if (record->host == host && record->count == parsed->count &&
                record->result == parsed->result &&
                memcmp(record->arguments, parsed->arguments, parsed->count) == 0) {
                token = record->token;
                break;
            }
            continue;
        }
        *record = *parsed;
        record->host = host;
        token = sr_marshal_handle_create(record, SR_HANDLE_JMETHOD_ID, SR_LIFETIME_PROCESS);
        record->token = token;
        break;
    }
    pthread_mutex_unlock(&sr_d5_method_lock);
    return token;
}

/* Android runs the method whatever Call<Type>Method names; its own type decides. */
static const struct sr_d5_method *sr_d5_method_resolve(uint32_t token) {
    const struct sr_d5_method *method = sr_marshal_handle_resolve(token, SR_HANDLE_JMETHOD_ID);
    uintptr_t address = (uintptr_t)method, base = (uintptr_t)sr_d5_methods;
    if (address < base || address - base >= sizeof(sr_d5_methods) ||
        (address - base) % sizeof(*method) != 0) return NULL;
    return method->token == token && method->host != NULL ? method : NULL;
}

static int sr_d5_argument_word(struct sr_marshal_frame *frame, uint32_t word,
                               uint32_t *value) {
    if (word < 4) { *value = frame->core[word]; return 0; }
    uint64_t address = (uint64_t)frame->guest_sp + 4U * (word - 4);
    if (address > UINT32_MAX || !sr_rt_window_readable(address, 4)) return EINVAL;
    *value = sr_d5_get32(sr_d5_window() + address, 0);
    return 0;
}

/* Instance (95..112) and static (145..162) accessors share one layout: the
 * receiver is an object or a class, followed by the field ID and value. */
static int sr_d5_instance_field(struct sr_marshal_frame *frame, uint32_t slot,
                                 void *env, void *function, void *object) {
    uint8_t is_static = slot >= 145;
    uint32_t getter = is_static ? 145 : 95, setter_base = is_static ? 154 : 104;
    int setter = slot >= setter_base;
    char type = "LZBCSIJFD"[slot - (setter ? setter_base : getter)];
    const struct sr_d5_field *field = sr_d5_field_resolve(frame->core[2], is_static);
    /* The class of a static access is ignored, even a released one. */
    if ((object == NULL && !is_static) || field == NULL) return EINVAL;
    if (field->type != type) {
        int wide = type == 'J' || type == 'D', field_wide = field->type == 'J' || field->type == 'D';
        if (setter && (wide != field_wide || (type == 'L') != (field->type == 'L'))) return EINVAL;
        type = field->type;
        function = sr_d5_jni_function(env, (setter ? setter_base : getter) +
                                      (uint32_t)(strchr("LZBCSIJFD", type) - "LZBCSIJFD"));
        if (function == NULL) return EINVAL;
    }
    uint32_t low = 0, high = 0;
    if (setter) {
        /* Fixed-prototype ARM32 JNI uses the base AAPCS. Wide arguments skip
         * r3 and start at the aligned stack; float is a single raw core word. */
        unsigned word = type == 'J' || type == 'D' ? 4 : 3;
        if (sr_d5_argument_word(frame, word, &low) != 0 ||
            (word == 4 && sr_d5_argument_word(frame, 5, &high) != 0)) return EINVAL;
    }
    uint64_t bits = low | ((uint64_t)high << 32);
    switch (type) {
    case 'L': {
        if (setter) {
            void *value = sr_d5_jni_resolve(low, NULL);
            if (low != 0 && value == NULL) return EINVAL;
            ((void (*)(void *, void *, void *, void *))function)(env, object, field->host, value);
        } else {
            void *value = ((void *(*)(void *, void *, void *))function)(env, object, field->host);
            frame->result[0] = sr_d5_jni_local(value, SR_HANDLE_JOBJECT);
            if (value != NULL && frame->result[0] == 0) return ENOMEM;
        }
        return 0;
    }
#define SR_D5_INTEGER_FIELD(tag, native_type) \
    case tag: \
        if (setter) ((void (*)(void *, void *, void *, native_type))function)( \
            env, object, field->host, (native_type)low); \
        else frame->result[0] = (uint32_t)((native_type (*)(void *, void *, void *))function)( \
            env, object, field->host); \
        return 0
    SR_D5_INTEGER_FIELD('Z', uint8_t);
    SR_D5_INTEGER_FIELD('B', int8_t);
    SR_D5_INTEGER_FIELD('C', uint16_t);
    SR_D5_INTEGER_FIELD('S', int16_t);
    SR_D5_INTEGER_FIELD('I', int32_t);
#undef SR_D5_INTEGER_FIELD
#define SR_D5_BITS_FIELD(tag, native_type, width) \
    case tag: { \
        native_type value; \
        if (setter) { \
            memcpy(&value, &bits, width); \
            ((void (*)(void *, void *, void *, native_type))function)(env, object, field->host, value); \
        } else { \
            value = ((native_type (*)(void *, void *, void *))function)(env, object, field->host); \
            bits = 0; memcpy(&bits, &value, width); \
            frame->result[0] = (uint32_t)bits; frame->result[1] = (uint32_t)(bits >> 32); \
        } \
        return 0; \
    }
    SR_D5_BITS_FIELD('J', int64_t, 8);
    SR_D5_BITS_FIELD('F', float, 4);
    SR_D5_BITS_FIELD('D', double, 8);
#undef SR_D5_BITS_FIELD
    default: return EINVAL;
    }
}

/* `first` is the ARM32 argument word holding the first Java argument (or the
 * va_list/jvalue pointer): 3 for instance/static calls, 4 for nonvirtual. */
static int sr_d5_method_arguments(struct sr_marshal_frame *frame,
                                  const struct sr_d5_method *method, uint32_t variant,
                                  uint32_t first,
                                  union sr_d5_jvalue values[SR_D5_METHOD_ARGS]) {
    uint32_t word = first;
    uint32_t cursor = 0;
    if (variant != 0 && sr_d5_argument_word(frame, first, &cursor) != 0) return EINVAL;
    memset(values, 0, SR_D5_METHOD_ARGS * sizeof(*values));
    for (unsigned i = 0; i < method->count; ++i) {
        char type = method->arguments[i];
        int wide = type == 'J' || type == 'D' || (type == 'F' && variant != 2);
        uint32_t low = 0, high = 0;
        if (variant == 0) {
            if (wide) word = (word + 1) & ~1U;
            if (sr_d5_argument_word(frame, word++, &low) != 0 ||
                (wide && sr_d5_argument_word(frame, word++, &high) != 0)) return EINVAL;
        } else {
            uint64_t address = cursor;
            if (variant == 1 && wide) address = (address + 7) & ~UINT64_C(7);
            unsigned size = variant == 2 || wide ? 8 : 4;
            if (cursor == 0 || address > UINT32_MAX ||
                address + size > UINT32_MAX || !sr_rt_window_readable(address, size)) return EINVAL;
            low = sr_d5_get32(sr_d5_window() + address, 0);
            if (wide) high = sr_d5_get32(sr_d5_window() + address, 4);
            cursor = (uint32_t)address + size;
        }
        uint64_t bits = low | ((uint64_t)high << 32);
        switch (type) {
        case 'L':
            values[i].l = sr_d5_jni_resolve(low, NULL);
            if (low != 0 && values[i].l == NULL) return EINVAL;
            break;
        case 'Z': values[i].z = low; break;
        case 'B': values[i].b = low; break;
        case 'C': values[i].c = low; break;
        case 'S': values[i].s = low; break;
        case 'I': values[i].i = low; break;
        case 'J': memcpy(&values[i].j, &bits, 8); break;
        case 'D': memcpy(&values[i].d, &bits, 8); break;
        case 'F':
            if (variant == 2) memcpy(&values[i].f, &low, 4);
            else { double promoted; memcpy(&promoted, &bits, 8); values[i].f = promoted; }
            break;
        default: return EINVAL;
        }
    }
    return 0;
}

/* Check the Java runtime type before invoking an array-only host entry. Local
 * class references are released immediately and never retained across threads. */
static int sr_d5_array_type(void *env, void *object, const char *descriptor) {
    void *find = sr_d5_jni_function(env, 6), *instance = sr_d5_jni_function(env, 32);
    void *release = sr_d5_jni_function(env, 23);
    if (object == NULL || find == NULL || instance == NULL || release == NULL) return -1;
    void *clazz = ((void *(*)(void *, const char *))find)(env, descriptor);
    if (clazz == NULL) return -1;
    uint8_t matches = ((uint8_t (*)(void *, void *, void *))instance)(env, object, clazz);
    ((void (*)(void *, void *))release)(env, clazz);
    return matches != 0;
}

static int sr_d5_array(struct sr_marshal_frame *frame, uint32_t slot,
                       void *env, void *function, void *object) {
    static const char types[] = "ZBCSIJFD";
    static const uint8_t widths[] = {1, 1, 2, 2, 4, 8, 4, 8};
    void *length_fn = sr_d5_jni_function(env, 171);
    void *exception_fn = sr_d5_jni_function(env, 228);
    if (object == NULL || length_fn == NULL || exception_fn == NULL) return EINVAL;
    /* Preserve an already pending Java exception without issuing unsafe JNI. */
    if (((uint8_t (*)(void *))exception_fn)(env)) return 0;
    unsigned index = slot == 171 ? 0 : (slot - 199) % 8;
    int match = 0;
    for (unsigned i = index; i < (slot == 171 ? 9U : index + 1); ++i) {
        char descriptor[] = {'[', i < 8 ? types[i] : 0, 0};
        int checked = sr_d5_array_type(env, object,
            i < 8 ? descriptor : "[Ljava/lang/Object;");
        if (checked < 0) return EINVAL;
        if (checked) { match = 1; break; }
    }
    if (!match) return EINVAL;
    int32_t length = ((int32_t (*)(void *, void *))length_fn)(env, object);
    if (length < 0) return EINVAL;
    if (slot == 171) { frame->result[0] = (uint32_t)length; return 0; }
    uint32_t buffer;
    if (sr_d5_argument_word(frame, 4, &buffer) != 0) return EINVAL;
    int32_t start = (int32_t)frame->core[2], count = (int32_t)frame->core[3];
    int setter = slot >= 207;
    /* Let the VM raise its original bounds exception, using a safe host buffer
     * when the invalid range cannot designate any guest memory. */
    int valid = start >= 0 && count >= 0 && (int64_t)start + count <= length;
    uint64_t size = valid ? (uint64_t)(uint32_t)count * widths[index] : 0;
    /* An empty range needs no buffer: games pass null for an empty array. */
    if (size != 0 && (buffer == 0 || size > UINT32_MAX ||
        !(setter ? sr_rt_window_readable(buffer, (uint32_t)size) :
                   sr_rt_window_writable(buffer, (uint32_t)size)))) return EINVAL;
    /* A host allocation keeps native element alignment valid even for an
     * unaligned ARM32 buffer. No LP64 pointer is exposed to translated code. */
    void *native = calloc(1, size ? (size_t)size : 8);
    if (native == NULL) return ENOMEM;
    if (setter && size) memcpy(native, sr_d5_window() + buffer, size);
#define SR_D5_ARRAY_REGION(native_type) \
    ((void (*)(void *, void *, int32_t, int32_t, native_type *))function)( \
        env, object, start, count, (native_type *)native)
    switch (types[index]) {
    case 'Z': SR_D5_ARRAY_REGION(uint8_t); break;
    case 'B': SR_D5_ARRAY_REGION(int8_t); break;
    case 'C': SR_D5_ARRAY_REGION(uint16_t); break;
    case 'S': SR_D5_ARRAY_REGION(int16_t); break;
    case 'I': SR_D5_ARRAY_REGION(int32_t); break;
    case 'J': SR_D5_ARRAY_REGION(int64_t); break;
    case 'F': SR_D5_ARRAY_REGION(float); break;
    case 'D': SR_D5_ARRAY_REGION(double); break;
    }
#undef SR_D5_ARRAY_REGION
    if (!setter && size && !((uint8_t (*)(void *))exception_fn)(env))
        memcpy(sr_d5_window() + buffer, native, size);
    free(native);
    return 0;
}

/* ---- Universal JNI surface ----------------------------------------------- */

#define SR_D5_SURFACE_CAPACITY 16U
#define SR_D5_NATIVE_WORDS 64U
#define SR_D5_STAGED_CAPACITY 16U
#define SR_D5_COPY_MAGIC UINT32_C(0x314a5253)  /* "SRJ1" */
#define SR_D5_COPY_HEADER 16U
#define SR_D5_COPY_UTF16 8U
#define SR_D5_COPY_UTF8 9U

static struct sr_d5_surface *sr_d5_surfaces[SR_D5_SURFACE_CAPACITY];
static uint32_t sr_d5_surface_count;
/* Java-owned direct buffers live outside the guest window. They are staged
 * for the current native entry and written back when it returns. */
struct sr_d5_staged { void *host; uint32_t guest, size; };
static _Thread_local struct sr_d5_staged sr_d5_staged[SR_D5_STAGED_CAPACITY];
static _Thread_local uint32_t sr_d5_staged_count;
static _Thread_local uint32_t sr_d5_native_depth;

void sr_rt_export_surface_register(struct sr_d5_surface *surface) {
    if (surface == NULL || (surface->native_count != 0 && surface->natives == NULL) ||
        (surface->slot_count != 0 && surface->slots == NULL)) sr_d5_fail();
    pthread_mutex_lock(&sr_d5_process_lock);
    int known = 0;
    for (uint32_t i = 0; i < sr_d5_surface_count; ++i) known |= sr_d5_surfaces[i] == surface;
    if (!known) {
        if (sr_d5_surface_count == SR_D5_SURFACE_CAPACITY) sr_d5_fail();
        sr_d5_surfaces[sr_d5_surface_count++] = surface;
    }
    pthread_mutex_unlock(&sr_d5_process_lock);
}

static int sr_d5_process_bind(void *env) {
    if (__atomic_load_n(&sr_d5_process.bound, __ATOMIC_ACQUIRE)) return 0;
    struct sr_d5_surface *owner = NULL;
    pthread_mutex_lock(&sr_d5_process_lock);
    for (uint32_t i = 0; i < sr_d5_surface_count && owner == NULL; ++i)
        if (sr_d5_surfaces[i]->slot_count != 0) owner = sr_d5_surfaces[i];
    pthread_mutex_unlock(&sr_d5_process_lock);
    struct sr_d5_jni_state saved = sr_d5_jni;
    int status = owner == NULL ? ENOENT : sr_rt_enter(owner->tables) != 0 ? EINVAL :
        sr_d5_jni_prepare(env, owner->slots, owner->slot_count);
    sr_d5_jni = saved;
    if (status == 0) __atomic_store_n(&sr_d5_process.bound, 1, __ATOMIC_RELEASE);
    else sr_rt_log(SR_LOG_ERROR, "JNI facade bind failed: error=%d", status);
    return status;
}

/* The calling thread's own environment, or null when the VM does not know the
 * thread. A thread's environment does not change until it detaches. */
static void *sr_d5_host_env(void) {
    void *env = NULL;
    int32_t (*get_env)(void *, void **, int32_t) = sr_d5_jni_function(sr_d5_process.vm, 6);
    return get_env != NULL && get_env(sr_d5_process.vm, &env, 0x10006) == 0 ? env : NULL;
}

/* A thread the VM already knows may use JNI outside any native entry, with a
 * JNIEnv the game kept. This lasts until the guest detaches the thread. */
static void sr_d5_thread_adopt(void *env) {
    sr_d5_jni = (struct sr_d5_jni_state){.env = env, .vm = sr_d5_process.vm, .attached = 1};
    sr_marshal_local_frame_push();
}

static void sr_d5_scope_enter(void *env, struct sr_d5_jni_state *previous, uint32_t *mark) {
    *previous = sr_d5_jni;
    sr_d5_jni = (struct sr_d5_jni_state){.env = env, .vm = sr_d5_process.vm};
    *mark = sr_d5_staged_count;
    ++sr_d5_native_depth;
    sr_marshal_local_frame_push();
}

static void sr_d5_scope_leave(const struct sr_d5_jni_state *previous, uint32_t mark) {
    while (sr_d5_staged_count > mark) {
        struct sr_d5_staged *item = &sr_d5_staged[--sr_d5_staged_count];
        if (item->size != 0) memcpy(item->host, sr_d5_window() + item->guest, item->size);
        sr_rt_heap_free(item->guest);
    }
    sr_marshal_local_frame_pop();
    --sr_d5_native_depth;
    sr_d5_jni = *previous;
}

/* Arguments of a host-to-guest native call are owned by the Java caller.
 * Global backing lets the guest hand them to another attached thread. */
static uint32_t sr_d5_jni_borrow(void *object, enum sr_marshal_handle_kind kind) {
    if (object == NULL) return 0;
    void *env = sr_d5_jni.env;
    void *(*retain)(void *, void *) = sr_d5_jni_function(env, 21);
    if (retain == NULL || sr_d5_jni.vm == NULL) return 0;
    void *backing = retain(env, object);
    if (backing == NULL) return 0;
    uint32_t token = sr_marshal_handle_create_managed(backing, kind, SR_LIFETIME_JNI_LOCAL,
        sr_d5_jni_delete_global, sr_d5_jni.vm);
    if (token == 0) sr_d5_jni_delete_global(sr_d5_jni.vm, backing);
    return token;
}

static int sr_d5_result_local(struct sr_marshal_frame *frame, void *result,
                              enum sr_marshal_handle_kind kind) {
    frame->result[0] = sr_d5_jni_local(result, kind);
    return result != NULL && frame->result[0] == 0 ? ENOMEM : 0;
}

static int sr_d5_direct_address(struct sr_marshal_frame *frame) {
    void *env = sr_d5_jni.env;
    void *object = sr_d5_jni_resolve(frame->core[1], NULL);
    void *address_fn = sr_d5_jni_function(env, 230), *capacity_fn = sr_d5_jni_function(env, 231);
    if (object == NULL || address_fn == NULL || capacity_fn == NULL) return EINVAL;
    uint8_t *host = ((void *(*)(void *, void *))address_fn)(env, object);
    if (host == NULL) return 0;  /* not a direct buffer: JNI reports NULL */
    int64_t capacity = ((int64_t (*)(void *, void *))capacity_fn)(env, object);
    if (capacity < 0 || (uint64_t)capacity > UINT32_MAX) return EINVAL;
    uintptr_t base = (uintptr_t)sr_d5_window(), address = (uintptr_t)host;
    if (base != 0 && address >= base && address - base <= UINT32_MAX - (uint64_t)capacity) {
        /* A guest NewDirectByteBuffer: already guest memory. */
        frame->result[0] = (uint32_t)(address - base);
        return 0;
    }
    for (uint32_t i = 0; i < sr_d5_staged_count; ++i)
        if (sr_d5_staged[i].host == host) { frame->result[0] = sr_d5_staged[i].guest; return 0; }
    if (sr_d5_native_depth == 0 || sr_d5_staged_count == SR_D5_STAGED_CAPACITY) return EINVAL;
    uint32_t size = (uint32_t)capacity;
    uint32_t guest = sr_rt_heap_malloc(size ? size : 1);
    if (guest == 0) return ENOMEM;
    if (!sr_rt_window_writable(guest, size ? size : 1)) { sr_rt_heap_free(guest); return ERANGE; }
    if (size != 0) memcpy(sr_d5_window() + guest, host, size);
    sr_d5_staged[sr_d5_staged_count++] = (struct sr_d5_staged){host, guest, size};
    frame->result[0] = guest;
    return 0;
}

/* Element copies (Get*ArrayElements, Get*Critical, GetStringChars) carry a
 * header so that release validates ownership, element type and count. */
static uint32_t sr_d5_copy_alloc(uint32_t type, uint32_t count, uint32_t width) {
    uint64_t size = (uint64_t)count * width;
    if (size > UINT32_MAX - SR_D5_COPY_HEADER) return 0;
    uint32_t total = (uint32_t)size + SR_D5_COPY_HEADER;
    uint32_t guest = sr_rt_heap_malloc(total);
    if (guest == 0) return 0;
    if (!sr_rt_window_writable(guest, total)) { sr_rt_heap_free(guest); return 0; }
    uint8_t *bytes = sr_d5_window() + guest;
    sr_d5_put32(bytes, 0, SR_D5_COPY_MAGIC);
    sr_d5_put32(bytes, 4, type);
    sr_d5_put32(bytes, 8, count);
    sr_d5_put32(bytes, 12, 0);
    return guest + SR_D5_COPY_HEADER;
}

static int sr_d5_copy_find(uint32_t data, uint32_t *type, uint32_t *count) {
    if (data < SR_D5_COPY_HEADER ||
        !sr_rt_window_readable(data - SR_D5_COPY_HEADER, SR_D5_COPY_HEADER)) return EINVAL;
    const uint8_t *bytes = sr_d5_window() + data - SR_D5_COPY_HEADER;
    if (sr_d5_get32(bytes, 0) != SR_D5_COPY_MAGIC) return EINVAL;
    *type = sr_d5_get32(bytes, 4);
    *count = sr_d5_get32(bytes, 8);
    return 0;
}

static void sr_d5_copy_free(uint32_t data) {
    sr_d5_put32(sr_d5_window() + data - SR_D5_COPY_HEADER, 0, 0);
    sr_rt_heap_free(data - SR_D5_COPY_HEADER);
}

static int sr_d5_elements(struct sr_marshal_frame *frame, uint32_t slot, void *env,
                          void *object) {
    static const char types[] = "ZBCSIJFD";
    static const uint8_t widths[] = {1, 1, 2, 2, 4, 8, 4, 8};
    if (object == NULL) return EINVAL;
    uint32_t type, count;
    if ((slot >= 191 && slot <= 198) || slot == 223) {
        uint32_t data = frame->core[2];
        int32_t mode = (int32_t)frame->core[3];  /* 0, JNI_COMMIT=1, JNI_ABORT=2 */
        if (sr_d5_copy_find(data, &type, &count) != 0 || type > 7 ||
            (slot != 223 && type != slot - 191)) return EINVAL;
        if (mode != 2 && count != 0) {
            void *set = sr_d5_jni_function(env, 207 + type);
            if (set == NULL) return EINVAL;
            ((void (*)(void *, void *, int32_t, int32_t, const void *))set)(
                env, object, 0, (int32_t)count, sr_d5_window() + data);
        }
        if (mode != 1) sr_d5_copy_free(data);
        return 0;
    }
    int found = -1;
    for (unsigned i = slot == 222 ? 0 : slot - 183; i < (slot == 222 ? 8U : slot - 182U); ++i) {
        char descriptor[] = {'[', types[i], 0};
        int matches = sr_d5_array_type(env, object, descriptor);
        if (matches < 0) return EINVAL;
        if (matches) { found = (int)i; break; }
    }
    if (found < 0) return EINVAL;
    type = (uint32_t)found;
    void *length_fn = sr_d5_jni_function(env, 171), *get = sr_d5_jni_function(env, 199 + type);
    if (length_fn == NULL || get == NULL ||
        (frame->core[2] != 0 && !sr_rt_window_writable(frame->core[2], 1))) return EINVAL;
    int32_t length = ((int32_t (*)(void *, void *))length_fn)(env, object);
    if (length < 0) return EINVAL;
    uint32_t data = sr_d5_copy_alloc(type, (uint32_t)length, widths[type]);
    if (data == 0) return ENOMEM;
    if (length != 0)
        ((void (*)(void *, void *, int32_t, int32_t, void *))get)(
            env, object, 0, length, sr_d5_window() + data);
    if (frame->core[2] != 0) sr_d5_window()[frame->core[2]] = 1;
    frame->result[0] = data;
    return 0;
}

/* Call<T>Method (34..63), CallNonvirtual<T>Method (64..93) and
 * CallStatic<T>Method (114..143), each in "...", va_list and jvalue forms.
 * All forms are decoded from ARM32 words and issued as the host A form. */
static int sr_d5_call_family(struct sr_marshal_frame *frame, uint32_t slot, void *env,
                             void *receiver) {
    static const char types[] = "LZBCSIJFDV";
    uint32_t base = slot >= 114 ? 114 : slot >= 64 ? 64 : 34;
    uint32_t variant = (slot - base) % 3;
    int nonvirtual = base == 64;
    uint32_t method_word = nonvirtual ? 3 : 2;
    void *clazz = nonvirtual ? sr_d5_jni_resolve(frame->core[2], NULL) : NULL;
    const struct sr_d5_method *method = sr_d5_method_resolve(frame->core[method_word]);
    if (method == NULL) return EINVAL;
    uint32_t type_index = (uint32_t)(strchr(types, method->result) - types);
    void *a_function = sr_d5_jni_function(env, base + 3 * type_index + 2);
    union sr_d5_jvalue values[SR_D5_METHOD_ARGS];
    /* The method knows its class, so Android ignores the class of these calls. */
    if ((receiver == NULL && base != 114) || a_function == NULL ||
        sr_d5_method_arguments(frame, method, variant, method_word + 1, values) != 0)
        return EINVAL;
#define SR_D5_INVOKE(rtype) (nonvirtual ? \
    ((rtype (*)(void *, void *, void *, void *, const union sr_d5_jvalue *))a_function)( \
        env, receiver, clazz, method->host, values) : \
    ((rtype (*)(void *, void *, void *, const union sr_d5_jvalue *))a_function)( \
        env, receiver, method->host, values))
    switch (types[type_index]) {
    case 'L': {
        void *result = SR_D5_INVOKE(void *);
        return sr_d5_result_local(frame, result, SR_HANDLE_JOBJECT);
    }
    case 'Z': frame->result[0] = SR_D5_INVOKE(uint8_t); return 0;
    case 'B': frame->result[0] = (uint32_t)(int32_t)SR_D5_INVOKE(int8_t); return 0;
    case 'C': frame->result[0] = SR_D5_INVOKE(uint16_t); return 0;
    case 'S': frame->result[0] = (uint32_t)(int32_t)SR_D5_INVOKE(int16_t); return 0;
    case 'I': frame->result[0] = (uint32_t)SR_D5_INVOKE(int32_t); return 0;
    case 'J': {
        uint64_t bits = (uint64_t)SR_D5_INVOKE(int64_t);
        frame->result[0] = (uint32_t)bits; frame->result[1] = (uint32_t)(bits >> 32);
        return 0;
    }
    case 'F': {  /* armeabi-v7a JNI is softfp: a float result is a core word */
        float value = SR_D5_INVOKE(float);
        memcpy(&frame->result[0], &value, 4);
        return 0;
    }
    case 'D': {
        double value = SR_D5_INVOKE(double);
        uint64_t bits;
        memcpy(&bits, &value, 8);
        frame->result[0] = (uint32_t)bits; frame->result[1] = (uint32_t)(bits >> 32);
        return 0;
    }
    case 'V': SR_D5_INVOKE(void); return 0;
    default: return EINVAL;
    }
#undef SR_D5_INVOKE
}

static struct sr_d5_native *sr_d5_native_find(void *env, void *clazz, const char *name,
                                              const char *descriptor) {
    struct sr_d5_native *candidates[8];
    unsigned matches = 0;
    pthread_mutex_lock(&sr_d5_process_lock);
    for (uint32_t s = 0; s < sr_d5_surface_count; ++s) {
        struct sr_d5_surface *surface = sr_d5_surfaces[s];
        for (uint32_t i = 0; i < surface->native_count; ++i) {
            struct sr_d5_native *native = &surface->natives[i];
            if (strcmp(native->name, name) != 0 || strcmp(native->descriptor, descriptor) != 0)
                continue;
            if (matches < 8) candidates[matches] = native;
            ++matches;
        }
    }
    pthread_mutex_unlock(&sr_d5_process_lock);
    if (matches == 1) return candidates[0];
    if (matches == 0 || matches > 8) return NULL;
    /* Overloaded across classes: compare class identity. */
    void *find = sr_d5_jni_function(env, 6), *same = sr_d5_jni_function(env, 24);
    void *release = sr_d5_jni_function(env, 23), *clear = sr_d5_jni_function(env, 17);
    if (find == NULL || same == NULL || release == NULL || clear == NULL) return NULL;
    for (unsigned i = 0; i < matches; ++i) {
        const char *klass = candidates[i]->klass;
        size_t length = strlen(klass);
        if (length < 3 || klass[0] != 'L' || klass[length - 1] != ';') continue;
        char *internal = strndup(klass + 1, length - 2);
        if (internal == NULL) return NULL;
        void *candidate = ((void *(*)(void *, const char *))find)(env, internal);
        free(internal);
        if (candidate == NULL) { ((void (*)(void *))clear)(env); continue; }
        uint8_t equal = ((uint8_t (*)(void *, void *, void *))same)(env, candidate, clazz);
        ((void (*)(void *, void *))release)(env, candidate);
        if (equal) return candidates[i];
    }
    return NULL;
}

/* Unity's Java code names the game's archives with nativeFile, and a file in a later one wins. So
 * the translation that the start settings chose (StartSettings.java) follows each of them. */
static void (*sr_d5_unity_file)(void *, void *, void *);

static void sr_d5_unity_file_translated(void *env, void *player, void *path) {
    const char *language = getenv("ARMPORT_LANGUAGE_ARCHIVE");
    sr_d5_unity_file(env, player, path);
    if (language == NULL || *language == 0) return;
    void *text = ((void *(*)(void *, const char *))sr_d5_jni_function(env, 167))(env, language);
    if (text == NULL) return;
    sr_d5_unity_file(env, player, text);
    ((void (*)(void *, void *))sr_d5_jni_function(env, 23))(env, text);
    sr_rt_log(SR_LOG_INFO, "language archive: %s", language);
}

/* Guest JNINativeMethod rows are ARM32 {name, signature, fnPtr}. Each one
 * must name a DEX-declared native; the host registers its generated entry. */
static int sr_d5_register_natives(struct sr_marshal_frame *frame, void *env, void *function,
                                  void *clazz) {
    uint32_t methods = frame->core[2];
    int32_t count = (int32_t)frame->core[3];
    if (clazz != NULL && count == 0) return 0;
    if (clazz == NULL || count < 0 || count > 4096 ||
        !sr_rt_window_readable(methods, (uint32_t)count * 12U)) return EINVAL;
    struct sr_d5_host_method { const char *name, *signature; void *pointer; };
    struct sr_d5_host_method *host = calloc((size_t)count, sizeof(*host));
    struct sr_d5_native **natives = calloc((size_t)count, sizeof(*natives));
    uint32_t *targets = calloc((size_t)count, sizeof(*targets));
    if (host == NULL || natives == NULL || targets == NULL) {
        free(host); free(natives); free(targets);
        return ENOMEM;
    }
    int32_t status = 0;
    for (int32_t i = 0; i < count; ++i) {
        const uint8_t *row = sr_d5_window() + methods + 12U * (uint32_t)i;
        const char *name = sr_d5_guest_string(sr_d5_get32(row, 0));
        const char *signature = sr_d5_guest_string(sr_d5_get32(row, 4));
        targets[i] = sr_d5_get32(row, 8);
        natives[i] = name != NULL && signature != NULL ?
            sr_d5_native_find(env, clazz, name, signature) : NULL;
        if (natives[i] == NULL || targets[i] == 0) {
            sr_rt_log(SR_LOG_ERROR, "RegisterNatives: undeclared native %s%s",
                      name ? name : "?", signature ? signature : "?");
            status = -1;  /* JNI_ERR */
            break;
        }
        host[i] = (struct sr_d5_host_method){natives[i]->name, natives[i]->descriptor,
                                             (void *)natives[i]->host};
        if (strcmp(name, "nativeFile") == 0 && strcmp(signature, "(Ljava/lang/String;)V") == 0 &&
            strcmp(natives[i]->klass, "Lcom/unity3d/player/UnityPlayer;") == 0) {
            sr_d5_unity_file = (void (*)(void *, void *, void *))natives[i]->host;
            host[i].pointer = (void *)sr_d5_unity_file_translated;
        }
    }
    if (status == 0) {
        for (int32_t i = 0; i < count; ++i)
            __atomic_store_n(&natives[i]->target, targets[i], __ATOMIC_RELEASE);
        status = ((int32_t (*)(void *, void *, const struct sr_d5_host_method *, int32_t))
                  function)(env, clazz, host, count);
        sr_rt_log(SR_LOG_INFO, "RegisterNatives: methods=%d status=%d", count, status);
    }
    free(host); free(natives); free(targets);
    frame->result[0] = (uint32_t)status;
    return 0;
}

/* Call a method of a host object by name, for the runtime's own use. */
static void *sr_d5_host_call(void *env, void *object, const char *name, const char *descriptor,
                             uint32_t slot, int32_t *number) {
    void *clazz = ((void *(*)(void *, void *))sr_d5_jni_function(env, 31))(env, object);
    if (clazz == NULL) return NULL;
    void *method = ((void *(*)(void *, void *, const char *, const char *))
                    sr_d5_jni_function(env, 33))(env, clazz, name, descriptor);
    ((void (*)(void *, void *))sr_d5_jni_function(env, 23))(env, clazz);
    union sr_d5_jvalue none = {0};
    void *function = sr_d5_jni_function(env, slot);
    if (method == NULL) return NULL;
    if (number == NULL)
        return ((void *(*)(void *, void *, void *, const union sr_d5_jvalue *))function)(
            env, object, method, &none);
    *number = ((int32_t (*)(void *, void *, void *, const union sr_d5_jvalue *))function)(
        env, object, method, &none);
    return object;
}

/* The descriptor letter of a java.lang.Class, or 0. Consumes the reference. */
static char sr_d5_class_type(void *env, void *clazz) {
    static const char *const names[] = {"boolean", "byte", "char", "short", "int", "long",
                                        "float", "double", "void"};
    char type = 0;
    void *name = clazz == NULL ? NULL :
        sr_d5_host_call(env, clazz, "getName", "()Ljava/lang/String;", 36, NULL);
    const char *text = name == NULL ? NULL :
        ((const char *(*)(void *, void *, uint8_t *))sr_d5_jni_function(env, 169))(env, name, NULL);
    if (text != NULL) {
        type = 'L';
        for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
            if (strcmp(text, names[i]) == 0) type = "ZBCSIJFDV"[i];
        ((void (*)(void *, void *, const char *))sr_d5_jni_function(env, 170))(env, name, text);
    }
    void (*release)(void *, void *) = sr_d5_jni_function(env, 23);
    if (name != NULL) release(env, name);
    if (clazz != NULL) release(env, clazz);
    return type;
}

/* Unity finds methods with Java reflection and converts the result to an ID.
 * The types an ID needs here come from the reflected member itself. */
static int sr_d5_from_reflected(struct sr_marshal_frame *frame, uint32_t slot, void *env,
                                void *function, void *member) {
    if (member == NULL) return EINVAL;
    void *host = ((void *(*)(void *, void *))function)(env, member);
    if (host == NULL) return 0;
    if (slot == 8) {
        char type = sr_d5_class_type(env, sr_d5_host_call(env, member, "getType",
                                                          "()Ljava/lang/Class;", 36, NULL));
        int32_t modifiers = 0;
        if (type == 0 || sr_d5_host_call(env, member, "getModifiers", "()I", 51, &modifiers) == NULL)
            return EINVAL;
        frame->result[0] = sr_d5_field_token(host, type, (modifiers & 8) != 0);
        return frame->result[0] == 0 ? ENOMEM : 0;
    }
    struct sr_d5_method parsed = {.result = 'V'};
    void *constructor = ((void *(*)(void *, const char *))sr_d5_jni_function(env, 6))(
        env, "java/lang/reflect/Constructor");
    if (constructor == NULL) return EINVAL;
    void (*release)(void *, void *) = sr_d5_jni_function(env, 23);
    uint8_t constructs = ((uint8_t (*)(void *, void *, void *))sr_d5_jni_function(env, 32))(
        env, member, constructor);
    release(env, constructor);
    if (!constructs)
        parsed.result = sr_d5_class_type(env, sr_d5_host_call(env, member, "getReturnType",
                                                              "()Ljava/lang/Class;", 36, NULL));
    void *types = sr_d5_host_call(env, member, "getParameterTypes", "()[Ljava/lang/Class;", 36, NULL);
    if (parsed.result == 0 || types == NULL) return EINVAL;
    int32_t count = ((int32_t (*)(void *, void *))sr_d5_jni_function(env, 171))(env, types);
    int status = count < 0 || count > (int32_t)SR_D5_METHOD_ARGS ? EINVAL : 0;
    for (int32_t i = 0; status == 0 && i < count; ++i) {
        parsed.arguments[i] = sr_d5_class_type(env, ((void *(*)(void *, void *, int32_t))
            sr_d5_jni_function(env, 173))(env, types, i));
        if (parsed.arguments[i] == 0) status = EINVAL;
    }
    release(env, types);
    if (status != 0) return status;
    parsed.count = (uint8_t)count;
    frame->result[0] = sr_d5_method_token(host, &parsed);
    return frame->result[0] == 0 ? ENOMEM : 0;
}

/* The remaining JNIEnv functions. `object` is the resolved second argument;
 * slots whose second argument is a value resolve their own operands. */
static int sr_d5_jni_generic(struct sr_marshal_frame *frame, uint32_t slot, void *env,
                             void *function, void *object) {
    const uint32_t *core = frame->core;
    int value_first = slot == 18 || slot == 19 || slot == 26 || slot == 163 || slot == 172 ||
                      (slot >= 175 && slot <= 182) || slot == 219 || slot == 229;
    if (slot == 232 && object == NULL) return 0;  /* JNIInvalidRefType */
    if (!value_first && core[1] != 0 && object == NULL) return EINVAL;
    if ((slot >= 183 && slot <= 198) || slot == 222 || slot == 223)
        return sr_d5_elements(frame, slot, env, object);
    if (slot >= 175 && slot <= 182) {  /* New<Type>Array(jsize) */
        if ((int32_t)core[1] < 0) return EINVAL;
        return sr_d5_result_local(frame,
            ((void *(*)(void *, int32_t))function)(env, (int32_t)core[1]), SR_HANDLE_JOBJECT);
    }
    switch (slot) {
    case 10:  /* GetSuperclass */
        if (object == NULL) return EINVAL;
        return sr_d5_result_local(frame, ((void *(*)(void *, void *))function)(env, object),
                                  SR_HANDLE_JCLASS);
    case 11: case 24: case 32: {  /* IsAssignableFrom, IsSameObject, IsInstanceOf */
        void *other = sr_d5_jni_resolve(core[2], NULL);
        if ((core[2] != 0 && other == NULL) || (slot == 11 && object == NULL) ||
            (slot != 24 && other == NULL)) return EINVAL;
        frame->result[0] = ((uint8_t (*)(void *, void *, void *))function)(env, object, other);
        return 0;
    }
    case 13: case 164: case 216: case 217: case 218:
        /* Throw, GetStringLength, UnregisterNatives, MonitorEnter, MonitorExit */
        if (object == NULL) return EINVAL;
        frame->result[0] = (uint32_t)((int32_t (*)(void *, void *))function)(env, object);
        return 0;
    case 14: {  /* ThrowNew */
        const char *message = sr_d5_guest_string(core[2]);
        if (object == NULL || (core[2] != 0 && message == NULL)) return EINVAL;
        frame->result[0] = (uint32_t)((int32_t (*)(void *, void *, const char *))function)(
            env, object, message);
        return 0;
    }
    case 18: {  /* FatalError */
        const char *message = sr_d5_guest_string(core[1]);
        sr_rt_log(SR_LOG_ERROR, "guest JNI FatalError: %s", message ? message : "(invalid)");
        ((void (*)(void *, const char *))function)(env, message ? message : "guest FatalError");
        return 0;
    }
    case 19:  /* PushLocalFrame */
        if ((int32_t)core[1] < 0) { frame->result[0] = (uint32_t)-1; return 0; }
        sr_marshal_local_frame_push();
        frame->result[0] = 0;
        return 0;
    case 20: {  /* PopLocalFrame: the kept reference moves to the outer frame */
        enum sr_marshal_handle_kind kind = SR_HANDLE_JOBJECT;
        void *kept = sr_d5_jni_resolve(core[1], &kind), *global = NULL;
        void *(*retain)(void *, void *) = sr_d5_jni_function(env, 21);
        if (kept != NULL && (retain == NULL || (global = retain(env, kept)) == NULL)) return ENOMEM;
        sr_marshal_local_frame_pop();
        frame->result[0] = 0;
        if (global == NULL) return 0;
        frame->result[0] = sr_marshal_handle_create_managed(global, kind, SR_LIFETIME_JNI_LOCAL,
            sr_d5_jni_delete_global, sr_d5_jni.vm);
        if (frame->result[0] == 0) { sr_d5_jni_delete_global(sr_d5_jni.vm, global); return ENOMEM; }
        return 0;
    }
    case 26:  /* EnsureLocalCapacity: guest references are not host locals */
        frame->result[0] = 0;
        return 0;
    case 27:  /* AllocObject */
        if (object == NULL) return EINVAL;
        return sr_d5_result_local(frame, ((void *(*)(void *, void *))function)(env, object),
                                  SR_HANDLE_JOBJECT);
    case 28: case 29: case 30: {  /* NewObject, NewObjectV, NewObjectA */
        const struct sr_d5_method *method = sr_d5_method_resolve(core[2]);
        void *a_function = sr_d5_jni_function(env, 30);
        union sr_d5_jvalue values[SR_D5_METHOD_ARGS];
        if (object == NULL || method == NULL || a_function == NULL ||
            sr_d5_method_arguments(frame, method, slot - 28, 3, values) != 0) return EINVAL;
        return sr_d5_result_local(frame,
            ((void *(*)(void *, void *, void *, const union sr_d5_jvalue *))a_function)(
                env, object, method->host, values), SR_HANDLE_JOBJECT);
    }
    case 163: {  /* NewString(const jchar *, jsize) */
        int32_t length = (int32_t)core[2];
        if (length < 0 || length > 0x3fffffff ||
            (length != 0 && !sr_rt_window_readable(core[1], (uint32_t)length * 2U))) return EINVAL;
        uint16_t *copy = malloc(length ? (size_t)length * 2U : 2U);
        if (copy == NULL) return ENOMEM;
        if (length != 0) memcpy(copy, sr_d5_window() + core[1], (size_t)length * 2U);
        void *result = ((void *(*)(void *, const uint16_t *, int32_t))function)(env, copy, length);
        free(copy);
        return sr_d5_result_local(frame, result, SR_HANDLE_JSTRING);
    }
    case 165: case 224: {  /* GetStringChars, GetStringCritical */
        void *length_fn = sr_d5_jni_function(env, 164), *region = sr_d5_jni_function(env, 220);
        if (object == NULL || length_fn == NULL || region == NULL ||
            (core[2] != 0 && !sr_rt_window_writable(core[2], 1))) return EINVAL;
        int32_t length = ((int32_t (*)(void *, void *))length_fn)(env, object);
        if (length < 0 || length > 0x3ffffffe) return EINVAL;
        uint32_t data = sr_d5_copy_alloc(SR_D5_COPY_UTF16, (uint32_t)length + 1U, 2);
        if (data == 0) return ENOMEM;
        ((void (*)(void *, void *, int32_t, int32_t, void *))region)(
            env, object, 0, length, sr_d5_window() + data);
        memset(sr_d5_window() + data + 2U * (uint32_t)length, 0, 2);
        if (core[2] != 0) sr_d5_window()[core[2]] = 1;
        frame->result[0] = data;
        return 0;
    }
    case 166: case 225: {  /* ReleaseStringChars, ReleaseStringCritical */
        uint32_t type, count;
        if (sr_d5_copy_find(core[2], &type, &count) != 0 || type != SR_D5_COPY_UTF16)
            return EINVAL;
        sr_d5_copy_free(core[2]);
        return 0;
    }
    case 172: {  /* NewObjectArray(jsize, jclass, jobject) */
        void *clazz = sr_d5_jni_resolve(core[2], NULL), *initial = sr_d5_jni_resolve(core[3], NULL);
        if ((int32_t)core[1] < 0 || clazz == NULL || (core[3] != 0 && initial == NULL))
            return EINVAL;
        return sr_d5_result_local(frame, ((void *(*)(void *, int32_t, void *, void *))function)(
            env, (int32_t)core[1], clazz, initial), SR_HANDLE_JOBJECT);
    }
    case 173:  /* GetObjectArrayElement */
        if (object == NULL) return EINVAL;
        return sr_d5_result_local(frame, ((void *(*)(void *, void *, int32_t))function)(
            env, object, (int32_t)core[2]), SR_HANDLE_JOBJECT);
    case 174: {  /* SetObjectArrayElement */
        void *value = sr_d5_jni_resolve(core[3], NULL);
        if (object == NULL || (core[3] != 0 && value == NULL)) return EINVAL;
        ((void (*)(void *, void *, int32_t, void *))function)(env, object, (int32_t)core[2], value);
        return 0;
    }
    case 215:  /* RegisterNatives */
        return sr_d5_register_natives(frame, env, function, object);
    case 219:  /* GetJavaVM */
        if (core[1] == 0 || !sr_rt_window_writable(core[1], 4))
            return EINVAL;
        sr_d5_put32(sr_d5_window() + core[1], 0, sr_d5_process.guest_vm);
        frame->result[0] = 0;
        return 0;
    case 220: case 221: {  /* GetStringRegion, GetStringUTFRegion(jstring, jsize, jsize, buffer) */
        uint32_t buffer;
        int32_t start = (int32_t)core[2], count = (int32_t)core[3];
        void *length_fn = sr_d5_jni_function(env, 164), *exception_fn = sr_d5_jni_function(env, 228);
        if (object == NULL || length_fn == NULL || exception_fn == NULL ||
            sr_d5_argument_word(frame, 4, &buffer) != 0) return EINVAL;
        int32_t length = ((int32_t (*)(void *, void *))length_fn)(env, object);
        /* A bad range leaves the buffer alone: the VM raises its exception. */
        int valid = start >= 0 && count >= 0 && (int64_t)start + count <= length;
        if (valid && count == 0 && buffer == 0) return 0;
        size_t unit = slot == 220 ? 2U : 3U;
        char *temporary = calloc(1, valid ? (size_t)(uint32_t)count * unit + 2U : 2U);
        if (temporary == NULL) return ENOMEM;
        ((void (*)(void *, void *, int32_t, int32_t, void *))function)(
            env, object, start, count, temporary);
        size_t size = slot == 220 ? (size_t)(uint32_t)count * 2U : strlen(temporary) + 1U;
        int status = 0;
        if (valid && size != 0 && !((uint8_t (*)(void *))exception_fn)(env)) {
            if (size > UINT32_MAX || !sr_rt_window_writable(buffer, (uint32_t)size)) status = EINVAL;
            else memcpy(sr_d5_window() + buffer, temporary, size);
        }
        free(temporary);
        return status;
    }
    case 228:  /* ExceptionCheck */
        frame->result[0] = ((uint8_t (*)(void *))function)(env);
        return 0;
    case 229: {  /* NewDirectByteBuffer(void *, jlong): guest memory is host visible */
        uint64_t capacity = core[2] | ((uint64_t)core[3] << 32);
        if (capacity > UINT32_MAX ||
            (capacity != 0 && !sr_rt_window_writable(core[1], (uint32_t)capacity))) return EINVAL;
        return sr_d5_result_local(frame, ((void *(*)(void *, void *, int64_t))function)(
            env, sr_d5_window() + core[1], (int64_t)capacity), SR_HANDLE_JOBJECT);
    }
    case 231: {  /* GetDirectBufferCapacity */
        if (object == NULL) return EINVAL;
        uint64_t value = (uint64_t)((int64_t (*)(void *, void *))function)(env, object);
        frame->result[0] = (uint32_t)value; frame->result[1] = (uint32_t)(value >> 32);
        return 0;
    }
    case 232:  /* GetObjectRefType of the backing reference */
        if (object == NULL) return EINVAL;
        frame->result[0] = (uint32_t)((int32_t (*)(void *, void *))function)(env, object);
        return 0;
    case 5:  /* DefineClass: Android always returns null */
        return 0;
    case 7: case 8:  /* FromReflectedMethod, FromReflectedField */
        return sr_d5_from_reflected(frame, slot, env, function, object);
    case 9: {  /* ToReflectedMethod(jclass, jmethodID, jboolean) */
        const struct sr_d5_method *method = sr_d5_method_resolve(core[2]);
        if (object == NULL || method == NULL) return EINVAL;
        return sr_d5_result_local(frame, ((void *(*)(void *, void *, void *, uint8_t))function)(
            env, object, method->host, (uint8_t)core[3]), SR_HANDLE_JOBJECT);
    }
    case 12: {  /* ToReflectedField(jclass, jfieldID, jboolean) */
        const struct sr_d5_field *field = sr_d5_field_resolve(core[2], core[3] != 0);
        if (object == NULL || field == NULL) return EINVAL;
        return sr_d5_result_local(frame, ((void *(*)(void *, void *, void *, uint8_t))function)(
            env, object, field->host, (uint8_t)core[3]), SR_HANDLE_JOBJECT);
    }
    default:
        sr_rt_log(SR_LOG_ERROR, "JNI unsupported: slot=%u", slot);
        return ENOTSUP;
    }
}

int32_t sr_rt_export_jni_onload(struct sr_d5_surface *surface, uint32_t value,
                                void *vm, void *reserved) {
    (void)reserved;
    void *env = NULL;
    int32_t (*get_env)(void *, void **, int32_t) = sr_d5_jni_function(vm, 6);
    if (surface == NULL || get_env == NULL || get_env(vm, &env, 0x10006) != 0 || env == NULL)
        return -1;
    sr_rt_export_surface_register(surface);
    if (sr_d5_process_bind(env) != 0) return -1;
    sr_attribution_show(env, NULL, NULL);
    if (value == 0) return 0x10006;  /* JNI_VERSION_1_6 */
    uint32_t base = sr_d5_image_base(surface->tables);
    if (sr_rt_enter(surface->tables) != 0 || base == 0 || value > UINT32_MAX - base) return -1;
    struct sr_d5_jni_state previous;
    uint32_t mark;
    sr_d5_scope_enter(env, &previous, &mark);
    uint32_t arguments[4] = {sr_d5_process.guest_vm, 0, 0, 0}, result[2] = {0, 0};
    int status = sr_d5_call_target(surface->tables, base + value, arguments, result);
    sr_d5_scope_leave(&previous, mark);
    if (status != 0) {
        sr_rt_log(SR_LOG_ERROR, "guest JNI_OnLoad failed: status=%d", status);
        return -1;
    }
    sr_rt_log(SR_LOG_INFO, "guest JNI_OnLoad returned 0x%08x", result[0]);
    return (int32_t)result[0];
}

uint64_t sr_rt_export_native(struct sr_d5_surface *surface, uint32_t index, void *env,
                             void *self, const uint64_t *arguments) {
    if (surface == NULL || index >= surface->native_count || env == NULL) sr_d5_fail();
    struct sr_d5_native *native = &surface->natives[index];
    if (sr_d5_process_bind(env) != 0 || sr_rt_enter(surface->tables) != 0) sr_d5_fail();
    uint32_t target = __atomic_load_n(&native->target, __ATOMIC_ACQUIRE);
    if (target == 0 && (native->flags & SR_D5_NATIVE_EXPORTED)) {
        uint32_t base = sr_d5_image_base(surface->tables);
        if (base != 0 && native->value <= UINT32_MAX - base) target = base + native->value;
    }
    if (target == 0) {
        sr_rt_log(SR_LOG_ERROR, "JNI native is unbound: %s->%s%s",
                  native->klass, native->name, native->descriptor);
        sr_d5_fail();
    }
    struct sr_d5_jni_state previous;
    uint32_t mark;
    sr_d5_scope_enter(env, &previous, &mark);
    /* AAPCS32 softfp: r0 env, r1 receiver, then descriptor words; J/D take an
     * even register pair or 8-aligned stack, without back-filling r3. */
    uint32_t words[SR_D5_NATIVE_WORDS] = {0};
    uint32_t word = 2;
    words[0] = sr_d5_process.guest_env;
    words[1] = sr_d5_jni_borrow(self, (native->flags & SR_D5_NATIVE_STATIC) ?
                                SR_HANDLE_JCLASS : SR_HANDLE_JOBJECT);
    const char *cursor = native->descriptor;
    int ok = (self == NULL || words[1] != 0) && *cursor++ == '(';
    for (uint32_t i = 0; ok && *cursor != ')'; ++i) {
        const char *start = cursor;
        char type;
        if (sr_d5_descriptor_type(&cursor, &type, 0) != 0) { ok = 0; break; }
        uint64_t value = arguments[i];
        if (type == 'J' || type == 'D') {
            word = (word + 1) & ~1U;
            if (word + 2 > SR_D5_NATIVE_WORDS) { ok = 0; break; }
            words[word++] = (uint32_t)value;
            words[word++] = (uint32_t)(value >> 32);
        } else if (word + 1 > SR_D5_NATIVE_WORDS) {
            ok = 0;
        } else if (type == 'L') {
            void *reference = (void *)(uintptr_t)value;
            enum sr_marshal_handle_kind kind =
                strncmp(start, "Ljava/lang/String;", 18) == 0 ? SR_HANDLE_JSTRING :
                strncmp(start, "Ljava/lang/Class;", 17) == 0 ? SR_HANDLE_JCLASS : SR_HANDLE_JOBJECT;
            words[word] = sr_d5_jni_borrow(reference, kind);
            if (reference != NULL && words[word] == 0) ok = 0;
            ++word;
        } else {
            words[word++] = (uint32_t)value;
        }
    }
    uint64_t result = 0;
    if (ok) {
        char result_type = cursor[1];
        struct sr_guest_call call = {.target = target};
        memcpy(call.arguments, words, sizeof(call.arguments));
        if (word > 4) {
            call.stack_argument_count = word - 4;
            call.stack_arguments = words + 4;
        }
        int status = sr_rt_call_guest(&call);
        if (status != SR_CALL_OK) {
            sr_rt_log(SR_LOG_ERROR, "JNI native guest call failed: status=%d", status);
            ok = 0;
        } else if (result_type == 'L' || result_type == '[') {
            void *host = sr_d5_jni_resolve(call.result[0], NULL);
            void *(*local)(void *, void *) = sr_d5_jni_function(env, SR_JNI_SLOT_NEW_LOCAL_REF);
            if (call.result[0] != 0 && (host == NULL || local == NULL)) ok = 0;
            else result = (uintptr_t)(host == NULL ? NULL : local(env, host));
        } else {
            result = call.result[0] | ((uint64_t)call.result[1] << 32);
        }
    }
    sr_d5_scope_leave(&previous, mark);
    if (!ok) {
        sr_rt_log(SR_LOG_ERROR, "JNI native entry failed: %s->%s%s",
                  native->klass, native->name, native->descriptor);
        sr_d5_fail();
    }
    return result;
}

static int sr_d5_jni_extra(struct sr_marshal_frame *frame, uint32_t slot) {
    if (slot >= SR_JNI_TABLE_SLOTS) return EINVAL;
    void *env = sr_d5_jni.env;
    void *function = sr_d5_jni_function(env, slot);
    if (function == NULL) return EINVAL;
    uint32_t token = frame->core[1];
    void *object = sr_d5_jni_resolve(token, NULL);
    if ((slot >= 95 && slot <= 112) || (slot >= 145 && slot <= 162))
        return sr_d5_instance_field(frame, slot, env, function, object);
    if (slot == 171 || (slot >= 199 && slot <= 214))
        return sr_d5_array(frame, slot, env, function, object);
    if ((slot >= 34 && slot <= 93) || (slot >= 114 && slot <= 143))
        return sr_d5_call_family(frame, slot, env, object);
    switch (slot) {
    case 4: case 16: case 17: {
        if (slot == 4) frame->result[0] = ((int32_t (*)(void *))function)(env);
        else ((void (*)(void *))function)(env);
        return 0;
    }
    case 6: case 167: {
        if (slot == 167 && token == 0) return 0;  /* NewStringUTF(NULL) is null */
        const char *text = sr_d5_guest_string(token);
        if (text == NULL) return EINVAL;
        void *result = ((void *(*)(void *, const char *))function)(env, text);
        frame->result[0] = sr_d5_jni_local(result,
            slot == 6 ? SR_HANDLE_JCLASS : SR_HANDLE_JSTRING);
        return result != NULL && frame->result[0] == 0 ? ENOMEM : 0;
    }
    case 15: case 31: {
        if (slot == 31 && (token == 0 || object == NULL)) return EINVAL;
        void *result = slot == 15 ? ((void *(*)(void *))function)(env) :
            ((void *(*)(void *, void *))function)(env, object);
        frame->result[0] = sr_d5_jni_local(result,
            slot == 31 ? SR_HANDLE_JCLASS : SR_HANDLE_JOBJECT);
        return result != NULL && frame->result[0] == 0 ? ENOMEM : 0;
    }
    case 33: case 94: case 113: case 144: {
        /* Any Java reference may name a class: a Class object can also be
         * returned by an ordinary method call, e.g. getClass(). */
        void *clazz = object;
        const char *name = sr_d5_guest_string(frame->core[2]);
        const char *descriptor = sr_d5_guest_string(frame->core[3]);
        if (clazz == NULL || name == NULL || descriptor == NULL) return EINVAL;
        int is_method = slot == 33 || slot == 113;
        struct sr_d5_method parsed = {0};
        char type = 0;
        const char *end = descriptor;
        int bad = is_method ? sr_d5_method_descriptor(descriptor, &parsed) != 0 :
            sr_d5_descriptor_type(&end, &type, 0) != 0 || *end != 0;
        void *result = ((void *(*)(void *, void *, const char *, const char *))function)(
            env, clazz, name, descriptor);
        if (bad) return result == NULL ? 0 : EINVAL;  /* the VM raised its exception */
        frame->result[0] = result == NULL ? 0 : is_method ? sr_d5_method_token(result, &parsed) :
            sr_d5_field_token(result, type, slot == 144);
        return result != NULL && frame->result[0] == 0 ? ENOMEM : 0;
    }
    case 168:
        if (object == NULL) return EINVAL;
        frame->result[0] = ((int32_t (*)(void *, void *))function)(env, object);
        return 0;
    case 169: {
        if (token == 0) return 0;  /* GetStringUTFChars(NULL) is null */
        if (object == NULL || (frame->core[2] != 0 && !sr_rt_window_writable(frame->core[2], 1)))
            return EINVAL;
        void *release = sr_d5_jni_function(env, 170);
        if (release == NULL) return EINVAL;
        const char *result = ((const char *(*)(void *, void *, uint8_t *))function)(env, object, NULL);
        if (result == NULL) return 0;
        size_t size = strlen(result) + 1;
        uint32_t guest = size > UINT32_MAX ? 0 : sr_d5_copy_alloc(SR_D5_COPY_UTF8, (uint32_t)size, 1);
        if (guest != 0) memcpy(sr_d5_window() + guest, result, size);
        ((void (*)(void *, void *, const char *))release)(env, object, result);
        if (guest == 0) return ENOMEM;
        if (frame->core[2] != 0) sr_d5_window()[frame->core[2]] = 1;
        frame->result[0] = guest;
        return 0;
    }
    case 170: {
        uint32_t type, count;
        if (frame->core[2] == 0) return 0;
        if (sr_d5_copy_find(frame->core[2], &type, &count) != 0 || type != SR_D5_COPY_UTF8) return EINVAL;
        sr_d5_copy_free(frame->core[2]);
        return 0;
    }
    default: return sr_d5_jni_generic(frame, slot, env, function, object);
    }
}

static int sr_d5_vm_dispatch(struct sr_marshal_frame *frame, uint32_t slot) {
    if (!__atomic_load_n(&sr_d5_process.ready, __ATOMIC_ACQUIRE) ||
        frame->core[0] != sr_d5_process.guest_vm) return EINVAL;
    void *vm = sr_d5_process.vm;
    if (slot == 259) { frame->result[0] = (uint32_t)-1; return 0; }  /* DestroyJavaVM: JNI_ERR */
    void *function = sr_d5_jni_function(vm, slot - 256);
    if (function == NULL) return EINVAL;
    if (slot == 261) {
        frame->result[0] = ((int32_t (*)(void *))function)(vm);
        if (frame->result[0] == 0 && sr_d5_jni.attached) {
            sr_marshal_local_frame_pop();
            sr_d5_jni = (struct sr_d5_jni_state){0};
        }
        return 0;
    }
    uint32_t output = frame->core[1];
    if (output == 0 || !sr_rt_window_writable(output, 4)) return EINVAL;
    void *env = NULL;
    int32_t status;
    if (slot == 262) status = ((int32_t (*)(void *, void **, int32_t))function)(vm, &env, frame->core[2]);
    else {
        struct { int32_t version; const char *name; void *group; } args = {0};
        uint32_t guest_args = frame->core[2];
        if (guest_args != 0) {
            if (!sr_rt_window_readable(guest_args, 12)) return EINVAL;
            args.version = sr_d5_get32(sr_d5_window() + guest_args, 0);
            uint32_t name = sr_d5_get32(sr_d5_window() + guest_args, 4);
            uint32_t group = sr_d5_get32(sr_d5_window() + guest_args, 8);
            args.name = sr_d5_guest_string(name);
            args.group = sr_d5_jni_resolve(group, NULL);
            if ((name != 0 && args.name == NULL) || (group != 0 && args.group == NULL)) return EINVAL;
        }
        status = ((int32_t (*)(void *, void **, void *))function)(vm, &env, guest_args == 0 ? NULL : &args);
    }
    frame->result[0] = status;
    sr_d5_put32(sr_d5_window() + output, 0, 0);
    if (status != 0) return 0;
    if (env == NULL) return EINVAL;
    if (sr_d5_jni.env != env) {
        /* Java can detach and attach a thread again behind the game's back. */
        if (sr_d5_jni.attached) sr_marshal_local_frame_pop();
        else if (sr_d5_jni.env != NULL) return EINVAL;
        sr_d5_thread_adopt(env);
    }
    sr_d5_put32(sr_d5_window() + output, 0, sr_d5_process.guest_env);
    return 0;
}

void sr_rt_export_jni_dispatch(struct sr_marshal_frame *frame, uint32_t slot) {
    if (frame != NULL) { frame->result[0] = 0; frame->result[1] = 0; }
    if (frame != NULL && slot >= 259 && slot <= 263) {
        int error = sr_d5_vm_dispatch(frame, slot);
        if (error != 0) {
            sr_rt_log(SR_LOG_ERROR, "JavaVM reject: slot=%u error=%d vm=0x%08x expected=0x%08x output=0x%08x",
                slot, error, frame->core[0], sr_d5_process.guest_vm, frame->core[1]);
            frame->status = SR_TRAP_HANDLE_INVALID;
        }
        return;
    }
    if (frame == NULL) return;
    if (!__atomic_load_n(&sr_d5_process.ready, __ATOMIC_ACQUIRE) ||
        frame->core[0] != sr_d5_process.guest_env) {
        sr_rt_log(SR_LOG_ERROR, "JNI reject: slot=%u reason=environment-mismatch env=0x%08x expected=0x%08x",
            slot, frame->core[0], sr_d5_process.guest_env);
        frame->status = SR_TRAP_HANDLE_INVALID;
        return;
    }
    if (sr_d5_jni.env == NULL) {
        void *env = sr_d5_host_env();
        if (env == NULL) {
            sr_rt_log(SR_LOG_ERROR, "JNI reject: slot=%u reason=thread-not-attached", slot);
            frame->status = SR_TRAP_HANDLE_INVALID;
            return;
        }
        sr_d5_thread_adopt(env);
    }
    /* Weak globals are held strongly: a guest can never observe collection. */
    if (slot == 226) slot = SR_JNI_SLOT_NEW_GLOBAL_REF;
    else if (slot == 227) slot = SR_JNI_SLOT_DELETE_GLOBAL_REF;
    if (slot == SR_JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS &&
        (sr_d5_jni.direct_token == 0 || frame->core[1] != sr_d5_jni.direct_token)) {
        if (sr_d5_direct_address(frame) != 0) {
            sr_rt_log(SR_LOG_ERROR, "JNI reject: slot=230 reason=direct-buffer token=0x%08x", frame->core[1]);
            frame->status = SR_TRAP_HANDLE_INVALID;
        }
        return;
    }
    if (slot != 21 && slot != 22 && slot != 23 && slot != 25 && slot != 230) {
        int error = sr_d5_jni_extra(frame, slot);
        if (error != 0) {
            sr_rt_log(SR_LOG_ERROR, "JNI reject: slot=%u reason=argument-contract error=%d token=0x%08x "
                "arguments=0x%08x,0x%08x", slot, error, frame->core[1], frame->core[2], frame->core[3]);
            frame->status = SR_TRAP_HANDLE_INVALID;
        }
        return;
    }
    uint32_t token = frame->core[1];
    enum sr_marshal_handle_kind object_kind = SR_HANDLE_JOBJECT;
    void *object = sr_d5_jni_resolve(token, &object_kind);
    if (token != 0 && object == NULL && (slot == SR_JNI_SLOT_DELETE_GLOBAL_REF ||
                                         slot == SR_JNI_SLOT_DELETE_LOCAL_REF)) {
        /* Android only warns when a reference is deleted twice. */
        sr_rt_log(SR_LOG_ERROR, "JNI delete of a released reference: slot=%u token=0x%08x", slot, token);
        return;
    }
    if (token != 0 && object == NULL) {
        frame->status = SR_TRAP_HANDLE_INVALID;
        return;
    }
    if (slot == SR_JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS) {
        if (token != sr_d5_jni.direct_token) {
            frame->status = SR_TRAP_HANDLE_INVALID;
            return;
        }
        frame->result[0] = sr_d5_jni.direct_guest;
        frame->result[1] = 0;
        return;
    }
    if (slot == SR_JNI_SLOT_NEW_GLOBAL_REF || slot == SR_JNI_SLOT_NEW_LOCAL_REF) {
        typedef void *(*reference_fn)(void *, void *);
        reference_fn function = (reference_fn)sr_d5_jni_function(sr_d5_jni.env, slot);
        if (function == NULL) { frame->status = SR_TRAP_HANDLE_INVALID; return; }
        void *result = function(sr_d5_jni.env, object);
        enum sr_marshal_lifetime lifetime = slot == SR_JNI_SLOT_NEW_GLOBAL_REF ?
            SR_LIFETIME_JNI_GLOBAL : SR_LIFETIME_JNI_LOCAL;
        frame->result[0] = slot == SR_JNI_SLOT_NEW_LOCAL_REF ? sr_d5_jni_local(result, object_kind) :
            sr_marshal_handle_create_managed(result, object_kind, lifetime,
                sr_d5_jni_delete_global, sr_d5_jni.vm);
        if (result != NULL && frame->result[0] == 0 && slot == SR_JNI_SLOT_NEW_GLOBAL_REF)
            sr_d5_jni_delete_global(sr_d5_jni.vm, result);
        if (result != NULL && frame->result[0] == 0)
            frame->status = SR_TRAP_HANDLE_INVALID;
        return;
    }
    if (slot == SR_JNI_SLOT_DELETE_GLOBAL_REF || slot == SR_JNI_SLOT_DELETE_LOCAL_REF) {
        typedef void (*delete_fn)(void *, void *);
        delete_fn function = (delete_fn)sr_d5_jni_function(sr_d5_jni.env, slot);
        if (function == NULL) {
            frame->status = SR_TRAP_HANDLE_INVALID;
            return;
        }
        enum sr_marshal_lifetime lifetime = slot == SR_JNI_SLOT_DELETE_GLOBAL_REF ?
            SR_LIFETIME_JNI_GLOBAL : SR_LIFETIME_JNI_LOCAL;
        if (token != 0 && sr_marshal_handle_release_jni(token, object_kind, lifetime,
                function, sr_d5_jni.env) != 0)  /* wrong kind of reference: Android only warns */
            sr_rt_log(SR_LOG_ERROR, "JNI delete of another reference kind: slot=%u token=0x%08x", slot, token);
        frame->result[0] = 0;
        frame->result[1] = 0;
        return;
    }
    frame->status = SR_TRAP_HANDLE_INVALID;
}
