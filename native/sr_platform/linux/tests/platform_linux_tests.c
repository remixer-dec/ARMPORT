/* LX-04 contract tests for the Linux platform backend: NDK subset, JNI
 * object model, EGL binding and libc shims. Fail-closed paths run in a forked
 * child and must abort with their reason and name. */
#include "sr_platform.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "platform check failed at line %d: %s\n", __LINE__, #value); return 1; \
} } while (0)

/* NDK entry points under test (declared as the game sees them). */
void *ALooper_prepare(int);
int ALooper_addFd(void *, int, int, int, int (*)(int, int, void *), void *);
int ALooper_pollAll(int, int *, int *, void **);
void AInputQueue_attachLooper(void *, void *, int, int (*)(int, int, void *), void *);
void AInputQueue_detachLooper(void *);
int32_t AInputQueue_getEvent(void *, void **);
int32_t AInputQueue_preDispatchEvent(void *, void *);
void AInputQueue_finishEvent(void *, void *, int);
int32_t AInputEvent_getType(const void *);
int32_t AInputEvent_getSource(const void *);
int32_t AKeyEvent_getAction(const void *);
int32_t AKeyEvent_getKeyCode(const void *);
int32_t AMotionEvent_getAction(const void *);
size_t AMotionEvent_getPointerCount(const void *);
int32_t AMotionEvent_getPointerId(const void *, size_t);
float AMotionEvent_getX(const void *, size_t);
float AMotionEvent_getY(const void *, size_t);
float AMotionEvent_getAxisValue(const void *, int32_t, size_t);
void *AConfiguration_new(void);
void AConfiguration_delete(void *);
void AConfiguration_fromAssetManager(void *, void *);
int32_t AConfiguration_getDensity(void *);
int32_t AConfiguration_getTouchscreen(void *);
int32_t AConfiguration_getOrientation(void *);
int32_t AConfiguration_getNavigation(void *);
int32_t AConfiguration_getSdkVersion(void *);
void AConfiguration_getLanguage(void *, char *);
void AConfiguration_getCountry(void *, char *);
int32_t ANativeWindow_getWidth(void *);
int32_t ANativeWindow_getHeight(void *);
int32_t ANativeWindow_setBuffersGeometry(void *, int32_t, int32_t, int32_t);
void *AStorageManager_new(void);
void AStorageManager_delete(void *);
void AStorageManager_mountObb(void *, const char *, const char *,
                              void (*)(const char *, int32_t, void *), void *);
int AStorageManager_isObbMounted(void *, const char *);
const char *AStorageManager_getMountedObbPath(void *, const char *);
void ANativeActivity_finish(void *);
size_t strlcat(char *, const char *, size_t);
int __android_log_write(int, const char *, const char *);
void __assert2(const char *, int, const char *, const char *);
void *__wrap_eglGetDisplay(void *);
uint32_t __wrap_eglInitialize(void *, int32_t *, int32_t *);
uint32_t __wrap_eglGetConfigs(void *, void **, int32_t, int32_t *);
void *__wrap_eglCreateWindowSurface(void *, void *, void *, const int32_t *);
uint32_t __wrap_eglDestroySurface(void *, void *);
void *__wrap_eglCreateContext(void *, void *, void *, const int32_t *);
uint32_t __wrap_eglMakeCurrent(void *, void *, void *, void *);
uint32_t __wrap_eglSwapBuffers(void *, void *);
uint32_t __wrap_eglTerminate(void *);

/* Real EGL stand-ins for the binding; they record what reached them. */
static int egl_calls;
uint32_t eglInitialize(void *d, int32_t *a, int32_t *b) { (void)d; *a = 1; *b = 4; ++egl_calls; return 1; }
uint32_t eglGetConfigAttrib(void *d, void *c, int32_t n, int32_t *v) { (void)d; (void)c; *v = n; ++egl_calls; return 1; }
uint32_t eglMakeCurrent(void *d, void *r, void *w, void *c) { (void)d; (void)r; (void)w; (void)c; ++egl_calls; return 1; }
uint32_t eglQuerySurface(void *d, void *s, int32_t n, int32_t *v) { (void)d; (void)s; *v = n; ++egl_calls; return 1; }
uint32_t eglSwapBuffers(void *d, void *s) { (void)d; (void)s; ++egl_calls; return 1; }

/* Runs `body` in a child; it must abort and print `expected` on stderr. */
static int dies_with(void (*body)(void), const char *expected) {
    int pipes[2];
    if (pipe(pipes) != 0) return 0;
    pid_t child = fork();
    if (child == 0) {
        dup2(pipes[1], 2);
        close(pipes[0]);
        body();
        _exit(0);
    }
    close(pipes[1]);
    char output[4096] = {0};
    size_t used = 0;
    ssize_t count;
    while (used < sizeof(output) - 1 &&
           (count = read(pipes[0], output + used, sizeof(output) - 1 - used)) > 0) used += (size_t)count;
    close(pipes[0]);
    int status = 0;
    waitpid(child, &status, 0);
    int ok = WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT && strstr(output, expected);
    if (!ok) fprintf(stderr, "expected abort with \"%s\", got status=%d output=%s\n",
                     expected, status, output);
    return ok;
}

/* ---- ALooper ---------------------------------------------------------------- */

static int callback_runs, callback_keep = 1;
static int count_callback(int fd, int events, void *data) {
    uint64_t value;
    (void)events; (void)data;
    if (read(fd, &value, sizeof(value)) < 0) return 0;
    ++callback_runs;
    return callback_keep;
}

static int test_looper(void) {
    void *looper = ALooper_prepare(1);
    CHECK(looper != NULL && ALooper_prepare(0) == looper);   /* one per thread */
    CHECK(ALooper_pollAll(0, NULL, NULL, NULL) == -3);        /* TIMEOUT */
    int fds[2];
    CHECK(pipe(fds) == 0);
    int marker;
    CHECK(ALooper_addFd(looper, fds[0], 7, 1, NULL, &marker) == 1);
    CHECK(write(fds[1], "x", 1) == 1);
    int fd = -1, events = 0;
    void *data = NULL;
    CHECK(ALooper_pollAll(100, &fd, &events, &data) == 7);
    CHECK(fd == fds[0] && (events & 1) && data == &marker);
    char byte;
    CHECK(read(fds[0], &byte, 1) == 1);
    /* Callback entries run inline; returning 0 removes them. */
    int pipes[2];
    CHECK(pipe(pipes) == 0);
    CHECK(ALooper_addFd(looper, pipes[0], 99, 1, count_callback, NULL) == 1);
    CHECK(write(pipes[1], "12345678", 8) == 8);
    CHECK(ALooper_pollAll(100, NULL, NULL, NULL) == -2);      /* CALLBACK */
    CHECK(callback_runs == 1);
    callback_keep = 0;
    CHECK(write(pipes[1], "12345678", 8) == 8);
    CHECK(ALooper_pollAll(100, NULL, NULL, NULL) == -2 && callback_runs == 2);
    CHECK(write(pipes[1], "12345678", 8) == 8);
    CHECK(ALooper_pollAll(20, NULL, NULL, NULL) == -3 && callback_runs == 2);  /* removed */
    return 0;
}

static void *non_callback_without_permission(void *unused) {
    (void)unused;
    int fds[2];
    void *looper = ALooper_prepare(0);
    if (pipe(fds) != 0) return (void *)1;
    return (void *)(intptr_t)(ALooper_addFd(looper, fds[0], 3, 1, NULL, NULL) == -1 ? 0 : 1);
}

static int test_looper_rejects_ident_without_allow(void) {
    pthread_t thread;
    void *result = (void *)1;
    CHECK(pthread_create(&thread, NULL, non_callback_without_permission, NULL) == 0);
    CHECK(pthread_join(thread, &result) == 0 && result == NULL);
    return 0;
}

/* ---- AInputQueue ------------------------------------------------------------- */

static int test_input_queue(void) {
    void *looper = ALooper_prepare(0), *queue = sr_platform_input_queue();
    int source_marker;
    AInputQueue_attachLooper(queue, looper, 2, NULL, &source_marker);
    CHECK(sr_platform_push_key(0x401, 5, 0, 96, 0, 'a') == 0);
    void *data = NULL;
    CHECK(ALooper_pollAll(100, NULL, NULL, &data) == 2 && data == &source_marker);
    void *event = NULL;
    CHECK(AInputQueue_getEvent(queue, &event) == 0 && event != NULL);
    CHECK(AInputQueue_preDispatchEvent(queue, event) == 0);
    CHECK(AInputEvent_getType(event) == 1 && AInputEvent_getSource(event) == 0x401);
    CHECK(AKeyEvent_getAction(event) == 0 && AKeyEvent_getKeyCode(event) == 96);
    CHECK(sr_platform_last_key_unicode() == 'a');
    AInputQueue_finishEvent(queue, event, 1);
    CHECK(AInputQueue_getEvent(queue, &event) == -EAGAIN);
    CHECK(ALooper_pollAll(0, NULL, NULL, NULL) == -3);        /* fd drained */

    int32_t ids[2] = {3, 4};
    float x[2] = {10.0f, 20.0f}, y[2] = {30.0f, 40.0f};
    CHECK(sr_platform_push_motion(0x1002, 0, 0, 2, ids, x, y) == 0);
    int32_t axes[2] = {0, 18};
    float values[2] = {-0.5f, 1.0f};
    CHECK(sr_platform_push_axes(0x01000010, 5, 2, axes, values) == 0);
    CHECK(ALooper_pollAll(100, NULL, NULL, NULL) == 2);
    CHECK(AInputQueue_getEvent(queue, &event) == 0);
    CHECK(AInputEvent_getType(event) == 2 && AMotionEvent_getAction(event) == 0);
    CHECK(AMotionEvent_getPointerCount(event) == 2 && AMotionEvent_getPointerId(event, 1) == 4);
    CHECK(AMotionEvent_getX(event, 0) == 10.0f && AMotionEvent_getY(event, 1) == 40.0f);
    AInputQueue_finishEvent(queue, event, 0);
    CHECK(AInputQueue_getEvent(queue, &event) == 0);
    CHECK(AMotionEvent_getAxisValue(event, 0, 0) == -0.5f);
    CHECK(AMotionEvent_getAxisValue(event, 18, 0) == 1.0f);
    CHECK(AMotionEvent_getAxisValue(event, 11, 0) == 0.0f);   /* absent axis */
    CHECK(AMotionEvent_getAxisValue(event, 4000, 0) == 0.0f);
    AInputQueue_finishEvent(queue, event, 1);
    CHECK(sr_platform_push_motion(0x1002, 0, 0, 0, ids, x, y) == -EINVAL);
    AInputQueue_detachLooper(queue);
    CHECK(sr_platform_push_key(0x101, 0, 1, 29, 0, 0) == 0);
    CHECK(ALooper_pollAll(0, NULL, NULL, NULL) == -3);        /* detached */
    CHECK(AInputQueue_getEvent(queue, &event) == 0);
    AInputQueue_finishEvent(queue, event, 1);
    return 0;
}

static void key_as_motion(void) {
    void *queue = sr_platform_input_queue(), *event = NULL;
    sr_platform_push_key(0x101, 0, 0, 29, 0, 0);
    AInputQueue_getEvent(queue, &event);
    AMotionEvent_getX(event, 0);
}

static void pointer_out_of_range(void) {
    void *queue = sr_platform_input_queue(), *event = NULL;
    int32_t id = 0;
    float zero = 0.0f;
    sr_platform_push_motion(0x1002, 0, 0, 1, &id, &zero, &zero);
    AInputQueue_getEvent(queue, &event);
    AMotionEvent_getX(event, 1);
}

/* ---- AConfiguration, ANativeWindow, AStorageManager --------------------------- */

static int test_configuration_and_window(void) {
    struct sr_platform_display display = {.width = 1280, .height = 720, .density_dpi = 296,
                                          .touchscreen = 1, .language = "de", .country = "AT"};
    sr_platform_set_display(&display);
    void *config = AConfiguration_new();
    CHECK(config != NULL);
    AConfiguration_fromAssetManager(config, NULL);
    char language[3] = {0}, country[3] = {0};
    AConfiguration_getLanguage(config, language);
    AConfiguration_getCountry(config, country);
    CHECK(strcmp(language, "de") == 0 && strcmp(country, "AT") == 0);
    CHECK(AConfiguration_getDensity(config) == 296 && AConfiguration_getTouchscreen(config) == 1);
    CHECK(AConfiguration_getOrientation(config) == 2 && AConfiguration_getNavigation(config) == 2);
    CHECK(AConfiguration_getSdkVersion(config) == 24);
    AConfiguration_delete(config);

    void *window = sr_platform_window();
    CHECK(ANativeWindow_getWidth(window) == 1280 && ANativeWindow_getHeight(window) == 720);
    CHECK(ANativeWindow_setBuffersGeometry(window, 640, 360, 4) == 0);
    CHECK(ANativeWindow_getWidth(window) == 640 && ANativeWindow_getHeight(window) == 360);
    int32_t width, height, format;
    sr_platform_window_geometry(&width, &height, &format);
    CHECK(width == 640 && height == 360 && format == 4);
    CHECK(ANativeWindow_setBuffersGeometry(window, 640, 0, 4) == -EINVAL);
    CHECK(ANativeWindow_setBuffersGeometry(window, 0, 0, 0) == 0);
    CHECK(ANativeWindow_getWidth(window) == 1280);
    return 0;
}

static int obb_state = -1;
static void obb_callback(const char *file, int32_t state, void *data) {
    (void)file;
    obb_state = state;
    *(int *)data = 1;
}

static int test_storage_and_finish(void) {
    void *manager = AStorageManager_new();
    int called = 0;
    unsigned misses = sr_platform_miss_count();
    AStorageManager_mountObb(manager, "/x/main.obb", NULL, obb_callback, &called);
    CHECK(called == 1 && obb_state == 20);                   /* AOBB_STATE_ERROR_INTERNAL */
    CHECK(sr_platform_miss_count() == misses + 1);
    CHECK(AStorageManager_isObbMounted(manager, "/x/main.obb") == 0);
    CHECK(AStorageManager_getMountedObbPath(manager, "/x/main.obb") == NULL);
    AStorageManager_delete(manager);
    CHECK(!sr_platform_finish_requested());
    ANativeActivity_finish(NULL);
    CHECK(sr_platform_finish_requested());
    return 0;
}

static void foreign_window(void) { ANativeWindow_getWidth((void *)&obb_state); }

/* ---- JNI model ------------------------------------------------------------------ */

typedef const void *const *env_table;
#define JNI(env, slot, type) ((type)((*(env_table *)(env))[slot]))

struct activity_view {
    void **callbacks;
    void *vm, *env, *clazz;
    const char *internal_data, *external_data;
    int32_t sdk;
    void *instance, *assets;
    const char *obb;
};

union jv { int32_t i; float f; void *l; int64_t j; };

static int test_jni(void) {
    struct sr_platform_paths paths = {"/data", "/files", "/files/main", "/files/patch"};
    struct activity_view *activity = sr_platform_activity(&paths);
    void *env = activity->env, *vm = activity->vm, *self = activity->clazz;
    CHECK(env == sr_platform_jni_env() && vm == sr_platform_jni_vm() && activity->sdk == 24);
    CHECK(activity->callbacks != NULL && activity->assets != NULL);
    CHECK(strcmp(activity->internal_data, "/data") == 0);

    void *got = NULL;
    CHECK(JNI(vm, 6, int32_t (*)(void *, void **, int32_t))(vm, &got, 0x10006) == 0 && got == env);
    CHECK(JNI(vm, 4, int32_t (*)(void *, void **, void *))(vm, &got, NULL) == 0 && got == env);
    CHECK(JNI(env, 219, int32_t (*)(void *, void **))(env, &got) == 0 && got == vm);
    CHECK(JNI(env, 4, int32_t (*)(void *))(env) == 0x10006);

    void *(*find)(void *, const char *) = JNI(env, 6, void *(*)(void *, const char *));
    void *(*object_class)(void *, void *) = JNI(env, 31, void *(*)(void *, void *));
    void *(*method)(void *, void *, const char *, const char *) =
        JNI(env, 33, void *(*)(void *, void *, const char *, const char *));
    void *(*field)(void *, void *, const char *, const char *) =
        JNI(env, 94, void *(*)(void *, void *, const char *, const char *));
    void *(*call_object)(void *, void *, void *, const union jv *) =
        JNI(env, 36, void *(*)(void *, void *, void *, const union jv *));
    int32_t (*call_int)(void *, void *, void *, const union jv *) =
        JNI(env, 51, int32_t (*)(void *, void *, void *, const union jv *));
    void (*call_void)(void *, void *, void *, const union jv *) =
        JNI(env, 63, void (*)(void *, void *, void *, const union jv *));
    uint8_t (*check_exception)(void *) = JNI(env, 228, uint8_t (*)(void *));
    void (*clear_exception)(void *) = JNI(env, 17, void (*)(void *));

    /* Context.WINDOW_SERVICE -> getSystemService -> getDefaultDisplay -> getRotation */
    void *context = find(env, "android/content/Context");
    CHECK(context != NULL);
    void *service_field = JNI(env, 144, void *(*)(void *, void *, const char *, const char *))(
        env, context, "WINDOW_SERVICE", "Ljava/lang/String;");
    void *window_name = JNI(env, 145, void *(*)(void *, void *, void *))(env, context, service_field);
    const char *utf = JNI(env, 169, const char *(*)(void *, void *, uint8_t *))(env, window_name, NULL);
    CHECK(utf != NULL && strcmp(utf, "window") == 0);
    void *klass = object_class(env, self);
    void *get_service = method(env, klass, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;");
    CHECK(get_service != NULL);
    union jv argument = {.l = window_name};
    void *manager = call_object(env, self, get_service, &argument);
    CHECK(manager != NULL);
    void *display_method = method(env, object_class(env, manager), "getDefaultDisplay",
                                  "()Landroid/view/Display;");
    void *display = call_object(env, manager, display_method, NULL);
    void *rotation = method(env, find(env, "android/view/Display"), "getRotation", "()I");
    CHECK(display != NULL && call_int(env, display, rotation, NULL) == 0);
    CHECK(JNI(env, 32, uint8_t (*)(void *, void *, void *))(env, self, context) == 1);

    /* Activity fields and methods of the Java frontend contract. */
    int32_t (*get_int)(void *, void *, void *) = JNI(env, 100, int32_t (*)(void *, void *, void *));
    uint8_t (*get_bool)(void *, void *, void *) = JNI(env, 96, uint8_t (*)(void *, void *, void *));
    void *(*get_object)(void *, void *, void *) = JNI(env, 95, void *(*)(void *, void *, void *));
    CHECK(get_int(env, self, field(env, klass, "screenWidth", "I")) == 1280);
    CHECK(get_bool(env, self, field(env, klass, "is_licensed", "Z")) == 1);
    void *mounted = get_object(env, self, field(env, klass, "main_obb_mounted_path",
                                                 "Ljava/lang/String;"));
    CHECK(strcmp(JNI(env, 169, const char *(*)(void *, void *, uint8_t *))(env, mounted, NULL),
                 "/files/main") == 0);
    CHECK(JNI(env, 168, int32_t (*)(void *, void *))(env, mounted) == 11);
    JNI(env, 23, void (*)(void *, void *))(env, mounted);
    CHECK(get_object(env, self, field(env, klass, "gamepadAxisIndices", "[I")) == NULL);
    call_void(env, self, method(env, klass, "check_strict", "()V"), NULL);
    call_void(env, self, method(env, klass, "show_soft_keyboard", "()V"), NULL);
    CHECK(sr_platform_soft_keyboard() == 1);
    union jv no_event = {.l = NULL};
    void *unicode = method(env, klass, "get_unicode_char", "(Landroid/view/InputEvent;)I");
    CHECK(call_int(env, self, unicode, &no_event) == sr_platform_last_key_unicode());

    /* Gamepad description arrives through the same fields the game reads. */
    struct sr_platform_gamepad pad = {.present = 1, .axis_count = 2, .axes = {0, 1},
                                      .min = {-1, -1}, .max = {1, 1}, .button_count = 1,
                                      .buttons = {96}};
    sr_platform_set_gamepad(&pad);
    void *axes = get_object(env, self, field(env, klass, "gamepadAxisIndices", "[I"));
    void *maxima = get_object(env, self, field(env, klass, "gamepadAxisMaxVals", "[F"));
    CHECK(JNI(env, 171, int32_t (*)(void *, void *))(env, axes) == 2);
    int32_t region[2] = {9, 9};
    JNI(env, 203, void (*)(void *, void *, int32_t, int32_t, int32_t *))(env, axes, 0, 2, region);
    CHECK(region[0] == 0 && region[1] == 1);
    float limits[2];
    JNI(env, 205, void (*)(void *, void *, int32_t, int32_t, float *))(env, maxima, 0, 2, limits);
    CHECK(limits[1] == 1.0f);
    JNI(env, 203, void (*)(void *, void *, int32_t, int32_t, int32_t *))(env, axes, 1, 2, region);
    CHECK(check_exception(env));                                  /* out of bounds */
    clear_exception(env);
    CHECK(!check_exception(env));

    /* Unknown members: NULL, a pending exception and a recorded miss. */
    unsigned misses = sr_platform_miss_count();
    CHECK(method(env, klass, "getPackageName", "()Ljava/lang/String;") == NULL);
    CHECK(check_exception(env) && sr_platform_miss_count() == misses + 1);
    clear_exception(env);
    CHECK(find(env, "android/os/Build") == NULL && check_exception(env));
    clear_exception(env);
    CHECK(field(env, klass, "screenWidth", "J") == NULL && check_exception(env));
    clear_exception(env);

    void *text = JNI(env, 167, void *(*)(void *, const char *))(env, "h\xc3\xa9llo");
    CHECK(JNI(env, 164, int32_t (*)(void *, void *))(env, text) == 5);
    char slice[8];
    JNI(env, 221, void (*)(void *, void *, int32_t, int32_t, char *))(env, text, 1, 2, slice);
    CHECK(strcmp(slice, "\xc3\xa9l") == 0);
    uint16_t units[2];
    JNI(env, 220, void (*)(void *, void *, int32_t, int32_t, uint16_t *))(env, text, 1, 2, units);
    CHECK(units[0] == 0xe9 && units[1] == 'l');
    JNI(env, 23, void (*)(void *, void *))(env, text);
    return 0;
}

static void unimplemented_slot(void) {
    void *env = sr_platform_jni_env();
    JNI(env, 5, void (*)(void))();                                /* DefineClass */
}

static void field_type_mismatch(void) {
    struct sr_platform_paths paths = {"/d", "/f", "/m", "/p"};
    struct activity_view *activity = sr_platform_activity(&paths);
    void *env = activity->env;
    void *klass = JNI(env, 31, void *(*)(void *, void *))(env, activity->clazz);
    void *id = JNI(env, 94, void *(*)(void *, void *, const char *, const char *))(
        env, klass, "screenWidth", "I");
    JNI(env, 102, float (*)(void *, void *, void *))(env, activity->clazz, id);  /* GetFloatField */
}

/* ---- EGL binding ------------------------------------------------------------------- */

static int display_object, config_object, surface_object, context_object;

static int test_egl(void) {
    sr_platform_bind_egl(&display_object, &config_object, &surface_object, &context_object);
    void *display = __wrap_eglGetDisplay(NULL);
    CHECK(display == &display_object);
    int32_t major = 0, minor = 0;
    CHECK(__wrap_eglInitialize(display, &major, &minor) == 1 && major == 1 && minor == 4);
    int32_t count = 0;
    void *configs[4] = {0};
    CHECK(__wrap_eglGetConfigs(display, NULL, 0, &count) == 1 && count == 1);
    CHECK(__wrap_eglGetConfigs(display, configs, 4, &count) == 1 && count == 1 &&
          configs[0] == &config_object);
    void *surface = __wrap_eglCreateWindowSurface(display, configs[0], sr_platform_window(), NULL);
    void *context = __wrap_eglCreateContext(display, configs[0], NULL, NULL);
    CHECK(surface == &surface_object && context == &context_object);
    CHECK(__wrap_eglMakeCurrent(display, surface, surface, context) == 1);
    CHECK(__wrap_eglSwapBuffers(display, surface) == 1);
    CHECK(__wrap_eglMakeCurrent(display, NULL, NULL, NULL) == 1);
    /* Destroy releases the claim; the next create receives the same surface. */
    CHECK(__wrap_eglDestroySurface(display, surface) == 1);
    CHECK(__wrap_eglCreateWindowSurface(display, configs[0], sr_platform_window(), NULL) == surface);
    CHECK(__wrap_eglTerminate(display) == 1);
    CHECK(egl_calls == 4);
    return 0;
}

static void egl_second_surface(void) {
    sr_platform_bind_egl(&display_object, &config_object, &surface_object, &context_object);
    __wrap_eglCreateWindowSurface(&display_object, &config_object, sr_platform_window(), NULL);
    __wrap_eglCreateWindowSurface(&display_object, &config_object, sr_platform_window(), NULL);
}

static void egl_foreign_window(void) {
    sr_platform_bind_egl(&display_object, &config_object, &surface_object, &context_object);
    __wrap_eglCreateWindowSurface(&display_object, &config_object, &display_object, NULL);
}

static void egl_unbound(void) {
    sr_platform_bind_egl(NULL, NULL, NULL, NULL);
    __wrap_eglGetDisplay(NULL);
}

/* ---- libc shims ---------------------------------------------------------------------- */

static int test_libc(void) {
    char buffer[8] = "abc";
    CHECK(strlcat(buffer, "defgh", sizeof(buffer)) == 8 && strcmp(buffer, "abcdefg") == 0);
    char full[4] = {'a', 'b', 'c', 'd'};
    CHECK(strlcat(full, "xy", sizeof(full)) == 6);               /* no terminator in size */
    char small[6] = "ab";
    CHECK(strlcat(small, "cd", sizeof(small)) == 4 && strcmp(small, "abcd") == 0);
    CHECK(__android_log_write(4, "test", "platform log line") > 0);
    CHECK(__android_log_write(2, "test", "filtered verbose line") == 1);
    return 0;
}

static void assert_fails(void) { __assert2("game.cpp", 12, "load", "ok"); }

int main(void) {
    if (test_libc() || test_egl() || test_looper() || test_looper_rejects_ident_without_allow() ||
        test_input_queue() || test_configuration_and_window() || test_jni() ||
        test_storage_and_finish())
        return 1;
    if (!dies_with(egl_unbound, "EGL_UNBOUND name=eglGetDisplay") ||
        !dies_with(egl_second_surface, "EGL_SURFACE_ALREADY_CLAIMED") ||
        !dies_with(egl_foreign_window, "EGL_FOREIGN_WINDOW") ||
        !dies_with(key_as_motion, "INPUT_EVENT_TYPE name=AMotionEvent_getX") ||
        !dies_with(pointer_out_of_range, "INPUT_POINTER_INDEX") ||
        !dies_with(foreign_window, "NATIVE_WINDOW_INVALID name=ANativeWindow_getWidth") ||
        !dies_with(unimplemented_slot, "JNI_ENV_SLOT_5 name=DefineClass") ||
        !dies_with(field_type_mismatch, "JNI_FIELD_TYPE name=screenWidth") ||
        !dies_with(assert_fails, "game.cpp:12: load: assertion \"ok\" failed"))
        return 1;
    printf("SR Linux platform contract gate PASS\n");
    return 0;
}
