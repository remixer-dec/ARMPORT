/* NDK subset imported by the game on Android (libandroid): AConfiguration,
 * ALooper, AInputQueue/AInputEvent, ANativeWindow, AStorageManager and
 * ANativeActivity_finish. Semantics follow the NDK headers; the marshal layer
 * already converts guest handles, callbacks and out-parameters. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sr_platform.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

#define NDK __attribute__((visibility("default")))

/* NDK constants (android/looper.h, input.h, configuration.h, storage_manager.h). */
enum {
    ALOOPER_PREPARE_ALLOW_NON_CALLBACKS = 1,
    ALOOPER_POLL_WAKE = -1, ALOOPER_POLL_CALLBACK = -2,
    ALOOPER_POLL_TIMEOUT = -3, ALOOPER_POLL_ERROR = -4,
    ALOOPER_EVENT_INPUT = 1, ALOOPER_EVENT_OUTPUT = 2, ALOOPER_EVENT_ERROR = 4,
    ALOOPER_EVENT_HANGUP = 8, ALOOPER_EVENT_INVALID = 16,
    AINPUT_EVENT_TYPE_KEY = 1, AINPUT_EVENT_TYPE_MOTION = 2,
    AMOTION_EVENT_AXIS_X = 0, AMOTION_EVENT_AXIS_Y = 1,
    ACONFIGURATION_ORIENTATION_LAND = 2, ACONFIGURATION_KEYBOARD_NOKEYS = 1,
    ACONFIGURATION_NAVIGATION_DPAD = 2, ACONFIGURATION_KEYSHIDDEN_YES = 2,
    ACONFIGURATION_NAVHIDDEN_NO = 1, ACONFIGURATION_SCREENSIZE_NORMAL = 2,
    ACONFIGURATION_SCREENLONG_YES = 2, ACONFIGURATION_UI_MODE_TYPE_NORMAL = 1,
    ACONFIGURATION_UI_MODE_NIGHT_NO = 1,
    AOBB_STATE_ERROR_INTERNAL = 20,
};

#define MAX_POINTERS 10

struct sr_input_event {
    int32_t type, source, device;
    int32_t action, keycode, meta, unicode;      /* key */
    uint32_t pointers;                           /* motion */
    int32_t ids[MAX_POINTERS];
    float axes[MAX_POINTERS][SR_PLATFORM_AXES];
    struct sr_input_event *next;
};

/* ---- ALooper ---------------------------------------------------------------- */

typedef int (*looper_callback)(int fd, int events, void *data);

struct looper_entry {
    int fd, ident, events;
    looper_callback callback;
    void *data;
};

#define LOOPER_ENTRIES 32

struct sr_looper {
    pthread_mutex_t lock;
    int wake_fd;
    int allow_non_callbacks;
    unsigned count;
    struct looper_entry entries[LOOPER_ENTRIES];
};

static __thread struct sr_looper *thread_looper;

NDK struct sr_looper *ALooper_prepare(int opts) {
    if (thread_looper != NULL) return thread_looper;
    struct sr_looper *looper = calloc(1, sizeof(*looper));
    if (looper == NULL) return NULL;
    looper->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (looper->wake_fd < 0) { free(looper); return NULL; }
    pthread_mutex_init(&looper->lock, NULL);
    looper->allow_non_callbacks = (opts & ALOOPER_PREPARE_ALLOW_NON_CALLBACKS) != 0;
    thread_looper = looper;
    return looper;
}

static int looper_add(struct sr_looper *looper, int fd, int ident, int events,
                      looper_callback callback, void *data) {
    if (looper == NULL || fd < 0) return -1;
    if (callback == NULL && (!looper->allow_non_callbacks || ident < 0)) return -1;
    if (callback != NULL) ident = ALOOPER_POLL_CALLBACK;
    pthread_mutex_lock(&looper->lock);
    unsigned index = 0;
    while (index < looper->count && looper->entries[index].fd != fd) ++index;
    if (index == looper->count) {
        if (looper->count == LOOPER_ENTRIES) {
            pthread_mutex_unlock(&looper->lock);
            sr_platform_fail("ALOOPER_CAPACITY", "ALooper_addFd");
        }
        ++looper->count;
    }
    looper->entries[index] = (struct looper_entry){fd, ident, events, callback, data};
    pthread_mutex_unlock(&looper->lock);
    /* An addFd from another thread must take effect in a blocked poll. */
    uint64_t one = 1;
    if (write(looper->wake_fd, &one, sizeof(one)) < 0 && errno != EAGAIN) return -1;
    return 1;
}

static void looper_remove(struct sr_looper *looper, int fd) {
    pthread_mutex_lock(&looper->lock);
    for (unsigned i = 0; i < looper->count; ++i) {
        if (looper->entries[i].fd != fd) continue;
        looper->entries[i] = looper->entries[--looper->count];
        break;
    }
    pthread_mutex_unlock(&looper->lock);
}

NDK int ALooper_addFd(struct sr_looper *looper, int fd, int ident, int events,
                      looper_callback callback, void *data) {
    return looper_add(looper, fd, ident, events, callback, data);
}

static int poll_events(short revents) {
    return ((revents & POLLIN) ? ALOOPER_EVENT_INPUT : 0) |
           ((revents & POLLOUT) ? ALOOPER_EVENT_OUTPUT : 0) |
           ((revents & POLLERR) ? ALOOPER_EVENT_ERROR : 0) |
           ((revents & POLLHUP) ? ALOOPER_EVENT_HANGUP : 0) |
           ((revents & POLLNVAL) ? ALOOPER_EVENT_INVALID : 0);
}

static int64_t now_ms(void) {
    struct timespec value;
    clock_gettime(CLOCK_MONOTONIC, &value);
    return (int64_t)value.tv_sec * 1000 + value.tv_nsec / 1000000;
}

/* pollAll: callbacks run inline and polling continues; the first ready
 * non-callback entry is returned with its ident. */
NDK int ALooper_pollAll(int timeout, int *out_fd, int *out_events, void **out_data) {
    struct sr_looper *looper = thread_looper;
    if (looper == NULL) return ALOOPER_POLL_ERROR;
    int64_t deadline = timeout < 0 ? -1 : now_ms() + timeout;
    int ran_callback = 0;
    for (;;) {
        struct pollfd fds[LOOPER_ENTRIES + 1];
        struct looper_entry snapshot[LOOPER_ENTRIES];
        pthread_mutex_lock(&looper->lock);
        unsigned count = looper->count;
        memcpy(snapshot, looper->entries, count * sizeof(*snapshot));
        pthread_mutex_unlock(&looper->lock);
        fds[0] = (struct pollfd){.fd = looper->wake_fd, .events = POLLIN};
        for (unsigned i = 0; i < count; ++i) {
            short events = 0;
            if (snapshot[i].events & ALOOPER_EVENT_INPUT) events |= POLLIN;
            if (snapshot[i].events & ALOOPER_EVENT_OUTPUT) events |= POLLOUT;
            fds[i + 1] = (struct pollfd){.fd = snapshot[i].fd, .events = events};
        }
        int wait = -1;
        if (deadline >= 0) {
            int64_t left = deadline - now_ms();
            wait = left < 0 ? 0 : (int)left;
        }
        if (ran_callback) wait = 0;  /* report callbacks without blocking again */
        int ready = poll(fds, count + 1, wait);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return ALOOPER_POLL_ERROR;
        }
        if (ready == 0) return ran_callback ? ALOOPER_POLL_CALLBACK : ALOOPER_POLL_TIMEOUT;
        if (fds[0].revents & POLLIN) {
            uint64_t value;
            while (read(looper->wake_fd, &value, sizeof(value)) == (ssize_t)sizeof(value)) {}
        }
        for (unsigned i = 0; i < count; ++i) {
            if (fds[i + 1].revents == 0) continue;
            int events = poll_events(fds[i + 1].revents);
            if (snapshot[i].callback == NULL) {
                if (out_fd) *out_fd = snapshot[i].fd;
                if (out_events) *out_events = events;
                if (out_data) *out_data = snapshot[i].data;
                return snapshot[i].ident;
            }
            if (snapshot[i].callback(snapshot[i].fd, events, snapshot[i].data) == 0)
                looper_remove(looper, snapshot[i].fd);
            ran_callback = 1;
        }
        if (!ran_callback && (fds[0].revents & POLLIN) && ready == 1) {
            /* A wake from addFd only refreshes the set; ALooper_wake is not
             * imported, so it never surfaces as ALOOPER_POLL_WAKE. */
            continue;
        }
    }
}

/* ---- AInputQueue / AInputEvent ------------------------------------------- */

struct sr_input_queue {
    pthread_mutex_t lock;
    int fd;
    struct sr_input_event *head, *tail;
    struct sr_looper *looper;
};

static _Atomic int32_t last_key_unicode;

int32_t sr_platform_last_key_unicode(void) { return last_key_unicode; }

static struct sr_input_queue input_queue = {.lock = PTHREAD_MUTEX_INITIALIZER, .fd = -1};
static pthread_once_t input_once = PTHREAD_ONCE_INIT;

static void input_init(void) {
    input_queue.fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (input_queue.fd < 0) sr_platform_fail("INPUT_EVENTFD", "AInputQueue");
}

void *sr_platform_input_queue(void) {
    pthread_once(&input_once, input_init);
    return &input_queue;
}

static int input_push(struct sr_input_event *event) {
    sr_platform_input_queue();
    pthread_mutex_lock(&input_queue.lock);
    if (input_queue.tail) input_queue.tail->next = event;
    else input_queue.head = event;
    input_queue.tail = event;
    pthread_mutex_unlock(&input_queue.lock);
    uint64_t one = 1;
    return write(input_queue.fd, &one, sizeof(one)) < 0 && errno != EAGAIN ? -errno : 0;
}

int sr_platform_push_key(int32_t source, int32_t device, int32_t action,
                         int32_t keycode, int32_t meta, int32_t unicode) {
    struct sr_input_event *event = calloc(1, sizeof(*event));
    if (event == NULL) return -ENOMEM;
    *event = (struct sr_input_event){.type = AINPUT_EVENT_TYPE_KEY, .source = source,
        .device = device, .action = action, .keycode = keycode, .meta = meta,
        .unicode = unicode};
    return input_push(event);
}

int sr_platform_push_motion(int32_t source, int32_t device, int32_t action,
                            uint32_t pointers, const int32_t *ids,
                            const float *x, const float *y) {
    if (pointers == 0 || pointers > MAX_POINTERS) return -EINVAL;
    struct sr_input_event *event = calloc(1, sizeof(*event));
    if (event == NULL) return -ENOMEM;
    event->type = AINPUT_EVENT_TYPE_MOTION;
    event->source = source;
    event->device = device;
    event->action = action;
    event->pointers = pointers;
    for (uint32_t i = 0; i < pointers; ++i) {
        event->ids[i] = ids[i];
        event->axes[i][AMOTION_EVENT_AXIS_X] = x[i];
        event->axes[i][AMOTION_EVENT_AXIS_Y] = y[i];
    }
    return input_push(event);
}

int sr_platform_push_axes(int32_t source, int32_t device, uint32_t count,
                          const int32_t *axes, const float *values) {
    struct sr_input_event *event = calloc(1, sizeof(*event));
    if (event == NULL) return -ENOMEM;
    event->type = AINPUT_EVENT_TYPE_MOTION;
    event->source = source;
    event->device = device;
    event->action = 2; /* AMOTION_EVENT_ACTION_MOVE */
    event->pointers = 1;
    for (uint32_t i = 0; i < count; ++i) {
        if (axes[i] < 0 || axes[i] >= SR_PLATFORM_AXES) { free(event); return -EINVAL; }
        event->axes[0][axes[i]] = values[i];
    }
    return input_push(event);
}

NDK void AInputQueue_attachLooper(struct sr_input_queue *queue, struct sr_looper *looper,
                                  int ident, looper_callback callback, void *data) {
    if (queue != &input_queue || looper == NULL)
        sr_platform_fail("INPUT_QUEUE_INVALID", "AInputQueue_attachLooper");
    if (queue->looper) looper_remove(queue->looper, queue->fd);
    queue->looper = looper;
    /* The input queue is always admitted, as Android's InputQueue does. */
    int allow = looper->allow_non_callbacks;
    looper->allow_non_callbacks = 1;
    if (looper_add(looper, queue->fd, ident, ALOOPER_EVENT_INPUT, callback, data) < 0)
        sr_platform_fail("INPUT_QUEUE_ATTACH", "AInputQueue_attachLooper");
    looper->allow_non_callbacks = allow;
}

NDK void AInputQueue_detachLooper(struct sr_input_queue *queue) {
    if (queue != &input_queue) sr_platform_fail("INPUT_QUEUE_INVALID", "AInputQueue_detachLooper");
    if (queue->looper) looper_remove(queue->looper, queue->fd);
    queue->looper = NULL;
}

NDK int32_t AInputQueue_getEvent(struct sr_input_queue *queue, struct sr_input_event **out) {
    if (queue != &input_queue || out == NULL) return -EINVAL;
    pthread_mutex_lock(&queue->lock);
    struct sr_input_event *event = queue->head;
    if (event) {
        queue->head = event->next;
        if (queue->head == NULL) queue->tail = NULL;
        event->next = NULL;
    }
    if (queue->head == NULL) {
        /* Keep the fd readable exactly while events remain. */
        uint64_t value;
        while (read(queue->fd, &value, sizeof(value)) == (ssize_t)sizeof(value)) {}
    }
    pthread_mutex_unlock(&queue->lock);
    if (event == NULL) return -EAGAIN;
    if (event->type == AINPUT_EVENT_TYPE_KEY) last_key_unicode = event->unicode;
    *out = event;
    return 0;
}

/* No IME: nothing is consumed before the application. */
NDK int32_t AInputQueue_preDispatchEvent(struct sr_input_queue *queue,
                                         struct sr_input_event *event) {
    if (queue != &input_queue || event == NULL)
        sr_platform_fail("INPUT_QUEUE_INVALID", "AInputQueue_preDispatchEvent");
    return 0;
}

NDK void AInputQueue_finishEvent(struct sr_input_queue *queue, struct sr_input_event *event,
                                 int handled) {
    (void)handled;
    if (queue != &input_queue || event == NULL)
        sr_platform_fail("INPUT_QUEUE_INVALID", "AInputQueue_finishEvent");
    free(event);
}

static const struct sr_input_event *event_of(const struct sr_input_event *event,
                                             int32_t type, const char *name) {
    if (event == NULL || (type != 0 && event->type != type))
        sr_platform_fail("INPUT_EVENT_TYPE", name);
    return event;
}

NDK int32_t AInputEvent_getType(const struct sr_input_event *e) {
    return event_of(e, 0, "AInputEvent_getType")->type;
}
NDK int32_t AInputEvent_getSource(const struct sr_input_event *e) {
    return event_of(e, 0, "AInputEvent_getSource")->source;
}
NDK int32_t AKeyEvent_getAction(const struct sr_input_event *e) {
    return event_of(e, AINPUT_EVENT_TYPE_KEY, "AKeyEvent_getAction")->action;
}
NDK int32_t AKeyEvent_getKeyCode(const struct sr_input_event *e) {
    return event_of(e, AINPUT_EVENT_TYPE_KEY, "AKeyEvent_getKeyCode")->keycode;
}
NDK int32_t AMotionEvent_getAction(const struct sr_input_event *e) {
    return event_of(e, AINPUT_EVENT_TYPE_MOTION, "AMotionEvent_getAction")->action;
}
NDK size_t AMotionEvent_getPointerCount(const struct sr_input_event *e) {
    return event_of(e, AINPUT_EVENT_TYPE_MOTION, "AMotionEvent_getPointerCount")->pointers;
}

static uint32_t pointer_index(const struct sr_input_event *e, size_t index, const char *name) {
    if (index >= e->pointers) sr_platform_fail("INPUT_POINTER_INDEX", name);
    return (uint32_t)index;
}

NDK int32_t AMotionEvent_getPointerId(const struct sr_input_event *e, size_t index) {
    e = event_of(e, AINPUT_EVENT_TYPE_MOTION, "AMotionEvent_getPointerId");
    return e->ids[pointer_index(e, index, "AMotionEvent_getPointerId")];
}
NDK float AMotionEvent_getX(const struct sr_input_event *e, size_t index) {
    e = event_of(e, AINPUT_EVENT_TYPE_MOTION, "AMotionEvent_getX");
    return e->axes[pointer_index(e, index, "AMotionEvent_getX")][AMOTION_EVENT_AXIS_X];
}
NDK float AMotionEvent_getY(const struct sr_input_event *e, size_t index) {
    e = event_of(e, AINPUT_EVENT_TYPE_MOTION, "AMotionEvent_getY");
    return e->axes[pointer_index(e, index, "AMotionEvent_getY")][AMOTION_EVENT_AXIS_Y];
}
NDK float AMotionEvent_getAxisValue(const struct sr_input_event *e, int32_t axis, size_t index) {
    e = event_of(e, AINPUT_EVENT_TYPE_MOTION, "AMotionEvent_getAxisValue");
    uint32_t pointer = pointer_index(e, index, "AMotionEvent_getAxisValue");
    /* Android reports 0 for axes the device does not have. */
    return axis >= 0 && axis < SR_PLATFORM_AXES ? e->axes[pointer][axis] : 0.0f;
}

/* ---- AConfiguration -------------------------------------------------------- */

struct sr_configuration { char language[3], country[3]; };

static struct sr_platform_display display_config = {
    .width = 1280, .height = 720, .density_dpi = 213, .touchscreen = 1,
    .language = "en", .country = "US",
};

void sr_platform_set_display(const struct sr_platform_display *display) {
    display_config = *display;
}
const struct sr_platform_display *sr_platform_display(void) { return &display_config; }

NDK struct sr_configuration *AConfiguration_new(void) {
    return calloc(1, sizeof(struct sr_configuration));
}
NDK void AConfiguration_delete(struct sr_configuration *config) { free(config); }
NDK void AConfiguration_fromAssetManager(struct sr_configuration *config, void *assets) {
    (void)assets;  /* the activity's asset manager is a placeholder object */
    if (config == NULL) sr_platform_fail("CONFIGURATION_NULL", "AConfiguration_fromAssetManager");
    memcpy(config->language, display_config.language, 3);
    memcpy(config->country, display_config.country, 3);
}

#define CONFIG_CONSTANT(name, value) \
    NDK int32_t AConfiguration_##name(struct sr_configuration *config) { \
        if (config == NULL) sr_platform_fail("CONFIGURATION_NULL", "AConfiguration_" #name); \
        return (value); \
    }
CONFIG_CONSTANT(getMcc, 0)
CONFIG_CONSTANT(getMnc, 0)
CONFIG_CONSTANT(getOrientation, ACONFIGURATION_ORIENTATION_LAND)
CONFIG_CONSTANT(getTouchscreen, display_config.touchscreen)
CONFIG_CONSTANT(getDensity, display_config.density_dpi)
CONFIG_CONSTANT(getKeyboard, ACONFIGURATION_KEYBOARD_NOKEYS)
CONFIG_CONSTANT(getNavigation, ACONFIGURATION_NAVIGATION_DPAD)
CONFIG_CONSTANT(getKeysHidden, ACONFIGURATION_KEYSHIDDEN_YES)
CONFIG_CONSTANT(getNavHidden, ACONFIGURATION_NAVHIDDEN_NO)
CONFIG_CONSTANT(getSdkVersion, 24)
CONFIG_CONSTANT(getScreenSize, ACONFIGURATION_SCREENSIZE_NORMAL)
CONFIG_CONSTANT(getScreenLong, ACONFIGURATION_SCREENLONG_YES)
CONFIG_CONSTANT(getUiModeType, ACONFIGURATION_UI_MODE_TYPE_NORMAL)
CONFIG_CONSTANT(getUiModeNight, ACONFIGURATION_UI_MODE_NIGHT_NO)
#undef CONFIG_CONSTANT

/* Out-buffers receive two chars without a terminator, as in the NDK. */
NDK void AConfiguration_getLanguage(struct sr_configuration *config, char *out) {
    if (config == NULL || out == NULL) sr_platform_fail("CONFIGURATION_NULL", "AConfiguration_getLanguage");
    memcpy(out, config->language, 2);
}
NDK void AConfiguration_getCountry(struct sr_configuration *config, char *out) {
    if (config == NULL || out == NULL) sr_platform_fail("CONFIGURATION_NULL", "AConfiguration_getCountry");
    memcpy(out, config->country, 2);
}

/* ---- ANativeWindow ----------------------------------------------------------- */

struct sr_native_window { int32_t width, height, format; };
static struct sr_native_window native_window;

void *sr_platform_window(void) { return &native_window; }

void sr_platform_window_geometry(int32_t *width, int32_t *height, int32_t *format) {
    *width = native_window.width;
    *height = native_window.height;
    *format = native_window.format;
}

static void window_check(const struct sr_native_window *window, const char *name) {
    if (window != &native_window) sr_platform_fail("NATIVE_WINDOW_INVALID", name);
}

NDK int32_t ANativeWindow_getWidth(struct sr_native_window *window) {
    window_check(window, "ANativeWindow_getWidth");
    return window->width ? window->width : display_config.width;
}
NDK int32_t ANativeWindow_getHeight(struct sr_native_window *window) {
    window_check(window, "ANativeWindow_getHeight");
    return window->height ? window->height : display_config.height;
}
NDK int32_t ANativeWindow_setBuffersGeometry(struct sr_native_window *window, int32_t width,
                                             int32_t height, int32_t format) {
    window_check(window, "ANativeWindow_setBuffersGeometry");
    if (width < 0 || height < 0 || (width == 0) != (height == 0)) return -EINVAL;
    window->width = width;
    window->height = height;
    window->format = format;
    return 0;
}

/* ---- AStorageManager: no OBB support (resources load from folders) ----------- */

struct sr_storage_manager { int unused; };
typedef void (*obb_callback)(const char *filename, int32_t state, void *data);

NDK struct sr_storage_manager *AStorageManager_new(void) {
    return calloc(1, sizeof(struct sr_storage_manager));
}
NDK void AStorageManager_delete(struct sr_storage_manager *manager) { free(manager); }
NDK void AStorageManager_mountObb(struct sr_storage_manager *manager, const char *filename,
                                  const char *key, obb_callback callback, void *data) {
    (void)key;
    if (manager == NULL) sr_platform_fail("STORAGE_NULL", "AStorageManager_mountObb");
    sr_platform_miss("obb-mount", filename ? filename : "(null)");
    if (callback) callback(filename, AOBB_STATE_ERROR_INTERNAL, data);
}
NDK void AStorageManager_unmountObb(struct sr_storage_manager *manager, const char *filename,
                                    int force, obb_callback callback, void *data) {
    (void)force;
    if (manager == NULL) sr_platform_fail("STORAGE_NULL", "AStorageManager_unmountObb");
    if (callback) callback(filename, AOBB_STATE_ERROR_INTERNAL, data);
}
NDK int AStorageManager_isObbMounted(struct sr_storage_manager *manager, const char *filename) {
    (void)filename;
    if (manager == NULL) sr_platform_fail("STORAGE_NULL", "AStorageManager_isObbMounted");
    return 0;
}
NDK const char *AStorageManager_getMountedObbPath(struct sr_storage_manager *manager,
                                                  const char *filename) {
    (void)filename;
    if (manager == NULL) sr_platform_fail("STORAGE_NULL", "AStorageManager_getMountedObbPath");
    return NULL;
}

/* ---- ANativeActivity_finish ------------------------------------------------- */

static volatile int finish_requested;

void sr_platform_request_finish(void) { __atomic_store_n(&finish_requested, 1, __ATOMIC_RELEASE); }
int sr_platform_finish_requested(void) { return __atomic_load_n(&finish_requested, __ATOMIC_ACQUIRE); }

NDK void ANativeActivity_finish(void *activity) {
    (void)activity;
    sr_platform_request_finish();
}
