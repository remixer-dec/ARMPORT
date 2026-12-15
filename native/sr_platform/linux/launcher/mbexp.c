/* Game process for Linux handhelds (LX-05): stands in for Android's
 * NativeActivity and the Java frontend. SDL2 owns the window, GL context and
 * input (D-LX-4); the product libraries are loaded in profile order and the
 * game runs its unchanged NativeActivity lifecycle against the platform
 * backend exported by the runtime owner.
 *
 * Layout (PortMaster-style port folder; every path can be overridden):
 *   <dir>/lib/load-order.txt and libraries   product libraries
 *   ARMPORT_GAME_MAIN  (default <dir>/main)    unpacked main game files
 *   ARMPORT_GAME_PATCH (default <dir>/patch)   unpacked patch files
 *   ARMPORT_DATA_DIR   (default <dir>/data)    writable app data */
#include "sr_platform.h"

#include <SDL.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* EGL entry points used to adopt SDL's objects (no EGL headers needed). */
extern void *eglGetCurrentDisplay(void);
extern void *eglGetCurrentContext(void);
extern void *eglGetCurrentSurface(int32_t);
extern unsigned eglQueryContext(void *, void *, int32_t, int32_t *);
extern unsigned eglChooseConfig(void *, const int32_t *, void **, int32_t, int32_t *);
#define EGL_DRAW 0x3059
#define EGL_CONFIG_ID 0x3028
#define EGL_NONE 0x3038

/* NDK input constants (android/input.h, keycodes.h). */
enum {
    AINPUT_SOURCE_KEYBOARD = 0x101, AINPUT_SOURCE_GAMEPAD = 0x401,
    AINPUT_SOURCE_TOUCHSCREEN = 0x1002, AINPUT_SOURCE_JOYSTICK = 0x01000010,
    AKEY_EVENT_ACTION_DOWN = 0, AKEY_EVENT_ACTION_UP = 1,
    AMOTION_EVENT_ACTION_DOWN = 0, AMOTION_EVENT_ACTION_UP = 1, AMOTION_EVENT_ACTION_MOVE = 2,
    AMOTION_EVENT_AXIS_X = 0, AMOTION_EVENT_AXIS_Y = 1, AMOTION_EVENT_AXIS_Z = 11,
    AMOTION_EVENT_AXIS_RZ = 14, AMOTION_EVENT_AXIS_LTRIGGER = 17,
    AMOTION_EVENT_AXIS_RTRIGGER = 18, AMOTION_EVENT_AXIS_HAT_X = 15,
    AMOTION_EVENT_AXIS_HAT_Y = 16,
    AMETA_SHIFT_ON = 1,
};

/* ANativeActivityCallbacks slots. */
enum { CB_START = 0, CB_RESUME = 1, CB_PAUSE = 3, CB_STOP = 4, CB_DESTROY = 5, CB_FOCUS = 6,
       CB_WINDOW_CREATED = 7, CB_WINDOW_DESTROYED = 10, CB_QUEUE_CREATED = 11,
       CB_QUEUE_DESTROYED = 12 };

struct platform {
    void (*set_display)(const struct sr_platform_display *);
    void *(*window)(void);
    void *(*input_queue)(void);
    void *(*activity)(const struct sr_platform_paths *);
    void (*bind_egl)(void *, void *, void *, void *);
    void (*set_gamepad)(const struct sr_platform_gamepad *);
    int (*push_key)(int32_t, int32_t, int32_t, int32_t, int32_t, int32_t);
    int (*push_motion)(int32_t, int32_t, int32_t, uint32_t, const int32_t *, const float *,
                       const float *);
    int (*push_axes)(int32_t, int32_t, uint32_t, const int32_t *, const float *);
    int (*finish_requested)(void);
    unsigned (*miss_count)(void);
};

static __attribute__((noreturn)) void die(const char *what, const char *detail) {
    fprintf(stderr, "mbexp: %s: %s\n", what, detail ? detail : "");
    exit(2);
}

static void *must(void *handle, const char *name) {
    void *value = dlsym(handle, name);
    if (value == NULL) die("missing platform symbol", name);
    return value;
}

static char *path_or(const char *variable, const char *base, const char *leaf) {
    const char *value = getenv(variable);
    char *result;
    if (value && *value) result = strdup(value);
    else if (asprintf(&result, "%s/%s", base, leaf) < 0) result = NULL;
    if (result == NULL) die("out of memory", variable);
    return result;
}

/* Loads lib/load-order.txt (written by build-linux.sh) and returns the
 * handle that exports the platform backend and the activity library. */
static void load_product(const char *lib, void **owner, void **activity_library) {
    char list[PATH_MAX];
    snprintf(list, sizeof(list), "%s/load-order.txt", lib);
    FILE *file = fopen(list, "r");
    if (file == NULL) die("cannot open", list);
    char name[256];
    *owner = *activity_library = NULL;
    while (fscanf(file, "%255s", name) == 1) {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/%s", lib, name);
        void *handle = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
        if (handle == NULL) die("dlopen", dlerror());
        if (*owner == NULL && dlsym(handle, "sr_platform_activity")) *owner = handle;
        if (dlsym(handle, "ANativeActivity_onCreate")) *activity_library = handle;
    }
    fclose(file);
    if (*owner == NULL || *activity_library == NULL)
        die("product has no platform owner or activity library", list);
}

static void bind_platform(void *owner, struct platform *p) {
    p->set_display = must(owner, "sr_platform_set_display");
    p->window = must(owner, "sr_platform_window");
    p->input_queue = must(owner, "sr_platform_input_queue");
    p->activity = must(owner, "sr_platform_activity");
    p->bind_egl = must(owner, "sr_platform_bind_egl");
    p->set_gamepad = must(owner, "sr_platform_set_gamepad");
    p->push_key = must(owner, "sr_platform_push_key");
    p->push_motion = must(owner, "sr_platform_push_motion");
    p->push_axes = must(owner, "sr_platform_push_axes");
    p->finish_requested = must(owner, "sr_platform_finish_requested");
    p->miss_count = must(owner, "sr_platform_miss_count");
}

/* ---- Input mapping --------------------------------------------------------- */

static int32_t controller_keycode(SDL_GameControllerButton button) {
    switch (button) {
    case SDL_CONTROLLER_BUTTON_A: return 96;              /* AKEYCODE_BUTTON_A */
    case SDL_CONTROLLER_BUTTON_B: return 97;
    case SDL_CONTROLLER_BUTTON_X: return 99;
    case SDL_CONTROLLER_BUTTON_Y: return 100;
    case SDL_CONTROLLER_BUTTON_LEFTSHOULDER: return 102;  /* L1 */
    case SDL_CONTROLLER_BUTTON_RIGHTSHOULDER: return 103; /* R1 */
    case SDL_CONTROLLER_BUTTON_LEFTSTICK: return 106;     /* THUMBL */
    case SDL_CONTROLLER_BUTTON_RIGHTSTICK: return 107;
    case SDL_CONTROLLER_BUTTON_START: return 108;
    case SDL_CONTROLLER_BUTTON_BACK: return 109;          /* SELECT */
    case SDL_CONTROLLER_BUTTON_GUIDE: return 110;         /* MODE */
    case SDL_CONTROLLER_BUTTON_DPAD_UP: return 19;
    case SDL_CONTROLLER_BUTTON_DPAD_DOWN: return 20;
    case SDL_CONTROLLER_BUTTON_DPAD_LEFT: return 21;
    case SDL_CONTROLLER_BUTTON_DPAD_RIGHT: return 22;
    default: return 0;
    }
}

static int32_t keyboard_keycode(SDL_Keycode key) {
    if (key >= SDLK_a && key <= SDLK_z) return 29 + (int32_t)(key - SDLK_a);
    if (key >= SDLK_0 && key <= SDLK_9) return 7 + (int32_t)(key - SDLK_0);
    if (key >= SDLK_F1 && key <= SDLK_F12) return 131 + (int32_t)(key - SDLK_F1);
    switch (key) {
    case SDLK_UP: return 19;
    case SDLK_DOWN: return 20;
    case SDLK_LEFT: return 21;
    case SDLK_RIGHT: return 22;
    case SDLK_RETURN: return 66;
    case SDLK_ESCAPE: return 111;
    case SDLK_BACKSPACE: return 67;
    case SDLK_TAB: return 61;
    case SDLK_SPACE: return 62;
    case SDLK_LSHIFT: return 59;
    case SDLK_RSHIFT: return 60;
    case SDLK_LCTRL: return 113;
    case SDLK_RCTRL: return 114;
    case SDLK_LALT: return 57;
    case SDLK_RALT: return 58;
    case SDLK_COMMA: return 55;
    case SDLK_PERIOD: return 56;
    case SDLK_MINUS: return 69;
    case SDLK_EQUALS: return 70;
    case SDLK_SLASH: return 76;
    case SDLK_SEMICOLON: return 74;
    case SDLK_QUOTE: return 75;
    case SDLK_LEFTBRACKET: return 71;
    case SDLK_RIGHTBRACKET: return 72;
    case SDLK_BACKSLASH: return 73;
    case SDLK_BACKQUOTE: return 68;
    case SDLK_DELETE: return 112;
    case SDLK_HOME: return 122;
    case SDLK_END: return 123;
    case SDLK_PAGEUP: return 92;
    case SDLK_PAGEDOWN: return 93;
    default: return 0;
    }
}

static int32_t keyboard_unicode(SDL_Keycode key, int shift) {
    if (key >= SDLK_a && key <= SDLK_z) return shift ? (int32_t)(key - 32) : (int32_t)key;
    if (key == SDLK_RETURN) return '\n';
    if (key >= 32 && key < 127) return (int32_t)key;
    return 0;
}

static const int32_t pad_axes[] = {
    AMOTION_EVENT_AXIS_X, AMOTION_EVENT_AXIS_Y, AMOTION_EVENT_AXIS_Z, AMOTION_EVENT_AXIS_RZ,
    AMOTION_EVENT_AXIS_LTRIGGER, AMOTION_EVENT_AXIS_RTRIGGER,
};

static int32_t pad_axis(SDL_GameControllerAxis axis) {
    switch (axis) {
    case SDL_CONTROLLER_AXIS_LEFTX: return AMOTION_EVENT_AXIS_X;
    case SDL_CONTROLLER_AXIS_LEFTY: return AMOTION_EVENT_AXIS_Y;
    case SDL_CONTROLLER_AXIS_RIGHTX: return AMOTION_EVENT_AXIS_Z;
    case SDL_CONTROLLER_AXIS_RIGHTY: return AMOTION_EVENT_AXIS_RZ;
    case SDL_CONTROLLER_AXIS_TRIGGERLEFT: return AMOTION_EVENT_AXIS_LTRIGGER;
    case SDL_CONTROLLER_AXIS_TRIGGERRIGHT: return AMOTION_EVENT_AXIS_RTRIGGER;
    default: return -1;
    }
}

static SDL_GameController *open_gamepad(const struct platform *p) {
    struct sr_platform_gamepad pad = {0};
    SDL_GameController *controller = NULL;
    for (int i = 0; i < SDL_NumJoysticks() && controller == NULL; ++i)
        if (SDL_IsGameController(i)) controller = SDL_GameControllerOpen(i);
    if (controller != NULL) {
        pad.present = 1;
        pad.device_id = 1 + SDL_JoystickInstanceID(SDL_GameControllerGetJoystick(controller));
        snprintf(pad.name, sizeof(pad.name), "%s", SDL_GameControllerName(controller));
        pad.axis_count = sizeof(pad_axes) / sizeof(*pad_axes);
        for (uint32_t i = 0; i < pad.axis_count; ++i) {
            pad.axes[i] = pad_axes[i];
            pad.min[i] = pad_axes[i] >= AMOTION_EVENT_AXIS_LTRIGGER ? 0.0f : -1.0f;
            pad.max[i] = 1.0f;
        }
        for (int b = 0; b < SDL_CONTROLLER_BUTTON_MAX; ++b) {
            int32_t code = controller_keycode((SDL_GameControllerButton)b);
            if (code >= 96 && code <= 110 && pad.button_count < 48)
                pad.buttons[pad.button_count++] = code;  /* the frontend's BUTTONS set */
        }
        fprintf(stderr, "mbexp: gamepad \"%s\"\n", pad.name);
    }
    p->set_gamepad(&pad);
    return controller;
}

static void dispatch(const struct platform *p, const SDL_Event *event, int32_t pad_device,
                     int *quit) {
    switch (event->type) {
    case SDL_QUIT:
        *quit = 1;
        break;
    case SDL_CONTROLLERBUTTONDOWN:
    case SDL_CONTROLLERBUTTONUP: {
        int32_t code = controller_keycode((SDL_GameControllerButton)event->cbutton.button);
        if (code) p->push_key(AINPUT_SOURCE_GAMEPAD, pad_device,
                              event->type == SDL_CONTROLLERBUTTONDOWN ? AKEY_EVENT_ACTION_DOWN
                                                                      : AKEY_EVENT_ACTION_UP,
                              code, 0, 0);
        break;
    }
    case SDL_CONTROLLERAXISMOTION: {
        int32_t axis = pad_axis((SDL_GameControllerAxis)event->caxis.axis);
        if (axis < 0) break;
        float value = event->caxis.value / 32767.0f;
        if (value < -1.0f) value = -1.0f;
        p->push_axes(AINPUT_SOURCE_JOYSTICK, pad_device, 1, &axis, &value);
        break;
    }
    case SDL_KEYDOWN:
    case SDL_KEYUP: {
        int32_t code = keyboard_keycode(event->key.keysym.sym);
        int shift = (event->key.keysym.mod & KMOD_SHIFT) != 0;
        if (code) p->push_key(AINPUT_SOURCE_KEYBOARD, 0,
                              event->type == SDL_KEYDOWN ? AKEY_EVENT_ACTION_DOWN
                                                         : AKEY_EVENT_ACTION_UP,
                              code, shift ? AMETA_SHIFT_ON : 0,
                              keyboard_unicode(event->key.keysym.sym, shift));
        break;
    }
    case SDL_MOUSEBUTTONDOWN:
    case SDL_MOUSEBUTTONUP:
    case SDL_MOUSEMOTION: {
        /* Desktop debugging: the left button acts as a single touch pointer. */
        if (event->type == SDL_MOUSEMOTION && !(event->motion.state & SDL_BUTTON_LMASK)) break;
        if (event->type != SDL_MOUSEMOTION && event->button.button != SDL_BUTTON_LEFT) break;
        int32_t id = 0;
        float x = (float)(event->type == SDL_MOUSEMOTION ? event->motion.x : event->button.x);
        float y = (float)(event->type == SDL_MOUSEMOTION ? event->motion.y : event->button.y);
        int32_t action = event->type == SDL_MOUSEMOTION ? AMOTION_EVENT_ACTION_MOVE
            : event->type == SDL_MOUSEBUTTONDOWN ? AMOTION_EVENT_ACTION_DOWN
                                                 : AMOTION_EVENT_ACTION_UP;
        p->push_motion(AINPUT_SOURCE_TOUCHSCREEN, 0, action, 1, &id, &x, &y);
        break;
    }
    default:
        break;
    }
}

/* ---- Window, GL and EGL adoption --------------------------------------------- */

static SDL_Window *create_window(SDL_GLContext *context) {
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_ES);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 2);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 0);
    SDL_GL_SetAttribute(SDL_GL_RED_SIZE, 8);
    SDL_GL_SetAttribute(SDL_GL_GREEN_SIZE, 8);
    SDL_GL_SetAttribute(SDL_GL_BLUE_SIZE, 8);
    SDL_GL_SetAttribute(SDL_GL_DOUBLEBUFFER, 1);
    static const int depths[][2] = {{24, 8}, {16, 8}, {16, 0}};
    for (size_t i = 0; i < sizeof(depths) / sizeof(*depths); ++i) {
        SDL_GL_SetAttribute(SDL_GL_DEPTH_SIZE, depths[i][0]);
        SDL_GL_SetAttribute(SDL_GL_STENCIL_SIZE, depths[i][1]);
        SDL_Window *window = SDL_CreateWindow("Mount & Blade", SDL_WINDOWPOS_CENTERED,
            SDL_WINDOWPOS_CENTERED, 1280, 720,
            SDL_WINDOW_OPENGL | SDL_WINDOW_FULLSCREEN_DESKTOP);
        if (window == NULL) continue;
        *context = SDL_GL_CreateContext(window);
        if (*context != NULL) return window;
        SDL_DestroyWindow(window);
    }
    die("SDL window/GLES2 context", SDL_GetError());
}

static void adopt_egl(const struct platform *p) {
    void *display = eglGetCurrentDisplay(), *context = eglGetCurrentContext();
    void *surface = eglGetCurrentSurface(EGL_DRAW), *config = NULL;
    int32_t id = 0, count = 0;
    if (display == NULL || context == NULL || surface == NULL ||
        !eglQueryContext(display, context, EGL_CONFIG_ID, &id)) die("SDL is not EGL-backed", NULL);
    const int32_t attributes[] = {EGL_CONFIG_ID, id, EGL_NONE};
    if (!eglChooseConfig(display, attributes, &config, 1, &count) || count != 1)
        die("cannot resolve SDL EGL config", NULL);
    p->bind_egl(display, config, surface, context);
}

static void display_metrics(const struct platform *p, SDL_Window *window) {
    struct sr_platform_display display = {.touchscreen = 1, .density_dpi = 240};
    SDL_GL_GetDrawableSize(window, &display.width, &display.height);
    float dpi = 0.0f;
    if (SDL_GetDisplayDPI(SDL_GetWindowDisplayIndex(window), &dpi, NULL, NULL) == 0 && dpi > 0)
        display.density_dpi = (int32_t)(dpi + 0.5f);
    const char *lang = getenv("LANG");
    snprintf(display.language, sizeof(display.language), "%.2s",
             lang && strlen(lang) >= 2 && strcmp(lang, "C") != 0 ? lang : "en");
    snprintf(display.country, sizeof(display.country), "%.2s",
             lang && strlen(lang) >= 5 && lang[2] == '_' ? lang + 3 : "US");
    p->set_display(&display);
}

/* Callbacks the game installed in ANativeActivity.callbacks (first field). */
static void lifecycle(void *activity, unsigned slot, void *object) {
    void **callbacks = *(void ***)activity;
    if (callbacks[slot] == NULL) return;
    if (object != NULL) ((void (*)(void *, void *))callbacks[slot])(activity, object);
    else ((void (*)(void *))callbacks[slot])(activity);
}

static void focus(void *activity, int value) {
    void **callbacks = *(void ***)activity;
    if (callbacks[CB_FOCUS]) ((void (*)(void *, int))callbacks[CB_FOCUS])(activity, value);
}

int main(int argc, char **argv) {
    (void)argc;
    char executable[PATH_MAX];
    ssize_t length = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
    if (length <= 0) die("cannot resolve executable", argv[0]);
    executable[length] = 0;
    char *base = strdup(executable);
    *strrchr(base, '/') = 0;
    char *lib = path_or("ARMPORT_LIB_DIR", base, "lib");
    struct sr_platform_paths paths = {
        .internal_data = path_or("ARMPORT_DATA_DIR", base, "data"),
        .external_data = path_or("ARMPORT_GAME_MAIN", base, "main"),
        .main_files = path_or("ARMPORT_GAME_MAIN", base, "main"),
        .patch_files = path_or("ARMPORT_GAME_PATCH", base, "patch"),
    };
    if (mkdir(paths.internal_data, 0755) != 0 && errno != EEXIST)
        die("cannot create data directory", paths.internal_data);

    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_GAMECONTROLLER | SDL_INIT_JOYSTICK) != 0)
        die("SDL_Init", SDL_GetError());
    SDL_GLContext context;
    SDL_Window *window = create_window(&context);
    SDL_ShowCursor(SDL_DISABLE);

    void *owner, *activity_library;
    load_product(lib, &owner, &activity_library);
    struct platform p;
    bind_platform(owner, &p);
    display_metrics(&p, window);
    adopt_egl(&p);
    /* The game makes the context current on its own render thread. */
    SDL_GL_MakeCurrent(window, NULL);
    SDL_GameController *controller = open_gamepad(&p);
    int32_t pad_device = controller
        ? 1 + SDL_JoystickInstanceID(SDL_GameControllerGetJoystick(controller)) : 0;

    void *activity = p.activity(&paths);
    void *native_window = p.window(), *queue = p.input_queue();
    ((void (*)(void *, void *, size_t))must(activity_library, "ANativeActivity_onCreate"))(
        activity, NULL, 0);
    lifecycle(activity, CB_START, NULL);
    lifecycle(activity, CB_RESUME, NULL);
    lifecycle(activity, CB_QUEUE_CREATED, queue);
    lifecycle(activity, CB_WINDOW_CREATED, native_window);
    focus(activity, 1);

    int quit = 0;
    while (!quit && !p.finish_requested()) {
        SDL_Event event;
        if (!SDL_WaitEventTimeout(&event, 100)) continue;
        do dispatch(&p, &event, pad_device, &quit); while (SDL_PollEvent(&event));
    }

    focus(activity, 0);
    lifecycle(activity, CB_PAUSE, NULL);
    lifecycle(activity, CB_STOP, NULL);
    lifecycle(activity, CB_WINDOW_DESTROYED, native_window);
    lifecycle(activity, CB_QUEUE_DESTROYED, queue);
    lifecycle(activity, CB_DESTROY, NULL);
    unsigned misses = p.miss_count();
    fprintf(stderr, "mbexp: exit platform_misses=%u\n", misses);
    if (controller) SDL_GameControllerClose(controller);
    /* Game threads may still hold the context; leave teardown to the OS. */
    _exit(misses ? 3 : 0);
}
