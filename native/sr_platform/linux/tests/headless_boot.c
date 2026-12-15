/* LX-05 headless gate: boot the linked product to its first real EGL call
 * without SDL or a GPU. The libraries are linked against generated EGL/GLES
 * stubs (sr_linux_build.write_headless_gl_stubs) whose first call prints
 *   SR_LINUX_HEADLESS first_platform_call=<name> misses=<n>
 * and exits (0 only with no platform misses). Fail-closed platform traps abort.
 * The EGL binding receives sentinel objects; only the real EGL call is stubbed.
 *
 * usage: headless_boot LIBDIR GAME_FILES DATA_DIR TIMEOUT_SECONDS LIB... */
#include "sr_platform.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef void (*on_create_fn)(void *, void *, size_t);

struct activity_view { void **callbacks; };   /* leading ANativeActivity field */

enum { ON_START = 0, ON_RESUME = 1, ON_FOCUS = 6, ON_WINDOW_CREATED = 7, ON_QUEUE_CREATED = 11 };

static void *symbol(void *handle, const char *name) {
    void *value = dlsym(handle, name);
    if (value == NULL) {
        fprintf(stderr, "SR_LINUX_HEADLESS missing symbol %s\n", name);
        exit(2);
    }
    return value;
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "usage: headless_boot LIBDIR GAME_FILES DATA_DIR TIMEOUT LIB...\n");
        return 64;
    }
    const char *directory = argv[1];
    void *owner = NULL, *activity_library = NULL;
    for (int index = 5; index < argc; ++index) {
        char path[4096];
        snprintf(path, sizeof(path), "%s/%s", directory, argv[index]);
        void *handle = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
        if (handle == NULL) {
            fprintf(stderr, "SR_LINUX_HEADLESS dlopen %s: %s\n", argv[index], dlerror());
            return 2;
        }
        if (owner == NULL && dlsym(handle, "sr_platform_activity")) owner = handle;
        if (dlsym(handle, "ANativeActivity_onCreate")) activity_library = handle;
    }
    if (owner == NULL || activity_library == NULL) {
        fprintf(stderr, "SR_LINUX_HEADLESS no platform owner or activity library\n");
        return 2;
    }
    static int sentinels[4];
    ((void (*)(void *, void *, void *, void *))symbol(owner, "sr_platform_bind_egl"))(
        &sentinels[0], &sentinels[1], &sentinels[2], &sentinels[3]);
    struct sr_platform_paths paths = {
        .internal_data = argv[3], .external_data = argv[2],
        .main_files = argv[2], .patch_files = argv[2],
    };
    void *activity = ((void *(*)(const struct sr_platform_paths *))symbol(
        owner, "sr_platform_activity"))(&paths);
    void *window = ((void *(*)(void))symbol(owner, "sr_platform_window"))();
    void *queue = ((void *(*)(void))symbol(owner, "sr_platform_input_queue"))();
    alarm((unsigned)atoi(argv[4]));   /* SIGALRM ends a boot that never reaches EGL */

    ((on_create_fn)symbol(activity_library, "ANativeActivity_onCreate"))(activity, NULL, 0);
    fprintf(stderr, "SR_LINUX_HEADLESS onCreate returned\n");
    void **callbacks = ((struct activity_view *)activity)->callbacks;
    if (callbacks[ON_START]) ((void (*)(void *))callbacks[ON_START])(activity);
    if (callbacks[ON_RESUME]) ((void (*)(void *))callbacks[ON_RESUME])(activity);
    if (callbacks[ON_QUEUE_CREATED])
        ((void (*)(void *, void *))callbacks[ON_QUEUE_CREATED])(activity, queue);
    if (callbacks[ON_WINDOW_CREATED])
        ((void (*)(void *, void *))callbacks[ON_WINDOW_CREATED])(activity, window);
    if (callbacks[ON_FOCUS]) ((void (*)(void *, int))callbacks[ON_FOCUS])(activity, 1);
    fprintf(stderr, "SR_LINUX_HEADLESS lifecycle delivered; waiting for EGL\n");
    for (;;) pause();
}
