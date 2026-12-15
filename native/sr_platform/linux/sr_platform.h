/* Linux platform backend: the NDK subset, liblog, JNI object model and EGL
 * binding that MBExp/FMOD import on Android. It is statically linked into the
 * product's runtime owner; the launcher drives it through this header only.
 * Unimplemented platform behavior fails closed with its name (D-LX). */
#ifndef ARMPORT_SR_PLATFORM_H
#define ARMPORT_SR_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif

#define SR_PLATFORM_API __attribute__((visibility("default")))

/* Prints the reason, the platform census so far, then aborts. */
SR_PLATFORM_API void sr_platform_fail(const char *reason, const char *name)
    __attribute__((noreturn));
/* Lookups that miss (unknown JNI class/method/field) are recorded with their
 * name. The boot gate requires 0; the launcher prints them at exit. */
SR_PLATFORM_API void sr_platform_miss(const char *kind, const char *name);
SR_PLATFORM_API unsigned sr_platform_miss_count(void);

/* ---- Window and configuration ------------------------------------------ */

struct sr_platform_display {
    int32_t width, height;    /* drawable pixels */
    int32_t density_dpi;      /* ACONFIGURATION_DENSITY_* value */
    int32_t touchscreen;      /* ACONFIGURATION_TOUCHSCREEN_* */
    char language[3], country[3];
};

SR_PLATFORM_API void sr_platform_set_display(const struct sr_platform_display *display);
SR_PLATFORM_API const struct sr_platform_display *sr_platform_display(void);
/* The single ANativeWindow the activity receives. */
SR_PLATFORM_API void *sr_platform_window(void);
/* Buffers geometry requested by the game (0 = window size); LX-07 scales. */
SR_PLATFORM_API void sr_platform_window_geometry(int32_t *width, int32_t *height,
                                                 int32_t *format);

/* ---- Input ---------------------------------------------------------------- */

#define SR_PLATFORM_AXES 48

SR_PLATFORM_API void *sr_platform_input_queue(void);
/* Thread-safe producers. Values use the NDK enums (AKEY_EVENT_ACTION_*,
 * AKEYCODE_*, AMOTION_EVENT_*, AINPUT_SOURCE_*). Return 0 or -errno. */
SR_PLATFORM_API int sr_platform_push_key(int32_t source, int32_t device, int32_t action,
                                         int32_t keycode, int32_t meta, int32_t unicode);
SR_PLATFORM_API int sr_platform_push_motion(int32_t source, int32_t device, int32_t action,
                                            uint32_t pointers, const int32_t *ids,
                                            const float *x, const float *y);
/* One joystick/gamepad motion event carrying absolute values for `count`
 * axes (AMOTION_EVENT_AXIS_*). */
SR_PLATFORM_API int sr_platform_push_axes(int32_t source, int32_t device, uint32_t count,
                                          const int32_t *axes, const float *values);
/* Unicode of the key event most recently returned by AInputQueue_getEvent.
 * JNI get_unicode_char answers from it: the game passes no Java event. */
SR_PLATFORM_API int32_t sr_platform_last_key_unicode(void);

/* ---- Activity ------------------------------------------------------------- */

struct sr_platform_paths {
    const char *internal_data;   /* writable per-user data */
    const char *external_data;   /* game files root */
    const char *main_files;      /* JNI main_obb_mounted_path (unpacked folder) */
    const char *patch_files;     /* JNI patch_obb_mounted_path */
};

/* Builds the ANativeActivity (callbacks zeroed, vm/env/clazz from the JNI
 * model) that the launcher passes to ANativeActivity_onCreate. */
SR_PLATFORM_API void *sr_platform_activity(const struct sr_platform_paths *paths);
/* Set by ANativeActivity_finish or JNI pause_app; the launcher stops. */
SR_PLATFORM_API int sr_platform_finish_requested(void);
SR_PLATFORM_API void sr_platform_request_finish(void);
/* Soft keyboard visibility requested through JNI (no-op on handhelds). */
SR_PLATFORM_API int sr_platform_soft_keyboard(void);

/* ---- Gamepad description (JNI InputDevice surface) ------------------------ */

struct sr_platform_gamepad {
    int present;
    int32_t device_id;
    char name[64];
    uint32_t axis_count;
    int32_t axes[SR_PLATFORM_AXES];
    float min[SR_PLATFORM_AXES], max[SR_PLATFORM_AXES];
    uint32_t button_count;
    int32_t buttons[48];          /* AKEYCODE_* the device has */
};

SR_PLATFORM_API void sr_platform_set_gamepad(const struct sr_platform_gamepad *gamepad);

/* ---- EGL binding (D-LX-4) -------------------------------------------------- */

/* SDL owns the display, config, surface and context. The game's EGL calls
 * are linked to __wrap_egl* (ld --wrap) and receive exactly these objects. */
SR_PLATFORM_API void sr_platform_bind_egl(void *display, void *config,
                                          void *surface, void *context);

/* ---- JNI model -------------------------------------------------------------- */

SR_PLATFORM_API void *sr_platform_jni_vm(void);
SR_PLATFORM_API void *sr_platform_jni_env(void);   /* calling thread, attached */

#if defined(__cplusplus)
}
#endif

#endif
