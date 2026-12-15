/* Native JNI object model for the game process (D-LX-3: no JVM). It provides
 * a standard JNINativeInterface/JNIInvokeInterface pair that the SR export
 * bridge consumes like ART's. Classes, methods and fields cover the
 * MBNativeActivity contract (native/sr_export/android-plain) that the game's
 * slot census and strings name. Unknown classes, methods and fields return
 * NULL with a pending exception and are recorded as misses; unimplemented
 * slots trap with their index and name. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sr_platform.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JNI_OK 0
#define JNI_VERSION_1_6 0x00010006
#define JNI_SLOTS 233
#define VM_SLOTS 8

union jv {
    uint8_t z; int8_t b; uint16_t c; int16_t s; int32_t i;
    int64_t j; float f; double d; void *l;
};
_Static_assert(sizeof(union jv) == 8, "jvalue");

typedef const void *const *jni_env;   /* JNIEnv: pointer to the function table */

enum object_kind {
    OBJ_CLASS = 1, OBJ_STRING, OBJ_ARRAY, OBJ_ACTIVITY, OBJ_INSTANCE, OBJ_THROWABLE,
    OBJ_BUFFER,
};

struct klass;

/* Immortal objects (classes, activity, services) have refs < 0. */
struct object {
    const struct klass *klass;
    enum object_kind kind;
    int refs;
    char *utf;                     /* OBJ_STRING */
    char element;                  /* OBJ_ARRAY: primitive descriptor char */
    int32_t length;                /* OBJ_ARRAY elements, OBJ_BUFFER bytes */
    void *data;                    /* OBJ_ARRAY elements, OBJ_BUFFER address */
};

typedef union jv (*method_fn)(struct object *self, const union jv *args);

struct method { const char *name, *signature; method_fn body; int is_static; };

struct field {
    const char *name, *signature;
    int is_static;
    size_t offset;                 /* into struct activity_object, or static slot */
};

struct klass {
    struct object object;
    const char *name;
    const struct klass *super;
    const struct method *methods;
    const struct field *fields;
};

/* ---- Objects and references --------------------------------------------- */

static pthread_mutex_t ref_lock = PTHREAD_MUTEX_INITIALIZER;

static struct object *retain(struct object *object) {
    if (object == NULL) return NULL;
    pthread_mutex_lock(&ref_lock);
    if (object->refs >= 0) ++object->refs;
    pthread_mutex_unlock(&ref_lock);
    return object;
}

static void release(struct object *object) {
    if (object == NULL) return;
    pthread_mutex_lock(&ref_lock);
    int dead = object->refs > 0 && --object->refs == 0;
    pthread_mutex_unlock(&ref_lock);
    if (!dead) return;
    free(object->utf);
    if (object->kind == OBJ_ARRAY) free(object->data);
    free(object);
}

/* ---- Exceptions ---------------------------------------------------------- */

static struct klass throwable_class;
static __thread struct object *pending;

static void throw_named(const char *kind, const char *what) {
    sr_platform_miss(kind, what);
    if (pending != NULL) return;
    struct object *error = calloc(1, sizeof(*error));
    if (error == NULL) sr_platform_fail("JNI_OOM", kind);
    error->klass = &throwable_class;
    error->kind = OBJ_THROWABLE;
    error->refs = 1;
    error->utf = strdup(what);
    pending = error;
}

/* ---- Classes ---------------------------------------------------------------- */

static struct object *new_string(const char *utf);
static union jv ret_object(struct object *o) { union jv v = {.l = o}; return v; }
static union jv ret_int(int32_t i) { union jv v = {.i = i}; return v; }

#define CLASS_INIT(var, jname, parent, m, f) \
    static struct klass var = {{&class_class, OBJ_CLASS, -1, 0, 0, 0, 0}, jname, parent, m, f}

static struct klass class_class;
static const struct method no_methods[] = {{0}};
static const struct field no_fields[] = {{0}};

CLASS_INIT(class_class, "java/lang/Class", NULL, no_methods, no_fields);
CLASS_INIT(object_class, "java/lang/Object", NULL, no_methods, no_fields);
CLASS_INIT(throwable_class, "java/lang/Throwable", &object_class, no_methods, no_fields);
CLASS_INIT(string_class, "java/lang/String", &object_class, no_methods, no_fields);
CLASS_INIT(input_event_class, "android/view/InputEvent", &object_class, no_methods, no_fields);

static union jv display_rotation(struct object *self, const union jv *args) {
    (void)self; (void)args;
    return ret_int(0);  /* Surface.ROTATION_0: the panel is natively landscape */
}
static const struct method display_methods[] = {
    {"getRotation", "()I", display_rotation, 0}, {0}};
CLASS_INIT(display_class, "android/view/Display", &object_class, display_methods, no_fields);
static struct object display_object = {&display_class, OBJ_INSTANCE, -1, 0, 0, 0, 0};

static union jv window_display(struct object *self, const union jv *args) {
    (void)self; (void)args;
    return ret_object(&display_object);
}
static const struct method window_manager_methods[] = {
    {"getDefaultDisplay", "()Landroid/view/Display;", window_display, 0}, {0}};
CLASS_INIT(window_manager_class, "android/view/WindowManager", &object_class,
           window_manager_methods, no_fields);
static struct object window_manager_object = {&window_manager_class, OBJ_INSTANCE, -1, 0, 0, 0, 0};

/* Context: static fields live in this table, indexed by field offset. */
static struct object *context_statics[1];

static union jv context_service(struct object *self, const union jv *args) {
    (void)self;
    const struct object *name = args[0].l;
    if (name != NULL && name->kind == OBJ_STRING && strcmp(name->utf, "window") == 0)
        return ret_object(&window_manager_object);
    sr_platform_miss("system-service", name && name->utf ? name->utf : "(null)");
    return ret_object(NULL);  /* Context.getSystemService returns null when unknown */
}
static const struct method context_methods[] = {
    {"getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;", context_service, 0}, {0}};
static const struct field context_fields[] = {
    {"WINDOW_SERVICE", "Ljava/lang/String;", 1, 0}, {0}};
CLASS_INIT(context_class, "android/content/Context", &object_class, context_methods,
           context_fields);
CLASS_INIT(native_activity_class, "android/app/NativeActivity", &context_class,
           no_methods, no_fields);

/* ---- MBNativeActivity --------------------------------------------------- */

struct activity_object {
    struct object object;
    int32_t screen_width, screen_height;
    uint8_t checked_license, is_licensed;
    struct object *main_obb_path, *patch_obb_path;
    struct object *main_obb_mounted_path, *patch_obb_mounted_path;
    struct object *response_data, *signed_data, *signature;
    struct object *axis_indices, *axis_min, *axis_max, *button_indices;
};

static union jv activity_void(struct object *self, const union jv *args) {
    (void)self; (void)args;
    return ret_int(0);
}
static union jv activity_pause(struct object *self, const union jv *args) {
    (void)self; (void)args;
    sr_platform_request_finish();  /* "go home" ends the port */
    return ret_int(0);
}
static int soft_keyboard;
int sr_platform_soft_keyboard(void) { return __atomic_load_n(&soft_keyboard, __ATOMIC_ACQUIRE); }
static union jv activity_show_keyboard(struct object *self, const union jv *args) {
    (void)self; (void)args;
    __atomic_store_n(&soft_keyboard, 1, __ATOMIC_RELEASE);
    return ret_int(0);
}
static union jv activity_hide_keyboard(struct object *self, const union jv *args) {
    (void)self; (void)args;
    __atomic_store_n(&soft_keyboard, 0, __ATOMIC_RELEASE);
    return ret_int(0);
}
static union jv activity_unicode(struct object *self, const union jv *args) {
    (void)self; (void)args;
    return ret_int(sr_platform_last_key_unicode());
}

/* The Java frontend's check_strict sets both license flags; mount_obb_files
 * republishes the unpacked folders (both already hold their final values). */
static const struct method activity_methods[] = {
    {"pause_app", "()V", activity_pause, 0},
    {"check_strict", "()V", activity_void, 0},
    {"mount_obb_files", "()V", activity_void, 0},
    {"play_intro_video", "()V", activity_void, 0},
    {"show_soft_keyboard", "()V", activity_show_keyboard, 0},
    {"hide_soft_keyboard", "()V", activity_hide_keyboard, 0},
    {"get_unicode_char", "(Landroid/view/InputEvent;)I", activity_unicode, 0},
    {0}};

#define AF(name) offsetof(struct activity_object, name)
static const struct field activity_fields[] = {
    {"screenWidth", "I", 0, AF(screen_width)},
    {"screenHeight", "I", 0, AF(screen_height)},
    {"checked_license", "Z", 0, AF(checked_license)},
    {"is_licensed", "Z", 0, AF(is_licensed)},
    {"main_obb_path", "Ljava/lang/String;", 0, AF(main_obb_path)},
    {"patch_obb_path", "Ljava/lang/String;", 0, AF(patch_obb_path)},
    {"main_obb_mounted_path", "Ljava/lang/String;", 0, AF(main_obb_mounted_path)},
    {"patch_obb_mounted_path", "Ljava/lang/String;", 0, AF(patch_obb_mounted_path)},
    {"responseData", "Ljava/lang/String;", 0, AF(response_data)},
    {"signedData", "Ljava/lang/String;", 0, AF(signed_data)},
    {"signature", "Ljava/lang/String;", 0, AF(signature)},
    {"gamepadAxisIndices", "[I", 0, AF(axis_indices)},
    {"gamepadAxisMinVals", "[F", 0, AF(axis_min)},
    {"gamepadAxisMaxVals", "[F", 0, AF(axis_max)},
    {"gamepadButtonIndices", "[I", 0, AF(button_indices)},
    {0}};
#undef AF

CLASS_INIT(activity_class, "com/taleworlds/mbwarband/MBNativeActivity",
           &native_activity_class, activity_methods, activity_fields);

static struct activity_object activity_object = {
    .object = {&activity_class, OBJ_ACTIVITY, -1, 0, 0, 0, 0},
    .checked_license = 1, .is_licensed = 1,
};

static const struct klass *const classes[] = {
    &class_class, &object_class, &throwable_class, &string_class, &input_event_class,
    &display_class, &window_manager_class, &context_class, &native_activity_class,
    &activity_class,
};

static const struct klass *class_of(const struct object *object) {
    return object == NULL ? NULL : object->klass;
}

static int is_subclass(const struct klass *klass, const struct klass *target) {
    for (; klass != NULL; klass = klass->super) if (klass == target) return 1;
    return target == &object_class;
}

/* ---- Strings and arrays --------------------------------------------------- */

static struct object *new_string(const char *utf) {
    struct object *string = calloc(1, sizeof(*string));
    if (string == NULL || (string->utf = strdup(utf ? utf : "")) == NULL)
        sr_platform_fail("JNI_OOM", "NewStringUTF");
    string->klass = &string_class;
    string->kind = OBJ_STRING;
    string->refs = 1;
    return string;
}

static size_t element_size(char type) {
    switch (type) {
    case 'Z': case 'B': return 1;
    case 'C': case 'S': return 2;
    case 'I': case 'F': return 4;
    case 'J': case 'D': return 8;
    default: return 0;
    }
}

static struct object *new_array(char type, int32_t length) {
    struct object *array = calloc(1, sizeof(*array));
    if (array == NULL || length < 0) sr_platform_fail("JNI_OOM", "NewArray");
    array->klass = &object_class;
    array->kind = OBJ_ARRAY;
    array->refs = 1;
    array->element = type;
    array->length = length;
    array->data = calloc((size_t)length + 1, element_size(type));
    if (array->data == NULL) sr_platform_fail("JNI_OOM", "NewArray");
    return array;
}

/* UTF-16 length of modified UTF-8. Surrogate pairs count as two units. */
static int32_t utf16_length(const char *utf) {
    int32_t count = 0;
    for (const unsigned char *p = (const unsigned char *)utf; *p; ++p)
        if ((*p & 0xc0) != 0x80) count += (*p >= 0xf0) ? 2 : 1;
    return count;
}

/* ---- Method and field lookup ---------------------------------------------- */

static const struct method *find_method(const struct klass *klass, const char *name,
                                        const char *signature, int is_static) {
    for (; klass != NULL; klass = klass->super)
        for (const struct method *m = klass->methods; m->name; ++m)
            if (m->is_static == is_static && strcmp(m->name, name) == 0 &&
                strcmp(m->signature, signature) == 0) return m;
    return NULL;
}

static const struct field *find_field(const struct klass *klass, const char *name,
                                      const char *signature, int is_static) {
    for (; klass != NULL; klass = klass->super)
        for (const struct field *f = klass->fields; f->name; ++f)
            if (f->is_static == is_static && strcmp(f->name, name) == 0 &&
                strcmp(f->signature, signature) == 0) return f;
    return NULL;
}

static char label[256];

static const char *member_label(const struct klass *klass, const char *name, const char *sig) {
    snprintf(label, sizeof(label), "%s.%s%s", klass ? klass->name : "?", name ? name : "?",
             sig ? sig : "?");
    return label;
}

/* ---- JNIEnv functions ------------------------------------------------------ */

static void *vm_object;

static int32_t GetVersion(jni_env *env) { (void)env; return JNI_VERSION_1_6; }

static struct object *FindClass(jni_env *env, const char *name) {
    (void)env;
    for (size_t i = 0; i < sizeof(classes) / sizeof(*classes); ++i)
        if (name && strcmp(classes[i]->name, name) == 0)
            return (struct object *)&classes[i]->object;
    throw_named("class", name ? name : "(null)");
    return NULL;
}

static struct object *GetSuperclass(jni_env *env, struct object *clazz) {
    (void)env;
    const struct klass *klass = (const struct klass *)clazz;
    return klass && klass->super ? (struct object *)&klass->super->object : NULL;
}

static uint8_t IsAssignableFrom(jni_env *env, struct object *a, struct object *b) {
    (void)env;
    return (uint8_t)is_subclass((const struct klass *)a, (const struct klass *)b);
}

static int32_t Throw(jni_env *env, struct object *throwable) {
    (void)env;
    if (pending == NULL) pending = retain(throwable);
    return 0;
}

static int32_t ThrowNew(jni_env *env, struct object *clazz, const char *message) {
    (void)env;
    throw_named("throw", clazz ? ((const struct klass *)clazz)->name : (message ? message : "?"));
    return 0;
}

static struct object *ExceptionOccurred(jni_env *env) { (void)env; return retain(pending); }

static void ExceptionDescribe(jni_env *env) {
    (void)env;
    if (pending) fprintf(stderr, "armport-jni: pending exception: %s\n",
                         pending->utf ? pending->utf : "?");
}

static void ExceptionClear(jni_env *env) {
    (void)env;
    struct object *value = pending;
    pending = NULL;
    release(value);
}

static uint8_t ExceptionCheck(jni_env *env) { (void)env; return pending != NULL; }

static void FatalError(jni_env *env, const char *message) {
    (void)env;
    sr_platform_fail("JNI_FATAL_ERROR", message ? message : "(null)");
}

static int32_t PushLocalFrame(jni_env *env, int32_t capacity) { (void)env; (void)capacity; return 0; }
static struct object *PopLocalFrame(jni_env *env, struct object *result) { (void)env; return result; }
static int32_t EnsureLocalCapacity(jni_env *env, int32_t capacity) { (void)env; (void)capacity; return 0; }

static struct object *NewRef(jni_env *env, struct object *object) { (void)env; return retain(object); }
static void DeleteRef(jni_env *env, struct object *object) { (void)env; release(object); }

static uint8_t IsSameObject(jni_env *env, struct object *a, struct object *b) {
    (void)env;
    return a == b;
}

static struct object *GetObjectClass(jni_env *env, struct object *object) {
    (void)env;
    const struct klass *klass = class_of(object);
    if (klass == NULL) sr_platform_fail("JNI_NULL_OBJECT", "GetObjectClass");
    return (struct object *)&klass->object;
}

static uint8_t IsInstanceOf(jni_env *env, struct object *object, struct object *clazz) {
    (void)env;
    if (object == NULL) return 1;  /* null is an instance of every class */
    return (uint8_t)is_subclass(class_of(object), (const struct klass *)clazz);
}

static const struct method *method_id(struct object *clazz, const char *name,
                                      const char *signature, int is_static) {
    const struct klass *klass = (const struct klass *)clazz;
    if (klass == NULL || clazz->kind != OBJ_CLASS) sr_platform_fail("JNI_NULL_CLASS", name);
    const struct method *method = find_method(klass, name, signature, is_static);
    if (method == NULL) throw_named("method", member_label(klass, name, signature));
    return method;
}

static const struct method *GetMethodID(jni_env *env, struct object *clazz, const char *name,
                                        const char *signature) {
    (void)env;
    return method_id(clazz, name, signature, 0);
}

static const struct method *GetStaticMethodID(jni_env *env, struct object *clazz,
                                              const char *name, const char *signature) {
    (void)env;
    return method_id(clazz, name, signature, 1);
}

static union jv invoke(struct object *self, const struct method *method, const union jv *args) {
    if (method == NULL) sr_platform_fail("JNI_NULL_METHOD", "Call*MethodA");
    if (!method->is_static && self == NULL) sr_platform_fail("JNI_NULL_RECEIVER", method->name);
    return method->body(self, args);
}

/* The bridge always calls the A (jvalue array) variants. */
#define CALL_A(type, ctype, member) \
    static ctype Call##type##MethodA(jni_env *env, struct object *self, \
                                     const struct method *m, const union jv *args) { \
        (void)env; return (ctype)invoke(self, m, args).member; } \
    static ctype CallNonvirtual##type##MethodA(jni_env *env, struct object *self, \
            struct object *clazz, const struct method *m, const union jv *args) { \
        (void)env; (void)clazz; return (ctype)invoke(self, m, args).member; } \
    static ctype CallStatic##type##MethodA(jni_env *env, struct object *clazz, \
                                           const struct method *m, const union jv *args) { \
        (void)env; (void)clazz; return (ctype)invoke(NULL, m, args).member; }
CALL_A(Object, struct object *, l)
CALL_A(Boolean, uint8_t, z)
CALL_A(Byte, int8_t, b)
CALL_A(Char, uint16_t, c)
CALL_A(Short, int16_t, s)
CALL_A(Int, int32_t, i)
CALL_A(Long, int64_t, j)
CALL_A(Float, float, f)
CALL_A(Double, double, d)
#undef CALL_A
static void CallVoidMethodA(jni_env *env, struct object *self, const struct method *m,
                            const union jv *args) {
    (void)env; invoke(self, m, args);
}
static void CallNonvirtualVoidMethodA(jni_env *env, struct object *self, struct object *clazz,
                                      const struct method *m, const union jv *args) {
    (void)env; (void)clazz; invoke(self, m, args);
}
static void CallStaticVoidMethodA(jni_env *env, struct object *clazz, const struct method *m,
                                  const union jv *args) {
    (void)env; (void)clazz; invoke(NULL, m, args);
}

static const struct field *field_id(struct object *clazz, const char *name,
                                    const char *signature, int is_static) {
    const struct klass *klass = (const struct klass *)clazz;
    if (klass == NULL || clazz->kind != OBJ_CLASS) sr_platform_fail("JNI_NULL_CLASS", name);
    const struct field *field = find_field(klass, name, signature, is_static);
    if (field == NULL) throw_named("field", member_label(klass, name, signature));
    return field;
}

static const struct field *GetFieldID(jni_env *env, struct object *clazz, const char *name,
                                      const char *signature) {
    (void)env;
    return field_id(clazz, name, signature, 0);
}

static const struct field *GetStaticFieldID(jni_env *env, struct object *clazz,
                                            const char *name, const char *signature) {
    (void)env;
    return field_id(clazz, name, signature, 1);
}

/* Field IDs are typed; the accessor's type must match the declared one. */
static void *field_address(struct object *self, const struct field *field, char type) {
    if (field == NULL) sr_platform_fail("JNI_NULL_FIELD", "Get/SetField");
    char declared = field->signature[0] == '[' ? 'L' : field->signature[0];
    if (declared != type) sr_platform_fail("JNI_FIELD_TYPE", field->name);
    if (field->is_static) return &context_statics[field->offset];
    if (self == NULL || self->kind != OBJ_ACTIVITY) sr_platform_fail("JNI_FIELD_RECEIVER", field->name);
    return (char *)self + field->offset;
}

static struct object *GetObjectField(jni_env *env, struct object *self, const struct field *f) {
    (void)env;
    return retain(*(struct object **)field_address(self, f, 'L'));
}

static void SetObjectField(jni_env *env, struct object *self, const struct field *f,
                           struct object *value) {
    (void)env;
    struct object **slot = field_address(self, f, 'L');
    struct object *previous = *slot;
    *slot = retain(value);
    release(previous);
}

#define FIELD_ACCESS(type, ctype, code) \
    static ctype Get##type##Field(jni_env *env, struct object *self, const struct field *f) { \
        (void)env; ctype value; memcpy(&value, field_address(self, f, code), sizeof(value)); \
        return value; } \
    static void Set##type##Field(jni_env *env, struct object *self, const struct field *f, \
                                 ctype value) { \
        (void)env; memcpy(field_address(self, f, code), &value, sizeof(value)); }
FIELD_ACCESS(Boolean, uint8_t, 'Z')
FIELD_ACCESS(Byte, int8_t, 'B')
FIELD_ACCESS(Char, uint16_t, 'C')
FIELD_ACCESS(Short, int16_t, 'S')
FIELD_ACCESS(Int, int32_t, 'I')
FIELD_ACCESS(Long, int64_t, 'J')
FIELD_ACCESS(Float, float, 'F')
FIELD_ACCESS(Double, double, 'D')
#undef FIELD_ACCESS

static struct object *GetStaticObjectField(jni_env *env, struct object *clazz,
                                           const struct field *f) {
    (void)env; (void)clazz;
    return retain(*(struct object **)field_address(NULL, f, 'L'));
}

static struct object *NewStringUTF(jni_env *env, const char *utf) {
    (void)env;
    return utf == NULL ? NULL : new_string(utf);
}

static const struct object *string_of(const struct object *object, const char *name) {
    if (object == NULL || object->kind != OBJ_STRING) sr_platform_fail("JNI_NOT_STRING", name);
    return object;
}

static int32_t GetStringUTFLength(jni_env *env, struct object *string) {
    (void)env;
    return (int32_t)strlen(string_of(string, "GetStringUTFLength")->utf);
}

static int32_t GetStringLength(jni_env *env, struct object *string) {
    (void)env;
    return utf16_length(string_of(string, "GetStringLength")->utf);
}

static const char *GetStringUTFChars(jni_env *env, struct object *string, uint8_t *copy) {
    (void)env;
    if (copy) *copy = 0;
    return string_of(string, "GetStringUTFChars")->utf;
}

static void ReleaseStringUTFChars(jni_env *env, struct object *string, const char *chars) {
    (void)env; (void)string; (void)chars;
}

/* Advances over `units` UTF-16 units of modified UTF-8. Supplementary
 * characters are surrogate pairs there; a raw 4-byte form counts as two. */
static const unsigned char *utf_advance(const unsigned char *p, int32_t units) {
    while (units > 0 && *p) {
        unsigned c = *p;
        p += c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc0 ? 2 : 1;
        units -= c >= 0xf0 ? 2 : 1;
    }
    return p;
}

static void GetStringUTFRegion(jni_env *env, struct object *string, int32_t start,
                               int32_t length, char *out) {
    (void)env;
    const unsigned char *utf = (const unsigned char *)string_of(string, "GetStringUTFRegion")->utf;
    int32_t total = utf16_length((const char *)utf);
    if (start < 0 || length < 0 || start > total - length) {
        throw_named("index", "GetStringUTFRegion");
        return;
    }
    const unsigned char *begin = utf_advance(utf, start), *end = utf_advance(begin, length);
    memcpy(out, begin, (size_t)(end - begin));
    out[end - begin] = 0;
}

static void GetStringRegion(jni_env *env, struct object *string, int32_t start,
                            int32_t length, uint16_t *out) {
    (void)env;
    const unsigned char *p = (const unsigned char *)string_of(string, "GetStringRegion")->utf;
    int32_t unit = 0, written = 0;
    while (*p && written < length) {
        uint32_t c = *p++;
        if (c >= 0xe0) { c = (c & 0x0f) << 12; c |= (uint32_t)(*p++ & 0x3f) << 6; c |= *p++ & 0x3f; }
        else if (c >= 0xc0) { c = (c & 0x1f) << 6; c |= *p++ & 0x3f; }
        if (unit++ >= start) out[written++] = (uint16_t)c;
    }
    if (written != length) throw_named("index", "GetStringRegion");
}

static const struct object *array_of(const struct object *object, char type, const char *name) {
    if (object == NULL || object->kind != OBJ_ARRAY || (type && object->element != type))
        sr_platform_fail("JNI_ARRAY_TYPE", name);
    return object;
}

static int32_t GetArrayLength(jni_env *env, struct object *array) {
    (void)env;
    return array_of(array, 0, "GetArrayLength")->length;
}

#define ARRAY_ACCESS(type, ctype, code) \
    static struct object *New##type##Array(jni_env *env, int32_t length) { \
        (void)env; return new_array(code, length); } \
    static void Get##type##ArrayRegion(jni_env *env, struct object *array, int32_t start, \
                                       int32_t length, ctype *out) { \
        (void)env; const struct object *a = array_of(array, code, "Get" #type "ArrayRegion"); \
        if (start < 0 || length < 0 || start > a->length - length) { \
            throw_named("index", "Get" #type "ArrayRegion"); return; } \
        memcpy(out, (ctype *)a->data + start, (size_t)length * sizeof(ctype)); } \
    static void Set##type##ArrayRegion(jni_env *env, struct object *array, int32_t start, \
                                       int32_t length, const ctype *in) { \
        (void)env; const struct object *a = array_of(array, code, "Set" #type "ArrayRegion"); \
        if (start < 0 || length < 0 || start > a->length - length) { \
            throw_named("index", "Set" #type "ArrayRegion"); return; } \
        memcpy((ctype *)a->data + start, in, (size_t)length * sizeof(ctype)); } \
    static ctype *Get##type##ArrayElements(jni_env *env, struct object *array, uint8_t *copy) { \
        (void)env; if (copy) *copy = 0; \
        return array_of(array, code, "Get" #type "ArrayElements")->data; } \
    static void Release##type##ArrayElements(jni_env *env, struct object *array, ctype *elements, \
                                             int32_t mode) { \
        (void)env; (void)mode; \
        if (array_of(array, code, "Release" #type "ArrayElements")->data != elements) \
            sr_platform_fail("JNI_ARRAY_ELEMENTS", "Release" #type "ArrayElements"); }
ARRAY_ACCESS(Boolean, uint8_t, 'Z')
ARRAY_ACCESS(Byte, int8_t, 'B')
ARRAY_ACCESS(Char, uint16_t, 'C')
ARRAY_ACCESS(Short, int16_t, 'S')
ARRAY_ACCESS(Int, int32_t, 'I')
ARRAY_ACCESS(Long, int64_t, 'J')
ARRAY_ACCESS(Float, float, 'F')
ARRAY_ACCESS(Double, double, 'D')
#undef ARRAY_ACCESS

static void *GetPrimitiveArrayCritical(jni_env *env, struct object *array, uint8_t *copy) {
    (void)env;
    if (copy) *copy = 0;
    return array_of(array, 0, "GetPrimitiveArrayCritical")->data;
}

static void ReleasePrimitiveArrayCritical(jni_env *env, struct object *array, void *data,
                                          int32_t mode) {
    (void)env; (void)mode;
    if (array_of(array, 0, "ReleasePrimitiveArrayCritical")->data != data)
        sr_platform_fail("JNI_ARRAY_ELEMENTS", "ReleasePrimitiveArrayCritical");
}

static int32_t GetJavaVM(jni_env *env, void **vm) {
    (void)env;
    *vm = &vm_object;
    return JNI_OK;
}

static struct object *NewDirectByteBuffer(jni_env *env, void *address, int64_t capacity) {
    (void)env;
    struct object *buffer = calloc(1, sizeof(*buffer));
    if (buffer == NULL || capacity < 0 || capacity > INT32_MAX)
        sr_platform_fail("JNI_OOM", "NewDirectByteBuffer");
    *buffer = (struct object){&object_class, OBJ_BUFFER, 1, 0, 0, (int32_t)capacity, address};
    return buffer;
}

static void *GetDirectBufferAddress(jni_env *env, struct object *buffer) {
    (void)env;
    return buffer && buffer->kind == OBJ_BUFFER ? buffer->data : NULL;
}

static int64_t GetDirectBufferCapacity(jni_env *env, struct object *buffer) {
    (void)env;
    return buffer && buffer->kind == OBJ_BUFFER ? buffer->length : -1;
}

static int32_t GetObjectRefType(jni_env *env, struct object *object) {
    (void)env;
    return object == NULL ? 0 : 2;  /* JNIGlobalRefType: refs are process-wide */
}

static int32_t Monitor(jni_env *env, struct object *object) {
    (void)env; (void)object;
    return 0;  /* no Java threads contend for game objects */
}

/* ---- Fail-closed slots --------------------------------------------------------- */

static const char *const family_types[] = {
    "Object", "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double", "Void"};
static const char *const primitive_types[] = {
    "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double"};
static const char *const fixed_names[] = {
    [0] = "reserved0", "reserved1", "reserved2", "reserved3", "GetVersion", "DefineClass",
    "FindClass", "FromReflectedMethod", "FromReflectedField", "ToReflectedMethod",
    "GetSuperclass", "IsAssignableFrom", "ToReflectedField", "Throw", "ThrowNew",
    "ExceptionOccurred", "ExceptionDescribe", "ExceptionClear", "FatalError", "PushLocalFrame",
    "PopLocalFrame", "NewGlobalRef", "DeleteGlobalRef", "DeleteLocalRef", "IsSameObject",
    "NewLocalRef", "EnsureLocalCapacity", "AllocObject", "NewObject", "NewObjectV",
    "NewObjectA", "GetObjectClass", "IsInstanceOf", "GetMethodID",
    [94] = "GetFieldID", [113] = "GetStaticMethodID", [144] = "GetStaticFieldID",
    [163] = "NewString", "GetStringLength", "GetStringChars", "ReleaseStringChars",
    "NewStringUTF", "GetStringUTFLength", "GetStringUTFChars", "ReleaseStringUTFChars",
    "GetArrayLength", "NewObjectArray", "GetObjectArrayElement", "SetObjectArrayElement",
    [215] = "RegisterNatives", "UnregisterNatives", "MonitorEnter", "MonitorExit", "GetJavaVM",
    "GetStringRegion", "GetStringUTFRegion", "GetPrimitiveArrayCritical",
    "ReleasePrimitiveArrayCritical", "GetStringCritical", "ReleaseStringCritical",
    "NewWeakGlobalRef", "DeleteWeakGlobalRef", "ExceptionCheck", "NewDirectByteBuffer",
    "GetDirectBufferAddress", "GetDirectBufferCapacity", "GetObjectRefType",
};

static const char *slot_name(unsigned slot, char *buffer, size_t size) {
    static const char *const variants[] = {"", "V", "A"};
    const char *prefix = NULL;
    unsigned base = 0;
    if (slot >= 34 && slot <= 63) { prefix = "Call"; base = 34; }
    else if (slot >= 64 && slot <= 93) { prefix = "CallNonvirtual"; base = 64; }
    else if (slot >= 114 && slot <= 143) { prefix = "CallStatic"; base = 114; }
    if (prefix) {
        snprintf(buffer, size, "%s%sMethod%s", prefix, family_types[(slot - base) / 3],
                 variants[(slot - base) % 3]);
        return buffer;
    }
    static const struct { unsigned first; const char *format; } families[] = {
        {95, "Get%sField"}, {104, "Set%sField"}, {145, "GetStatic%sField"},
        {154, "SetStatic%sField"}, {175, "New%sArray"}, {183, "Get%sArrayElements"},
        {191, "Release%sArrayElements"}, {199, "Get%sArrayRegion"}, {207, "Set%sArrayRegion"},
    };
    for (size_t i = 0; i < sizeof(families) / sizeof(*families); ++i) {
        unsigned first = families[i].first, count = first < 175 ? 9 : 8;
        if (slot < first || slot >= first + count) continue;
        const char *type = count == 9 ? family_types[slot - first] : primitive_types[slot - first];
        snprintf(buffer, size, families[i].format, type);
        return buffer;
    }
    return slot < sizeof(fixed_names) / sizeof(*fixed_names) && fixed_names[slot]
        ? fixed_names[slot] : "unknown";
}

__attribute__((noreturn)) static void slot_trap(unsigned slot, int vm) {
    char name[64], reason[48];
    snprintf(reason, sizeof(reason), "JNI_%s_SLOT_%u", vm ? "VM" : "ENV", slot);
    if (vm) {
        static const char *const vm_names[] = {"reserved0", "reserved1", "reserved2",
            "DestroyJavaVM", "AttachCurrentThread", "DetachCurrentThread", "GetEnv",
            "AttachCurrentThreadAsDaemon"};
        sr_platform_fail(reason, slot < VM_SLOTS ? vm_names[slot] : "unknown");
    }
    sr_platform_fail(reason, slot_name(slot, name, sizeof(name)));
}

/* One trap per slot so the failure names the slot the caller used. */
#define TRAP(n) static void trap_##n(void) { slot_trap(n, 0); }
#define TRAPS10(p) TRAP(p##0) TRAP(p##1) TRAP(p##2) TRAP(p##3) TRAP(p##4) \
                   TRAP(p##5) TRAP(p##6) TRAP(p##7) TRAP(p##8) TRAP(p##9)
TRAPS10() TRAPS10(1) TRAPS10(2) TRAPS10(3) TRAPS10(4) TRAPS10(5) TRAPS10(6) TRAPS10(7)
TRAPS10(8) TRAPS10(9) TRAPS10(10) TRAPS10(11) TRAPS10(12) TRAPS10(13) TRAPS10(14)
TRAPS10(15) TRAPS10(16) TRAPS10(17) TRAPS10(18) TRAPS10(19) TRAPS10(20) TRAPS10(21)
TRAPS10(22) TRAP(230) TRAP(231) TRAP(232)
#undef TRAPS10
#undef TRAP
#define TRAP(n) [n] = (const void *)trap_##n,
#define TRAPS10(p) TRAP(p##0) TRAP(p##1) TRAP(p##2) TRAP(p##3) TRAP(p##4) \
                   TRAP(p##5) TRAP(p##6) TRAP(p##7) TRAP(p##8) TRAP(p##9)
static const void *const trap_table[JNI_SLOTS] = {
    TRAPS10() TRAPS10(1) TRAPS10(2) TRAPS10(3) TRAPS10(4) TRAPS10(5) TRAPS10(6) TRAPS10(7)
    TRAPS10(8) TRAPS10(9) TRAPS10(10) TRAPS10(11) TRAPS10(12) TRAPS10(13) TRAPS10(14)
    TRAPS10(15) TRAPS10(16) TRAPS10(17) TRAPS10(18) TRAPS10(19) TRAPS10(20) TRAPS10(21)
    TRAPS10(22) TRAP(230) TRAP(231) TRAP(232)
};
#undef TRAPS10
#undef TRAP

/* ---- Tables ------------------------------------------------------------------- */

static const void *env_table[JNI_SLOTS];
static const void *const *env_object = env_table;   /* the JNIEnv value */

static int32_t DestroyJavaVM(void *vm) { (void)vm; return -1; }
static int32_t AttachCurrentThread(void *vm, void **env, void *args) {
    (void)vm; (void)args;
    *env = (void *)&env_object;
    return JNI_OK;
}
static int32_t DetachCurrentThread(void *vm) { (void)vm; return JNI_OK; }
/* Every thread may use the process env: there is no per-thread VM state
 * besides the thread-local pending exception. */
static int32_t GetEnv(void *vm, void **env, int32_t version) {
    (void)vm;
    if (version > JNI_VERSION_1_6) { *env = NULL; return -3; /* JNI_EVERSION */ }
    *env = (void *)&env_object;
    return JNI_OK;
}
static void vm_trap0(void) { slot_trap(0, 1); }
static void vm_trap1(void) { slot_trap(1, 1); }
static void vm_trap2(void) { slot_trap(2, 1); }

static const void *const vm_table[VM_SLOTS] = {
    (const void *)vm_trap0, (const void *)vm_trap1, (const void *)vm_trap2,
    (const void *)DestroyJavaVM, (const void *)AttachCurrentThread,
    (const void *)DetachCurrentThread, (const void *)GetEnv, (const void *)AttachCurrentThread,
};
static void *vm_object = (void *)vm_table;

#define S(n, f) env_table[n] = (const void *)(f)
static void tables_init(void) {
    memcpy(env_table, trap_table, sizeof(env_table));
    S(4, GetVersion); S(6, FindClass); S(10, GetSuperclass); S(11, IsAssignableFrom);
    S(13, Throw); S(14, ThrowNew); S(15, ExceptionOccurred); S(16, ExceptionDescribe);
    S(17, ExceptionClear); S(18, FatalError); S(19, PushLocalFrame); S(20, PopLocalFrame);
    S(21, NewRef); S(22, DeleteRef); S(23, DeleteRef); S(24, IsSameObject); S(25, NewRef);
    S(26, EnsureLocalCapacity); S(31, GetObjectClass); S(32, IsInstanceOf);
    S(33, GetMethodID); S(113, GetStaticMethodID);
    static const void *const call_a[] = {
        (const void *)CallObjectMethodA, (const void *)CallBooleanMethodA,
        (const void *)CallByteMethodA, (const void *)CallCharMethodA,
        (const void *)CallShortMethodA, (const void *)CallIntMethodA,
        (const void *)CallLongMethodA, (const void *)CallFloatMethodA,
        (const void *)CallDoubleMethodA, (const void *)CallVoidMethodA};
    static const void *const nonvirtual_a[] = {
        (const void *)CallNonvirtualObjectMethodA, (const void *)CallNonvirtualBooleanMethodA,
        (const void *)CallNonvirtualByteMethodA, (const void *)CallNonvirtualCharMethodA,
        (const void *)CallNonvirtualShortMethodA, (const void *)CallNonvirtualIntMethodA,
        (const void *)CallNonvirtualLongMethodA, (const void *)CallNonvirtualFloatMethodA,
        (const void *)CallNonvirtualDoubleMethodA, (const void *)CallNonvirtualVoidMethodA};
    static const void *const static_a[] = {
        (const void *)CallStaticObjectMethodA, (const void *)CallStaticBooleanMethodA,
        (const void *)CallStaticByteMethodA, (const void *)CallStaticCharMethodA,
        (const void *)CallStaticShortMethodA, (const void *)CallStaticIntMethodA,
        (const void *)CallStaticLongMethodA, (const void *)CallStaticFloatMethodA,
        (const void *)CallStaticDoubleMethodA, (const void *)CallStaticVoidMethodA};
    for (unsigned i = 0; i < 10; ++i) {
        env_table[34 + 3 * i + 2] = call_a[i];
        env_table[64 + 3 * i + 2] = nonvirtual_a[i];
        env_table[114 + 3 * i + 2] = static_a[i];
    }
    S(94, GetFieldID); S(144, GetStaticFieldID);
    S(95, GetObjectField); S(96, GetBooleanField); S(97, GetByteField); S(98, GetCharField);
    S(99, GetShortField); S(100, GetIntField); S(101, GetLongField); S(102, GetFloatField);
    S(103, GetDoubleField);
    S(104, SetObjectField); S(105, SetBooleanField); S(106, SetByteField); S(107, SetCharField);
    S(108, SetShortField); S(109, SetIntField); S(110, SetLongField); S(111, SetFloatField);
    S(112, SetDoubleField);
    S(145, GetStaticObjectField);
    S(164, GetStringLength); S(167, NewStringUTF); S(168, GetStringUTFLength);
    S(169, GetStringUTFChars); S(170, ReleaseStringUTFChars); S(171, GetArrayLength);
    S(175, NewBooleanArray); S(176, NewByteArray); S(177, NewCharArray); S(178, NewShortArray);
    S(179, NewIntArray); S(180, NewLongArray); S(181, NewFloatArray); S(182, NewDoubleArray);
    S(183, GetBooleanArrayElements); S(184, GetByteArrayElements); S(185, GetCharArrayElements);
    S(186, GetShortArrayElements); S(187, GetIntArrayElements); S(188, GetLongArrayElements);
    S(189, GetFloatArrayElements); S(190, GetDoubleArrayElements);
    S(191, ReleaseBooleanArrayElements); S(192, ReleaseByteArrayElements);
    S(193, ReleaseCharArrayElements); S(194, ReleaseShortArrayElements);
    S(195, ReleaseIntArrayElements); S(196, ReleaseLongArrayElements);
    S(197, ReleaseFloatArrayElements); S(198, ReleaseDoubleArrayElements);
    S(199, GetBooleanArrayRegion); S(200, GetByteArrayRegion); S(201, GetCharArrayRegion);
    S(202, GetShortArrayRegion); S(203, GetIntArrayRegion); S(204, GetLongArrayRegion);
    S(205, GetFloatArrayRegion); S(206, GetDoubleArrayRegion);
    S(207, SetBooleanArrayRegion); S(208, SetByteArrayRegion); S(209, SetCharArrayRegion);
    S(210, SetShortArrayRegion); S(211, SetIntArrayRegion); S(212, SetLongArrayRegion);
    S(213, SetFloatArrayRegion); S(214, SetDoubleArrayRegion);
    S(217, Monitor); S(218, Monitor); S(219, GetJavaVM);
    S(220, GetStringRegion); S(221, GetStringUTFRegion);
    S(222, GetPrimitiveArrayCritical); S(223, ReleasePrimitiveArrayCritical);
    S(226, NewRef); S(227, DeleteRef); S(228, ExceptionCheck);
    S(229, NewDirectByteBuffer); S(230, GetDirectBufferAddress);
    S(231, GetDirectBufferCapacity); S(232, GetObjectRefType);
}
#undef S

static pthread_once_t tables_once = PTHREAD_ONCE_INIT;

void *sr_platform_jni_vm(void) {
    pthread_once(&tables_once, tables_init);
    return &vm_object;
}

void *sr_platform_jni_env(void) {
    pthread_once(&tables_once, tables_init);
    return (void *)&env_object;
}

/* ---- Activity ------------------------------------------------------------------ */

struct native_activity {          /* ANativeActivity, LP64 */
    void *callbacks;
    void *vm, *env, *clazz;
    const char *internal_data, *external_data;
    int32_t sdk_version;
    void *instance, *asset_manager;
    const char *obb_path;
};
_Static_assert(sizeof(struct native_activity) == 80, "ANativeActivity LP64 layout");

static void *activity_callbacks[16];
static struct object asset_manager_object = {&object_class, OBJ_INSTANCE, -1, 0, 0, 0, 0};
static struct native_activity native_activity;

static struct object *immortal_string(const char *utf) {
    struct object *string = new_string(utf);
    string->refs = -1;
    return string;
}

static struct object *int_array(const int32_t *values, uint32_t count) {
    struct object *array = new_array('I', (int32_t)count);
    memcpy(array->data, values, count * sizeof(*values));
    return array;
}

static struct object *float_array(const float *values, uint32_t count) {
    struct object *array = new_array('F', (int32_t)count);
    memcpy(array->data, values, count * sizeof(*values));
    return array;
}

void sr_platform_set_gamepad(const struct sr_platform_gamepad *pad) {
    struct activity_object *a = &activity_object;
    struct object *old[] = {a->axis_indices, a->axis_min, a->axis_max, a->button_indices};
    if (pad == NULL || !pad->present) {
        a->axis_indices = a->axis_min = a->axis_max = a->button_indices = NULL;
    } else {
        a->axis_indices = int_array(pad->axes, pad->axis_count);
        a->axis_min = float_array(pad->min, pad->axis_count);
        a->axis_max = float_array(pad->max, pad->axis_count);
        a->button_indices = int_array(pad->buttons, pad->button_count);
    }
    for (size_t i = 0; i < sizeof(old) / sizeof(*old); ++i) release(old[i]);
}

void *sr_platform_activity(const struct sr_platform_paths *paths) {
    pthread_once(&tables_once, tables_init);
    const struct sr_platform_display *display = sr_platform_display();
    struct activity_object *a = &activity_object;
    a->screen_width = display->width;
    a->screen_height = display->height;
    context_statics[0] = immortal_string("window");
    /* OBB fields keep the Java frontend's contract: empty archive paths and the
     * unpacked folders as the mounted paths. */
    a->main_obb_path = immortal_string("");
    a->patch_obb_path = immortal_string("");
    a->main_obb_mounted_path = immortal_string(paths->main_files);
    a->patch_obb_mounted_path = immortal_string(paths->patch_files);
    native_activity = (struct native_activity){
        .callbacks = activity_callbacks,
        .vm = &vm_object, .env = (void *)&env_object, .clazz = &a->object,
        .internal_data = paths->internal_data, .external_data = paths->external_data,
        .sdk_version = 24, .asset_manager = &asset_manager_object, .obb_path = "",
    };
    return &native_activity;
}
