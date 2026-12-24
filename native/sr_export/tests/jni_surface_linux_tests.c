/* SR-D5 universal JNI surface: JNI_OnLoad, RegisterNatives, typed native
 * entries (AAPCS32 softfp packing), call families, static fields, element
 * copies and staged direct buffers, against a fake JVM and fake guest. */
#include "sr_export.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "SR-D5 surface check failed at line %d\n", __LINE__); return 1; \
} } while (0)
#define GUEST_CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "SR-D5 surface guest check failed at line %d\n", __LINE__); \
    return SR_CALL_INDIRECT_MISS; \
} } while (0)

#define WINDOW_SIZE (16U * 1024U * 1024U)
#define IMAGE_BASE UINT32_C(0x00010000)
#define SLOT_BASE UINT32_C(0x00801000)

static uint8_t *window;
static uint32_t heap_next = UINT32_C(0x00900000);

void *sr_rt_window_base(void) { return window; }
int sr_rt_window_readable(uint32_t address, uint32_t size) {
    return address != 0 && (uint64_t)address + size <= WINDOW_SIZE;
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
void sr_rt_log(int level, const char *format, ...) {
    if (level > SR_LOG_WARN) return;
    va_list arguments;
    va_start(arguments, format);
    vfprintf(stderr, format, arguments);
    va_end(arguments);
    fputc('\n', stderr);
}

static const struct sr_image_descriptor image = {
    .name = "libgame.so", .guest_base = IMAGE_BASE, .span = 0x10000,
};
static const struct sr_runtime_tables tables = {
    .library_name = "libgame.so", .image_count = 1, .images = &image,
};
int sr_rt_enter(const struct sr_runtime_tables *value) { return value == &tables ? 0 : -1; }

static uint32_t get32(uint32_t address) { uint32_t v; memcpy(&v, window + address, 4); return v; }
static void put32(uint32_t address, uint32_t value) { memcpy(window + address, &value, 4); }

/* ---- Fake JVM ------------------------------------------------------------ */
static void *env_table[233], *vm_table[8];
static void *host_env = env_table, *host_vm = vm_table;
static void *env_ref = &host_env, *vm_ref = &host_vm;
#define ENV (&host_env)
#define VM (&host_vm)
static int app_class, self_object, string_object, static_method, static_field, int_array;
static int reflected_method, reflected_constructor, reflected_field, constructor_class, constructor_method;
static int method_types, constructor_types, class_of_member;
static int32_t static_int = 41, array_values[4] = {1, 2, 3, 4};
static uint8_t direct_bytes[8] = {9, 9, 9, 9, 9, 9, 9, 9};
static int direct_buffer;
static const char *registered_name, *registered_signature;
static void *registered_pointer;
static unsigned globals, global_deletes, set_regions, bad_ranges;
static int32_t static_call_argument;

static int32_t vm_get_env(void *vm, void **env, int32_t version) {
    if (vm != VM || version != 0x10006) abort();
    *env = ENV; return 0;
}
static int32_t env_get_vm(void *env, void **vm) { if (env != ENV) abort(); *vm = VM; return 0; }
static void *env_new_global(void *env, void *object) { (void)env; ++globals; return object; }
static void env_delete_global(void *env, void *object) { (void)env; (void)object; ++global_deletes; }
static void env_delete_local(void *env, void *object) { (void)env; (void)object; }
static void *env_new_local(void *env, void *object) { (void)env; return object; }
static void *env_find_class(void *env, const char *name) {
    (void)env;
    if (strcmp(name, "example/App") == 0) return &app_class;
    if (strcmp(name, "java/lang/reflect/Constructor") == 0) return &constructor_class;
    if (strcmp(name, "[I") == 0) return &int_array + 1;  /* the [I class */
    return NULL;
}
static uint8_t env_instance_of(void *env, void *object, void *clazz) {
    (void)env;
    return clazz == &constructor_class ? object == &reflected_constructor :
        object == &int_array && clazz == &int_array + 1;
}
static uint8_t env_same(void *env, void *a, void *b) { (void)env; return a == b; }
static void env_clear(void *env) { (void)env; }
static uint8_t env_exception(void *env) { (void)env; return 0; }
struct host_method { const char *name, *signature; void *pointer; };
static int32_t env_register(void *env, void *clazz, const struct host_method *methods, int32_t count) {
    if (env != ENV || clazz != &app_class || count != 1) return -1;
    registered_name = methods[0].name;
    registered_signature = methods[0].signature;
    registered_pointer = methods[0].pointer;
    return 0;
}
static void *env_static_method_id(void *env, void *clazz, const char *name, const char *signature) {
    (void)env;
    return clazz == &app_class && strcmp(name, "check") == 0 && strcmp(signature, "(I)Z") == 0 ?
        &static_method : NULL;
}
static uint8_t env_call_static_boolean_a(void *env, void *clazz, void *method, const uint64_t *values) {
    if (env != ENV || clazz != &app_class || method != &static_method) abort();
    static_call_argument = (int32_t)values[0];
    return 1;
}
static void *env_static_field_id(void *env, void *clazz, const char *name, const char *signature) {
    (void)env;
    return clazz == &app_class && strcmp(name, "count") == 0 && strcmp(signature, "I") == 0 ?
        &static_field : NULL;
}
static int32_t env_get_static_int(void *env, void *clazz, void *field) {
    if (env != ENV || (clazz != &app_class && clazz != NULL) || field != &static_field) abort();
    return static_int;
}
static void env_set_static_int(void *env, void *clazz, void *field, int32_t value) {
    if (env != ENV || clazz != &app_class || field != &static_field) abort();
    static_int = value;
}
static void *env_new_int_array(void *env, int32_t length) { (void)env; return length == 4 ? &int_array : NULL; }
static int32_t env_array_length(void *env, void *array) { (void)env; 
    return array == &int_array ? 4 : array == &method_types ? 2 : array == &constructor_types ? 1 : -1;
}
static void env_get_int_region(void *env, void *array, int32_t start, int32_t count, int32_t *buffer) {
    if (env != ENV || array != &int_array || start != 0 || count != 4) abort();
    memcpy(buffer, array_values, sizeof(array_values));
}
static void env_set_int_region(void *env, void *array, int32_t start, int32_t count, const int32_t *buffer) {
    if (env != ENV || array != &int_array || start != 0 || count != 4) abort();
    memcpy(array_values, buffer, sizeof(array_values));
    ++set_regions;
}
static void *env_direct_address(void *env, void *buffer) {
    (void)env; return buffer == &direct_buffer ? direct_bytes : NULL;
}
/* Reflected members: boolean check(int, String) with static_method's ID, the
 * constructor (long), and static int count. */
static const char *const type_names[] = {"boolean", "int", "java.lang.String", "long"};
static int member_ids[6];
static const char *const member_names[] = {"getName", "getType", "getModifiers", "getReturnType",
                                           "getParameterTypes"};
static unsigned open_names;
static void *env_object_class(void *env, void *object) { (void)env; (void)object; return &class_of_member; }
static void *env_member_method(void *env, void *clazz, const char *name, const char *signature) {
    (void)env; (void)signature;
    if (clazz != &class_of_member) abort();
    for (unsigned i = 0; i < 5; ++i) if (strcmp(name, member_names[i]) == 0) return &member_ids[i];
    abort();
}
static void *env_call_object_a(void *env, void *object, void *method, const uint64_t *values) {
    (void)env; (void)values;
    if (method == &member_ids[0]) return object;  /* a type's name is the type itself here */
    if (method == &member_ids[1] && object == &reflected_field) return (void *)&type_names[1];
    if (method == &member_ids[3] && object == &reflected_method) return (void *)&type_names[0];
    if (method == &member_ids[4])
        return object == &reflected_method ? &method_types : &constructor_types;
    abort();
}
static int32_t env_call_int_a(void *env, void *object, void *method, const uint64_t *values) {
    (void)env; (void)values;
    if (object != &reflected_field || method != &member_ids[2]) abort();
    return 9;  /* public static */
}
static const char *env_text(void *env, void *string, uint8_t *copy) {
    (void)env; (void)copy; ++open_names; return *(const char *const *)string;
}
static void env_release_text(void *env, void *string, const char *text) {
    (void)env; if (text != *(const char *const *)string) abort();
    --open_names;
}
static void *env_types_element(void *env, void *types, int32_t index) {
    (void)env;
    return (void *)(types == &constructor_types ? &type_names[3] : &type_names[1 + index]);
}
static void *env_from_reflected(void *env, void *member) {
    (void)env;
    return member == &reflected_method ? (void *)&static_method :
        member == &reflected_constructor ? (void *)&constructor_method : (void *)&static_field;
}
static int32_t env_text_length(void *env, void *string) { (void)env; (void)string; return 7; }
static void env_text_region(void *env, void *string, int32_t start, int32_t count, uint16_t *buffer) {
    (void)env; (void)string;
    if (start < 0 || count < 0 || start + count > 7) { ++bad_ranges; return; }
    for (int32_t i = 0; i < count; ++i) buffer[i] = (uint16_t)("boolean"[start + i]);
}
static int64_t env_direct_capacity(void *env, void *buffer) {
    (void)env; return buffer == &direct_buffer ? 8 : -1;
}

/* ---- Generated-style surface --------------------------------------------- */
static struct sr_d5_surface surface;
static int64_t native_add(void *env, void *self, int32_t a, int64_t b, float c, double d) {
    uint32_t cf; uint64_t dd;
    memcpy(&cf, &c, 4); memcpy(&dd, &d, 8);
    const uint64_t arguments[] = {(uint64_t)(uint32_t)a, (uint64_t)b, cf, dd};
    return (int64_t)sr_rt_export_native(&surface, 0, env, self, arguments);
}
static void *native_echo(void *env, void *self, void *text) {
    const uint64_t arguments[] = {(uint64_t)(uintptr_t)text};
    return (void *)(uintptr_t)sr_rt_export_native(&surface, 1, env, self, arguments);
}
static const void *mounted[4];
static unsigned mounts;
static void unity_file(void *env, void *player, void *path) {
    if (env != ENV || player != &self_object || mounts == 4) abort();
    mounted[mounts++] = path;
}
static struct sr_d5_native natives[] = {
    {"Lexample/App;", "nativeAdd", "(IJFD)J", (void (*)(void))native_add, 0, 0, 0, 0},
    {"Lexample/App;", "echo", "(Ljava/lang/String;)Ljava/lang/String;",
     (void (*)(void))native_echo, 0x601, SR_D5_NATIVE_EXPORTED | SR_D5_NATIVE_STATIC, 0, 0},
    {"Lcom/unity3d/player/UnityPlayer;", "nativeFile", "(Ljava/lang/String;)V", (void (*)(void))unity_file, 0, 0, 0, 0},
};
static struct sr_d5_jni_slot surface_slots[229 + 5];

/* ---- Fake guest ---------------------------------------------------------- */
static uint32_t guest_env;

static uint32_t jni(uint32_t slot, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t sp, int *status) {
    struct sr_marshal_frame frame = {.window = window, .core = {guest_env, a1, a2, a3}, .guest_sp = sp};
    sr_rt_export_jni_dispatch(&frame, slot);
    *status = (int)frame.status;
    return frame.result[0];
}

static void (*mount)(void *, void *, void *);

static int guest_onload(struct sr_guest_call *call) {
    uint32_t vm = call->arguments[0];
    /* The facade VM table names the GetEnv trampoline at function slot 6. */
    GUEST_CHECK(vm != 0 && get32(get32(vm) + 6 * 4) == SLOT_BASE + 8 * (229 + 3));
    struct sr_marshal_frame frame = {.window = window, .core = {vm, 0x70010, 0x10006}};
    sr_rt_export_jni_dispatch(&frame, 262);
    GUEST_CHECK(frame.status == 0 && frame.result[0] == 0);
    guest_env = get32(0x70010);
    GUEST_CHECK(guest_env != 0 && get32(get32(guest_env) + 215 * 4) == SLOT_BASE + 8 * (215 - 4));
    int status;
    strcpy((char *)window + 0x70100, "example/App");
    uint32_t clazz = jni(6, 0x70100, 0, 0, 0, &status);
    GUEST_CHECK(status == 0 && clazz != 0);
    strcpy((char *)window + 0x70200, "nativeFile");
    strcpy((char *)window + 0x70300, "(Ljava/lang/String;)V");
    put32(0x70400, 0x70200); put32(0x70404, 0x70300); put32(0x70408, IMAGE_BASE + 0x701);
    GUEST_CHECK(jni(215, clazz, 0x70400, 1, 0, &status) == 0 && status == 0);
    mount = (void (*)(void *, void *, void *))registered_pointer;
    strcpy((char *)window + 0x70200, "nativeAdd");
    strcpy((char *)window + 0x70300, "(IJFD)J");
    put32(0x70400, 0x70200); put32(0x70404, 0x70300); put32(0x70408, IMAGE_BASE + 0x501);
    GUEST_CHECK(jni(215, clazz, 0x70400, 1, 0, &status) == 0 && status == 0);
    /* An undeclared native is refused with JNI_ERR, never registered. */
    strcpy((char *)window + 0x70500, "missing");
    put32(0x70410, 0x70500); put32(0x70414, 0x70300); put32(0x70418, IMAGE_BASE + 0x801);
    GUEST_CHECK(jni(215, clazz, 0x70410, 1, 0, &status) == UINT32_MAX && status == 0);
    call->result[0] = 0x10006;
    return SR_CALL_OK;
}

static int guest_add(struct sr_guest_call *call) {
    /* r0 env, r1 self, r2 int, r3 skipped; J at stack 0..1, F at 2, D at 4..5 */
    GUEST_CHECK(call->arguments[0] == guest_env && call->arguments[2] == (uint32_t)-5);
    GUEST_CHECK(sr_marshal_handle_resolve(call->arguments[1], SR_HANDLE_JOBJECT) == &self_object);
    GUEST_CHECK(call->stack_argument_count == 6 && call->arguments[3] == 0);
    const uint32_t *stack = call->stack_arguments;
    float c; double d; uint64_t dd = stack[4] | ((uint64_t)stack[5] << 32);
    memcpy(&c, &stack[2], 4); memcpy(&d, &dd, 8);
    GUEST_CHECK(stack[0] == 0x89abcdefU && stack[1] == 0x01234567U && c == 1.5f && d == 2.25);
    int status;
    /* CallStaticBooleanMethod (117) with a "..." int argument in r3. */
    strcpy((char *)window + 0x70100, "example/App");
    uint32_t clazz = jni(6, 0x70100, 0, 0, 0, &status);
    strcpy((char *)window + 0x70600, "check"); strcpy((char *)window + 0x70700, "(I)Z");
    uint32_t method = jni(113, clazz, 0x70600, 0x70700, 0, &status);
    GUEST_CHECK(status == 0 && method != 0);
    GUEST_CHECK(jni(117, clazz, method, 7, 0, &status) == 1 && status == 0 && static_call_argument == 7);
    /* Static int field get/set (150/159). */
    strcpy((char *)window + 0x70600, "count"); strcpy((char *)window + 0x70700, "I");
    uint32_t field = jni(144, clazz, 0x70600, 0x70700, 0, &status);
    GUEST_CHECK(status == 0 && field != 0);
    GUEST_CHECK(jni(150, clazz, field, 0, 0, &status) == 41 && status == 0);
    jni(159, clazz, field, 42, 0, &status);
    GUEST_CHECK(status == 0 && static_int == 42);
    /* NewIntArray, GetIntArrayElements, ReleaseIntArrayElements(mode 0). */
    uint32_t array = jni(179, 4, 0, 0, 0, &status);
    GUEST_CHECK(status == 0 && array != 0);
    uint32_t elements = jni(187, array, 0x70800, 0, 0, &status);
    GUEST_CHECK(status == 0 && elements != 0 && window[0x70800] == 1 && get32(elements + 12) == 4);
    put32(elements, 100);
    jni(195, array, elements, 0, 0, &status);
    GUEST_CHECK(status == 0 && set_regions == 1 && array_values[0] == 100);
    jni(195, array, elements + 4, 0, 0, &status);  /* not a copy: rejected */
    GUEST_CHECK(status == SR_TRAP_HANDLE_INVALID);
    /* A Java-owned direct buffer is staged for this entry only. */
    uint32_t direct = sr_marshal_handle_create(&direct_buffer, SR_HANDLE_JOBJECT, SR_LIFETIME_JNI_LOCAL);
    uint32_t address = jni(230, direct, 0, 0, 0, &status);
    GUEST_CHECK(status == 0 && address != 0 && window[address] == 9);
    window[address + 1] = 77;
    GUEST_CHECK(jni(230, direct, 0, 0, 0, &status) == address && direct_bytes[1] == 9);
    /* FromReflectedMethod/Field: the same IDs as a lookup by descriptor. */
    uint32_t member = sr_marshal_handle_create(&reflected_method, SR_HANDLE_JOBJECT, SR_LIFETIME_JNI_LOCAL);
    uint32_t reflected = jni(7, member, 0, 0, 0, &status);
    GUEST_CHECK(status == 0 && reflected != 0);
    put32(0x70a00, 8); put32(0x70a08, 0);
    GUEST_CHECK(jni(119, clazz, reflected, 0x70a00, 0, &status) == 1 && status == 0 && static_call_argument == 8);
    member = sr_marshal_handle_create(&reflected_constructor, SR_HANDLE_JOBJECT, SR_LIFETIME_JNI_LOCAL);
    GUEST_CHECK(jni(7, member, 0, 0, 0, &status) != 0 && status == 0);
    member = sr_marshal_handle_create(&reflected_field, SR_HANDLE_JOBJECT, SR_LIFETIME_JNI_LOCAL);
    GUEST_CHECK(jni(8, member, 0, 0, 0, &status) == field && status == 0 && open_names == 0);
    /* Android ignores the class of a static call, also when it was released. */
    GUEST_CHECK(jni(150, 0, field, 0, 0, &status) == 42 && status == 0);
    /* What Android answers with null, zero or an exception never stops the game. */
    GUEST_CHECK(jni(167, 0, 0, 0, 0, &status) == 0 && status == 0);
    GUEST_CHECK(jni(5, 0, 0, 0, 0, &status) == 0 && status == 0);
    GUEST_CHECK(jni(232, 0, 0, 0, 0, &status) == 0 && status == 0);
    GUEST_CHECK(jni(215, clazz, 0, 0, 0, &status) == 0 && status == 0);
    uint32_t text = sr_marshal_handle_create(&string_object, SR_HANDLE_JSTRING, SR_LIFETIME_JNI_LOCAL);
    put32(0x70b00, 0x70c00); jni(220, text, 1, 3, 0x70b00, &status);
    GUEST_CHECK(status == 0 && memcmp(window + 0x70c00, "o\0o\0l\0\0", 7) == 0);
    jni(220, text, 5, 3, 0x70b00, &status); GUEST_CHECK(status == 0 && bad_ranges == 1);
    put32(0x70b00, 0); jni(220, text, 7, 0, 0x70b00, &status); GUEST_CHECK(status == 0);
    jni(220, text, 0, 7, 0x70b00, &status); GUEST_CHECK(status == SR_TRAP_HANDLE_INVALID);
    uint64_t sum = (uint64_t)stack[0] + ((uint64_t)stack[1] << 32) + (uint64_t)(int64_t)(int32_t)call->arguments[2];
    call->result[0] = (uint32_t)sum;
    call->result[1] = (uint32_t)(sum >> 32);
    return SR_CALL_OK;
}

int sr_rt_call_guest(struct sr_guest_call *call) {
    if (call->target == IMAGE_BASE + 0x700) return guest_onload(call);
    if (call->target == IMAGE_BASE + 0x501) return guest_add(call);
    if (call->target == IMAGE_BASE + 0x601) {  /* echo: exported, Thumb */
        GUEST_CHECK(sr_marshal_handle_resolve(call->arguments[1], SR_HANDLE_JCLASS) == &app_class);
        GUEST_CHECK(sr_marshal_handle_resolve(call->arguments[2], SR_HANDLE_JSTRING) == &string_object);
        call->result[0] = call->arguments[2];
        return SR_CALL_OK;
    }
    return SR_CALL_INDIRECT_MISS;
}

int main(void) {
    window = calloc(1, WINDOW_SIZE);
    if (window == NULL) return 1;
    (void)env_ref; (void)vm_ref;
    env_table[7] = env_table[8] = (void *)env_from_reflected; env_table[5] = (void *)env_clear;
    env_table[31] = (void *)env_object_class; env_table[33] = (void *)env_member_method;
    env_table[36] = (void *)env_call_object_a; env_table[51] = (void *)env_call_int_a;
    env_table[164] = (void *)env_text_length; env_table[167] = (void *)env_find_class;
    env_table[169] = (void *)env_text; env_table[170] = (void *)env_release_text;
    env_table[173] = (void *)env_types_element; env_table[220] = (void *)env_text_region;
    env_table[232] = (void *)env_text_length;
    vm_table[6] = (void *)vm_get_env;
    env_table[6] = (void *)env_find_class; env_table[17] = (void *)env_clear;
    env_table[21] = (void *)env_new_global; env_table[22] = (void *)env_delete_global;
    env_table[23] = (void *)env_delete_local; env_table[24] = (void *)env_same;
    env_table[25] = (void *)env_new_local; env_table[32] = (void *)env_instance_of;
    env_table[113] = (void *)env_static_method_id; env_table[117] = (void *)env_call_static_boolean_a;
    env_table[119] = (void *)env_call_static_boolean_a;
    env_table[144] = (void *)env_static_field_id; env_table[150] = (void *)env_get_static_int;
    env_table[159] = (void *)env_set_static_int; env_table[171] = (void *)env_array_length;
    env_table[179] = (void *)env_new_int_array; env_table[187] = (void *)env_get_int_region;
    env_table[195] = (void *)env_set_int_region; env_table[203] = (void *)env_get_int_region;
    env_table[211] = (void *)env_set_int_region; env_table[215] = (void *)env_register;
    env_table[219] = (void *)env_get_vm; env_table[228] = (void *)env_exception;
    env_table[230] = (void *)env_direct_address; env_table[231] = (void *)env_direct_capacity;
    unsigned count = 0;
    for (uint32_t slot = 4; slot < 233; ++slot, ++count)
        surface_slots[count] = (struct sr_d5_jni_slot){slot, SLOT_BASE + 8 * count};
    for (uint32_t slot = 259; slot < 264; ++slot, ++count)
        surface_slots[count] = (struct sr_d5_jni_slot){slot, SLOT_BASE + 8 * count};
    surface = (struct sr_d5_surface){&tables, surface_slots, count, 3, natives};
    sr_rt_export_surface_register(&surface);

    CHECK(sr_rt_export_jni_onload(&surface, 0x700, VM, NULL) == 0x10006);
    CHECK(registered_pointer == (void *)native_add && strcmp(registered_name, "nativeAdd") == 0 &&
          strcmp(registered_signature, "(IJFD)J") == 0);
    CHECK(natives[0].target == IMAGE_BASE + 0x501);

    /* A chosen translation is mounted after the game's own archive. */
    mount(ENV, &self_object, &string_object);
    CHECK(mounts == 1 && mounted[0] == &string_object);
    setenv("ARMPORT_LANGUAGE_ARCHIVE", "example/App", 1);  /* the fake NewStringUTF knows this name */
    mount(ENV, &self_object, &string_object);
    CHECK(mounts == 3 && mounted[1] == &string_object && mounted[2] == &app_class);

    int64_t sum = native_add(ENV, &self_object, -5, INT64_C(0x0123456789abcdef), 1.5f, 2.25);
    CHECK(sum == INT64_C(0x0123456789abcdef) - 5);
    CHECK(direct_bytes[1] == 77);  /* written back when the entry returned */
    CHECK(native_echo(ENV, &app_class, &string_object) == &string_object);
    CHECK(globals == global_deletes);  /* every borrowed reference was released */
    printf("SR-D5 JNI surface gate PASS: cases=9\n");
    return 0;
}
