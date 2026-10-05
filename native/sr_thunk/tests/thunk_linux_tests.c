#include "sr_runtime.h"

#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "CHECK failed at %d: %s\n", __LINE__, #value); return 1; \
} } while (0)

struct sr_thunk_frame {
    uint32_t core[4];
    uint32_t guest_sp;
    uint32_t result[2];
    uint32_t status;
    struct sr_thread_context *context;
    uint8_t *window;
};

extern void sr_hostcall_sinf(struct sr_thunk_frame *);
extern void sr_hostcall_memcpy(struct sr_thunk_frame *);
extern void sr_hostcall_strlen(struct sr_thunk_frame *);
extern void sr_hostcall_strtoll(struct sr_thunk_frame *);
extern void sr_hostcall_read(struct sr_thunk_frame *);
extern void sr_hostcall_lseek(struct sr_thunk_frame *);
extern void sr_hostcall_strtod(struct sr_thunk_frame *);
extern void sr_hostcall_strtok_r(struct sr_thunk_frame *);
extern void sr_hostcall_time(struct sr_thunk_frame *);
extern void sr_hostcall_glShaderSource(struct sr_thunk_frame *);
extern void sr_hostcall_glDrawElements(struct sr_thunk_frame *);
extern int sr_reverse_call_u32(const struct sr_runtime_tables *, uint32_t,
                               const uint32_t[4], const uint32_t *, uint32_t,
                               uint32_t[2]);
extern int sr_boundary_data_initialize(uint8_t *);
extern const uint8_t sr_device_ctype[1536];
extern const uint8_t sr_device_tolower[1536];
extern const uint32_t sr_data_sf;
extern const uint32_t sr_data_stack_guard;
extern const uint32_t sr_data_ctype_object;
extern const uint32_t sr_data_ctype_backing;
extern const uint32_t sr_data_tolower_object;
extern const uint32_t sr_data_tolower_backing;

static uint8_t window_bytes[0x900000];
static int32_t fake_element_binding;
static const void *fake_indices;
static char fake_shader[64];

/* GLES2 fakes resolved by the generated per-importer host calls. */
void glGetIntegerv(uint32_t name, int32_t *value) {
    *value = name == 0x8895u ? fake_element_binding : 0;
}
void glDrawElements(uint32_t mode, int32_t count, uint32_t type, const void *indices) {
    (void)mode; (void)count; (void)type; fake_indices = indices;
}
void glShaderSource(uint32_t shader, int32_t count, const char *const *strings,
                    const int32_t *lengths) {
    (void)shader; (void)lengths; fake_shader[0] = 0;
    for (int32_t index = 0; index < count; ++index)
        strncat(fake_shader, strings[index], sizeof(fake_shader) - strlen(fake_shader) - 1);
}
static int reverse_entered;
static int reverse_called;

int sr_rt_capture_host_errno(void) {
    return errno;
}

int sr_rt_window_readable(uint32_t address, uint32_t size) {
    return size != 0 && (uint64_t)address + size <= sizeof(window_bytes);
}

int sr_rt_window_writable(uint32_t address, uint32_t size) {
    return sr_rt_window_readable(address, size);
}

int sr_rt_enter(const struct sr_runtime_tables *tables) {
    CHECK(tables != NULL);
    reverse_entered = 1; /* The real C3 implementation creates the context. */
    return 0;
}

int sr_rt_call_guest(struct sr_guest_call *call) {
    CHECK(reverse_entered == 1);
    CHECK(call->target == UINT32_C(0x10001000));
    CHECK(call->arguments[0] == 7 && call->arguments[3] == 11);
    CHECK(call->stack_argument_count == 2 && call->stack_arguments[1] == 13);
    call->result[0] = 31;
    call->result[1] = 37;
    reverse_called = 1;
    return SR_CALL_OK;
}

static struct sr_thunk_frame frame(struct sr_thread_context *context) {
    struct sr_thunk_frame value = {0};
    value.context = context;
    value.window = window_bytes;
    value.guest_sp = 0x8000;
    return value;
}

int main(void) {
    struct sr_thread_context context = {0};
    context.errno_slot_address = 0x100;

    struct sr_thunk_frame f = frame(&context);
    float input = 0.5f, fp_result;
    memcpy(&f.core[0], &input, 4);
    sr_hostcall_sinf(&f);
    memcpy(&fp_result, &f.result[0], 4);
    CHECK(f.status == 0 && fabsf(fp_result - sinf(input)) < 0.000001f);

    memcpy(window_bytes + 0x300, "hello", 6);
    f = frame(&context);
    f.core[0] = 0x200;
    f.core[1] = 0x300;
    f.core[2] = 6;
    sr_hostcall_memcpy(&f);
    CHECK(f.status == 0 && f.result[0] == 0x200);
    CHECK(memcmp(window_bytes + 0x200, "hello", 6) == 0);

    f = frame(&context);
    f.core[0] = 0xa00000;
    sr_hostcall_strlen(&f);
    CHECK(f.status == SR_TRAP_WINDOW_RANGE);

    memcpy(window_bytes + 0x500, "4294967297", 11);
    f = frame(&context);
    f.core[0] = 0x500;
    f.core[1] = 0;
    f.core[2] = 10;
    sr_hostcall_strtoll(&f);
    CHECK(f.status == 0 && f.result[0] == 1 && f.result[1] == 1);

    f = frame(&context);
    f.core[0] = UINT32_MAX;
    f.core[1] = 0x600;
    f.core[2] = 1;
    sr_hostcall_read(&f);
    int32_t guest_errno = 0;
    memcpy(&guest_errno, window_bytes + context.errno_slot_address, 4);
    CHECK(f.status == 0 && f.result[0] == UINT32_MAX && guest_errno == EBADF);

    /* A negative 32-bit off_t is sign-extended, not seeked 4 GiB forward. */
    FILE *file = tmpfile();
    CHECK(file != NULL);
    const int descriptor = fileno(file);
    CHECK(write(descriptor, "0123456789", 10) == 10);
    f = frame(&context);
    f.core[0] = (uint32_t)descriptor;
    f.core[1] = (uint32_t)-4;
    f.core[2] = SEEK_END;
    sr_hostcall_lseek(&f);
    CHECK(f.status == 0 && f.result[0] == 6);
    CHECK(lseek(descriptor, 0, SEEK_CUR) == 6);
    fclose(file);

    /* Guest pointer slots receive one 32-bit guest pointer, never 8 bytes. */
    memcpy(window_bytes + 0x700, "2.5rest", 8);
    memset(window_bytes + 0x740, 0xee, 8);
    f = frame(&context);
    f.core[0] = 0x700;
    f.core[1] = 0x740;
    sr_hostcall_strtod(&f);
    uint32_t end_guest = 0, sentinel = 0;
    memcpy(&end_guest, window_bytes + 0x740, 4);
    memcpy(&sentinel, window_bytes + 0x744, 4);
    CHECK(f.status == 0 && end_guest == 0x703 && sentinel == UINT32_C(0xeeeeeeee));

    memcpy(window_bytes + 0x780, "a,b", 4);
    memset(window_bytes + 0x7c0, 0xee, 8);
    f = frame(&context);
    f.core[0] = 0x780; f.core[1] = 0x784; f.core[2] = 0x7c0;
    memcpy(window_bytes + 0x784, ",", 2);
    sr_hostcall_strtok_r(&f);
    CHECK(f.status == 0 && f.result[0] == 0x780);
    f = frame(&context);
    f.core[0] = 0; f.core[1] = 0x784; f.core[2] = 0x7c0;
    sr_hostcall_strtok_r(&f);
    memcpy(&sentinel, window_bytes + 0x7c4, 4);
    CHECK(f.status == 0 && f.result[0] == 0x782 && sentinel == UINT32_C(0xeeeeeeee));

    /* An LP32 time_t slot is one checked word. */
    memset(window_bytes + 0x800, 0xee, 8);
    f = frame(&context);
    f.core[0] = 0x800;
    sr_hostcall_time(&f);
    int32_t stored_time = 0;
    memcpy(&stored_time, window_bytes + 0x800, 4);
    memcpy(&sentinel, window_bytes + 0x804, 4);
    CHECK(f.status == 0 && (uint32_t)stored_time == f.result[0] && stored_time > 0);
    CHECK(sentinel == UINT32_C(0xeeeeeeee));

    /* A guest array of string pointers is rebuilt as host pointers. */
    memcpy(window_bytes + 0x900, "void ", 6);
    memcpy(window_bytes + 0x910, "main", 5);
    const uint32_t sources[2] = {0x900, 0x910};
    memcpy(window_bytes + 0x940, sources, sizeof(sources));
    f = frame(&context);
    f.core[0] = 3; f.core[1] = 2; f.core[2] = 0x940; f.core[3] = 0;
    sr_hostcall_glShaderSource(&f);
    CHECK(f.status == 0 && strcmp(fake_shader, "void main") == 0);

    /* With an element buffer bound, indices is a byte offset, not a pointer. */
    fake_element_binding = 5;
    f = frame(&context);
    f.core[0] = 4; f.core[1] = 6; f.core[2] = 0x1403; f.core[3] = 12;
    sr_hostcall_glDrawElements(&f);
    CHECK(f.status == 0 && fake_indices == (const void *)(uintptr_t)12);
    fake_element_binding = 0;
    f = frame(&context);
    f.core[0] = 4; f.core[1] = 6; f.core[2] = 0x1403; f.core[3] = 0x900;
    sr_hostcall_glDrawElements(&f);
    CHECK(f.status == 0 && fake_indices == window_bytes + 0x900);

    const uint32_t arguments[4] = {7, 0, 0, 11};
    const uint32_t stack[2] = {12, 13};
    uint32_t result[2] = {0};
    struct sr_runtime_tables tables = {0};
    CHECK(sr_reverse_call_u32(&tables, 0x10001000, arguments, stack, 2, result) == 0);
    CHECK(reverse_called == 1 && result[0] == 31 && result[1] == 37);

    memset(window_bytes + sr_data_sf, 0xcc, 1024);
    CHECK(sr_boundary_data_initialize(window_bytes) == 0);
    uint32_t guard = 0;
    uint32_t ctype_backing = 0, tolower_backing = 0;
    memcpy(&guard, window_bytes + sr_data_stack_guard, 4);
    memcpy(&ctype_backing, window_bytes + sr_data_ctype_object, 4);
    memcpy(&tolower_backing, window_bytes + sr_data_tolower_object, 4);
    CHECK(guard != 0 && window_bytes[sr_data_sf] == 0);
    CHECK(ctype_backing == sr_data_ctype_backing);
    CHECK(tolower_backing == sr_data_tolower_backing);
    CHECK(memcmp(window_bytes + ctype_backing, sr_device_ctype, 1536) == 0);
    CHECK(memcmp(window_bytes + tolower_backing, sr_device_tolower, 1536) == 0);

    puts("SR-D2 Linux thunk gate PASS");
    return 0;
}
