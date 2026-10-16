#include "sr_marshal.h"
#include "sr_hle.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <limits.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define MEMORY_SIZE (2U * 1024U * 1024U)
#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "bridge check failed at line %d: %s\n", __LINE__, #value); return 1; \
} } while (0)

static uint8_t memory[MEMORY_SIZE];
static uint32_t heap_next = 0x100000;
static struct sr_thread_context context;

int sr_rt_window_readable(uint32_t address, uint32_t size) {
    return address != 0 && address <= MEMORY_SIZE && size <= MEMORY_SIZE - address;
}
int sr_rt_window_writable(uint32_t address, uint32_t size) {
    return sr_rt_window_readable(address, size);
}
void *sr_rt_window_base(void) { return memory; }
struct sr_thread_context *sr_rt_thread_context_current(void) { return &context; }
struct sr_thread_context *sr_rt_thread_context_create(uint32_t size) { (void)size; return &context; }
int sr_rt_capture_host_errno(void) { return errno; }
void sr_rt_log(int level, const char *format, ...) { (void)level; (void)format; }

uint32_t sr_rt_heap_malloc(uint64_t size) {
    if (size == 0) size = 1;
    if (size > UINT32_MAX || heap_next > MEMORY_SIZE - size) return 0;
    uint32_t result = (heap_next + 15U) & ~UINT32_C(15);
    if (result > MEMORY_SIZE - size) return 0;
    heap_next = result + (uint32_t)size;
    return result;
}
uint32_t sr_rt_heap_realloc(uint32_t guest, uint64_t size) {
    uint32_t result = sr_rt_heap_malloc(size);
    if (result != 0 && guest != 0) memcpy(memory + result, memory + guest, size < 256 ? size : 256);
    return result;
}
void sr_rt_heap_free(uint32_t guest) { (void)guest; }

int sr_rt_call_guest(struct sr_guest_call *call) {
    if (call == NULL || call->target == 0) return SR_CALL_INDIRECT_MISS;
    int32_t left, right;
    memcpy(&left, memory + call->arguments[0], 4);
    memcpy(&right, memory + call->arguments[1], 4);
    call->result[0] = (uint32_t)((left > right) - (left < right));
    call->result[1] = 0;
    return SR_CALL_OK;
}

SR_API uint32_t eglGetConfigs(void *display, void **configs, int32_t capacity, int32_t *count) {
    if (display == NULL || count == NULL) return 0;
    *count = 2;
    if (configs != NULL && capacity > 0) configs[0] = (void *)(uintptr_t)0xabc0;
    if (configs != NULL && capacity > 1) configs[1] = (void *)(uintptr_t)0xabc1;
    return 1;
}

static struct sr_marshal_frame frame(void) {
    struct sr_marshal_frame value;
    memset(&value, 0, sizeof(value));
    value.guest_sp = 0x8000; value.context = &context; value.window = memory;
    return value;
}

static void put_u32(uint32_t guest, uint32_t value) { memcpy(memory + guest, &value, 4); }
static uint32_t get_u32(uint32_t guest) { uint32_t value; memcpy(&value, memory + guest, 4); return value; }
static void put_string(uint32_t guest, const char *value) {
    memcpy(memory + guest, value, strlen(value) + 1U);
}

static int test_side_tables(void) {
    put_u32(context.errno_slot_address, EDOM);
    put_u32(0x2000, 0);
    struct sr_marshal_frame f = frame(); f.core[0] = 0x2000;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_PTHREAD_MUTEX_LOCK);
    CHECK(f.status == 0 && f.result[0] == 0);
    f = frame(); f.core[0] = 0x2000;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_PTHREAD_MUTEX_UNLOCK);
    CHECK(f.status == 0 && f.result[0] == 0);
    f = frame(); f.core[0] = 0x2000;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_PTHREAD_MUTEX_DESTROY);
    CHECK(f.status == 0 && f.result[0] == 0);
    f = frame(); f.core[0] = 0x2010; f.core[2] = 1;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_SEM_INIT);
    CHECK(f.status == 0 && f.result[0] == 0);
    f = frame(); f.core[0] = 0x2010;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_SEM_WAIT);
    CHECK(f.result[0] == 0);
    f = frame(); f.core[0] = 0x2010;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_SEM_POST);
    CHECK(f.result[0] == 0);
    f = frame(); f.core[0] = 0x2010;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_SEM_DESTROY);
    CHECK(f.result[0] == 0);
    CHECK(get_u32(context.errno_slot_address) == EDOM);
    f = frame(); f.core[0] = 0x2010;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_SEM_WAIT);
    CHECK(f.status == 0 && f.result[0] == UINT32_MAX &&
          get_u32(context.errno_slot_address) == EINVAL);
    f = frame(); f.core[0] = 0x2010; f.core[1] = 1; f.core[2] = 1;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_SEM_INIT);
    CHECK(f.status == 0 && f.result[0] == UINT32_MAX &&
          get_u32(context.errno_slot_address) == ENOTSUP);
    sem_t oracle; errno = 0;
    int host_result = sem_init(&oracle, 0, UINT32_MAX), host_error = errno;
    CHECK(host_result == -1 && host_error == EINVAL);
    f = frame(); f.core[0] = 0x2010; f.core[2] = UINT32_MAX;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_SEM_INIT);
    CHECK((int32_t)f.result[0] == host_result && get_u32(context.errno_slot_address) == (uint32_t)host_error);
    f = frame(); sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_PTHREAD_SELF);
    CHECK(f.status == 0 && f.result[0] == sr_rt_hle_pthread_self() && f.result[0]);
    return 0;
}

static int test_netdb_graphs(void) {
    put_string(0x2100, "localhost");
    struct sr_marshal_frame f = frame(); f.core[0] = 0x2100;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_GETHOSTBYNAME);
    CHECK(f.status == 0 && f.result[0] >= 0x100000);
    uint32_t first = f.result[0];
    CHECK(get_u32(first) >= first && get_u32(first + 16) >= first);
    f = frame(); f.core[0] = 0x2100;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_GETHOSTBYNAME);
    CHECK(f.status == 0 && f.result[0] == first);

    f = frame(); f.core[0] = (uint32_t)getuid();
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_GETPWUID);
    CHECK(f.status == 0 && f.result[0] != 0 && get_u32(f.result[0]) >= f.result[0]);

    put_string(0x2200, "localhost"); put_string(0x2220, "80"); put_u32(0x2240, 0);
    f = frame(); f.core[0] = 0x2200; f.core[1] = 0x2220; f.core[3] = 0x2240;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_GETADDRINFO);
    CHECK(f.status == 0 && f.result[0] == 0 && get_u32(0x2240) != 0);
    uint32_t graph = get_u32(0x2240);
    CHECK(get_u32(graph + 20) >= graph);
    f = frame(); f.core[0] = graph;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_FREEADDRINFO);
    CHECK(f.status == 0);
    return 0;
}

static int test_vector_and_message_io(void) {
    int pipe_fds[2]; CHECK(pipe(pipe_fds) == 0);
    memcpy(memory + 0x3100, "abc", 3); memcpy(memory + 0x3110, "de", 2);
    put_u32(0x3000, 0x3100); put_u32(0x3004, 3);
    put_u32(0x3008, 0x3110); put_u32(0x300c, 2);
    struct sr_marshal_frame f = frame();
    f.core[0] = (uint32_t)pipe_fds[1]; f.core[1] = 0x3000; f.core[2] = 2;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_WRITEV);
    char bytes[8] = {0}; CHECK(f.status == 0 && f.result[0] == 5);
    CHECK(read(pipe_fds[0], bytes, sizeof(bytes)) == 5 && memcmp(bytes, "abcde", 5) == 0);
    CHECK(write(pipe_fds[1], "x", 1) == 1);
    struct pollfd descriptor = {.fd = pipe_fds[0], .events = POLLIN};
    memcpy(memory + 0x3200, &descriptor, sizeof(descriptor));
    f = frame(); f.core[0] = 0x3200; f.core[1] = 1;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_POLL);
    memcpy(&descriptor, memory + 0x3200, sizeof(descriptor));
    CHECK(f.status == 0 && f.result[0] == 1 && (descriptor.revents & POLLIN));
    CHECK(read(pipe_fds[0], bytes, 1) == 1); close(pipe_fds[0]); close(pipe_fds[1]);

    int sockets[2]; CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) == 0);
    CHECK(send(sockets[1], "reply", 5, 0) == 5);
    put_u32(0x3340, 0x3400); put_u32(0x3344, 16);
    memset(memory + 0x3300, 0, 28); put_u32(0x3308, 0x3340); put_u32(0x330c, 1);
    f = frame(); f.core[0] = (uint32_t)sockets[0]; f.core[1] = 0x3300;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_RECVMSG);
    CHECK(f.status == 0 && f.result[0] == 5 && memcmp(memory + 0x3400, "reply", 5) == 0);
    memcpy(memory + 0x3400, "go", 2); put_u32(0x3344, 2);
    f = frame(); f.core[0] = (uint32_t)sockets[0]; f.core[1] = 0x3300;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_SENDMSG);
    CHECK(f.status == 0 && f.result[0] == 2);
    CHECK(recv(sockets[1], bytes, sizeof(bytes), 0) == 2 && memcmp(bytes, "go", 2) == 0);
    close(sockets[0]); close(sockets[1]);
    return 0;
}

static int test_callbacks_stdio_egl_and_multibyte(void) {
    int32_t values[3] = {7, -2, 4}; memcpy(memory + 0x4000, values, sizeof(values));
    struct sr_marshal_frame f = frame();
    f.core[0] = 0x4000; f.core[1] = 3; f.core[2] = 4; f.core[3] = 0x1001;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_QSORT);
    memcpy(values, memory + 0x4000, sizeof(values));
    CHECK(f.status == 0 && values[0] == -2 && values[1] == 4 && values[2] == 7);

    FILE *file = tmpfile(); CHECK(file != NULL);
    uint32_t file_handle = sr_marshal_handle_create(file, SR_HANDLE_FILE, SR_LIFETIME_OWNED);
    memcpy(memory + 0x4100, "abc", 3);
    f = frame(); f.core[0] = 0x4100; f.core[1] = 1; f.core[2] = 3; f.core[3] = file_handle;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_FWRITE);
    CHECK(f.status == 0 && f.result[0] == 3); rewind(file);
    f = frame(); f.core[0] = 0x4110; f.core[1] = 1; f.core[2] = 3; f.core[3] = file_handle;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_FREAD);
    CHECK(f.status == 0 && f.result[0] == 3 && memcmp(memory + 0x4110, "abc", 3) == 0);
    CHECK(sr_marshal_handle_release(file_handle, SR_HANDLE_FILE) == 0); fclose(file);

    int display_object;
    uint32_t display = sr_marshal_handle_create(&display_object, SR_HANDLE_EGL_DISPLAY,
                                                SR_LIFETIME_BORROWED);
    f = frame(); f.core[0] = display; f.core[1] = 0x4200; f.core[2] = 2; f.core[3] = 0x4210;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_EGL_GET_CONFIGS);
    CHECK(f.status == 0 && f.result[0] == 1 && get_u32(0x4210) == 2);
    CHECK(sr_marshal_handle_resolve(get_u32(0x4200), SR_HANDLE_EGL_CONFIG) ==
          (void *)(uintptr_t)0xabc0);

    put_string(0x4300, "A"); memset(memory + 0x4320, 0, 4);
    f = frame(); f.core[0] = 0x4310; f.core[1] = 0x4300; f.core[2] = 1; f.core[3] = 0x4320;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_MBRTOWC);
    CHECK(f.status == 0 && f.result[0] == 1 && get_u32(0x4310) == 'A');
    f = frame(); f.core[0] = 0x4330; f.core[1] = 'B'; f.core[2] = 0x4320;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_WCRTOMB);
    CHECK(f.status == 0 && f.result[0] == 1 && memory[0x4330] == 'B');
    return 0;
}

static int test_width_results(void) {
    /* strtol clamps in 32 bits and stores a 4-byte end pointer. */
    put_string(0x4400, "99999999999x");
    memset(memory + 0x4440, 0xee, 8);
    struct sr_marshal_frame f = frame();
    f.core[0] = 0x4400; f.core[1] = 0x4440; f.core[2] = 10;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_STRTOL);
    CHECK(f.status == 0 && f.result[0] == INT32_MAX && get_u32(0x4440) == 0x440b);
    CHECK(get_u32(0x4444) == UINT32_C(0xeeeeeeee) && get_u32(0x100) == ERANGE);
    put_string(0x4400, "-1");
    put_u32(0x100, 0);
    f = frame(); f.core[0] = 0x4400; f.core[2] = 10;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_STRTOUL);
    CHECK(f.status == 0 && f.result[0] == UINT32_MAX && get_u32(0x100) == 0);

    /* time stores a 4-byte time_t. */
    memset(memory + 0x4480, 0xee, 8);
    f = frame(); f.core[0] = 0x4480;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_TIME);
    CHECK(f.status == 0 && f.result[0] == get_u32(0x4480) && (int32_t)f.result[0] > 0);
    CHECK(get_u32(0x4484) == UINT32_C(0xeeeeeeee));

    /* lseek: negative offsets work; an offset past 2 GiB is EOVERFLOW. */
    FILE *file = tmpfile();
    CHECK(file != NULL && write(fileno(file), "0123456789", 10) == 10);
    f = frame(); f.core[0] = (uint32_t)fileno(file); f.core[1] = (uint32_t)-4; f.core[2] = SEEK_END;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_LSEEK);
    CHECK(f.status == 0 && f.result[0] == 6);
    CHECK(lseek(fileno(file), INT32_MAX, SEEK_SET) == INT32_MAX);
    f = frame(); f.core[0] = (uint32_t)fileno(file); f.core[1] = 1; f.core[2] = SEEK_CUR;
    sr_rt_marshal_dispatch(&f, SR_MARSHAL_OP_LSEEK);
    CHECK(f.status == 0 && f.result[0] == UINT32_MAX && get_u32(0x100) == EOVERFLOW);
    fclose(file);
    return 0;
}

#ifdef SR_TEST_FILE_VIEWS
void sr_marshal_hostcall_fopen(struct sr_marshal_frame *);
void sr_marshal_hostcall_fdopen(struct sr_marshal_frame *);
void sr_marshal_hostcall_fclose(struct sr_marshal_frame *);
void sr_marshal_hostcall_fseek(struct sr_marshal_frame *);
void sr_marshal_hostcall_fgetc(struct sr_marshal_frame *);
void sr_marshal_hostcall_fputs(struct sr_marshal_frame *);

static int test_file_views(void) {
    char path[] = "/tmp/sr-file-view-XXXXXX";
    int source_fd = mkstemp(path); CHECK(source_fd >= 0);
    CHECK(write(source_fd, "abc\n", 4) == 4); close(source_fd);
    put_string(0x4500, path); put_string(0x4580, "r+");
    struct sr_marshal_frame f = frame(); f.core[0]=0x4500; f.core[1]=0x4580;
    sr_marshal_hostcall_fopen(&f);
    uint32_t view = f.result[0];
    CHECK(f.status==0 && view && sr_rt_window_readable(view,SR_MARSHAL_FILE_BYTES));
    f=frame(); FILE *host=sr_rt_marshal_file_resolve(&f,view);
    CHECK(f.status==0 && host!=NULL);
    /* Mod resource codecs use the generic family API, while translated
       stdio creates FILE views. Both directions must preserve this address. */
    f=frame(); CHECK(sr_rt_marshal_handle_resolve(&f,view,SR_HANDLE_FILE)==host && !f.status);
    for (unsigned i=0; i<100; ++i) {
        f=frame(); CHECK(sr_rt_marshal_handle_create(&f,host,SR_HANDLE_FILE,SR_LIFETIME_BORROWED)==view && !f.status);
    }
    f=frame(); CHECK(sr_rt_marshal_handle_resolve(&f,0,SR_HANDLE_FILE)==NULL && !f.status);
    CHECK(sr_rt_marshal_handle_create(&f,NULL,SR_HANDLE_FILE,SR_LIFETIME_BORROWED)==0 && !f.status);
    int16_t descriptor; memcpy(&descriptor,memory+view+14,2);
    CHECK(descriptor==fileno(host));
    /* Independent libc read using the descriptor the source LDRSH observes. */
    char raw[4]; CHECK(read(descriptor,raw,4)==4 && memcmp(raw,"abc\n",4)==0);
    f=frame(); f.core[0]=view; f.core[1]=0; f.core[2]=SEEK_SET;
    sr_marshal_hostcall_fseek(&f); CHECK(f.status==0 && f.result[0]==0);
    f=frame(); f.core[0]=0x4600; f.core[1]=8; f.core[2]=view;
    sr_rt_marshal_dispatch(&f,SR_MARSHAL_OP_FGETS);
    CHECK(f.status==0 && f.result[0]==0x4600 && strcmp((char*)memory+0x4600,"abc\n")==0);
    f=frame(); f.core[0]=view; sr_marshal_hostcall_fgetc(&f);
    CHECK(f.status==0 && f.result[0]==UINT32_MAX && feof(host));
    uint16_t flags; memcpy(&flags,memory+view+12,2);
    CHECK((flags&32)!=0);
    f=frame(); f.core[0]=view; f.core[2]=SEEK_SET; sr_marshal_hostcall_fseek(&f);
    memcpy(&flags,memory+view+12,2); CHECK(f.status==0 && !(flags&32) && !feof(host));
    /* Interior aliases, wrong-kind handles and guest buffer mutation fail. */
    f=frame(); CHECK(sr_rt_marshal_file_resolve(&f,view+4)==NULL && f.status==SR_TRAP_HANDLE_INVALID);
    uint32_t other=sr_marshal_handle_create(&raw,SR_HANDLE_EGL_CONTEXT,SR_LIFETIME_BORROWED);
    f=frame(); CHECK(sr_rt_marshal_file_resolve(&f,other)==NULL && f.status==SR_TRAP_HANDLE_INVALID);
    memory[view]=1; f=frame();
    CHECK(sr_rt_marshal_file_resolve(&f,view)==NULL && f.status==SR_TRAP_IMPORT_UNIMPLEMENTED);
    memory[view]=0;
    memory[view+14]^=1; f=frame();
    CHECK(sr_rt_marshal_file_resolve(&f,view)==NULL && f.status==SR_TRAP_IMPORT_UNIMPLEMENTED);
    memory[view+14]^=1;
    /* Render guest varargs to the actual file, independently read the result. */
    put_string(0x4700,"value=%d");
    struct sr_hle_frame formatted; memset(&formatted,0,sizeof(formatted));
    formatted.context=&context; formatted.window=memory; formatted.guest_sp=0x8000;
    formatted.core[0]=view; formatted.core[1]=0x4700; formatted.core[2]=73;
    sr_hle_fprintf(&formatted);
    CHECK(formatted.status==0 && formatted.result[0]==8);
    CHECK(fflush(host)==0 && lseek(descriptor,0,SEEK_SET)==0);
    char output[8]; CHECK(read(descriptor,output,8)==8 && memcmp(output,"value=73",8)==0);
    f=frame(); f.core[0]=view; sr_marshal_hostcall_fclose(&f);
    CHECK(f.status==0 && f.result[0]==0);
    f=frame(); CHECK(sr_rt_marshal_file_resolve(&f,view)==NULL && f.status==SR_TRAP_HANDLE_INVALID);
    unlink(path);

    /* Native producers obtain checked views too. Closing in native mod code
       retires views and old opaque aliases before libc recycles FILE*. */
    host=tmpfile(); CHECK(host!=NULL);
    f=frame(); view=sr_rt_marshal_handle_create(&f,host,SR_HANDLE_FILE,SR_LIFETIME_BORROWED);
    CHECK(view && !f.status && sr_rt_window_readable(view,SR_MARSHAL_FILE_BYTES));
    uint32_t alias=sr_marshal_handle_create(host,SR_HANDLE_FILE,SR_LIFETIME_OWNED);
    CHECK(alias && sr_rt_marshal_file_close(host)==0);
    CHECK(sr_marshal_handle_resolve(alias,SR_HANDLE_FILE)==NULL);
    f=frame(); CHECK(sr_rt_marshal_handle_resolve(&f,view,SR_HANDLE_FILE)==NULL && f.status==SR_TRAP_HANDLE_INVALID);
    host=tmpfile(); CHECK(host!=NULL);
    alias=sr_marshal_handle_create(host,SR_HANDLE_FILE,SR_LIFETIME_OWNED);
    f=frame(); CHECK(sr_rt_marshal_handle_create(&f,host,SR_HANDLE_FILE,SR_LIFETIME_BORROWED)==alias && !f.status);
    CHECK(sr_rt_marshal_file_close(host)==0 && sr_marshal_handle_resolve(alias,SR_HANDLE_FILE)==NULL);
    /* Older generated consumers release through the generic family API. */
    for (unsigned legacy=0; legacy<2; ++legacy) {
        host=tmpfile(); CHECK(host!=NULL);
        f=frame(); view=sr_rt_marshal_handle_create(&f,host,SR_HANDLE_FILE,SR_LIFETIME_BORROWED);
        CHECK(view && !f.status);
        alias=sr_marshal_handle_create(host,SR_HANDLE_FILE,SR_LIFETIME_OWNED);
        CHECK(alias && fclose(host)==0);
        f=frame(); CHECK(sr_rt_marshal_handle_release(&f,legacy ? alias : view,SR_HANDLE_FILE)==0 && !f.status);
        f=frame(); CHECK(sr_rt_marshal_handle_resolve(&f,view,SR_HANDLE_FILE)==NULL && f.status==SR_TRAP_HANDLE_INVALID);
        CHECK(sr_marshal_handle_resolve(alias,SR_HANDLE_FILE)==NULL);
    }

    /* fdopen exposes the same independently allocated OS descriptor. */
    source_fd=open("/dev/null",O_RDONLY); CHECK(source_fd>=0);
    put_string(0x4580,"r"); f=frame(); f.core[0]=(uint32_t)source_fd; f.core[1]=0x4580;
    sr_marshal_hostcall_fdopen(&f); CHECK(f.status==0 && f.result[0]);
    view=f.result[0]; memcpy(&descriptor,memory+view+14,2); CHECK(descriptor==source_fd);
    f=frame(); f.core[0]=view; sr_marshal_hostcall_fclose(&f); CHECK(f.status==0);
    /* fclose frees the stream after a failed flush as well. */
    put_string(0x4500,"/dev/full"); put_string(0x4580,"w");
    f=frame(); f.core[0]=0x4500; f.core[1]=0x4580; sr_marshal_hostcall_fopen(&f);
    view=f.result[0]; CHECK(f.status==0 && view);
    put_string(0x4600,"queued"); f=frame(); f.core[0]=0x4600; f.core[1]=view;
    sr_marshal_hostcall_fputs(&f); CHECK(f.status==0);
    f=frame(); f.core[0]=view; sr_marshal_hostcall_fclose(&f);
    CHECK(f.status==0 && f.result[0]==UINT32_MAX);
    f=frame(); CHECK(sr_rt_marshal_file_resolve(&f,view)==NULL && f.status==SR_TRAP_HANDLE_INVALID);

    CHECK(sr_rt_marshal_file_prebind(memory,0x5000)==0);
    for (unsigned i=0;i<3;++i) {
        f=frame(); host=sr_rt_marshal_file_resolve(&f,0x5000+i*SR_MARSHAL_FILE_BYTES);
        CHECK(f.status==0 && host==(i==0?stdin:i==1?stdout:stderr));
        memcpy(&descriptor,memory+0x5000+i*SR_MARSHAL_FILE_BYTES+14,2);
        CHECK(descriptor==fileno(host));
    }
    CHECK(sr_rt_marshal_file_prebind(memory,0x5000)==0);
    CHECK(sr_rt_marshal_file_prebind(memory,UINT32_MAX-10)==EFAULT);
    /* Many sequential opens reuse metadata without reviving closed addresses. */
    uint32_t previous=0;
    for (unsigned i=0;i<SR_MARSHAL_HANDLE_CAPACITY+2;++i) {
        host=fopen("/dev/null","r"); CHECK(host!=NULL);
        f=frame(); view=sr_rt_marshal_file_create(&f,host);
        CHECK(f.status==0 && view && view!=previous);
        CHECK(fclose(host)==0 && sr_rt_marshal_file_release(&f,view)==0);
        if (previous) {
            f=frame(); CHECK(sr_rt_marshal_file_resolve(&f,previous)==NULL && f.status==SR_TRAP_HANDLE_INVALID);
        }
        previous=view;
    }
    /* Descriptor overflow is rejected instead of truncating to another fd. */
    source_fd=open("/dev/null",O_RDONLY); CHECK(source_fd>=0);
    int high_fd=fcntl(source_fd,F_DUPFD,INT16_MAX+1); close(source_fd);
    if (high_fd>=0) {
        host=fdopen(high_fd,"r"); CHECK(host!=NULL);
        f=frame(); CHECK(sr_rt_marshal_handle_create(&f,host,SR_HANDLE_FILE,SR_LIFETIME_BORROWED)==0 && f.status==SR_TRAP_HANDLE_INVALID);
        CHECK(fcntl(high_fd,F_GETFD)>=0); /* Failed borrowing never closes the caller's stream. */
        f=frame(); CHECK(sr_rt_marshal_file_create(&f,host)==0 && f.status==SR_TRAP_HANDLE_INVALID);
        CHECK(fcntl(high_fd,F_GETFD)==-1 && errno==EBADF);
    }
    printf("source-file-view descriptor-offset=14 size=84 PASS\n");
    return 0;
}
#endif

#ifdef SR_TEST_GL_BUFFER_OFFSETS
void sr_marshal_hostcall_glVertexAttribPointer(struct sr_marshal_frame *);
void sr_marshal_hostcall_glDrawElements(struct sr_marshal_frame *);
static int32_t array_binding, element_binding;
static unsigned gl_queries, vertex_calls, element_calls;
static const void *vertex_pointer, *element_pointer;
static uint32_t vertex_args[5], element_args[3];

/* Independent native GL ABI callees. They record the pointer exactly as GL
 * receives it; expected offsets and host addresses are calculated below. */
void glGetIntegerv(uint32_t name, int32_t *value) {
    ++gl_queries;
    if (name == 0x8894) *value = array_binding;
    else if (name == 0x8895) *value = element_binding;
    else abort();
}
void glVertexAttribPointer(uint32_t index, int32_t size, uint32_t type,
                          uint8_t normalized, int32_t stride, const void *pointer) {
    ++vertex_calls; vertex_pointer = pointer;
    vertex_args[0]=index; vertex_args[1]=(uint32_t)size; vertex_args[2]=type;
    vertex_args[3]=normalized; vertex_args[4]=(uint32_t)stride;
}
void glDrawElements(uint32_t mode, int32_t count, uint32_t type, const void *indices) {
    ++element_calls; element_pointer = indices;
    element_args[0]=mode; element_args[1]=(uint32_t)count; element_args[2]=type;
}
static int test_gl_buffer_offsets(void) {
    /* Actual ARM caller input: unsigned bytes, normalized, stride 40, offset24.
     * Generalization covers zero, another offset, and both high-bit limits. */
    const uint32_t offsets[] = {0, 24, 76, UINT32_C(0x80000000), UINT32_MAX};
    for (unsigned i=0;i<sizeof(offsets)/sizeof(offsets[0]);++i) {
        struct sr_marshal_frame f = frame();
        f.core[0]=7; f.core[1]=4; f.core[2]=0x1401; f.core[3]=1;
        uint32_t stack[2]={40,offsets[i]}; memcpy(memory+f.guest_sp,stack,sizeof(stack));
        array_binding=11; element_binding=0;
        sr_marshal_hostcall_glVertexAttribPointer(&f);
        CHECK(f.status==0 && vertex_pointer==(const void *)(uintptr_t)offsets[i]);
        CHECK(vertex_args[0]==7 && vertex_args[1]==4 && vertex_args[2]==0x1401 &&
              vertex_args[3]==1 && vertex_args[4]==40);
        f=frame(); f.core[0]=4; f.core[1]=6; f.core[2]=0x1403; f.core[3]=offsets[i];
        array_binding=0; element_binding=19;
        sr_marshal_hostcall_glDrawElements(&f);
        CHECK(f.status==0 && element_pointer==(const void *)(uintptr_t)offsets[i]);
        CHECK(element_args[0]==4 && element_args[1]==6 && element_args[2]==0x1403);
    }
    /* Changing context/binding is read afresh, independently for each target. */
    struct sr_marshal_frame f=frame();
    f.core[0]=3; f.core[1]=2; f.core[2]=0x1406; f.core[3]=0;
    uint32_t stack[2]={0,0x900}; memcpy(memory+f.guest_sp,stack,sizeof(stack));
    array_binding=0; element_binding=29;
    sr_marshal_hostcall_glVertexAttribPointer(&f);
    CHECK(f.status==0 && vertex_pointer==memory+0x900);
    f=frame(); f.core[0]=4; f.core[1]=3; f.core[2]=0x1403; f.core[3]=0x980;
    array_binding=31; element_binding=0;
    sr_marshal_hostcall_glDrawElements(&f);
    CHECK(f.status==0 && element_pointer==memory+0x980);
    /* Client NULL is retained; it is not translated to the window base. */
    f=frame(); f.core[0]=4; f.core[1]=0; f.core[2]=0x1403; f.core[3]=0;
    sr_marshal_hostcall_glDrawElements(&f);
    CHECK(f.status==0 && element_pointer==NULL);
    /* Unsupported near miss: unmapped client address must not reach GL. */
    unsigned calls=element_calls;
    f=frame(); f.core[3]=UINT32_MAX;
    sr_marshal_hostcall_glDrawElements(&f);
    CHECK(f.status==SR_TRAP_WINDOW_RANGE && element_calls==calls);
    calls=vertex_calls; array_binding=0; stack[1]=UINT32_MAX;
    f=frame(); memcpy(memory+f.guest_sp,stack,sizeof(stack));
    sr_marshal_hostcall_glVertexAttribPointer(&f);
    CHECK(f.status==SR_TRAP_WINDOW_RANGE && vertex_calls==calls);
    /* Missing/overflowing guest stack fails before host query or call. */
    const uint32_t bad_sp[]={MEMORY_SIZE-4,UINT32_MAX-1};
    for (unsigned i=0;i<2;++i) {
        unsigned queries=gl_queries;
        f=frame(); f.guest_sp=bad_sp[i]; array_binding=41;
        sr_marshal_hostcall_glVertexAttribPointer(&f);
        CHECK(f.status==SR_TRAP_WINDOW_RANGE && vertex_calls==calls && gl_queries==queries);
    }
    puts("source-gl-buffer-offset unsigned/current-context/client-near-miss PASS");
    return 0;
}
#endif

#ifdef SR_TEST_SHADER_SOURCES
void sr_marshal_hostcall_glShaderSource(struct sr_marshal_frame *);
static unsigned shader_calls;
static int32_t shader_count, shader_lengths[4];
static int shader_has_lengths;
static char shader_bytes[128];
static size_t shader_bytes_size;

/* Independent native ABI callee: it accepts real pointer-width arrays and
 * applies the GL length rules directly, without guest marshalling helpers. */
SR_API void glShaderSource(uint32_t shader, int32_t count, const char *const *strings, const int32_t *lengths) {
    if (shader != 19) abort();
    ++shader_calls; shader_count=count; shader_has_lengths=lengths!=NULL; shader_bytes_size=0;
    for (int32_t i=0;i<count;++i) {
        if (i>=4) abort();
        size_t size=lengths==NULL || lengths[i]<0 ? strlen(strings[i]) : (size_t)lengths[i];
        if (size>sizeof(shader_bytes)-shader_bytes_size) abort();
        memcpy(shader_bytes+shader_bytes_size,strings[i],size); shader_bytes_size+=size;
        shader_lengths[i]=lengths?lengths[i]:-1;
    }
    errno=EDOM;
}

static int test_shader_sources(void) {
    put_string(0x4880,"alpha"); memcpy(memory+0x4890,"b\0c",3);
    put_u32(0x4801,0x4880); put_u32(0x4805,0x4890); put_u32(0x4809,0);
    put_u32(0x480d,0xdeadbeef);
    put_u32(0x4841,UINT32_MAX); put_u32(0x4845,3); put_u32(0x4849,0);
    struct sr_marshal_frame f=frame(); f.core[0]=19; f.core[1]=3; f.core[2]=0x4801; f.core[3]=0x4841;
    sr_marshal_hostcall_glShaderSource(&f);
    CHECK(f.status==0 && shader_calls==1 && shader_count==3 && shader_has_lengths);
    CHECK(shader_bytes_size==8 && memcmp(shader_bytes,"alphab\0c",8)==0);
    CHECK(shader_lengths[0]==-1 && shader_lengths[1]==3 && shader_lengths[2]==0);
    CHECK(get_u32(0x480d)==0xdeadbeef && get_u32(context.errno_slot_address)==EDOM);
    /* Negative explicit lengths and absent lengths use NUL termination. */
    put_u32(0x4841,(uint32_t)-9); put_u32(0x4845,UINT32_MAX);
    f=frame(); f.core[0]=19; f.core[1]=2; f.core[2]=0x4801; f.core[3]=0x4841;
    sr_marshal_hostcall_glShaderSource(&f);
    CHECK(f.status==0 && shader_bytes_size==6 && memcmp(shader_bytes,"alphab",6)==0 && shader_lengths[0]==-9);
    f.core[3]=0; sr_marshal_hostcall_glShaderSource(&f);
    CHECK(f.status==0 && !shader_has_lengths && shader_bytes_size==6);
    /* Zero/negative counts preserve the API call without reading ignored arrays. */
    for (int count=-1;count<=0;++count) {
        f=frame(); f.core[0]=19; f.core[1]=(uint32_t)count;
        f.core[2]=UINT32_MAX; f.core[3]=UINT32_MAX;
        sr_marshal_hostcall_glShaderSource(&f);
        CHECK(f.status==0 && shader_count==count);
    }
    unsigned calls=shader_calls;
    /* Short/unmapped/overflow arrays, excessive counts and unterminated strings
       fail before the host call. Valid explicit-length bytes need no terminator. */
    const uint32_t shapes[][3]={{2,MEMORY_SIZE-4,0},{1,0x4801,MEMORY_SIZE-2},
        {4097,0x4801,0},{1,UINT32_MAX-1,0},{1,0,0}};
    for (unsigned i=0;i<sizeof(shapes)/sizeof(shapes[0]);++i) {
        f=frame(); f.core[0]=19; f.core[1]=shapes[i][0]; f.core[2]=shapes[i][1]; f.core[3]=shapes[i][2];
        sr_marshal_hostcall_glShaderSource(&f);
        CHECK(f.status==SR_TRAP_WINDOW_RANGE && shader_calls==calls);
    }
    memory[MEMORY_SIZE-1]='x'; put_u32(0x4801,MEMORY_SIZE-1);
    f=frame(); f.core[0]=19; f.core[1]=1; f.core[2]=0x4801;
    sr_marshal_hostcall_glShaderSource(&f);
    CHECK(f.status==SR_TRAP_WINDOW_RANGE && shader_calls==calls);
    f=frame(); f.core[0]=19; f.core[1]=1; f.core[2]=0x4801; f.core[3]=0x4841; put_u32(0x4841,1);
    sr_marshal_hostcall_glShaderSource(&f);
    CHECK(f.status==0 && shader_bytes_size==1 && shader_bytes[0]=='x');
    put_u32(0x4841,2); f.status=0; calls=shader_calls; sr_marshal_hostcall_glShaderSource(&f);
    CHECK(f.status==SR_TRAP_WINDOW_RANGE && shader_calls==calls);
    return 0;
}
#endif

#ifdef SR_TEST_POINTER_SLOTS
void sr_marshal_hostcall_ALooper_pollAll(struct sr_marshal_frame *);
void sr_marshal_hostcall_strtod(struct sr_marshal_frame *);
void sr_marshal_hostcall_strtoll(struct sr_marshal_frame *);
void sr_marshal_hostcall_strtok_r(struct sr_marshal_frame *);
static unsigned poll_calls, poll_mode;
static int foreign_data;
int ALooper_pollAll(int32_t timeout, int32_t *fd, int32_t *events, void **data) {
    if (timeout != -250) abort();
    ++poll_calls;
    if (fd) *fd = poll_mode == 4 ? 0 : 27;
    if (events) *events = poll_mode == 4 ? 0 : 5;
    if (data) *data = poll_mode == 1 || poll_mode == 4 ? NULL :
        poll_mode == 2 ? (void *)&foreign_data :
        poll_mode == 3 ? (void *)((uintptr_t)memory + MEMORY_SIZE + 8) : memory + 0x3100;
    errno = EDOM;
    return poll_mode == 4 ? -3 : 12;
}

static int test_pointer_slots(void) {
    struct sr_marshal_frame f = frame();
    f.core[0] = (uint32_t)-250; f.core[1] = 0x3200; f.core[2] = 0x3204; f.core[3] = 0x3211;
    put_u32(0x3211, UINT32_MAX); put_u32(0x3215, 0xa5a5a5a5);
    sr_marshal_hostcall_ALooper_pollAll(&f);
    CHECK(f.status == 0 && f.result[0] == 12 && get_u32(0x3211) == 0x3100 &&
          get_u32(0x3215) == 0xa5a5a5a5 && get_u32(0x3200) == 27 && get_u32(0x3204) == 5 &&
          get_u32(context.errno_slot_address) == EDOM);
    /* Returned data is exactly the guest object originally mapped to the host. */
    CHECK(sr_rt_marshal_guest_pointer(&f, get_u32(0x3211), 0, 0) == memory + 0x3100);
    for (poll_mode = 1; poll_mode <= 4; ++poll_mode) {
        f.status = 0; put_u32(0x3211, 0xdeadbeef);
        sr_marshal_hostcall_ALooper_pollAll(&f);
        if (poll_mode == 2 || poll_mode == 3)
            CHECK(f.status == SR_TRAP_WINDOW_RANGE && get_u32(0x3211) == 0xdeadbeef);
        else CHECK(f.status == 0 && get_u32(0x3211) == 0 &&
                   (int32_t)f.result[0] == (poll_mode == 4 ? -3 : 12));
        CHECK(get_u32(0x3215) == 0xa5a5a5a5);
    }
    poll_mode = 0; f.status = 0; f.core[1] = f.core[2] = f.core[3] = 0;
    sr_marshal_hostcall_ALooper_pollAll(&f); CHECK(f.status == 0 && f.result[0] == 12);
    unsigned calls = poll_calls;
    f.core[3] = MEMORY_SIZE - 2; sr_marshal_hostcall_ALooper_pollAll(&f);
    CHECK(f.status == SR_TRAP_WINDOW_RANGE && poll_calls == calls);
    f.status = 0; f.core[3] = UINT32_MAX - 1; sr_marshal_hostcall_ALooper_pollAll(&f);
    CHECK(f.status == SR_TRAP_WINDOW_RANGE && poll_calls == calls);
    /* Generalization: libc output endptr and strtok_r's inout saveptr. */
    put_string(0x3300, "12.5tail"); put_u32(0x3401, UINT32_MAX); put_u32(0x3405, 0xabcddcba);
    f = frame(); f.core[0] = 0x3300; f.core[1] = 0x3401;
    sr_marshal_hostcall_strtod(&f);
    uint64_t bits = f.result[0] | ((uint64_t)f.result[1] << 32); double number;
    memcpy(&number, &bits, 8);
    CHECK(f.status == 0 && number == 12.5 && get_u32(0x3401) == 0x3304 && get_u32(0x3405) == 0xabcddcba);
    put_string(0x3300, "-4294967297end"); f.core[2] = 10;
    sr_marshal_hostcall_strtoll(&f);
    bits = f.result[0] | ((uint64_t)f.result[1] << 32);
    CHECK(f.status == 0 && (int64_t)bits == INT64_C(-4294967297) && get_u32(0x3401) == 0x330b);
    put_string(0x3300, "a,b"); put_string(0x3350, ","); put_u32(0x3401, UINT32_MAX);
    f = frame(); f.core[0] = 0x3300; f.core[1] = 0x3350; f.core[2] = 0x3401;
    sr_marshal_hostcall_strtok_r(&f);
    CHECK(f.status == 0 && f.result[0] == 0x3300 && get_u32(0x3401) == 0x3302);
    f.core[0] = 0; sr_marshal_hostcall_strtok_r(&f);
    CHECK(f.status == 0 && f.result[0] == 0x3302 && get_u32(0x3405) == 0xabcddcba);
    put_u32(0x3401, UINT32_MAX); sr_marshal_hostcall_strtok_r(&f);
    CHECK(f.status == SR_TRAP_WINDOW_RANGE);
    return 0;
}
#endif

#ifdef SR_TEST_ERROR_STRINGS
void sr_marshal_hostcall_strerror(struct sr_marshal_frame *);
static void *error_string_worker(void *unused) {
    (void)unused;
    struct sr_marshal_frame f = frame(); f.core[0] = ENOENT;
    sr_marshal_hostcall_strerror(&f);
    return f.status == 0 ? (void *)(uintptr_t)f.result[0] : NULL;
}
static int test_error_strings(void) {
    struct sr_marshal_frame f = frame();
    const char *path = "/sdcard/mnb/main";
    uint32_t path_guest = sr_rt_marshal_return_pointer(&f, path, 1);
    CHECK(f.status == 0 && path_guest != 0);
    const int codes[] = {0, ENOENT, EEXIST, EINVAL, -1, INT_MIN, INT_MAX};
    char expected[256]; uint32_t parent_guest = 0;
    for (unsigned i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i) {
        snprintf(expected, sizeof(expected), "%s", strerror(codes[i]));
        errno = ERANGE; f = frame(); f.core[0] = (uint32_t)codes[i];
        sr_marshal_hostcall_strerror(&f);
        CHECK(f.status == 0 && f.result[0] != 0);
        CHECK(strcmp((char *)memory + f.result[0], expected) == 0);
        CHECK(strcmp((char *)memory + path_guest, path) == 0);
        CHECK(get_u32(context.errno_slot_address) == (uint32_t)errno);
        parent_guest = f.result[0];
    }
    pthread_t worker; void *result;
    CHECK(pthread_create(&worker, NULL, error_string_worker, NULL) == 0);
    CHECK(pthread_join(worker, &result) == 0 && result != NULL);
    CHECK((uint32_t)(uintptr_t)result != parent_guest);
    CHECK(strcmp((char *)memory + parent_guest, expected) == 0);
    f = frame();
    CHECK(sr_rt_marshal_return_error_string(&f, NULL) == 0 && f.status == 0);
    CHECK(sr_rt_marshal_return_pointer(&f, strerror(EEXIST), 0) == 0);
    CHECK(f.status == SR_TRAP_WINDOW_RANGE);
    return 0;
}
#endif

int main(void) {
    memset(memory, 0, sizeof(memory)); memset(&context, 0, sizeof(context));
    context.errno_slot_address = 0x100; sr_marshal_handles_reset();
    CHECK(test_side_tables() == 0);
    CHECK(test_netdb_graphs() == 0);
    CHECK(test_vector_and_message_io() == 0);
    CHECK(test_callbacks_stdio_egl_and_multibyte() == 0);
    CHECK(test_width_results() == 0);
#ifdef SR_TEST_GL_BUFFER_OFFSETS
    CHECK(test_gl_buffer_offsets() == 0);
#endif
#ifdef SR_TEST_SHADER_SOURCES
    CHECK(test_shader_sources() == 0);
#endif
#ifdef SR_TEST_FILE_VIEWS
    CHECK(test_file_views() == 0);
#endif
#ifdef SR_TEST_POINTER_SLOTS
    CHECK(test_pointer_slots() == 0);
#endif
#ifdef SR_TEST_ERROR_STRINGS
    CHECK(test_error_strings() == 0);
#endif
#ifdef SR_TEST_CALLER_IMPORTS
    extern void sr_test_caller_imports(uint8_t *, struct sr_thread_context *);
    sr_test_caller_imports(memory, &context);
#endif
    puts("SR-D4 Linux marshal bridge gate PASS");
    return 0;
}
