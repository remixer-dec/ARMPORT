#include "sr_marshal.h"
#include "sr_hle_internal.h"

#include <errno.h>
#include <dirent.h>
#include <dlfcn.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <arpa/inet.h>
#include <locale.h>
#include <netdb.h>
#include <limits.h>
#include <linux/if_packet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#if defined(__ANDROID__)
#include <assert.h>
#include <android/log.h>
#include <sys/system_properties.h>
#else
/* Linux has no Android property service. Optional native test providers may
 * supply it; an absent service must never become an invented empty property. */
extern int __system_property_get(const char *, char *) __attribute__((weak));
#endif

#define CALLBACK_SLOTS 16U
#define RETURN_STRING_LIMIT (UINT32_C(1) << 20)

/* Older standalone marshal consumers may omit the optional GL lease owner. */
extern void sr_marshal_gl_dispatch(struct sr_marshal_frame *, uint32_t) __attribute__((weak));

/* Error text must not overwrite a mounted path retained by guest code.
 * Channels: 0 returned paths, 1 strerror, 2 inet_ntoa, 3 basename, 4 dlerror. */
static _Thread_local uint32_t return_string_guest[5];
static _Thread_local uint32_t return_string_capacity[5];
static _Thread_local uint32_t qsort_target;
static int qsort_callback(const void *left, const void *right);

struct callback_slot {
    uint32_t target;
    uint32_t data;
    uint32_t kind;
};

static struct callback_slot callback_slots[CALLBACK_SLOTS];
static pthread_mutex_t callback_lock = PTHREAD_MUTEX_INITIALIZER;

static void fail(struct sr_marshal_frame *frame, uint32_t trap) {
    if (frame != NULL && frame->status == 0) frame->status = trap;
}

void *sr_rt_marshal_guest_pointer(struct sr_marshal_frame *frame,
                                  uint32_t guest, int write, int string) {
    if (guest == 0) return NULL;
    if (frame == NULL || !sr_hle_window_valid(frame->window, guest, 1, false) ||
        (write && !sr_hle_window_valid(frame->window, guest, 1, true))) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return NULL;
    }
    if (string) {
        uint32_t at = guest;
        for (;;) {
            const uint32_t span = SR_WINDOW_GRANULE - (at & (SR_WINDOW_GRANULE - 1));
            if (!sr_hle_window_valid(frame->window, at, span, false)) {
                fail(frame, SR_TRAP_WINDOW_RANGE); return NULL;
            }
            if (memchr(frame->window + at, 0, span) != NULL) break;
            if ((uint64_t)at + span == (UINT64_C(1) << 32)) {
                fail(frame, SR_TRAP_WINDOW_RANGE); return NULL;
            }
            at += span;
        }
    }
    return frame->window + guest;
}

/* minimum sizes a fixed provider buffer once, so the guest address of a
 * per-thread result never moves between calls. */
static uint32_t stage_string_sized(struct sr_marshal_frame *frame, const char *text,
                                   unsigned channel, uint32_t minimum) {
    size_t length = strnlen(text, RETURN_STRING_LIMIT);
    if (length == RETURN_STRING_LIMIT) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    uint32_t required = (uint32_t)length + 1;
    if (required > return_string_capacity[channel]) {
        uint32_t capacity = required < minimum ? minimum : required;
        uint32_t resized = sr_rt_heap_realloc(return_string_guest[channel], capacity);
        if (resized == 0) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
        }
        return_string_guest[channel] = resized;
        return_string_capacity[channel] = capacity;
    }
    if (!sr_rt_window_writable(return_string_guest[channel], required)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    memcpy((uint8_t *)sr_rt_window_base() + return_string_guest[channel], text, required);
    return return_string_guest[channel];
}

static uint32_t stage_string(struct sr_marshal_frame *frame, const char *text, unsigned channel) {
    return stage_string_sized(frame, text, channel, 0);
}

uint32_t sr_rt_marshal_return_pointer(struct sr_marshal_frame *frame,
                                      const void *host, int returned_string) {
    if (host == NULL) return 0;
    uintptr_t base = (uintptr_t)(frame != NULL ? frame->window : NULL);
    uintptr_t value = (uintptr_t)host;
    if (base != 0 && value >= base && value - base <= UINT32_MAX)
        return (uint32_t)(value - base);
    if (returned_string && frame != NULL) return stage_string(frame, host, 0);
    fail(frame, SR_TRAP_WINDOW_RANGE);
    return 0;
}

uint32_t sr_rt_marshal_return_error_string(struct sr_marshal_frame *frame, const char *host) {
    if (host == NULL) return 0;
    if (frame == NULL) return 0;
    return stage_string(frame, host, 1);
}

/* Stage pointer-to-pointer ABI slots in native locals. A guest output occupies
 * exactly four bytes; native void** never points directly into guest storage. */
void *sr_rt_marshal_pointer_slot_in(struct sr_marshal_frame *frame,
                                    uint32_t guest, int read_input) {
    if (guest == 0) return NULL;
    void *slot = sr_rt_marshal_guest_span(frame, guest, 4, 1);
    if (slot == NULL || !read_input) return NULL;
    uint32_t value;
    memcpy(&value, slot, 4);
    return sr_rt_marshal_guest_pointer(frame, value, 0, 0);
}

void sr_rt_marshal_pointer_slot_out(struct sr_marshal_frame *frame,
                                    uint32_t guest, const void *host) {
    if (guest == 0 || frame == NULL || frame->status) return;
    void *slot = sr_rt_marshal_guest_span(frame, guest, 4, 1);
    if (slot == NULL) return;
    uint32_t value = sr_rt_marshal_return_pointer(frame, host, 0);
    if (frame->status) return;
    if (host != NULL && (value == 0 || !sr_rt_window_readable(value, 1))) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    memcpy(slot, &value, 4);
}

void *sr_rt_marshal_handle_resolve(struct sr_marshal_frame *frame,
                                   uint32_t guest, uint32_t kind) {
    if (guest == 0) return NULL;
    if (kind == SR_HANDLE_FILE) return sr_rt_marshal_file_resolve(frame, guest);
    void *host = sr_marshal_handle_resolve(guest, (enum sr_marshal_handle_kind)kind);
    if (host == NULL) fail(frame, SR_TRAP_HANDLE_INVALID);
    return host;
}

uint32_t sr_rt_marshal_handle_create(struct sr_marshal_frame *frame,
                                     void *host, uint32_t kind,
                                     uint32_t lifetime) {
    if (host == NULL) return 0;
    if (kind == SR_HANDLE_FILE && lifetime == SR_LIFETIME_BORROWED)
        return sr_rt_marshal_file_borrow(frame, host);
    uint32_t guest = sr_marshal_handle_create(host, (enum sr_marshal_handle_kind)kind,
                                              (enum sr_marshal_lifetime)lifetime);
    if (guest == 0) fail(frame, SR_TRAP_HANDLE_INVALID);
    return guest;
}

int sr_rt_marshal_handle_release(struct sr_marshal_frame *frame,
                                 uint32_t guest, uint32_t kind) {
    if (kind == SR_HANDLE_FILE) return sr_rt_marshal_file_release(frame, guest);
    if (guest == 0 || sr_marshal_handle_release(
            guest, (enum sr_marshal_handle_kind)kind) != 0) {
        fail(frame, SR_TRAP_HANDLE_INVALID); return -1;
    }
    return 0;
}

struct frame_pointer_context { struct sr_marshal_frame *frame; };

static int frame_to_host(void *opaque, uint32_t guest, uint8_t role, uint64_t *host) {
    struct sr_marshal_frame *frame = ((struct frame_pointer_context *)opaque)->frame;
    if (role != SR_FIELD_POINTER) return EINVAL;
    void *pointer = sr_rt_marshal_guest_pointer(frame, guest, 1, 0);
    if (pointer == NULL && guest != 0) return EFAULT;
    *host = (uintptr_t)pointer;
    return 0;
}

static int frame_to_guest(void *opaque, uint64_t host, uint8_t role, uint32_t *guest) {
    struct sr_marshal_frame *frame = ((struct frame_pointer_context *)opaque)->frame;
    if (role != SR_FIELD_POINTER) return EINVAL;
    uint32_t result = sr_rt_marshal_return_pointer(frame, (void *)(uintptr_t)host, 0);
    if (result == 0 && host != 0) return EFAULT;
    *guest = result;
    return 0;
}

int sr_rt_marshal_wide_in(struct sr_marshal_frame *frame, const char *name,
                          uint32_t guest, void *host, size_t host_size) {
    const struct sr_marshal_family *family = sr_marshal_family_find(name);
    if (family == NULL || guest == 0 || host == NULL ||
        !sr_rt_window_readable(guest, family != NULL ? family->source_size : 1)) {
        fail(frame, family == NULL ? SR_TRAP_IMPORT_UNIMPLEMENTED : SR_TRAP_WINDOW_RANGE);
        return EFAULT;
    }
    struct frame_pointer_context context = {.frame = frame};
    struct sr_marshal_pointer_ops pointers = {
        .opaque = &context, .to_host = frame_to_host, .to_guest = frame_to_guest,
    };
    int status = sr_marshal_wide_to_host(family, frame->window + guest,
                                         family->source_size, host, host_size, &pointers);
    if (status != 0) fail(frame, status == EOVERFLOW ? SR_TRAP_HANDLE_INVALID :
                          SR_TRAP_WINDOW_RANGE);
    return status;
}

int sr_rt_marshal_wide_out(struct sr_marshal_frame *frame, const char *name,
                           const void *host, size_t host_size, uint32_t guest) {
    const struct sr_marshal_family *family = sr_marshal_family_find(name);
    if (family == NULL || guest == 0 || host == NULL ||
        !sr_rt_window_writable(guest, family != NULL ? family->source_size : 1)) {
        fail(frame, family == NULL ? SR_TRAP_IMPORT_UNIMPLEMENTED : SR_TRAP_WINDOW_RANGE);
        return EFAULT;
    }
    struct frame_pointer_context context = {.frame = frame};
    struct sr_marshal_pointer_ops pointers = {
        .opaque = &context, .to_host = frame_to_host, .to_guest = frame_to_guest,
    };
    int status = sr_marshal_wide_to_guest(family, host, host_size,
                                          frame->window + guest, family->source_size,
                                          &pointers);
    if (status != 0) fail(frame, status == EOVERFLOW ? SR_TRAP_HANDLE_INVALID :
                          SR_TRAP_WINDOW_RANGE);
    return status;
}

void sr_rt_marshal_sync_errno(struct sr_marshal_frame *frame, int value) {
    if (frame == NULL || frame->context == NULL ||
        frame->context->errno_slot_address > UINT32_MAX ||
        !sr_rt_window_writable((uint32_t)frame->context->errno_slot_address, 4)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    int32_t guest_errno = value;
    memcpy(frame->window + (uint32_t)frame->context->errno_slot_address,
           &guest_errno, sizeof(guest_errno));
}

static struct sr_hle_frame hle_frame(const struct sr_marshal_frame *frame) {
    return (struct sr_hle_frame){
        .core = {frame->core[0], frame->core[1], frame->core[2], frame->core[3]},
        .guest_sp = frame->guest_sp, .result = {frame->result[0], frame->result[1]},
        .status = frame->status, .context = frame->context, .window = frame->window,
    };
}

static void hle_commit(struct sr_marshal_frame *frame,
                       const struct sr_hle_frame *hle) {
    frame->result[0] = hle->result[0]; frame->result[1] = hle->result[1];
    frame->status = hle->status;
}

static int frame_u32(struct sr_marshal_frame *frame, uint32_t guest,
                     int write, uint32_t **value) {
    int valid = write ? sr_rt_window_writable(guest, 4) : sr_rt_window_readable(guest, 4);
    if (guest == 0 || frame == NULL || frame->window == NULL || !valid) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return EFAULT;
    }
    *value = (uint32_t *)(void *)(frame->window + guest);
    return 0;
}

static int frame_stack_u32(struct sr_marshal_frame *frame, uint32_t word,
                           uint32_t *value) {
    uint64_t address = (uint64_t)frame->guest_sp + 4U * word;
    if (address > UINT32_MAX || !sr_rt_window_readable((uint32_t)address, 4)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return EFAULT;
    }
    memcpy(value, frame->window + (uint32_t)address, 4);
    return 0;
}

static uint32_t *pthread_word(struct sr_marshal_frame *frame, uint32_t guest) {
    if (!guest || (guest & 3) || !frame->window || !sr_rt_window_writable(guest, 4)) return NULL;
    return (uint32_t *)(void *)(frame->window + guest);
}

static void pthread_result(struct sr_marshal_frame *frame, int status) {
    frame->result[0] = (uint32_t)status; frame->result[1] = 0;
}

#define MARSHAL_GRAPH_LIMIT (UINT32_C(1) << 20)
/* Data buffers and text are bounded by the mapped window, not by the graph
 * limit. INT_MAX is libc's own limit for one formatted result. */
#define MARSHAL_TEXT_LIMIT ((uint32_t)INT32_MAX)
#define MARSHAL_GRAPH_ITEMS 1024U

struct thread_guest_storage { uint32_t guest; uint32_t capacity; };
static _Thread_local struct thread_guest_storage hostent_storage;
static _Thread_local struct thread_guest_storage passwd_storage;

static int size_add(size_t *total, size_t value) {
    if (value > MARSHAL_GRAPH_LIMIT || *total > MARSHAL_GRAPH_LIMIT - value)
        return EOVERFLOW;
    *total += value; return 0;
}

static size_t align4(size_t value) { return (value + 3U) & ~(size_t)3U; }

static int bounded_length(const char *text, size_t *length) {
    if (text == NULL) { *length = 0; return 0; }
    size_t value = strnlen(text, MARSHAL_GRAPH_LIMIT);
    if (value == MARSHAL_GRAPH_LIMIT) return EOVERFLOW;
    *length = value + 1U; return 0;
}

static uint8_t *thread_storage_reserve(struct sr_marshal_frame *frame,
                                       struct thread_guest_storage *storage,
                                       size_t required) {
    if (required == 0 || required > MARSHAL_GRAPH_LIMIT) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return NULL;
    }
    if (required > storage->capacity) {
        uint32_t guest = sr_rt_heap_realloc(storage->guest, required);
        if (guest == 0) { fail(frame, SR_TRAP_WINDOW_RANGE); return NULL; }
        storage->guest = guest; storage->capacity = (uint32_t)required;
    }
    if (!sr_rt_window_writable(storage->guest, (uint32_t)required)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return NULL;
    }
    return frame->window + storage->guest;
}

static void put_u32(void *destination, uint32_t value) {
    memcpy(destination, &value, sizeof(value));
}

static uint32_t marshal_hostent(struct sr_marshal_frame *frame,
                                const struct hostent *host) {
    if (host == NULL) return 0;
    size_t aliases = 0, addresses = 0, total = SR_G32_HOSTENT_SIZE, name_length;
    if (bounded_length(host->h_name, &name_length) != 0) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    if (host->h_length < 0 || (unsigned)host->h_length > MARSHAL_GRAPH_LIMIT)
        { fail(frame, SR_TRAP_WINDOW_RANGE); return 0; }
    if (host->h_aliases != NULL)
        while (aliases < MARSHAL_GRAPH_ITEMS && host->h_aliases[aliases] != NULL) ++aliases;
    if (host->h_addr_list != NULL)
        while (addresses < MARSHAL_GRAPH_ITEMS && host->h_addr_list[addresses] != NULL)
            ++addresses;
    if ((host->h_aliases != NULL && aliases == MARSHAL_GRAPH_ITEMS) ||
        (host->h_addr_list != NULL && addresses == MARSHAL_GRAPH_ITEMS)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    total = align4(total);
    size_t alias_table = total;
    if (size_add(&total, 4U * (aliases + 1U)) != 0) goto overflow;
    size_t address_table = total;
    if (size_add(&total, 4U * (addresses + 1U)) != 0 ||
        size_add(&total, name_length) != 0) goto overflow;
    for (size_t index = 0; index < aliases; ++index) {
        size_t length;
        if (bounded_length(host->h_aliases[index], &length) != 0 ||
            size_add(&total, length) != 0) goto overflow;
    }
    if (addresses != 0 && (size_t)host->h_length > MARSHAL_GRAPH_LIMIT / addresses)
        goto overflow;
    if (size_add(&total, addresses * (size_t)host->h_length) != 0) goto overflow;
    uint8_t *bytes = thread_storage_reserve(frame, &hostent_storage, total);
    if (bytes == NULL) return 0;
    memset(bytes, 0, total);
    size_t cursor = address_table + 4U * (addresses + 1U);
    put_u32(bytes + SR_G32_HOSTENT_NAME,
            host->h_name != NULL ? hostent_storage.guest + (uint32_t)cursor : 0);
    put_u32(bytes + SR_G32_HOSTENT_ALIASES, hostent_storage.guest + (uint32_t)alias_table);
    put_u32(bytes + SR_G32_HOSTENT_ADDRTYPE, (uint32_t)host->h_addrtype);
    put_u32(bytes + SR_G32_HOSTENT_LENGTH, (uint32_t)host->h_length);
    put_u32(bytes + SR_G32_HOSTENT_ADDR_LIST, hostent_storage.guest + (uint32_t)address_table);
    if (host->h_name != NULL) { memcpy(bytes + cursor, host->h_name, name_length); cursor += name_length; }
    for (size_t index = 0; index < aliases; ++index) {
        size_t length = 0;
        if (bounded_length(host->h_aliases[index], &length) != 0) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
        }
        put_u32(bytes + alias_table + 4U * index,
                hostent_storage.guest + (uint32_t)cursor);
        memcpy(bytes + cursor, host->h_aliases[index], length); cursor += length;
    }
    for (size_t index = 0; index < addresses; ++index) {
        put_u32(bytes + address_table + 4U * index,
                hostent_storage.guest + (uint32_t)cursor);
        memcpy(bytes + cursor, host->h_addr_list[index], (size_t)host->h_length);
        cursor += (size_t)host->h_length;
    }
    return hostent_storage.guest;
overflow:
    fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
}

/* LP32 Bionic passwd is {name, passwd, uid, gid, dir, shell}: it has no
 * pw_gecos member, so the host's gecos string is not published. */
static uint32_t marshal_passwd(struct sr_marshal_frame *frame,
                               const struct passwd *host) {
    if (host == NULL) return 0;
    const char *strings[] = {host->pw_name, host->pw_passwd, host->pw_dir, host->pw_shell};
    static const unsigned offsets[] = {SR_G32_PASSWD_NAME, SR_G32_PASSWD_PASSWD,
                                       SR_G32_PASSWD_DIR, SR_G32_PASSWD_SHELL};
    size_t lengths[4], total = SR_G32_PASSWD_SIZE;
    for (size_t index = 0; index < 4; ++index)
        if (bounded_length(strings[index], &lengths[index]) != 0 ||
            size_add(&total, lengths[index]) != 0) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
        }
    uint8_t *bytes = thread_storage_reserve(frame, &passwd_storage, total);
    if (bytes == NULL) return 0;
    memset(bytes, 0, total);
    put_u32(bytes + SR_G32_PASSWD_UID, (uint32_t)host->pw_uid);
    put_u32(bytes + SR_G32_PASSWD_GID, (uint32_t)host->pw_gid);
    size_t cursor = SR_G32_PASSWD_SIZE;
    for (size_t index = 0; index < 4; ++index) {
        if (strings[index] != NULL) {
            put_u32(bytes + offsets[index], passwd_storage.guest + (uint32_t)cursor);
            memcpy(bytes + cursor, strings[index], lengths[index]); cursor += lengths[index];
        }
    }
    return passwd_storage.guest;
}

/* Bionic keeps BSD order: ai_canonname precedes ai_addr (glibc swaps them). */
struct guest_addrinfo32 {
    int32_t flags, family, socktype, protocol;
    uint32_t address_length, canonical_name, address, next;
};
_Static_assert(sizeof(struct guest_addrinfo32) == SR_G32_ADDRINFO_SIZE &&
               offsetof(struct guest_addrinfo32, flags) == SR_G32_ADDRINFO_FLAGS &&
               offsetof(struct guest_addrinfo32, family) == SR_G32_ADDRINFO_FAMILY &&
               offsetof(struct guest_addrinfo32, socktype) == SR_G32_ADDRINFO_SOCKTYPE &&
               offsetof(struct guest_addrinfo32, protocol) == SR_G32_ADDRINFO_PROTOCOL &&
               offsetof(struct guest_addrinfo32, address_length) == SR_G32_ADDRINFO_ADDRLEN &&
               offsetof(struct guest_addrinfo32, canonical_name) == SR_G32_ADDRINFO_CANONNAME &&
               offsetof(struct guest_addrinfo32, address) == SR_G32_ADDRINFO_ADDR &&
               offsetof(struct guest_addrinfo32, next) == SR_G32_ADDRINFO_NEXT,
               "ARM32 Bionic addrinfo layout");

/* Keep the native allocation until the matching guest freeaddrinfo. Hooks
 * must receive libc's original graph, never a fabricated native allocation. */
struct addrinfo_allocation {
    uint32_t guest;
    struct addrinfo *host;
    struct addrinfo_allocation *next;
};
static struct addrinfo_allocation *addrinfo_allocations;
static pthread_mutex_t addrinfo_lock = PTHREAD_MUTEX_INITIALIZER;

static void dispatch_freeaddrinfo(struct sr_marshal_frame *frame) {
    uint32_t guest = frame->core[0];
    struct addrinfo_allocation *allocation = NULL;
    if (guest) {
        pthread_mutex_lock(&addrinfo_lock);
        struct addrinfo_allocation **link = &addrinfo_allocations;
        while (*link && (*link)->guest != guest) link = &(*link)->next;
        if (*link) { allocation = *link; *link = allocation->next; }
        pthread_mutex_unlock(&addrinfo_lock);
        if (!allocation) { fail(frame, SR_TRAP_HANDLE_INVALID); return; }
    }
    SR_HOST_CALL(freeaddrinfo)(allocation ? allocation->host : NULL);
    if (allocation) { sr_rt_heap_free(guest); free(allocation); }
    frame->result[0] = 0; frame->result[1] = 0;
}

static int marshal_addrinfo_list(struct sr_marshal_frame *frame,
                                 const struct addrinfo *host, uint32_t *result) {
    size_t count = 0, total = 0;
    for (const struct addrinfo *item = host; item != NULL; item = item->ai_next) {
        if (++count > MARSHAL_GRAPH_ITEMS) return EAI_OVERFLOW;
    }
    if (count > MARSHAL_GRAPH_LIMIT / sizeof(struct guest_addrinfo32)) return EAI_MEMORY;
    total = count * sizeof(struct guest_addrinfo32);
    for (const struct addrinfo *item = host; item != NULL; item = item->ai_next) {
        size_t canonical_length;
        if (item->ai_addrlen > MARSHAL_GRAPH_LIMIT ||
            bounded_length(item->ai_canonname, &canonical_length) != 0 ||
            size_add(&total, item->ai_addrlen) != 0 ||
            size_add(&total, canonical_length) != 0) return EAI_MEMORY;
        total = align4(total);
    }
    uint32_t guest = sr_rt_heap_malloc(total == 0 ? 1 : total);
    if (guest == 0) return EAI_MEMORY;
    if (!sr_rt_window_writable(guest, (uint32_t)(total == 0 ? 1 : total))) {
        sr_rt_heap_free(guest); fail(frame, SR_TRAP_WINDOW_RANGE); return EAI_MEMORY;
    }
    uint8_t *bytes = frame->window + guest;
    memset(bytes, 0, total == 0 ? 1 : total);
    size_t cursor = count * sizeof(struct guest_addrinfo32), index = 0;
    for (const struct addrinfo *item = host; item != NULL; item = item->ai_next, ++index) {
        struct guest_addrinfo32 output = {
            .flags = item->ai_flags, .family = item->ai_family,
            .socktype = item->ai_socktype, .protocol = item->ai_protocol,
            .address_length = (uint32_t)item->ai_addrlen,
            .next = index + 1U < count ?
                guest + (uint32_t)((index + 1U) * sizeof(output)) : 0,
        };
        if (item->ai_addr != NULL && item->ai_addrlen != 0) {
            output.address = guest + (uint32_t)cursor;
            memcpy(bytes + cursor, item->ai_addr, item->ai_addrlen); cursor += item->ai_addrlen;
        }
        size_t canonical_length = 0;
        if (bounded_length(item->ai_canonname, &canonical_length) != 0) {
            sr_rt_heap_free(guest); return EAI_MEMORY;
        }
        if (item->ai_canonname != NULL) {
            output.canonical_name = guest + (uint32_t)cursor;
            memcpy(bytes + cursor, item->ai_canonname, canonical_length);
            cursor += canonical_length;
        }
        cursor = align4(cursor);
        memcpy(bytes + index * sizeof(output), &output, sizeof(output));
    }
    *result = guest; return 0;
}

static void dispatch_getaddrinfo(struct sr_marshal_frame *frame) {
    uint32_t *guest_result;
    if (frame_u32(frame, frame->core[3], 1, &guest_result) != 0) return;
    const char *node = sr_rt_marshal_guest_pointer(frame, frame->core[0], 0, 1);
    const char *service = sr_rt_marshal_guest_pointer(frame, frame->core[1], 0, 1);
    if (frame->status != 0) return;
    struct addrinfo hints, *host_result = NULL;
    struct addrinfo *hints_pointer = NULL;
    if (frame->core[2] != 0) {
        if (!sr_rt_window_readable(frame->core[2], sizeof(struct guest_addrinfo32))) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return;
        }
        struct guest_addrinfo32 input;
        memcpy(&input, frame->window + frame->core[2], sizeof(input));
        if (input.address != 0 || input.canonical_name != 0 || input.next != 0) {
            pthread_result(frame, EAI_BADFLAGS); return;
        }
        memset(&hints, 0, sizeof(hints));
        hints.ai_flags = input.flags; hints.ai_family = input.family;
        hints.ai_socktype = input.socktype; hints.ai_protocol = input.protocol;
        hints_pointer = &hints;
    }
    int status = SR_HOST_CALL(getaddrinfo)(node, service, hints_pointer, &host_result);
    uint32_t guest = 0;
    if (status == 0) status = marshal_addrinfo_list(frame, host_result, &guest);
    if (frame->status == 0 && status == 0) {
        struct addrinfo_allocation *allocation = malloc(sizeof(*allocation));
        if (!allocation) { sr_rt_heap_free(guest); status = EAI_MEMORY; }
        else {
            *allocation = (struct addrinfo_allocation){.guest = guest, .host = host_result};
            pthread_mutex_lock(&addrinfo_lock);
            allocation->next = addrinfo_allocations;
            addrinfo_allocations = allocation;
            pthread_mutex_unlock(&addrinfo_lock);
            host_result = NULL;
        }
    }
    if (host_result != NULL) freeaddrinfo(host_result);
    if (frame->status == 0 && status == 0) memcpy(guest_result, &guest, sizeof(guest));
    pthread_result(frame, status);
}

static void *guest_span(struct sr_marshal_frame *frame, uint32_t guest,
                        size_t size, int write) {
    if (guest == 0) return size == 0 ? NULL : (fail(frame, SR_TRAP_WINDOW_RANGE), NULL);
    if (size > UINT32_MAX) { fail(frame, SR_TRAP_WINDOW_RANGE); return NULL; }
    uint32_t checked = size == 0 ? 1 : (uint32_t)size;
    int valid = write ? sr_rt_window_writable(guest, checked) :
                        sr_rt_window_readable(guest, checked);
    if (!valid) { fail(frame, SR_TRAP_WINDOW_RANGE); return NULL; }
    return frame->window + guest;
}

void *sr_rt_marshal_guest_span(struct sr_marshal_frame *frame,
                               uint32_t guest, size_t size, int write) {
    return guest_span(frame, guest, size, write);
}

void *sr_rt_marshal_guest_i32_list(struct sr_marshal_frame *frame,
                                   uint32_t guest, int32_t terminator) {
    if (guest == 0) return NULL;
    for (uint32_t index = 0; index < MARSHAL_GRAPH_ITEMS; ++index) {
        uint64_t size = ((uint64_t)index + 1U) * 4U;
        int32_t value;
        void *item = guest_span(frame, guest, (size_t)size, 0);
        if (item == NULL) return NULL;
        memcpy(&value, (uint8_t *)item + index * 4U, sizeof(value));
        if (value == terminator) return item;
    }
    fail(frame, SR_TRAP_WINDOW_RANGE); return NULL;
}

extern void sr_host_gl_shader_source(uint32_t, int32_t, const char *const *, const int32_t *)
    __asm__("glShaderSource")
#if !defined(__ANDROID__)
    __attribute__((weak))
#endif
    ;

static void dispatch_gl_shader_source(struct sr_marshal_frame *frame) {
    __typeof__(&sr_host_gl_shader_source) host_call =
        (__typeof__(&sr_host_gl_shader_source))sr_hle_import_target(
            "glShaderSource", (void *)&sr_host_gl_shader_source);
    if (host_call == NULL) { fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return; }
    int32_t count = (int32_t)frame->core[1];
    /* Preserve the GL error contract for negative counts without dereferencing
       arrays that the API ignores for nonpositive counts. */
    if (count <= 0) {
        host_call(frame->core[0], count, NULL, NULL);
        sr_rt_marshal_sync_errno(frame, sr_rt_capture_host_errno());
        frame->result[0]=0; frame->result[1]=0; return;
    }
    if ((uint32_t)count > MARSHAL_GRAPH_ITEMS) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
    const uint8_t *guest_strings = guest_span(frame, frame->core[2], (size_t)count*4, 0);
    const uint8_t *guest_lengths = frame->core[3] ?
        guest_span(frame, frame->core[3], (size_t)count*4, 0) : NULL;
    if (frame->status) return;
    const char **strings = calloc((size_t)count, sizeof(*strings));
    int32_t *lengths = guest_lengths ? calloc((size_t)count, sizeof(*lengths)) : NULL;
    if (strings == NULL || (guest_lengths && lengths == NULL)) {
        free(strings); free(lengths); fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    size_t total = 0;
    for (int32_t i=0; i<count && !frame->status; ++i) {
        uint32_t pointer; memcpy(&pointer, guest_strings+(size_t)i*4, 4);
        int32_t length = -1;
        if (guest_lengths) { memcpy(&length, guest_lengths+(size_t)i*4, 4); lengths[i]=length; }
        if (length >= 0) {
            if (size_add(&total, (size_t)length) != 0) { fail(frame, SR_TRAP_WINDOW_RANGE); break; }
            strings[i] = length == 0 ? "" : guest_span(frame,pointer,(size_t)length,0);
        } else {
            /* Bounded validation of a NUL-terminated source. The pointer table
               and length table may be unaligned, so only memcpy reads them. */
            size_t length_bytes=0;
            for (;;) {
                uint64_t at=(uint64_t)pointer+length_bytes;
                if (pointer==0 || at>UINT32_MAX || length_bytes>=MARSHAL_GRAPH_LIMIT ||
                    !sr_rt_window_readable((uint32_t)at,1)) {
                    fail(frame,SR_TRAP_WINDOW_RANGE); break;
                }
                if (frame->window[at]==0) break;
                ++length_bytes;
            }
            if (!frame->status && size_add(&total,length_bytes+1)!=0) fail(frame,SR_TRAP_WINDOW_RANGE);
            if (!frame->status) strings[i]=(const char*)frame->window+pointer;
        }
    }
    if (!frame->status) {
        host_call(frame->core[0],count,strings,lengths);
        int host_errno=sr_rt_capture_host_errno();
#if defined(__ANDROID__)
        static _Thread_local int observed_shader_source;
        if (!observed_shader_source) {
            observed_shader_source=1;
            __android_log_print(ANDROID_LOG_INFO,"armport-sr",
                "glShaderSource returned: strings=%d bytes=%zu",count,total);
        }
#endif
        frame->result[0]=0; frame->result[1]=0;
        sr_rt_marshal_sync_errno(frame,host_errno);
    }
    free(strings); free(lengths);
}

static void syscall_result(struct sr_marshal_frame *frame, int64_t result,
                           int host_errno) {
    if (result < INT32_MIN || result > INT32_MAX) {
        result = -1; host_errno = EOVERFLOW;
    }
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    if (frame->status == 0 && result == -1) sr_rt_marshal_sync_errno(frame, host_errno);
}

static int libc_errno_begin(struct sr_marshal_frame *frame, int *saved);

static void dispatch_sockaddr(struct sr_marshal_frame *frame, uint32_t operation) {
    int saved;
    if (operation == SR_MARSHAL_OP_BIND || operation == SR_MARSHAL_OP_CONNECT) {
        socklen_t length = (socklen_t)frame->core[2];
        void *address = guest_span(frame, frame->core[1], length, 0);
        if (frame->status != 0 || !libc_errno_begin(frame, &saved)) return;
        int result = operation == SR_MARSHAL_OP_BIND ?
            SR_HOST_CALL(bind)((int)frame->core[0], address, length) :
            SR_HOST_CALL(connect)((int)frame->core[0], address, length);
        int host_errno = sr_rt_capture_host_errno();
        errno = saved;
        syscall_result(frame, result, host_errno);
        return;
    }
    if ((frame->core[1] == 0) != (frame->core[2] == 0)) {
        syscall_result(frame, -1, EFAULT); return;
    }
    struct sockaddr *address = NULL;
    socklen_t length = 0;
    uint32_t *guest_length = NULL;
    if (frame->core[2] != 0) {
        if (frame_u32(frame, frame->core[2], 1, &guest_length) != 0) return;
        uint32_t raw_length; memcpy(&raw_length, guest_length, sizeof(raw_length));
        length = (socklen_t)raw_length;
        address = guest_span(frame, frame->core[1], length, 1);
        if (frame->status != 0) return;
    }
    if (!libc_errno_begin(frame, &saved)) return;
    int result;
    if (operation == SR_MARSHAL_OP_ACCEPT)
        result = SR_HOST_CALL(accept)((int)frame->core[0], address, guest_length ? &length : NULL);
    else if (operation == SR_MARSHAL_OP_GETPEERNAME)
        result = SR_HOST_CALL(getpeername)((int)frame->core[0], address, guest_length ? &length : NULL);
    else
        result = SR_HOST_CALL(getsockname)((int)frame->core[0], address, guest_length ? &length : NULL);
    int host_errno = sr_rt_capture_host_errno();
    errno = saved;
    if (result != -1 && guest_length != NULL) {
        uint32_t raw_length = (uint32_t)length;
        memcpy(guest_length, &raw_length, sizeof(raw_length));
    }
    syscall_result(frame, result, host_errno);
}

struct guest_iovec32 { uint32_t base, length; };
_Static_assert(sizeof(struct guest_iovec32) == 8, "ARM32 iovec layout");

static struct iovec *marshal_iovecs(struct sr_marshal_frame *frame,
                                    uint32_t guest, uint32_t count, int write) {
    if (count > MARSHAL_GRAPH_ITEMS) { fail(frame, SR_TRAP_WINDOW_RANGE); return NULL; }
    if (count == 0) return NULL;
    struct guest_iovec32 *input = guest_span(frame, guest,
                                              count * sizeof(*input), 0);
    if (input == NULL) return NULL;
    struct iovec *result = calloc(count, sizeof(*result));
    if (result == NULL) { fail(frame, SR_TRAP_WINDOW_RANGE); return NULL; }
    for (uint32_t index = 0; index < count; ++index) {
        struct guest_iovec32 item;
        memcpy(&item, input + index, sizeof(item));
        result[index].iov_base = guest_span(frame, item.base, item.length, write);
        result[index].iov_len = item.length;
        if (frame->status != 0) { free(result); return NULL; }
    }
    return result;
}

static void dispatch_writev(struct sr_marshal_frame *frame) {
    uint32_t count = frame->core[2];
    struct iovec *vectors = marshal_iovecs(frame, frame->core[1], count, 0);
    if (frame->status != 0) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) { free(vectors); return; }
    ssize_t result = SR_HOST_CALL(writev)((int)frame->core[0], vectors, (int)count);
    int host_errno = sr_rt_capture_host_errno();
    errno = saved;
    free(vectors); syscall_result(frame, result, host_errno);
}

struct guest_msghdr32 {
    uint32_t name, name_length, vectors, vector_count;
    uint32_t control, control_length;
    int32_t flags;
};
_Static_assert(sizeof(struct guest_msghdr32) == SR_G32_MSGHDR_SIZE &&
               offsetof(struct guest_msghdr32, name) == SR_G32_MSGHDR_NAME &&
               offsetof(struct guest_msghdr32, name_length) == SR_G32_MSGHDR_NAMELEN &&
               offsetof(struct guest_msghdr32, vectors) == SR_G32_MSGHDR_IOV &&
               offsetof(struct guest_msghdr32, vector_count) == SR_G32_MSGHDR_IOVLEN &&
               offsetof(struct guest_msghdr32, control) == SR_G32_MSGHDR_CONTROL &&
               offsetof(struct guest_msghdr32, control_length) == SR_G32_MSGHDR_CONTROLLEN &&
               offsetof(struct guest_msghdr32, flags) == SR_G32_MSGHDR_FLAGS,
               "ARM32 Bionic msghdr layout");

/* Ancillary data: ARM32 cmsghdr is {u32 len, int level, int type} with 4-byte
 * CMSG alignment; AArch64 uses a 64-bit cmsg_len and 8-byte alignment.
 * Timestamp payloads carry time_t/long and change width; every other
 * payload (fds, ucred, pktinfo, errors) is identical on both ABIs. */
#define G32_CMSG_ALIGN(n) (((n) + (SR_G32_CMSG_ALIGN - 1U)) & ~(size_t)(SR_G32_CMSG_ALIGN - 1U))
#ifndef SO_TIMESTAMPING
#define SO_TIMESTAMPING 37
#endif

/* Number of 32-bit (time, fraction) pairs in a width-changing payload. */
static size_t control_time_pairs(int level, int type) {
    if (level != SOL_SOCKET) return 0;
    if (type == SCM_TIMESTAMP || type == SCM_TIMESTAMPNS) return 1;
    if (type == SO_TIMESTAMPING) return 3;
    return 0;
}

static int control_to_host(const uint8_t *guest, uint32_t length,
                           uint8_t **output, size_t *output_length) {
    *output = NULL; *output_length = 0;
    if (length == 0) return 0;
    size_t capacity = (size_t)length * 2U + CMSG_SPACE(0);
    uint8_t *host = calloc(1, capacity);
    if (host == NULL) return ENOMEM;
    size_t in = 0, out = 0;
    while (in + SR_G32_CMSGHDR_SIZE <= length) {
        uint32_t item_length; int32_t level, type;
        memcpy(&item_length, guest + in + SR_G32_CMSGHDR_LEN, 4);
        memcpy(&level, guest + in + SR_G32_CMSGHDR_LEVEL, 4);
        memcpy(&type, guest + in + SR_G32_CMSGHDR_TYPE, 4);
        if (item_length < SR_G32_CMSGHDR_SIZE || item_length > length - in) {
            free(host); return EINVAL;
        }
        size_t payload = item_length - SR_G32_CMSGHDR_SIZE, pairs = control_time_pairs(level, type);
        if (pairs != 0 && payload != pairs * 8U) { free(host); return EINVAL; }
        size_t host_payload = pairs != 0 ? pairs * 16U : payload;
        if (out + CMSG_SPACE(host_payload) > capacity) { free(host); return EINVAL; }
        struct cmsghdr *item = (struct cmsghdr *)(void *)(host + out);
        item->cmsg_len = CMSG_LEN(host_payload); item->cmsg_level = level; item->cmsg_type = type;
        const uint8_t *data = guest + in + SR_G32_CMSGHDR_SIZE;
        if (pairs == 0) memcpy(CMSG_DATA(item), data, payload);
        else for (size_t index = 0; index < pairs * 2U; ++index) {
            int32_t narrow; int64_t wide;
            memcpy(&narrow, data + index * 4U, 4); wide = narrow;
            memcpy(CMSG_DATA(item) + index * 8U, &wide, 8);
        }
        out += CMSG_SPACE(host_payload);
        in += G32_CMSG_ALIGN(item_length);
    }
    *output = host; *output_length = out;
    return 0;
}

/* Returns the guest bytes used; sets MSG_CTRUNC and closes any received
 * descriptors that do not fit, exactly as the kernel does for a short buffer. */
static uint32_t control_to_guest(struct msghdr *message, uint8_t *guest, uint32_t capacity) {
    size_t out = 0;
    if (message->msg_controllen == 0 || message->msg_control == NULL) return 0;
    for (struct cmsghdr *item = CMSG_FIRSTHDR(message); item != NULL;
         item = CMSG_NXTHDR(message, item)) {
        if (item->cmsg_len < CMSG_LEN(0)) break;
        size_t payload = item->cmsg_len - CMSG_LEN(0);
        size_t pairs = control_time_pairs(item->cmsg_level, item->cmsg_type);
        if (pairs != 0 && payload != pairs * 16U) pairs = 0;
        size_t guest_payload = pairs != 0 ? pairs * 8U : payload;
        size_t fit = capacity > out + SR_G32_CMSGHDR_SIZE ?
            capacity - out - SR_G32_CMSGHDR_SIZE : 0;
        if (guest_payload > fit) {
            message->msg_flags |= MSG_CTRUNC;
            if (item->cmsg_level == SOL_SOCKET && item->cmsg_type == SCM_RIGHTS) {
                size_t keep = pairs == 0 ? fit / sizeof(int) : 0;
                for (size_t index = keep; index < payload / sizeof(int); ++index) {
                    int descriptor;
                    memcpy(&descriptor, CMSG_DATA(item) + index * sizeof(int), sizeof(int));
                    close(descriptor);
                }
                if (keep == 0) break;
                guest_payload = keep * sizeof(int); payload = guest_payload;
            } else break;
        }
        uint32_t item_length = (uint32_t)(SR_G32_CMSGHDR_SIZE + guest_payload);
        int32_t level = item->cmsg_level, type = item->cmsg_type;
        memcpy(guest + out + SR_G32_CMSGHDR_LEN, &item_length, 4);
        memcpy(guest + out + SR_G32_CMSGHDR_LEVEL, &level, 4);
        memcpy(guest + out + SR_G32_CMSGHDR_TYPE, &type, 4);
        uint8_t *data = guest + out + SR_G32_CMSGHDR_SIZE;
        if (pairs == 0) memcpy(data, CMSG_DATA(item), guest_payload);
        else for (size_t index = 0; index < pairs * 2U; ++index) {
            int64_t wide; memcpy(&wide, CMSG_DATA(item) + index * 8U, 8);
            int32_t narrow = (int32_t)wide; memcpy(data + index * 4U, &narrow, 4);
        }
        out += G32_CMSG_ALIGN(item_length);
        if (out > capacity) { out = capacity; break; }
        if (message->msg_flags & MSG_CTRUNC) break;
    }
    return (uint32_t)out;
}

static void dispatch_message(struct sr_marshal_frame *frame, int receive) {
    struct guest_msghdr32 *guest = guest_span(frame, frame->core[1], sizeof(*guest), receive);
    if (guest == NULL) return;
    struct guest_msghdr32 input;
    memcpy(&input, guest, sizeof(input));
    struct iovec *vectors = marshal_iovecs(frame, input.vectors, input.vector_count, receive);
    void *name = input.name_length == 0 ? NULL :
        guest_span(frame, input.name, input.name_length, receive);
    uint8_t *control = input.control_length == 0 ? NULL :
        guest_span(frame, input.control, input.control_length, receive);
    if (frame->status != 0) { free(vectors); return; }
    uint8_t *host_control = NULL; size_t host_control_length = 0;
    if (control != NULL) {
        int status = receive ? 0 : control_to_host(control, input.control_length,
                                                   &host_control, &host_control_length);
        if (receive) {
            host_control_length = (size_t)input.control_length * 2U + CMSG_SPACE(0);
            host_control = calloc(1, host_control_length);
            if (host_control == NULL) status = ENOMEM;
        }
        if (status != 0) {
            free(vectors); syscall_result(frame, -1, status); return;
        }
    }
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_name = name; message.msg_namelen = (socklen_t)input.name_length;
    message.msg_iov = vectors; message.msg_iovlen = input.vector_count;
    message.msg_control = host_control; message.msg_controllen = host_control_length;
    message.msg_flags = input.flags;
    int saved;
    if (!libc_errno_begin(frame, &saved)) {
        free(host_control);
        free(vectors);
        return;
    }
    ssize_t result = receive ? SR_HOST_CALL(recvmsg)((int)frame->core[0], &message, (int)frame->core[2]) :
                               SR_HOST_CALL(sendmsg)((int)frame->core[0], &message, (int)frame->core[2]);
    int host_errno = sr_rt_capture_host_errno();
    errno = saved;
    if (receive && result >= 0) {
        if (message.msg_namelen > UINT32_MAX) {
            result = -1; host_errno = EOVERFLOW;
        } else {
            input.name_length = (uint32_t)message.msg_namelen;
            input.control_length = control != NULL ?
                control_to_guest(&message, control, input.control_length) : 0;
            input.flags = message.msg_flags;
            memcpy(guest, &input, sizeof(input));
        }
    }
    free(host_control);
    free(vectors); syscall_result(frame, result, host_errno);
}

static void dispatch_poll(struct sr_marshal_frame *frame) {
    _Static_assert(sizeof(struct pollfd) == 8, "pollfd layout must be shared");
    uint32_t count = frame->core[1];
    if (count > MARSHAL_GRAPH_LIMIT / sizeof(struct pollfd)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    struct pollfd *descriptors = count == 0 ? NULL :
        guest_span(frame, frame->core[0], count * sizeof(*descriptors), 1);
    if (frame->status != 0) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    int result = SR_HOST_CALL(poll)(descriptors, count, (int)frame->core[2]);
    int host_errno = sr_rt_capture_host_errno();
    errno = saved;
    syscall_result(frame, result, host_errno);
}

static void dispatch_qsort(struct sr_marshal_frame *frame) {
    uint64_t size = (uint64_t)frame->core[1] * frame->core[2];
    void *base = size == 0 ? NULL : guest_span(frame, frame->core[0], size, 1);
    if (frame->status != 0) return;
    uint32_t previous = qsort_target;
    qsort_target = frame->core[3];
    SR_HOST_CALL(qsort)(base, frame->core[1], frame->core[2], qsort_callback);
    qsort_target = previous;
    frame->result[0] = 0; frame->result[1] = 0;
}

static FILE *resolve_file(struct sr_marshal_frame *frame, uint32_t guest,
                          struct file_view **view) {
    FILE *file = sr_marshal_file_resolve_view(frame, guest, view);
    if (file == NULL && frame->status == 0) fail(frame, SR_TRAP_HANDLE_INVALID);
    return file;
}

static int buffer_product(struct sr_marshal_frame *frame, uint32_t left,
                          uint32_t right, size_t *result) {
    uint64_t value = (uint64_t)left * right;
    if (value > UINT32_MAX) { fail(frame, SR_TRAP_WINDOW_RANGE); return EOVERFLOW; }
    *result = (size_t)value; return 0;
}

static void dispatch_fread_write(struct sr_marshal_frame *frame, int write) {
    struct file_view *view;
    FILE *file = resolve_file(frame, frame->core[3], &view);
    size_t bytes;
    if (file == NULL || buffer_product(frame, frame->core[1], frame->core[2], &bytes) != 0)
        return;
    void *buffer = bytes == 0 ? NULL : guest_span(frame, frame->core[0], bytes, !write);
    if (frame->status != 0) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    size_t result = write ? SR_HOST_CALL(fwrite)(buffer, frame->core[1], frame->core[2], file) :
                            SR_HOST_CALL(fread)(buffer, frame->core[1], frame->core[2], file);
    int host_errno = sr_rt_capture_host_errno();
    errno = saved;
    bool failed = result < frame->core[2] && ferror(file);
    if (result > UINT32_MAX) { result = UINT32_MAX; host_errno = EOVERFLOW; failed = true; }
    sr_marshal_file_refresh_view(frame, frame->core[3], view);
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    if (frame->status == 0 && failed) sr_rt_marshal_sync_errno(frame, host_errno);
}

static void dispatch_fgets(struct sr_marshal_frame *frame) {
    struct file_view *view;
    FILE *file = resolve_file(frame, frame->core[2], &view);
    int capacity = (int)frame->core[1];
    char *buffer = capacity > 0 ? guest_span(frame, frame->core[0], (size_t)capacity, 1) : NULL;
    if (file == NULL || frame->status != 0) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    char *result = SR_HOST_CALL(fgets)(buffer, capacity, file);
    int host_errno = sr_rt_capture_host_errno();
    errno = saved;
    sr_marshal_file_refresh_view(frame, frame->core[2], view);
    frame->result[0] = result != NULL ? frame->core[0] : 0; frame->result[1] = 0;
    if (frame->status == 0 && result == NULL && ferror(file))
        sr_rt_marshal_sync_errno(frame, host_errno);
}

static void dispatch_setvbuf(struct sr_marshal_frame *frame) {
    struct file_view *view;
    if (sr_marshal_file_guest_owned(frame, frame->core[0])) {
        int previous;
        if (frame->core[1] != 0) (void)guest_span(frame, frame->core[1], frame->core[3], 1);
        if (frame->status != 0 || !libc_errno_begin(frame, &previous)) return;
        int status = sr_marshal_file_guest_setvbuf(frame, frame->core[0], frame->core[1],
                                                   (int)frame->core[2], frame->core[3]);
        int error = errno;
        errno = previous;
        frame->result[0] = (uint32_t)status; frame->result[1] = 0;
        if (frame->status == 0 && status != 0) sr_rt_marshal_sync_errno(frame, error);
        return;
    }
    FILE *file = resolve_file(frame, frame->core[0], &view);
    char *buffer = frame->core[1] == 0 ? NULL :
        guest_span(frame, frame->core[1], frame->core[3], 1);
    if (file == NULL || frame->status != 0) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    int result = SR_HOST_CALL(setvbuf)(file, buffer, (int)frame->core[2], frame->core[3]);
    int host_errno = sr_rt_capture_host_errno();
    errno = saved;
    sr_marshal_file_refresh_view(frame, frame->core[0], view);
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    if (frame->status == 0 && result != 0) sr_rt_marshal_sync_errno(frame, host_errno);
}

extern uint32_t sr_host_egl_get_configs(void *, void **, int32_t, int32_t *)
    __asm__("eglGetConfigs");

static void dispatch_egl_get_configs(struct sr_marshal_frame *frame) {
    void *display = sr_rt_marshal_handle_resolve(frame, frame->core[0], SR_HANDLE_EGL_DISPLAY);
    int32_t capacity = (int32_t)frame->core[2];
    if ((display == NULL && frame->core[0] != 0) || capacity < 0 ||
        (uint32_t)capacity > MARSHAL_GRAPH_ITEMS) {
        if (frame->status == 0) fail(frame, capacity < 0 ? SR_TRAP_WINDOW_RANGE :
                                     SR_TRAP_HANDLE_INVALID);
        return;
    }
    uint32_t *guest_count;
    if (frame_u32(frame, frame->core[3], 1, &guest_count) != 0) return;
    uint32_t *guest_configs = capacity == 0 ? NULL :
        guest_span(frame, frame->core[1], (size_t)capacity * 4U, 1);
    if (frame->status != 0) return;
    void **host_configs = capacity == 0 ? NULL : calloc((size_t)capacity, sizeof(*host_configs));
    if (capacity != 0 && host_configs == NULL) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
    int32_t count = 0;
    uint32_t result = ((__typeof__(&sr_host_egl_get_configs))sr_hle_import_target("eglGetConfigs", (void *)&sr_host_egl_get_configs))(display, host_configs, capacity, &count);
    if (result != 0 && count >= 0) {
        int32_t converted = count < capacity ? count : capacity;
        for (int32_t index = 0; index < converted; ++index) {
            uint32_t token = sr_rt_marshal_handle_create(
                frame, host_configs[index], SR_HANDLE_EGL_CONFIG, SR_LIFETIME_BORROWED);
            if (frame->status != 0) break;
            memcpy(guest_configs + index, &token, sizeof(token));
        }
    }
    free(host_configs);
    if (frame->status == 0) memcpy(guest_count, &count, sizeof(count));
    frame->result[0] = result; frame->result[1] = 0;
}

/* A window's pixels live outside the guest window: the game draws into a copy
 * that is stored when it posts. A lock keeps the pixels of the last frame, so
 * the copy starts from them. */
struct sr_host_window_buffer {
    int32_t width, height, stride, format;
    void *bits;
    uint32_t reserved[6];
};
struct sr_guest_window_buffer {
    int32_t width, height, stride, format;
    uint32_t bits, reserved[6];
};
_Static_assert(sizeof(struct sr_guest_window_buffer) == 44, "ANativeWindow_Buffer in ARM32");
extern int32_t sr_host_window_lock(void *, struct sr_host_window_buffer *, int32_t *)
    __asm__("ANativeWindow_lock") __attribute__((weak));
extern int32_t sr_host_window_post(void *) __asm__("ANativeWindow_unlockAndPost") __attribute__((weak));
static struct sr_window_lock { void *window, *bits; uint32_t guest; size_t size; } window_locks[4];
static pthread_mutex_t window_locks_lock = PTHREAD_MUTEX_INITIALIZER;

static size_t window_pixel_bytes(int32_t format) {
    switch (format) {
    case 1: case 2: case 0x2b: return 4;  /* RGBA_8888, RGBX_8888, RGBA_1010102 */
    case 3: return 3;                     /* RGB_888 */
    case 4: return 2;                     /* RGB_565 */
    case 0x16: return 8;                  /* RGBA_FP16 */
    default: return 0;
    }
}

static void dispatch_window_lock(struct sr_marshal_frame *frame) {
    __typeof__(&sr_host_window_lock) lock = (__typeof__(lock))sr_hle_import_target(
        "ANativeWindow_lock", (void *)&sr_host_window_lock);
    if (lock == NULL) { fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return; }
    void *window = sr_rt_marshal_handle_resolve(frame, frame->core[0], SR_HANDLE_ANATIVE_WINDOW);
    void *output = guest_span(frame, frame->core[1], sizeof(struct sr_guest_window_buffer), 1);
    int32_t *bounds = frame->core[2] == 0 ? NULL : guest_span(frame, frame->core[2], 16, 1);
    if (frame->status != 0) return;
    if (window == NULL || output == NULL) { fail(frame, SR_TRAP_HANDLE_INVALID); return; }
    struct sr_host_window_buffer host = {0};
    struct sr_window_lock *slot = NULL;
    pthread_mutex_lock(&window_locks_lock);
    for (size_t i = 0; i < sizeof(window_locks) / sizeof(*window_locks) && slot == NULL; ++i)
        if (window_locks[i].window == NULL) slot = &window_locks[i];
    int32_t result = slot == NULL ? -ENOMEM : lock(window, &host, bounds);
    if (slot != NULL && result == 0) {
        size_t size = window_pixel_bytes(host.format);
        if (host.stride <= 0 || host.height <= 0 || host.bits == NULL) size = 0;
        else size *= (size_t)host.stride * (size_t)host.height;
        *slot = (struct sr_window_lock){window, host.bits, size == 0 ? 0 : sr_rt_heap_malloc(size), size};
        uint8_t *pixels = slot->guest == 0 ? NULL : guest_span(frame, slot->guest, size, 1);
        if (pixels != NULL) memcpy(pixels, host.bits, size);
        else {
            if (slot->guest != 0) sr_rt_heap_free(slot->guest);
            *slot = (struct sr_window_lock){0};
            if (sr_host_window_post != NULL) (void)sr_host_window_post(window);
            result = -EINVAL;
        }
    }
    if (result == 0) {
        struct sr_guest_window_buffer guest = {host.width, host.height, host.stride, host.format, slot->guest, {0}};
        memcpy(output, &guest, sizeof(guest));
    }
    pthread_mutex_unlock(&window_locks_lock);
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
}

static void dispatch_window_post(struct sr_marshal_frame *frame) {
    __typeof__(&sr_host_window_post) post = (__typeof__(post))sr_hle_import_target(
        "ANativeWindow_unlockAndPost", (void *)&sr_host_window_post);
    if (post == NULL) { fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return; }
    void *window = sr_rt_marshal_handle_resolve(frame, frame->core[0], SR_HANDLE_ANATIVE_WINDOW);
    if (frame->status != 0) return;
    if (window == NULL) { fail(frame, SR_TRAP_HANDLE_INVALID); return; }
    pthread_mutex_lock(&window_locks_lock);
    for (size_t i = 0; i < sizeof(window_locks) / sizeof(*window_locks); ++i) {
        struct sr_window_lock *slot = &window_locks[i];
        if (slot->window != window) continue;
        const uint8_t *pixels = guest_span(frame, slot->guest, slot->size, 0);
        if (pixels != NULL) memcpy(slot->bits, pixels, slot->size);
        sr_rt_heap_free(slot->guest);
        *slot = (struct sr_window_lock){0};
    }
    pthread_mutex_unlock(&window_locks_lock);
    frame->result[0] = (uint32_t)post(window); frame->result[1] = 0;
}

union aligned_marshal_storage {
    max_align_t alignment;
    uint8_t bytes[128];
};

/* Seed errno from guest TLS only after validating the complete output slot.
 * Restore native-thread errno after the provider; successful libc calls may
 * leave errno unchanged, so clearing it before a call loses guest state. */
static int libc_errno_begin(struct sr_marshal_frame *frame, int *saved) {
    if (frame->context == NULL || frame->context->errno_slot_address > UINT32_MAX) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    uint32_t at = (uint32_t)frame->context->errno_slot_address;
    if (!at || !sr_hle_window_valid(frame->window, at, 4, false) ||
        !sr_hle_window_valid(frame->window, at, 4, true)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    int32_t guest_errno;
    memcpy(&guest_errno, frame->window + at, 4);
    *saved = errno; errno = guest_errno; return 1;
}

/* Bionic identifiers are part of the guest ABI, not portable host enum values.
 * The four V7 model queries describe the translated ARM32 program itself. */
static long process_sysconf(int32_t guest) {
    switch (guest) {
    case 0x89: return 1; /* _POSIX_V7_ILP32_OFF32 */
    case 0x8a: case 0x8b: case 0x8c: return -1;
    }
    int native;
    switch (guest) {
#define X(name, value) case value: native = name; break;
#include "sr_marshal_sysconf.inc"
#undef X
    default: errno = EINVAL; return -1;
    }
    long result = SR_HOST_CALL(sysconf)(native);
    if (result < INT32_MIN || result > INT32_MAX) { errno = EOVERFLOW; return -1; }
    return result;
}

/* Bionic LP32 sigset_t contains signals 1..32. Construct native sets with
 * libc rather than exposing its ABI-dependent storage to the guest/provider. */
static void dispatch_sigprocmask(struct sr_marshal_frame *frame) {
    if (frame->status) return;
    sigset_t input, output;
    uint32_t bits = 0;
    if (frame->core[1]) {
        const void *source = guest_span(frame, frame->core[1], 4, 0);
        if (frame->status) return;
        memcpy(&bits, source, 4);
    }
    if (frame->core[2]) (void)guest_span(frame, frame->core[2], 4, 1);
    if (frame->status) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    int seeded = errno;
    sigemptyset(&input); sigemptyset(&output);
    for (unsigned signal = 1; signal <= 32; ++signal)
        if ((bits >> (signal - 1)) & 1U) sigaddset(&input, (int)signal);
    errno = seeded;
    int result = SR_HOST_CALL(sigprocmask)((int32_t)frame->core[0],
        frame->core[1] ? &input : NULL, frame->core[2] ? &output : NULL);
    int result_errno = errno;
    if (result != 0 && result != -1) fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
    void *destination = NULL;
    if (!frame->status && result == 0 && frame->core[2]) {
        bits = 0;
        for (unsigned signal = 1; signal <= 32; ++signal)
            if (sigismember(&output, (int)signal) == 1) bits |= UINT32_C(1) << (signal - 1);
        destination = guest_span(frame, frame->core[2], 4, 1);
    }
    if (!frame->status) {
        sr_rt_marshal_sync_errno(frame, result_errno);
        if (!frame->status) {
            if (destination) memcpy(destination, &bits, 4);
            frame->result[0] = (uint32_t)result; frame->result[1] = 0;
        }
    }
    errno = saved;
}

static void dispatch_bsd_signal(struct sr_marshal_frame *frame) {
    if (frame->status) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    uint32_t previous;
    int status = sr_hle_bsd_signal((int32_t)frame->core[0], frame->core[1], &previous);
    int result_errno = errno;
    if (status) fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
    if (!frame->status) {
        sr_rt_marshal_sync_errno(frame, result_errno);
        if (!frame->status) { frame->result[0] = previous; frame->result[1] = 0; }
    }
    errno = saved;
}

static int socket_spans_overlap(uint32_t a, uint32_t an, uint32_t b, uint32_t bn) {
    return an && bn && (uint64_t)a + an > b && (uint64_t)b + bn > a;
}

static char *libc_string_copy(struct sr_marshal_frame *frame, uint32_t guest) {
    uint32_t length = 0;
    while (length < MARSHAL_GRAPH_LIMIT) {
        uint64_t at = (uint64_t)guest + length;
        if (!guest || at > UINT32_MAX) break;
        uint32_t span = SR_WINDOW_GRANULE - ((uint32_t)at & (SR_WINDOW_GRANULE - 1));
        if (span > MARSHAL_GRAPH_LIMIT - length) span = MARSHAL_GRAPH_LIMIT - length;
        const char *bytes = guest_span(frame, (uint32_t)at, span, 0);
        if (frame->status) return NULL;
        const char *end = memchr(bytes, 0, span);
        if (end) {
            uint32_t size = length + (uint32_t)(end - bytes) + 1;
            char *name = malloc(size);
            if (!name) break;
            memcpy(name, frame->window + guest, size);
            name[size - 1] = 0;
            return name;
        }
        length += span;
    }
    fail(frame, SR_TRAP_WINDOW_RANGE); return NULL;
}

/* NetBSD namespace aliases: native FILE objects stay opaque. The line readers
 * use public stdio operations when Android has no alias provider. Their graph
 * budget includes skipped physical input, preventing an unbounded comment scan. */
static int stdio_append(char **buffer, size_t *size, size_t *capacity,
                        const void *bytes, size_t count) {
    if (count > MARSHAL_GRAPH_LIMIT - 1U - *size) { errno = EOVERFLOW; return 0; }
    size_t needed = *size + count + 1U;
    if (needed > *capacity) {
        size_t next = *capacity ? *capacity : 512U;
        while (next < needed) next *= 2U;
        if (next > MARSHAL_GRAPH_LIMIT) next = MARSHAL_GRAPH_LIMIT;
        void *grown = realloc(*buffer, next);
        if (!grown) { errno = ENOMEM; return 0; }
        *buffer = grown; *capacity = next;
    }
    memcpy(*buffer + *size, bytes, count); *size += count;
    (*buffer)[*size] = 0;
    return 1;
}

static int stdio_escaped(const char *begin, const char *at, unsigned char escape) {
    if (!escape) return 0;
    unsigned odd = 0;
    while (at > begin && (unsigned char)at[-1] == escape) { --at; odd ^= 1U; }
    return (int)odd;
}

static char *stdio_parseln(FILE *file, size_t *length, size_t *line,
                           const char *delimiters, int flags) {
    const unsigned char defaults[3] = {'\\','\\','#'};
    const unsigned char *d = delimiters ? (const unsigned char *)delimiters : defaults;
    char *result = NULL, *physical = NULL;
    size_t used = 0, capacity = 0, physical_capacity = 0, consumed = 0;
    int again = 1;
    while (again) {
        again = 0;
        if (line) ++*line;
        size_t size = 0;
        int ch;
        while ((ch = getc_unlocked(file)) != EOF) {
            if (++consumed > MARSHAL_GRAPH_LIMIT) { errno = EOVERFLOW; goto error; }
            char byte = (char)ch;
            if (!stdio_append(&physical, &size, &physical_capacity, &byte, 1)) goto error;
            if (ch == '\n') break;
        }
        if (!size) break;
        if (d[2]) {
            for (size_t i = 0; i < size; ++i) {
                if ((unsigned char)physical[i] == d[2] && !stdio_escaped(physical, physical+i, d[0])) {
                    size = i; again = !size && !result; break;
                }
            }
        }
        if (size && physical[size-1] == '\n') --size;
        if (size && d[1] && (unsigned char)physical[size-1] == d[1] &&
            !stdio_escaped(physical, physical+size-1, d[0])) { --size; again = 1; }
        if (!size && (again || result)) continue;
        if (!stdio_append(&result, &used, &capacity, physical, size)) goto error;
    }
    free(physical);
    if ((flags & 15) && d[0] && result && strchr(result, d[0])) {
        size_t in = 0, out = 0;
        while (result[in]) {
            if ((unsigned char)result[in] != d[0]) { result[out++] = result[in++]; continue; }
            if (!result[in+1]) break;
            unsigned char next = (unsigned char)result[in+1];
            int remove = ((next == d[2]) && (flags & 4)) ||
                         ((next == d[1]) && (flags & 2)) ||
                         ((next == d[0]) && (flags & 1)) ||
                         ((next != d[2] && next != d[1] && next != d[0]) && (flags & 8));
            if (!remove) result[out++] = result[in];
            ++in; result[out++] = result[in++];
        }
        result[out] = 0; used = strlen(result);
    }
    if (length) *length = used;
    return result;
error:
    free(physical); free(result); return NULL;
}

static wchar_t *stdio_wide_line(FILE *file, size_t *length) {
    _Static_assert(sizeof(wchar_t) == 4, "guest/native wchar32 transport");
    wchar_t *result = NULL;
    size_t count = 0, capacity = 0;
    (void)fwide(file, 1);
    wint_t ch;
    while ((ch = fgetwc(file)) != WEOF) {
        if (count == MARSHAL_GRAPH_LIMIT / sizeof(wchar_t)) { errno = EOVERFLOW; goto error; }
        if (count == capacity) {
            size_t next = capacity + 512U;
            void *grown = realloc(result, next * sizeof(wchar_t));
            if (!grown) { errno = ENOMEM; goto error; }
            result = grown; capacity = next;
        }
        result[count++] = (wchar_t)ch;
        if (ch == L'\n') break;
    }
    *length = count;
    if (count) return result;
error:
    *length = 0; free(result); return NULL;
}

static void dispatch_stdio_owned(struct sr_marshal_frame *frame, uint32_t operation) {
    if (frame->status) return;
    if (!frame->window || frame->window != sr_rt_window_base()) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    int saved = errno, seeded, result_errno;
    uint32_t size_at = 0, line_at = 0, flags = 0, initial_line = 0;
    char delimiters[3], *delimiter = NULL;
    struct file_view *view = NULL;
    const int guest_owned = sr_marshal_file_guest_owned(frame, frame->core[0]);
    FILE *file = guest_owned ? NULL : resolve_file(frame, frame->core[0], &view);
    if (frame->status) { errno = saved; return; }
    if (operation != SR_MARSHAL_OP_FILENO) {
        size_at = frame->core[1];
        if (operation == SR_MARSHAL_OP_FGETWLN && !size_at) fail(frame, SR_TRAP_WINDOW_RANGE);
        if (size_at) (void)guest_span(frame, size_at, 4, 1);
        if (operation == SR_MARSHAL_OP_FPARSELN) {
            line_at = frame->core[2];
            if (line_at) {
                const void *input = guest_span(frame, line_at, 4, 0);
                (void)guest_span(frame, line_at, 4, 1);
                if (!frame->status) memcpy(&initial_line, input, 4);
            }
            if (frame->core[3]) {
                const void *input = guest_span(frame, frame->core[3], 3, 0);
                if (!frame->status) { memcpy(delimiters, input, 3); delimiter = delimiters; }
            }
            (void)frame_stack_u32(frame, 0, &flags);
            if (size_at != line_at && socket_spans_overlap(size_at, size_at ? 4 : 0, line_at, line_at ? 4 : 0))
                fail(frame, SR_TRAP_WINDOW_RANGE);
        }
    }
    if (frame->status || !libc_errno_begin(frame, &seeded)) { errno = saved; return; }
    result_errno = errno;
    uint32_t error_at = (uint32_t)frame->context->errno_slot_address;
    if (socket_spans_overlap(error_at, 4, size_at, size_at ? 4 : 0) ||
        socket_spans_overlap(error_at, 4, line_at, line_at ? 4 : 0) ||
        (frame->core[0] < SR_MARSHAL_HANDLE_MAGIC &&
         (socket_spans_overlap(frame->core[0], SR_MARSHAL_FILE_BYTES, size_at, size_at ? 4 : 0) ||
          socket_spans_overlap(frame->core[0], SR_MARSHAL_FILE_BYTES, line_at, line_at ? 4 : 0)))) {
        fail(frame, SR_TRAP_WINDOW_RANGE); errno = saved; return;
    }
    size_t length = SIZE_MAX, line = initial_line;
    size_t *native_size = size_at ? (size_at == line_at ? &line : &length) : NULL;
    void *host = NULL;
    int owns_host = 0;
    uint32_t returned = 0, bytes = 0;
    int size_changed = 0;
    if (guest_owned && operation == SR_MARSHAL_OP_FILENO) {
        /* The guest's own field holds the descriptor; no native stream exists. */
        int16_t descriptor;
        memcpy(&descriptor, frame->window + frame->core[0] + 14, 2);
        frame->result[0] = (uint32_t)(int32_t)descriptor; frame->result[1] = 0;
        errno = saved;
        return;
    }
    if (guest_owned) {
        file = sr_marshal_file_lend(frame, frame->core[0]);
        if (!file) {
            if (!frame->status) {
                sr_rt_marshal_sync_errno(frame, errno);
                frame->result[0] = 0; frame->result[1] = 0;
            }
            errno = saved;
            return;
        }
        errno = result_errno;
    }
    /* The native stream lock protects the provider's borrowed data through the
     * snapshot. No runtime registry lock is held across a mod hook. */
    flockfile(file);
    errno = result_errno;
    if (operation == SR_MARSHAL_OP_FILENO) {
        int (*provider)(FILE *) = (int (*)(FILE *))sr_hle_import_target("_fileno", (void *)&fileno);
        returned = (uint32_t)provider(file); result_errno = errno;
    } else if (operation == SR_MARSHAL_OP_FGETWLN) {
        wchar_t *(*provider)(FILE *, size_t *) = (wchar_t *(*)(FILE *, size_t *))
            sr_hle_import_target("_fgetwln", (void *)&stdio_wide_line);
        host = provider(file, &length); result_errno = errno;
        owns_host = provider == &stdio_wide_line;
        size_changed = 1;
        if (length > MARSHAL_GRAPH_LIMIT / 4U || (!host && length)) fail(frame, SR_TRAP_WINDOW_RANGE);
        else if (host && !length) fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
        else if (host) bytes = (uint32_t)length * 4U;
    } else {
        char *(*provider)(FILE *, size_t *, size_t *, const char *, int) =
            (char *(*)(FILE *, size_t *, size_t *, const char *, int))
            sr_hle_import_target("_fparseln", (void *)&stdio_parseln);
        host = provider(file, native_size, line_at ? &line : NULL, delimiter, (int32_t)flags);
        result_errno = errno; owns_host = 1;
        if (size_at == line_at && size_at) length = line;
        size_changed = native_size && length != SIZE_MAX;
        if (host) {
            /* NULL size is legal: the source still returns owned C text. */
            if (!native_size) length = strnlen(host, MARSHAL_GRAPH_LIMIT);
            if (length >= MARSHAL_GRAPH_LIMIT || ((char *)host)[length]) fail(frame, SR_TRAP_WINDOW_RANGE);
            else bytes = (uint32_t)length + 1U;
        } else if (native_size && length != SIZE_MAX && length && size_at != line_at)
            fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
    }
    /* Hooks may revoke guest mappings. Revalidate every output before copying
     * any native result, including guest errno and the FILE status view. */
    if (!frame->status) {
        if (size_at) (void)guest_span(frame, size_at, 4, 1);
        if (line_at) (void)guest_span(frame, line_at, 4, 1);
        (void)guest_span(frame, error_at, 4, 1);
    }
    if (!frame->status) sr_marshal_file_refresh_view(frame, frame->core[0], view);
    if (!frame->status && host) {
        errno = result_errno;
        returned = operation == SR_MARSHAL_OP_FGETWLN ?
            sr_rt_marshal_file_line_reserve(frame, guest_owned ?
                (void *)(frame->window + frame->core[0]) : (void *)file, bytes) : sr_rt_heap_malloc(bytes);
        if (!returned) {
            result_errno = errno == EMFILE ? EMFILE : ENOMEM;
            if (operation == SR_MARSHAL_OP_FGETWLN) length = 0;
        }
        else if (!guest_span(frame, returned, bytes, 1) ||
                 socket_spans_overlap(returned, bytes, size_at, size_at ? 4 : 0) ||
                 socket_spans_overlap(returned, bytes, line_at, line_at ? 4 : 0) ||
                 socket_spans_overlap(returned, bytes, error_at, 4)) {
            fail(frame, SR_TRAP_WINDOW_RANGE);
            if (operation == SR_MARSHAL_OP_FPARSELN) sr_rt_heap_free(returned);
            returned = 0;
        } else memmove(frame->window + returned, host, bytes);
    }
    if (owns_host) free(host);
    funlockfile(file);
    if (guest_owned) (void)sr_marshal_file_return(frame, frame->core[0], file);
    if (!frame->status) {
        if (line_at) put_u32(frame->window + line_at, (uint32_t)line);
        if (size_changed && (returned || !host || operation == SR_MARSHAL_OP_FGETWLN)) put_u32(frame->window + size_at, (uint32_t)length);
        frame->result[0] = returned; frame->result[1] = 0;
        sr_rt_marshal_sync_errno(frame, result_errno);
    }
    errno = saved;
}

/* glibc's __assert has a different argument order. Android always uses the
 * public Bionic provider; standalone Linux consumers retain Bionic's diagnostic
 * and process termination without calling the incompatible glibc symbol. */
#if !defined(__ANDROID__)
static void platform_assert(const char *file, int line, const char *expression) {
    fprintf(stderr, "%s:%d: assertion \"%s\" failed\n", file, line, expression);
    abort();
}
#endif

static void dispatch_assert(struct sr_marshal_frame *frame) {
    if (frame->status) return;
    int saved = errno;
    if (!frame->window || frame->window != sr_rt_window_base()) {
        fail(frame, SR_TRAP_WINDOW_RANGE);
        errno = saved;
        return;
    }
    char *file = libc_string_copy(frame, frame->core[0]);
    char *expression = frame->status ? NULL : libc_string_copy(frame, frame->core[2]);
    if (!frame->status) {
#if defined(__ANDROID__)
        void *fallback = (void *)&__assert;
#else
        void *fallback = (void *)&platform_assert;
#endif
        /* Keep the call type returning so a broken mod hook cannot turn the
         * noreturn declaration into compiler-unreachable cleanup/trap code. */
        void (*terminate)(const char *, int, const char *) =
            (void (*)(const char *, int, const char *))sr_hle_import_target("__assert", fallback);
        errno = saved;
        terminate(file, (int32_t)frame->core[1], expression);
        fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
    }
    free(expression); free(file);
    errno = saved;
}

/* Process-owned calendar results. Only metadata/publication is locked: native
 * GOT hooks may recursively enter any time adapter without a runtime lock. */
struct time_zone_entry { uint32_t guest, size; char text[]; };
static struct {
    uint8_t *window;
    uint32_t result, count, bytes;
    struct time_zone_entry *zones[MARSHAL_GRAPH_ITEMS];
} time_storage;
static pthread_mutex_t time_lock = PTHREAD_MUTEX_INITIALIZER;

void sr_marshal_time_reset(void) {
    pthread_mutex_lock(&time_lock);
    uint8_t *window = time_storage.window;
    uint32_t result = time_storage.result, count = time_storage.count;
    struct time_zone_entry *zones[MARSHAL_GRAPH_ITEMS];
    memcpy(zones, time_storage.zones, count * sizeof(*zones));
    memset(&time_storage, 0, sizeof(time_storage));
    pthread_mutex_unlock(&time_lock);
    /* Quiescent reset never frees addresses in a replacement runtime window. */
    int saved = errno;
    int same_window = window && window == sr_rt_window_base();
    if (same_window && result) sr_rt_heap_free(result);
    for (uint32_t i = 0; i < count; ++i) {
        if (same_window) sr_rt_heap_free(zones[i]->guest);
        free(zones[i]);
    }
    errno = saved;
}

/* Caller holds time_lock. The sorted index bounds lookup work even when mods
 * provide many distinct zone names. Interned strings live until process reset. */
static int time_zone_guest(struct sr_marshal_frame *frame, const char *zone, uint32_t *guest) {
    *guest = 0;
    if (!zone) return 0;
    size_t length;
    if (bounded_length(zone, &length)) return EOVERFLOW;
    uint32_t low = 0, high = time_storage.count;
    while (low < high) {
        uint32_t mid = low + (high - low) / 2;
        int order = strcmp(time_storage.zones[mid]->text, zone);
        if (order < 0) low = mid + 1; else high = mid;
    }
    if (low < time_storage.count && !strcmp(time_storage.zones[low]->text, zone)) {
        struct time_zone_entry *entry = time_storage.zones[low];
        (void)guest_span(frame, entry->guest, entry->size, 0);
        if (!frame->status && memcmp(frame->window + entry->guest, entry->text, entry->size))
            fail(frame, SR_TRAP_WINDOW_RANGE);
        *guest = entry->guest; return 0;
    }
    if (time_storage.count == MARSHAL_GRAPH_ITEMS ||
        length > MARSHAL_GRAPH_LIMIT - time_storage.bytes) return EOVERFLOW;
    struct time_zone_entry *entry = malloc(sizeof(*entry) + length);
    if (!entry) return ENOMEM;
    memcpy(entry->text, zone, length);
    entry->size = (uint32_t)length; entry->guest = sr_rt_heap_malloc(length);
    if (!entry->guest) { free(entry); return ENOMEM; }
    uint8_t *out = guest_span(frame, entry->guest, entry->size, 1);
    (void)guest_span(frame, entry->guest, entry->size, 0);
    if (frame->status) { sr_rt_heap_free(entry->guest); free(entry); return 0; }
    memcpy(out, entry->text, length);
    memmove(time_storage.zones + low + 1, time_storage.zones + low,
            (time_storage.count - low) * sizeof(entry));
    time_storage.zones[low] = entry; ++time_storage.count;
    time_storage.bytes += entry->size; *guest = entry->guest;
    return 0;
}

static void time_tm_in(const uint8_t input[44], struct tm *native) {
    int32_t v[11]; memcpy(v, input, 44);
    *native = (struct tm){.tm_sec=v[0], .tm_min=v[1], .tm_hour=v[2],
        .tm_mday=v[3], .tm_mon=v[4], .tm_year=v[5], .tm_wday=v[6],
        .tm_yday=v[7], .tm_isdst=v[8], .tm_gmtoff=v[9], .tm_zone=NULL};
    /* mktime ignores tm_zone; an uninitialized guest pointer is not an input. */
}

static int time_tm_out(struct sr_marshal_frame *frame, const struct tm *native,
                        uint8_t output[44]) {
    _Static_assert(sizeof(int) == 4, "native calendar integer width");
    if (native->tm_gmtoff < INT32_MIN || native->tm_gmtoff > INT32_MAX) return EOVERFLOW;
    uint32_t zone;
    int error = time_zone_guest(frame, native->tm_zone, &zone);
    if (error || frame->status) return error;
    int32_t v[10] = {native->tm_sec, native->tm_min, native->tm_hour,
        native->tm_mday, native->tm_mon, native->tm_year, native->tm_wday,
        native->tm_yday, native->tm_isdst, (int32_t)native->tm_gmtoff};
    memcpy(output, v, 40); put_u32(output + 40, zone); return 0;
}

static void dispatch_time_record(struct sr_marshal_frame *frame, uint32_t operation) {
    int saved = errno, ignored, result_errno = 0, error = 0;
    int converting = operation != SR_MARSHAL_OP_MKTIME;
    int borrowed = operation == SR_MARSHAL_OP_GMTIME || operation == SR_MARSHAL_OP_LOCALTIME;
    uint32_t destination = converting ? (borrowed ? 0 : frame->core[1]) : frame->core[0];
    uint8_t input[44], output[44];
    struct tm native = {0}; time_t seconds = 0, result_time = -1;
    uint32_t result = converting ? 0 : UINT32_MAX;
    uint8_t *source = guest_span(frame, frame->core[0], converting ? 4 : 44, 0);
    if (frame->status) goto done;
    memcpy(input, source, converting ? 4 : 44);
    if (converting) { int32_t value; memcpy(&value, input, 4); seconds = value; }
    else time_tm_in(input, &native);
    if (!borrowed) (void)guest_span(frame, destination, 44, 1);
    if (frame->status || !libc_errno_begin(frame, &ignored)) goto done;
    int seeded = errno;
    uint32_t error_at = (uint32_t)frame->context->errno_slot_address;
    pthread_mutex_lock(&time_lock);
    if (time_storage.window && time_storage.window != frame->window)
        fail(frame, SR_TRAP_WINDOW_RANGE);
    if (!frame->status) {
        time_storage.window = frame->window;
        if (borrowed && !time_storage.result) time_storage.result = sr_rt_heap_malloc(44);
        if (borrowed) {
            destination = time_storage.result;
            if (!destination) error = ENOMEM;
            else (void)guest_span(frame, destination, 44, 1);
        }
    }
    pthread_mutex_unlock(&time_lock);
    if (frame->status) goto done;
    if (socket_spans_overlap(destination, 44, error_at, 4)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); goto done;
    }
    if (!error) {
        errno = seeded;
        struct tm *returned = NULL;
        switch (operation) {
        case SR_MARSHAL_OP_GMTIME: returned = SR_HOST_CALL(gmtime)(&seconds); break;
        case SR_MARSHAL_OP_LOCALTIME: returned = SR_HOST_CALL(localtime)(&seconds); break;
        case SR_MARSHAL_OP_LOCALTIME_R: returned = SR_HOST_CALL(localtime_r)(&seconds, &native); break;
        case SR_MARSHAL_OP_MKTIME: result_time = SR_HOST_CALL(mktime)(&native); break;
        }
        result_errno = errno;
        if (!converting) {
            /* Retained Bionic explicitly labels every -1 as EOVERFLOW. */
            if (result_time < INT32_MIN || result_time > INT32_MAX || result_time == (time_t)-1)
                error = EOVERFLOW;
            else result = (uint32_t)(int32_t)result_time;
        } else if (returned) {
            if (!borrowed && returned != &native) { fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); goto done; }
            native = *returned; result = destination;
        }
        if (!error && (!converting || result)) {
            pthread_mutex_lock(&time_lock);
            error = time_tm_out(frame, &native, output);
            if (!error && !frame->status) {
                (void)guest_span(frame, destination, 44, 1);
                (void)guest_span(frame, error_at, 4, 0);
                (void)guest_span(frame, error_at, 4, 1);
                if (!frame->status) memcpy(frame->window + destination, output, 44);
            }
            pthread_mutex_unlock(&time_lock);
        }
    }
    if (error) { result = converting ? 0 : UINT32_MAX; result_errno = error; }
    (void)guest_span(frame, error_at, 4, 0);
    (void)guest_span(frame, error_at, 4, 1);
    if (!frame->status) {
        frame->result[0] = result; frame->result[1] = 0;
        sr_rt_marshal_sync_errno(frame, result_errno);
    }
done:
    errno = saved;
}

static void dispatch_utimes(struct sr_marshal_frame *frame) {
    int saved = errno, ignored;
    char *path = libc_string_copy(frame, frame->core[0]);
    struct timeval values[2];
    if (!frame->status && frame->core[1]) {
        const uint8_t *input = guest_span(frame, frame->core[1], 16, 0);
        if (!frame->status) {
            int32_t words[4]; memcpy(words, input, 16);
            values[0] = (struct timeval){words[0], words[1]};
            values[1] = (struct timeval){words[2], words[3]};
        }
    }
    if (frame->status || !libc_errno_begin(frame, &ignored)) goto done;
    int result = SR_HOST_CALL(utimes)(path, frame->core[1] ? values : NULL);
    int result_errno = errno;
    uint32_t error_at = (uint32_t)frame->context->errno_slot_address;
    (void)guest_span(frame, error_at, 4, 0);
    (void)guest_span(frame, error_at, 4, 1);
    if (!frame->status) {
        frame->result[0] = (uint32_t)result; frame->result[1] = 0;
        sr_rt_marshal_sync_errno(frame, result_errno);
    }
done:
    free(path); errno = saved;
}

static void dispatch_system_property(struct sr_marshal_frame *frame) {
    enum { VALUE_CAPACITY = 92 };
#if defined(__ANDROID__)
    _Static_assert(PROP_VALUE_MAX == VALUE_CAPACITY, "public property buffer capacity");
#endif
    int saved = errno;
    char *name = NULL;
    uint8_t *destination = guest_span(frame, frame->core[1], VALUE_CAPACITY, 1);
    if (frame->status) goto done;
    name = libc_string_copy(frame, frame->core[0]);
    if (frame->status) goto done;
    __typeof__(&__system_property_get) provider = SR_HOST_CALL(__system_property_get);
    if (!provider) { fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); goto done; }
    char value[VALUE_CAPACITY];
    memset(value, 0xa5, sizeof(value));
    errno = saved;
    int result = provider(name, value);
    if (result < 0 || result >= VALUE_CAPACITY ||
        memchr(value, 0, sizeof(value)) != value + result) {
        fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); goto done;
    }
    /* A nested hook may revoke the output. Publish only after checking the
     * original full capacity again, even when the returned string is empty. */
    (void)guest_span(frame, frame->core[1], VALUE_CAPACITY, 1);
    if (frame->status) goto done;
    memcpy(destination, value, (size_t)result + 1);
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
done:
    free(name); errno = saved;
}

/* The ARM public sysinfo record differs from the LP64 native object. Match
 * Linux compat memory-unit scaling, then reject every narrowing that would
 * otherwise wrap. Padding is initialized separately from provider storage. */
static int system_info_out(const struct sysinfo *s, uint8_t output[64]) {
    uint64_t memory[] = {s->totalram, s->freeram, s->sharedram, s->bufferram,
                         s->totalswap, s->freeswap, s->totalhigh, s->freehigh};
    uint32_t unit = s->mem_unit;
    unsigned shift = 0;
    if (!unit || s->uptime < INT32_MIN || s->uptime > INT32_MAX ||
        s->loads[0] > UINT32_MAX || s->loads[1] > UINT32_MAX || s->loads[2] > UINT32_MAX)
        return EOVERFLOW;
    if (s->totalram > UINT32_MAX || s->totalswap > UINT32_MAX) {
        /* PAGE_SIZE is a native ABI fact, not a guest capability hook. */
        long page = sysconf(_SC_PAGESIZE);
        if (page <= 0 || (uint64_t)page > UINT32_MAX) return EOVERFLOW;
        while (unit < (uint32_t)page) {
            if (unit > UINT32_MAX / 2U) return EOVERFLOW;
            unit *= 2U; ++shift;
        }
    }
    for (unsigned i = 0; i < 8; ++i) {
        memory[i] >>= shift;
        if (memory[i] > UINT32_MAX) return EOVERFLOW;
    }
    memset(output, 0, 64);
    put_u32(output, (uint32_t)s->uptime);
    for (unsigned i = 0; i < 3; ++i) put_u32(output + 4 + i * 4, (uint32_t)s->loads[i]);
    for (unsigned i = 0; i < 6; ++i) put_u32(output + 16 + i * 4, (uint32_t)memory[i]);
    uint16_t processes = s->procs;
    memcpy(output + 40, &processes, sizeof(processes));
    put_u32(output + 44, (uint32_t)memory[6]);
    put_u32(output + 48, (uint32_t)memory[7]);
    put_u32(output + 52, unit);
    return 0;
}

static int system_name_out(const struct utsname *s, uint8_t output[390]) {
    const char *fields[] = {s->sysname, s->nodename, s->release,
                            s->version, s->machine, s->domainname};
    _Static_assert(sizeof(s->sysname) == 65 && sizeof(s->nodename) == 65 &&
                   sizeof(s->release) == 65 && sizeof(s->version) == 65 &&
                   sizeof(s->machine) == 65 && sizeof(s->domainname) == 65,
                   "native utsname field widths");
    for (unsigned i = 0; i < 6; ++i) {
        if (!memchr(fields[i], 0, 65)) return EIO;
        memcpy(output + i * 65, fields[i], 65);
    }
    /* What an arm64 kernel tells a 32-bit process. */
    if (SR_ARM32_CPU_IDENTITY && !strcmp(s->machine, "aarch64")) memcpy(output + 4 * 65, "armv8l", 7);
    return 0;
}

static void dispatch_system_record(struct sr_marshal_frame *frame, uint32_t operation) {
    uint32_t size = operation == SR_MARSHAL_OP_SYSINFO ? 64 : 390;
    uint8_t *destination = guest_span(frame, frame->core[0], size, 1);
    if (frame->status) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    uint32_t error_at = (uint32_t)frame->context->errno_slot_address;
    if (socket_spans_overlap(frame->core[0], size, error_at, 4)) {
        errno = saved; fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    uint8_t output[390];
    int result, error = 0;
    if (operation == SR_MARSHAL_OP_SYSINFO) {
        struct sysinfo native = {0};
        result = SR_HOST_CALL(sysinfo)(&native);
        int captured = errno;
        if (result == 0) error = system_info_out(&native, output);
        errno = captured;
    } else {
        struct utsname native = {0};
        result = SR_HOST_CALL(uname)(&native);
        int captured = errno;
        if (result == 0) error = system_name_out(&native, output);
        errno = captured;
    }
    int result_errno = error ? error : errno;
    if (error) result = -1;
    errno = saved;
    /* Hooks can revoke mappings during nested runtime calls. Validate all
     * publications before copying even the first output byte. */
    if (result == 0) (void)guest_span(frame, frame->core[0], size, 1);
    (void)guest_span(frame, error_at, 4, 0);
    (void)guest_span(frame, error_at, 4, 1);
    if (frame->status) return;
    if (result == 0) memcpy(destination, output, size);
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    sr_rt_marshal_sync_errno(frame, result_errno);
}

/* ARM32 Bionic struct ifaddrs. ifa_data is null on Android. */
struct guest_ifaddrs32 { uint32_t next, name, flags, address, netmask, destination, data; };
_Static_assert(sizeof(struct guest_ifaddrs32) == 28, "ARM32 Bionic ifaddrs layout");

static uint32_t interface_address_bytes(const struct sockaddr *address) {
    if (address == NULL) return 0;
    return address->sa_family == AF_INET ? sizeof(struct sockaddr_in) :
           address->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6) :
           address->sa_family == AF_PACKET ? sizeof(struct sockaddr_ll) : sizeof(struct sockaddr);
}

/* One guest allocation holds the whole list, so freeifaddrs frees its head. */
static uint32_t interface_list(struct sr_marshal_frame *frame, const struct ifaddrs *host) {
    uint64_t total = 0;
    for (const struct ifaddrs *item = host; item != NULL; item = item->ifa_next)
        total += sizeof(struct guest_ifaddrs32) + align4(strlen(item->ifa_name) + 1) +
            align4(interface_address_bytes(item->ifa_addr)) + align4(interface_address_bytes(item->ifa_netmask)) +
            align4(interface_address_bytes(item->ifa_dstaddr));
    const uint32_t guest = total <= MARSHAL_GRAPH_LIMIT ? sr_rt_heap_malloc(total) : 0;
    uint32_t at = guest;
    for (const struct ifaddrs *item = host; guest != 0 && item != NULL; item = item->ifa_next) {
        struct guest_ifaddrs32 output = {.flags = item->ifa_flags};
        const void *const sources[] = {item->ifa_name, item->ifa_addr, item->ifa_netmask, item->ifa_dstaddr};
        uint32_t *const places[] = {&output.name, &output.address, &output.netmask, &output.destination};
        const uint32_t record = at;
        at += sizeof(output);
        for (unsigned i = 0; i < 4; ++i) {
            const size_t size = i == 0 ? strlen(item->ifa_name) + 1 : interface_address_bytes(sources[i]);
            if (size == 0) continue;
            memset(frame->window + at, 0, align4(size));
            memcpy(frame->window + at, sources[i], size);
            *places[i] = at;
            at += (uint32_t)align4(size);
        }
        output.next = item->ifa_next != NULL ? at : 0;
        memcpy(frame->window + record, &output, sizeof(output));
    }
    return guest;
}

static void dispatch_system_query(struct sr_marshal_frame *frame, uint32_t operation) {
    if (operation == SR_MARSHAL_OP_FREEIFADDRS) {
        sr_rt_heap_free(frame->core[0]);
        frame->result[0] = 0; frame->result[1] = 0; return;
    }
    const uint32_t bytes = operation == SR_MARSHAL_OP_GETDOMAINNAME ? frame->core[1] :
                           operation == SR_MARSHAL_OP_CAPGET ? 8 : 4;
    uint8_t *output = bytes ? guest_span(frame, frame->core[0], bytes, 1) : NULL;
    void *capabilities = operation == SR_MARSHAL_OP_CAPGET && frame->core[1] ?
        guest_span(frame, frame->core[1], 24, 1) : NULL;
    int saved;
    if (frame->status || !libc_errno_begin(frame, &saved)) return;
    int result = -1;
    if (operation == SR_MARSHAL_OP_GETIFADDRS) {
        struct ifaddrs *host = NULL;
        result = SR_HOST_CALL(getifaddrs)(&host);
        if (result == 0) {
            const uint32_t guest = interface_list(frame, host);
            freeifaddrs(host);
            if (guest == 0 && host != NULL) { result = -1; errno = ENOMEM; }
            else memcpy(output, &guest, 4);
        }
    } else if (operation == SR_MARSHAL_OP_GETDOMAINNAME) {
        /* Bionic before Android 8 has no getdomainname; later ones do this. */
        struct utsname system;
        result = SR_HOST_CALL(uname)(&system);
        const size_t length = result == 0 ? strlen(system.domainname) + 1 : 0;
        if (length > bytes) { result = -1; errno = EINVAL; }
        else if (length) memcpy(output, system.domainname, length);
    } else {
        result = (int)syscall(SYS_capget, output, capabilities);
    }
    const int result_errno = errno;
    errno = saved;
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    sr_rt_marshal_sync_errno(frame, result_errno);
}

static void dispatch_socket_payload(struct sr_marshal_frame *frame, int receive) {
    _Static_assert(sizeof(socklen_t) == 4, "socket length ABI");
    uint32_t address_guest, length_arg, address_capacity = 0;
    uint32_t capacity = frame->core[2];
    if (frame_stack_u32(frame, 0, &address_guest) ||
        frame_stack_u32(frame, 1, &length_arg)) return;
    void *payload_guest = capacity ? guest_span(frame, frame->core[1], capacity, receive) : NULL;
    void *address_out = NULL, *length_out = NULL;
    if (address_guest) {
        if (receive && length_arg) {
            length_out = guest_span(frame, length_arg, 4, 0);
            (void)guest_span(frame, length_arg, 4, 1);
            if (frame->status) return;
            memcpy(&address_capacity, length_out, 4);
        } else if (!receive) address_capacity = length_arg;
        if (address_capacity > MARSHAL_GRAPH_LIMIT) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
        if (address_capacity) address_out = guest_span(frame, address_guest, address_capacity, receive);
    }
    if (frame->status) return;
    /* Kernel receive order can change a later capacity when guest outputs
     * alias. Reject that shape before effects rather than invent semantics. */
    if (receive && (socket_spans_overlap(frame->core[1], capacity, address_guest, address_capacity) ||
        (length_out && (socket_spans_overlap(frame->core[1], capacity, length_arg, 4) ||
                       socket_spans_overlap(address_guest, address_capacity, length_arg, 4))))) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    int seeded = errno;
    uint8_t empty_payload = 0;
    union aligned_marshal_storage empty_address = {0};
    void *payload = capacity ? calloc(1, capacity) : (frame->core[1] ? &empty_payload : NULL);
    void *address = address_capacity ? calloc(1, address_capacity) :
                    (address_guest ? &empty_address : NULL);
    ssize_t result = -1;
    int result_errno = ENOMEM;
    if ((capacity && !payload) || (address_capacity && !address)) goto done;
    if (!receive) {
        if (capacity) memcpy(payload, payload_guest, capacity);
        if (address_capacity) memcpy(address, address_out, address_capacity);
    }
    socklen_t length = address_capacity;
    errno = seeded;
    result = receive ? SR_HOST_CALL(recvfrom)((int32_t)frame->core[0], payload, (size_t)capacity,
        (int32_t)frame->core[3], address, length_out ? &length : NULL) :
        SR_HOST_CALL(sendto)((int32_t)frame->core[0], payload, (size_t)capacity,
        (int32_t)frame->core[3], address, (socklen_t)length_arg);
    result_errno = errno;
    if (result < -1 || result > INT32_MAX) { result = -1; result_errno = EOVERFLOW; }
    if (receive && result >= 0) {
        /* Hooks may reenter the runtime: check every output again before the
         * first publication, retaining all staged bytes if a mapping changed. */
        if (capacity) (void)guest_span(frame, frame->core[1], capacity, 1);
        if (address_capacity) (void)guest_span(frame, address_guest, address_capacity, 1);
        if (length_out) (void)guest_span(frame, length_arg, 4, 1);
        if (!frame->status) {
            size_t copied = (size_t)result < capacity ? (size_t)result : capacity;
            if (copied) memcpy(payload_guest, payload, copied);
            copied = length < address_capacity ? length : address_capacity;
            if (copied) memcpy(address_out, address, copied);
            if (length_out) memcpy(length_out, &length, 4);
        }
    }
done:
    if (capacity) free(payload);
    if (address_capacity) free(address);
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    if (!frame->status) sr_rt_marshal_sync_errno(frame, result_errno);
    errno = saved;
}

static void dispatch_process(struct sr_marshal_frame *frame, uint32_t operation) {
    _Static_assert(sizeof(pid_t) == 4, "native pid ABI");
    if (operation == SR_MARSHAL_OP_PROCESS_EXIT) {
        int saved = errno;
        /* Strip noreturn from the provider pointer: a broken mod hook must trap
         * if it returns, rather than falling through compiler-unreachable code. */
        void (*terminate)(int) = (void (*)(int))SR_HOST_CALL(_exit);
        terminate((int32_t)frame->core[0]);
        errno = saved;
        fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    char *destination = NULL;
    uint32_t capacity = frame->core[1];
    if (operation == SR_MARSHAL_OP_GETHOSTNAME) {
        if (capacity > RETURN_STRING_LIMIT) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
        if (capacity) destination = guest_span(frame, frame->core[0], capacity, 1);
    }
    if (frame->status) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    int result_errno = errno;
    long result;
    switch (operation) {
    case SR_MARSHAL_OP_GETPID:
        result = SR_HOST_CALL(getpid)(); break;
    case SR_MARSHAL_OP_ISATTY: result = SR_HOST_CALL(isatty)((int32_t)frame->core[0]); break;
    case SR_MARSHAL_OP_SCHED_YIELD: result = SR_HOST_CALL(sched_yield)(); break;
    case SR_MARSHAL_OP_PAUSE: result = SR_HOST_CALL(pause)(); break;
    case SR_MARSHAL_OP_SYSCONF: result = process_sysconf((int32_t)frame->core[0]); break;
    case SR_MARSHAL_OP_GETHOSTNAME: {
        char *buffer = capacity ? calloc(1, capacity) : NULL;
        if (capacity && !buffer) { result = -1; errno = ENOMEM; break; }
        errno = result_errno;
        result = SR_HOST_CALL(gethostname)(buffer, (size_t)capacity);
        int captured = errno;
        if (result == 0 && capacity) {
            size_t length = strnlen(buffer, capacity);
            if (length == capacity) { result = -1; captured = EIO; }
            else memcpy(destination, buffer, length + 1);
        } else if (result == 0) { result = -1; captured = EIO; }
        free(buffer); errno = captured; break;
    }
    default: errno = saved; fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    result_errno = errno;
    errno = saved;
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    sr_rt_marshal_sync_errno(frame, result_errno);
}

/* A DIR owns exactly one borrowed guest snapshot. The handle table owns the
 * state, and this lock pins it while resolving/reserving an operation. Native
 * calls run outside both locks so hooks may enter a different stream. POSIX
 * requires callers to synchronize operations on the same stream; reject such
 * overlap, including hook reentry, instead of racing native destruction. */
#define DIRECTORY_ENTRY_BYTES 280U
struct directory_state {
    DIR *host;
    uint8_t *window;
    uint32_t guest;
    int busy;
};
static pthread_mutex_t directory_lock = PTHREAD_MUTEX_INITIALIZER;

static void directory_cleanup(void *unused, void *host) {
    (void)unused;
    int saved = errno;
    struct directory_state *state = host;
    /* Reset runs only before runtime publication / at quiescence. Normal close
     * clears host first because even a failed Bionic closedir destroys DIR. */
    /* The token is already retired. Explicit close owns the busy reservation;
     * reset requires quiescence. Keep native destruction outside our locks so
     * a patched destructor may enter other runtime services. */
    if (state->host != NULL) (void)closedir(state->host);
    sr_rt_heap_free(state->guest);
    free(state);
    errno = saved;
}

static void dispatch_directory(struct sr_marshal_frame *frame, uint32_t operation) {
    if (frame->window != sr_rt_window_base()) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
    const char *path = NULL;
    if (operation == SR_MARSHAL_OP_OPENDIR) {
        if (!frame->core[0]) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
        path = sr_rt_marshal_guest_pointer(frame, frame->core[0], 0, 1);
    }
    if (frame->status) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    int result_errno = errno;
    frame->result[0] = operation == SR_MARSHAL_OP_CLOSEDIR ? UINT32_MAX : 0;
    frame->result[1] = 0;
    struct directory_state *state;
    uint32_t token = frame->core[0];
    if (operation == SR_MARSHAL_OP_OPENDIR) {
        state = calloc(1, sizeof(*state));
        if (!state) { result_errno = ENOMEM; goto done; }
        state->window = frame->window;
        state->guest = sr_rt_heap_malloc(DIRECTORY_ENTRY_BYTES);
        if (!state->guest) { free(state); result_errno = ENOMEM; goto done; }
        if (!guest_span(frame, state->guest, DIRECTORY_ENTRY_BYTES, 1)) {
            directory_cleanup(NULL, state); goto done;
        }
        token = sr_marshal_handle_create_managed(state, SR_HANDLE_DIR,
            SR_LIFETIME_OWNED, directory_cleanup, NULL);
        if (!token) { directory_cleanup(NULL, state); result_errno = EMFILE; goto done; }
        /* Allocation/runtime helpers must not change the provider's errno seed. */
        errno = result_errno;
        state->host = SR_HOST_CALL(opendir)(path);
        result_errno = errno;
        if (state->host == NULL) (void)sr_marshal_handle_release(token, SR_HANDLE_DIR);
        else frame->result[0] = token;
        goto done;
    }
    pthread_mutex_lock(&directory_lock);
    state = sr_marshal_handle_resolve(token, SR_HANDLE_DIR);
    if (!state || state->window != frame->window || state->busy) {
        pthread_mutex_unlock(&directory_lock);
        fail(frame, SR_TRAP_HANDLE_INVALID); goto done;
    }
    if (operation == SR_MARSHAL_OP_READDIR &&
        !guest_span(frame, state->guest, DIRECTORY_ENTRY_BYTES, 1)) {
        pthread_mutex_unlock(&directory_lock); goto done;
    }
    state->busy = 1;
    pthread_mutex_unlock(&directory_lock);
    errno = result_errno;
    if (operation == SR_MARSHAL_OP_CLOSEDIR) {
        int result = SR_HOST_CALL(closedir)(state->host);
        result_errno = errno;
        state->host = NULL;
        frame->result[0] = (uint32_t)result;
        (void)sr_marshal_handle_release(token, SR_HANDLE_DIR);
    } else {
        struct dirent *entry = SR_HOST_CALL(readdir)(state->host);
        result_errno = errno;
        if (entry != NULL) {
            /* Read only within the native provider's declared record. Kernel
             * records can be shorter than sizeof(struct dirent). */
            size_t prefix = offsetof(struct dirent, d_name);
            size_t available = entry->d_reclen > prefix ? entry->d_reclen - prefix : 0;
            if (available > sizeof(entry->d_name)) available = sizeof(entry->d_name);
            size_t length = strnlen(entry->d_name, available);
            if (!available || length == available) result_errno = EIO;
            else {
                uint8_t bytes[DIRECTORY_ENTRY_BYTES] = {0};
                uint64_t inode = entry->d_ino;
                int64_t offset = entry->d_off;
                memcpy(bytes, &inode, 8); memcpy(bytes + 8, &offset, 8);
                memcpy(bytes + 16, &entry->d_reclen, 2);
                bytes[18] = entry->d_type;
                memcpy(bytes + 19, entry->d_name, length + 1);
                memcpy(frame->window + state->guest, bytes, sizeof(bytes));
                frame->result[0] = state->guest;
            }
        }
        pthread_mutex_lock(&directory_lock);
        state->busy = 0;
        pthread_mutex_unlock(&directory_lock);
    }
done:
    errno = saved;
    if (!frame->status) sr_rt_marshal_sync_errno(frame, result_errno);
}

/* ARM Bionic stat is the 104-byte stat64 layout, even though off_t arguments
 * are signed32. Serialize actual native fields: the existing generic stat32
 * family describes an older wire view, not the native C struct on every host.
 * The legacy inode and timestamp seconds use the low 32 bits.
 * Convert locally so overflow never publishes a partially converted object. */
static int filesystem_stat_out(const struct stat *s, uint8_t output[SR_G32_STAT_SIZE]) {
    _Static_assert(sizeof(s->st_nlink) <= 4 && sizeof(s->st_uid) <= 4 &&
                   sizeof(s->st_gid) <= 4 && sizeof(s->st_mode) <= 4,
                   "AArch64 native stat scalar widths");
    if (s->st_blksize < 0 || (uint64_t)s->st_blksize > UINT32_MAX || s->st_blocks < 0 ||
        s->st_atim.tv_nsec < 0 || s->st_atim.tv_nsec > INT32_MAX ||
        s->st_mtim.tv_nsec < 0 || s->st_mtim.tv_nsec > INT32_MAX ||
        s->st_ctim.tv_nsec < 0 || s->st_ctim.tv_nsec > INT32_MAX) return EOVERFLOW;
    memset(output, 0, SR_G32_STAT_SIZE);
#define STAT_WORD(at, value) put_u32(output + (at), (uint32_t)(value))
#define STAT_QUAD(at, value) do { uint64_t bits = (uint64_t)(value); \
    memcpy(output + (at), &bits, 8); } while (0)
    STAT_QUAD(SR_G32_STAT_DEV, s->st_dev); STAT_WORD(SR_G32_STAT_LEGACY_INO, s->st_ino);
    STAT_WORD(SR_G32_STAT_MODE, s->st_mode); STAT_WORD(SR_G32_STAT_NLINK, s->st_nlink);
    STAT_WORD(SR_G32_STAT_UID, s->st_uid); STAT_WORD(SR_G32_STAT_GID, s->st_gid);
    STAT_QUAD(SR_G32_STAT_RDEV, s->st_rdev); STAT_QUAD(SR_G32_STAT_SIZE_FIELD, s->st_size);
    STAT_WORD(SR_G32_STAT_BLKSIZE, s->st_blksize); STAT_QUAD(SR_G32_STAT_BLOCKS, s->st_blocks);
    STAT_WORD(SR_G32_STAT_ATIM, s->st_atim.tv_sec); STAT_WORD(SR_G32_STAT_ATIM + 4, s->st_atim.tv_nsec);
    STAT_WORD(SR_G32_STAT_MTIM, s->st_mtim.tv_sec); STAT_WORD(SR_G32_STAT_MTIM + 4, s->st_mtim.tv_nsec);
    STAT_WORD(SR_G32_STAT_CTIM, s->st_ctim.tv_sec); STAT_WORD(SR_G32_STAT_CTIM + 4, s->st_ctim.tv_nsec);
    STAT_QUAD(SR_G32_STAT_INO, s->st_ino);
#undef STAT_QUAD
#undef STAT_WORD
    return 0;
}

static void dispatch_filesystem(struct sr_marshal_frame *frame, uint32_t operation) {
    const char *path = NULL;
    uint8_t *destination = NULL;
    if (operation != SR_MARSHAL_OP_FTRUNCATE) {
        if (!frame->core[0]) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
        path = sr_rt_marshal_guest_pointer(frame, frame->core[0], 0, 1);
    }
    if (operation == SR_MARSHAL_OP_LSTAT)
        destination = guest_span(frame, frame->core[1], SR_G32_STAT_SIZE, 1);
    if (frame->status) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    int result;
    struct stat native_stat;
    switch (operation) {
    case SR_MARSHAL_OP_ACCESS: result = SR_HOST_CALL(access)(path, (int32_t)frame->core[1]); break;
    case SR_MARSHAL_OP_CHDIR: result = SR_HOST_CALL(chdir)(path); break;
    case SR_MARSHAL_OP_RMDIR: result = SR_HOST_CALL(rmdir)(path); break;
    case SR_MARSHAL_OP_FTRUNCATE:
        result = SR_HOST_CALL(ftruncate)((int32_t)frame->core[0], (off_t)(int32_t)frame->core[1]); break;
    case SR_MARSHAL_OP_LSTAT:
        memset(&native_stat, 0, sizeof(native_stat));
        result = SR_HOST_CALL(lstat)(path, &native_stat); break;
    default: errno = saved; fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    int result_errno = errno;
    errno = saved;
    if (operation == SR_MARSHAL_OP_LSTAT && result == 0) {
        uint8_t output[SR_G32_STAT_SIZE];
        int error = filesystem_stat_out(&native_stat, output);
        if (error) { result = -1; result_errno = error; }
        else memcpy(destination, output, sizeof(output));
    }
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    sr_rt_marshal_sync_errno(frame, result_errno);
}

static void dispatch_integer_parse(struct sr_marshal_frame *frame, int is_unsigned) {
    _Static_assert(sizeof(intmax_t) == 8 && sizeof(uintmax_t) == 8, "integer parse ABI");
    if (frame->core[0] == 0) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
    const char *text = sr_rt_marshal_guest_pointer(frame, frame->core[0], 0, 1);
    if (frame->core[1]) (void)sr_rt_marshal_pointer_slot_in(frame, frame->core[1], 0);
    if (frame->status) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    char *end = NULL;
    uint64_t value = is_unsigned ? SR_HOST_CALL(strtoumax)(text, &end, (int)frame->core[2]) :
        (uint64_t)SR_HOST_CALL(strtoimax)(text, &end, (int)frame->core[2]);
    int result_errno = sr_rt_capture_host_errno();
    errno = saved;
    sr_rt_marshal_pointer_slot_out(frame, frame->core[1], end);
    if (frame->status) return;
    frame->result[0] = (uint32_t)value;
    frame->result[1] = (uint32_t)(value >> 32);
    sr_rt_marshal_sync_errno(frame, result_errno);
}

static void dispatch_random48(struct sr_marshal_frame *frame, int seed) {
    int saved = errno;
    if (seed) {
        SR_HOST_CALL(srand48)((long)(int32_t)frame->core[0]);
        frame->result[0] = 0;
    } else {
        long value = SR_HOST_CALL(lrand48)();
        /* POSIX lrand48 is bounded to [0, 2^31), even on LP64. */
        if (value < 0 || (uint64_t)value > INT32_MAX) fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
        else frame->result[0] = (uint32_t)value;
    }
    errno = saved;
    frame->result[1] = 0;
}

static mbstate_t *marshal_mbstate_in(struct sr_marshal_frame *frame, uint32_t guest,
                                     union aligned_marshal_storage *storage) {
    if (guest == 0) return NULL;
    _Static_assert(sizeof(mbstate_t) <= 8, "declared mbstate32 target is too small");
    memset(storage, 0, sizeof(*storage));
    if (sr_rt_marshal_wide_in(frame, "mbstate32", guest, storage->bytes, 8) != 0)
        return NULL;
    /* State is in/out even when the provider reports an incomplete sequence. */
    if (!sr_hle_window_valid(frame->window, guest, 4, true)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return NULL;
    }
    return (mbstate_t *)(void *)storage->bytes;
}

static void marshal_mbstate_out(struct sr_marshal_frame *frame, uint32_t guest,
                                union aligned_marshal_storage *storage) {
    if (guest != 0 && frame->status == 0)
        (void)sr_rt_marshal_wide_out(frame, "mbstate32", storage->bytes, 8, guest);
}

static void multibyte_result(struct sr_marshal_frame *frame, size_t result,
                             int host_errno) {
    if (result == (size_t)-1 || result == (size_t)-2 || result <= UINT32_MAX)
        frame->result[0] = (uint32_t)result;
    else { frame->result[0] = UINT32_MAX; host_errno = EOVERFLOW; }
    frame->result[1] = 0;
    if (frame->status == 0) sr_rt_marshal_sync_errno(frame, host_errno);
}

static void dispatch_mbrtowc(struct sr_marshal_frame *frame) {
    const char *input = frame->core[1] == 0 ? NULL :
        guest_span(frame, frame->core[1], frame->core[2], 0);
    uint8_t *guest_output = frame->core[0] == 0 ? NULL :
        guest_span(frame, frame->core[0], sizeof(wchar_t), 1);
    union aligned_marshal_storage state_storage;
    mbstate_t *state = marshal_mbstate_in(frame, frame->core[3], &state_storage);
    if (frame->status != 0) return;
    wchar_t output = 0;
    errno = 0;
    size_t result = SR_HOST_CALL(mbrtowc)(guest_output != NULL ? &output : NULL,
                            input, frame->core[2], state);
    int host_errno = sr_rt_capture_host_errno();
    if (guest_output != NULL && result != (size_t)-1 && result != (size_t)-2)
        memcpy(guest_output, &output, sizeof(output));
    marshal_mbstate_out(frame, frame->core[3], &state_storage);
    multibyte_result(frame, result, host_errno);
}

static void dispatch_wcrtomb(struct sr_marshal_frame *frame) {
    uint8_t *guest_output = frame->core[0] == 0 ? NULL :
        guest_span(frame, frame->core[0], MB_LEN_MAX, 1);
    union aligned_marshal_storage state_storage;
    mbstate_t *state = marshal_mbstate_in(frame, frame->core[2], &state_storage);
    if (frame->status != 0) return;
    char output[MB_LEN_MAX];
    errno = 0;
    size_t result = SR_HOST_CALL(wcrtomb)(guest_output != NULL ? output : NULL,
                            (wchar_t)frame->core[1], state);
    int host_errno = sr_rt_capture_host_errno();
    if (guest_output != NULL && result != (size_t)-1) memcpy(guest_output, output, result);
    marshal_mbstate_out(frame, frame->core[2], &state_storage);
    multibyte_result(frame, result, host_errno);
}

static int guest_wide_length(struct sr_marshal_frame *frame, uint32_t guest,
                             size_t *units) {
    if (guest == 0) { fail(frame, SR_TRAP_WINDOW_RANGE); return EFAULT; }
    for (size_t index = 0;; ++index) {
        uint64_t address = (uint64_t)guest + index * 4U;
        if (address > UINT32_MAX || !sr_rt_window_readable((uint32_t)address, 4)) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return EFAULT;
        }
        uint32_t value; memcpy(&value, frame->window + (uint32_t)address, 4);
        if (value == 0) { *units = index + 1U; return 0; }
    }
}

static void dispatch_mbrlen(struct sr_marshal_frame *frame) {
    const char *input = frame->core[0] == 0 ? NULL :
        guest_span(frame, frame->core[0], frame->core[1], 0);
    union aligned_marshal_storage storage;
    mbstate_t *state = marshal_mbstate_in(frame, frame->core[2], &storage);
    int saved;
    if (frame->status || !libc_errno_begin(frame, &saved)) return;
    size_t result = SR_HOST_CALL(mbrlen)(input, frame->core[1], state);
    int result_errno = errno; errno = saved;
    marshal_mbstate_out(frame, frame->core[2], &storage);
    multibyte_result(frame, result, result_errno);
}

static void dispatch_wcscpy(struct sr_marshal_frame *frame) {
    _Static_assert(sizeof(wchar_t) == 4, "wide character ABI");
    size_t units;
    if (guest_wide_length(frame, frame->core[1], &units)) return;
    size_t bytes = units * 4;
    void *destination = guest_span(frame, frame->core[0], bytes, 1);
    if (frame->core[0] == 0) fail(frame, SR_TRAP_WINDOW_RANGE);
    if (frame->status) return;
    wchar_t *source = malloc(bytes), *output = malloc(bytes);
    if (!source || !output) {
        free(source); free(output); fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    memcpy(source, frame->window + frame->core[1], bytes);
    int saved = errno;
    wchar_t *result = SR_HOST_CALL(wcscpy)(output, source);
    errno = saved;
    if (result != output) fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
    else { memcpy(destination, output, bytes); frame->result[0] = frame->core[0]; frame->result[1] = 0; }
    free(source); free(output);
}

/* Stage aligned native buffers. Source slots always contain four guest bytes;
 * a length-only call leaves that slot unchanged, including after errors.
 * The destination span is in/out so provider partial writes on error and
 * untouched tail bytes survive exactly. It covers what the source can produce,
 * since callers may declare more room than they own. All permissions precede
 * the call. */
static void dispatch_restartable_string(struct sr_marshal_frame *frame, int to_bytes) {
    uint32_t slot = frame->core[1], source_guest;
    if (!slot || !sr_hle_window_valid(frame->window, slot, 4, false)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    memcpy(&source_guest, frame->window + slot, 4);
    size_t input_bytes;
    if (to_bytes) {
        size_t units;
        if (guest_wide_length(frame, source_guest, &units)) return;
        input_bytes = units * 4;
    } else {
        const char *text = sr_rt_marshal_guest_pointer(frame, source_guest, 0, 1);
        if (!text) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
        input_bytes = strlen(text) + 1;
    }
    uint64_t output_bytes = (uint64_t)frame->core[2] * (to_bytes ? 1 : 4);
    void *destination = NULL;
    if (frame->core[0]) {
        const uint64_t longest = to_bytes ? (uint64_t)(input_bytes / 4) * MB_LEN_MAX :
                                            (uint64_t)input_bytes * 4;
        if (output_bytes > longest) output_bytes = longest;
        if (output_bytes > UINT32_MAX ||
            !sr_hle_window_valid(frame->window, slot, 4, true)) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return;
        }
        destination = guest_span(frame, frame->core[0], (size_t)output_bytes, 1);
        (void)guest_span(frame, frame->core[0], (size_t)output_bytes, 0);
    }
    union aligned_marshal_storage storage;
    mbstate_t *state = marshal_mbstate_in(frame, frame->core[3], &storage);
    if (frame->status) return;
    void *input = malloc(input_bytes), *output = destination ? malloc(output_bytes ? (size_t)output_bytes : 1) : NULL;
    if (!input || (destination && !output)) {
        free(input); free(output); fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    memcpy(input, frame->window + source_guest, input_bytes);
    if (destination) memcpy(output, destination, (size_t)output_bytes);
    int saved;
    if (!libc_errno_begin(frame, &saved)) { free(input); free(output); return; }
    const char *byte_source = input;
    const wchar_t *wide_source = input;
    size_t result = to_bytes ? SR_HOST_CALL(wcsrtombs)(output, &wide_source, frame->core[2], state) :
        SR_HOST_CALL(mbsrtowcs)(output, &byte_source, frame->core[2], state);
    int result_errno = errno; errno = saved;
    const void *next = to_bytes ? (const void *)wide_source : (const void *)byte_source;
    uintptr_t start = (uintptr_t)input, finish = (uintptr_t)next;
    if ((next && (finish < start || finish - start >= input_bytes ||
                  (to_bytes && (finish - start) % 4))) ||
        (destination && result != (size_t)-1 && result > frame->core[2])) {
        fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
    } else {
        if (destination) {
            uint32_t updated = next ? source_guest + (uint32_t)(finish - start) : 0;
            memcpy(destination, output, (size_t)output_bytes);
            memcpy(frame->window + slot, &updated, 4);
        }
        marshal_mbstate_out(frame, frame->core[3], &storage);
        multibyte_result(frame, result, result_errno);
    }
    free(input); free(output);
}

static void dispatch_wcsftime(struct sr_marshal_frame *frame) {
    _Static_assert(sizeof(wchar_t) == 4, "guest and host wchar_t widths differ");
    uint64_t output_bytes = (uint64_t)frame->core[1] * sizeof(wchar_t);
    if (output_bytes > UINT32_MAX) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
    uint8_t *guest_output = output_bytes == 0 ? NULL :
        guest_span(frame, frame->core[0], (size_t)output_bytes, 1);
    size_t format_units;
    if (guest_wide_length(frame, frame->core[2], &format_units) != 0) return;
    wchar_t *format = malloc(format_units * sizeof(*format));
    wchar_t *output = frame->core[1] == 0 ? NULL :
        calloc(frame->core[1], sizeof(*output));
    if (format == NULL || (frame->core[1] != 0 && output == NULL)) {
        free(format); free(output); fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    memcpy(format, frame->window + frame->core[2], format_units * sizeof(*format));
    union aligned_marshal_storage tm_storage;
    memset(&tm_storage, 0, sizeof(tm_storage));
    if (sr_rt_marshal_wide_in(frame, "tm32", frame->core[3], tm_storage.bytes, 56) != 0) {
        free(format); free(output); return;
    }
    errno = 0;
    size_t result = SR_HOST_CALL(wcsftime)(output, frame->core[1], format,
                             (const struct tm *)(const void *)tm_storage.bytes);
    int host_errno = sr_rt_capture_host_errno();
    if (result != 0 && guest_output != NULL)
        memcpy(guest_output, output, (result + 1U) * sizeof(*output));
    free(format); free(output);
    multibyte_result(frame, result, host_errno);
}

/* Bionic ARM atomics_arm.c (Android 4.4 through 11): old-value inc/dec/swap,
 * cmpxchg returns 0/1, full barriers even on cmpxchg failure. Unsigned words
 * preserve ARM wraparound without signed C overflow. Never copy to a staging
 * cell or emulate with a private mutex: translated exclusive instructions and
 * other native users must observe the same atomic object. */
static void dispatch_atomic(struct sr_marshal_frame *frame, uint32_t operation) {
    if (frame == NULL || frame->status != 0) return;
    unsigned index = operation == SR_MARSHAL_OP_ATOMIC_CMPXCHG ? 2 :
                     operation == SR_MARSHAL_OP_ATOMIC_SWAP ? 1 : 0;
    uint32_t address = frame->core[index];
    if (address == 0 || (address & 3U) ||
        !sr_hle_window_valid(frame->window, address, 4, false) ||
        !sr_hle_window_valid(frame->window, address, 4, true) ||
        ((uintptr_t)(frame->window + address) & 3U)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    uint32_t *word = (uint32_t *)(frame->window + address);
    uint32_t result;
    switch (operation) {
    case SR_MARSHAL_OP_ATOMIC_CMPXCHG: {
        uint32_t expected = frame->core[0];
        result = !__atomic_compare_exchange_n(word, &expected, frame->core[1], 0,
                                               __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        break;
    }
    case SR_MARSHAL_OP_ATOMIC_DEC:
        result = __atomic_fetch_sub(word, 1U, __ATOMIC_SEQ_CST); break;
    case SR_MARSHAL_OP_ATOMIC_INC:
        result = __atomic_fetch_add(word, 1U, __ATOMIC_SEQ_CST); break;
    case SR_MARSHAL_OP_ATOMIC_SWAP:
        result = __atomic_exchange_n(word, frame->core[0], __ATOMIC_SEQ_CST); break;
    default: fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    frame->result[0] = result;
    frame->result[1] = 0;
}

/* Native libc results in heap, static or TLS storage outside the window.
 * strdup/realpath(NULL) results are guest-heap owned (guest free releases
 * them); getenv/setlocale results are interned per distinct value and stay
 * valid; inet_ntoa/basename reuse one fixed per-thread buffer, as Bionic. */
struct interned_string {
    struct interned_string *next;
    uint32_t guest, size;
    char text[];
};
static struct interned_string *interned_strings;
static pthread_mutex_t interned_lock = PTHREAD_MUTEX_INITIALIZER;

static uint32_t intern_string(struct sr_marshal_frame *frame, const char *text) {
    size_t length = strnlen(text, RETURN_STRING_LIMIT);
    if (length == RETURN_STRING_LIMIT) { fail(frame, SR_TRAP_WINDOW_RANGE); return 0; }
    uint32_t size = (uint32_t)length + 1, guest = 0;
    pthread_mutex_lock(&interned_lock);
    for (struct interned_string *at = interned_strings; at && !guest; at = at->next)
        if (at->size == size && memcmp(at->text, text, size) == 0) guest = at->guest;
    if (!guest) {
        struct interned_string *entry = malloc(sizeof(*entry) + size);
        uint32_t copy = entry ? sr_rt_heap_malloc(size) : 0;
        if (copy && sr_rt_window_writable(copy, size)) {
            memcpy(entry->text, text, size);
            memcpy((uint8_t *)sr_rt_window_base() + copy, text, size);
            entry->guest = copy; entry->size = size;
            entry->next = interned_strings; interned_strings = entry;
            guest = copy;
        } else {
            if (copy) sr_rt_heap_free(copy);
            free(entry);
        }
    }
    pthread_mutex_unlock(&interned_lock);
    if (!guest) fail(frame, SR_TRAP_WINDOW_RANGE);
    return guest;
}

static uint32_t guest_heap_string(const char *text, size_t size) {
    uint32_t copy = size <= UINT32_MAX ? sr_rt_heap_malloc(size) : 0;
    if (copy && sr_rt_window_writable(copy, (uint32_t)size))
        memcpy((uint8_t *)sr_rt_window_base() + copy, text, size);
    else if (copy) { sr_rt_heap_free(copy); copy = 0; }
    return copy;
}

/* Bionic's POSIX basename (libgen.h). The bridge builds with _GNU_SOURCE, whose
 * basename has different trailing-slash results, so this is computed here. */
static const char *posix_basename(const char *path, char output[PATH_MAX]) {
    if (path == NULL || *path == 0) return ".";
    const char *end = path + strlen(path) - 1;
    while (end > path && *end == '/') --end;
    if (end == path && *end == '/') return "/";
    const char *start = end;
    while (start > path && start[-1] != '/') --start;
    size_t length = (size_t)(end - start) + 1;
    if (length + 1 > PATH_MAX) { errno = ENAMETOOLONG; return NULL; }
    memcpy(output, start, length); output[length] = 0;
    return output;
}

static void dispatch_host_result(struct sr_marshal_frame *frame, uint32_t operation) {
    const char *text = NULL;
    uint32_t path_guest = operation == SR_MARSHAL_OP_SETLOCALE ? frame->core[1] : frame->core[0];
    if (operation != SR_MARSHAL_OP_INET_NTOA && operation != SR_MARSHAL_OP_DLERROR) {
        if (path_guest == 0 && (operation == SR_MARSHAL_OP_STRDUP ||
                                operation == SR_MARSHAL_OP_GETENV)) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return;   /* Bionic faults */
        }
        text = sr_rt_marshal_guest_pointer(frame, path_guest, 0, 1);
    }
    if (frame->status) return;
    int saved;
    if (!libc_errno_begin(frame, &saved)) return;
    uint32_t result = 0;
    const char *native = NULL;
    char buffer[PATH_MAX];
    switch (operation) {
    case SR_MARSHAL_OP_STRDUP: {
        result = guest_heap_string(text, strlen(text) + 1);
        if (!result) errno = ENOMEM;
        break;
    }
    case SR_MARSHAL_OP_REALPATH:
        native = SR_HOST_CALL(realpath)(text, buffer);
        if (native != NULL && native != buffer) {
            errno = saved; fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
        }
        break;
    case SR_MARSHAL_OP_GETENV: native = SR_HOST_CALL(getenv)(text); break;
    case SR_MARSHAL_OP_SETLOCALE:
        native = SR_HOST_CALL(setlocale)((int32_t)frame->core[0], text); break;
    case SR_MARSHAL_OP_INET_NTOA: {
        struct in_addr address = {.s_addr = frame->core[0]};
        native = SR_HOST_CALL(inet_ntoa)(address); break;
    }
    case SR_MARSHAL_OP_BASENAME: native = posix_basename(text, buffer); break;
    case SR_MARSHAL_OP_DLERROR: native = SR_HOST_CALL(dlerror)(); break;
    default: errno = saved; fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    int result_errno = errno;
    errno = saved;
    if (native != NULL) {
        switch (operation) {
        case SR_MARSHAL_OP_REALPATH: {
            size_t size = strlen(native) + 1;
            if (frame->core[1] == 0) {
                result = guest_heap_string(native, size);
                if (!result) result_errno = ENOMEM;
            } else {
                void *destination = guest_span(frame, frame->core[1], size, 1);
                if (frame->status) return;
                memcpy(destination, native, size);
                result = frame->core[1];
            }
            break;
        }
        case SR_MARSHAL_OP_GETENV:
        case SR_MARSHAL_OP_SETLOCALE: result = intern_string(frame, native); break;
        case SR_MARSHAL_OP_INET_NTOA: result = stage_string_sized(frame, native, 2, 16); break;
        case SR_MARSHAL_OP_BASENAME: result = stage_string_sized(frame, native, 3, PATH_MAX); break;
        case SR_MARSHAL_OP_DLERROR: result = stage_string_sized(frame, native, 4, PATH_MAX); break;
        }
        if (frame->status) return;
    }
    frame->result[0] = result; frame->result[1] = 0;
    sr_rt_marshal_sync_errno(frame, result_errno);
}

#include "sr_marshal_printf.inc"
#include "sr_marshal_scanf.inc"
#include "sr_marshal_zlib.inc"

static void marshal_dispatch(struct sr_marshal_frame *frame, uint32_t operation) {
    if (frame == NULL) return;
    struct sr_hle_frame hle = hle_frame(frame);
    int status = 0;
    switch (operation) {
    case SR_MARSHAL_OP_COMPRESS:
    case SR_MARSHAL_OP_UNCOMPRESS:
    case SR_MARSHAL_OP_CRC32:
    case SR_MARSHAL_OP_GET_CRC_TABLE:
    case SR_MARSHAL_OP_GZOPEN:
    case SR_MARSHAL_OP_GZGETS:
    case SR_MARSHAL_OP_GZCLOSE:
    case SR_MARSHAL_OP_INFLATE_INIT2:
    case SR_MARSHAL_OP_INFLATE:
    case SR_MARSHAL_OP_INFLATE_END:
    case SR_MARSHAL_OP_INFLATE_RESET:
    case SR_MARSHAL_OP_DEFLATE_INIT2:
    case SR_MARSHAL_OP_DEFLATE:
    case SR_MARSHAL_OP_DEFLATE_RESET:
    case SR_MARSHAL_OP_DEFLATE_END:
        dispatch_zlib(frame, operation); return;
    case SR_MARSHAL_OP_VFSCANF:
    case SR_MARSHAL_OP_SVFSCANF:
        dispatch_vfscanf(frame, operation); return;
    case SR_MARSHAL_OP_VFPRINTF:
        dispatch_vfprintf(frame); return;
    case SR_MARSHAL_OP_FGETWLN:
    case SR_MARSHAL_OP_FPARSELN:
    case SR_MARSHAL_OP_FILENO:
        dispatch_stdio_owned(frame, operation); return;
    case SR_MARSHAL_OP_ASSERT:
        dispatch_assert(frame); return;
    case SR_MARSHAL_OP_SIGPROCMASK:
        dispatch_sigprocmask(frame); return;
    case SR_MARSHAL_OP_BSD_SIGNAL:
        dispatch_bsd_signal(frame); return;
    case SR_MARSHAL_OP_GMTIME:
    case SR_MARSHAL_OP_LOCALTIME:
    case SR_MARSHAL_OP_LOCALTIME_R:
    case SR_MARSHAL_OP_MKTIME:
        dispatch_time_record(frame, operation); return;
    case SR_MARSHAL_OP_UTIMES:
        dispatch_utimes(frame); return;
    case SR_MARSHAL_OP_STRDUP:
    case SR_MARSHAL_OP_REALPATH:
    case SR_MARSHAL_OP_GETENV:
    case SR_MARSHAL_OP_SETLOCALE:
    case SR_MARSHAL_OP_INET_NTOA:
    case SR_MARSHAL_OP_BASENAME:
    case SR_MARSHAL_OP_DLERROR:
        dispatch_host_result(frame, operation); return;
    case SR_MARSHAL_OP_SYSTEM_PROPERTY_GET:
        dispatch_system_property(frame); return;
    case SR_MARSHAL_OP_SYSINFO:
    case SR_MARSHAL_OP_UNAME:
        dispatch_system_record(frame, operation); return;
    case SR_MARSHAL_OP_GETIFADDRS:
    case SR_MARSHAL_OP_FREEIFADDRS:
    case SR_MARSHAL_OP_GETDOMAINNAME:
    case SR_MARSHAL_OP_CAPGET:
        dispatch_system_query(frame, operation); return;
    case SR_MARSHAL_OP_RECVFROM:
    case SR_MARSHAL_OP_SENDTO:
        dispatch_socket_payload(frame, operation == SR_MARSHAL_OP_RECVFROM); return;
    case SR_MARSHAL_OP_GETHOSTNAME:
    case SR_MARSHAL_OP_GETPID:
    case SR_MARSHAL_OP_ISATTY:
    case SR_MARSHAL_OP_SCHED_YIELD:
    case SR_MARSHAL_OP_SYSCONF:
    case SR_MARSHAL_OP_PAUSE:
    case SR_MARSHAL_OP_PROCESS_EXIT:
        dispatch_process(frame, operation); return;
    case SR_MARSHAL_OP_OPENDIR:
    case SR_MARSHAL_OP_READDIR:
    case SR_MARSHAL_OP_CLOSEDIR:
        dispatch_directory(frame, operation); return;
    case SR_MARSHAL_OP_ACCESS:
    case SR_MARSHAL_OP_CHDIR:
    case SR_MARSHAL_OP_FTRUNCATE:
    case SR_MARSHAL_OP_LSTAT:
    case SR_MARSHAL_OP_RMDIR:
        dispatch_filesystem(frame, operation); return;
    case SR_MARSHAL_OP_ATOMIC_CMPXCHG:
    case SR_MARSHAL_OP_ATOMIC_DEC:
    case SR_MARSHAL_OP_ATOMIC_INC:
    case SR_MARSHAL_OP_ATOMIC_SWAP:
        dispatch_atomic(frame, operation); return;
    case SR_MARSHAL_OP_GL_GET_STRING:
    case SR_MARSHAL_OP_GL_MAP_BUFFER_OES:
    case SR_MARSHAL_OP_GL_UNMAP_BUFFER_OES:
    case SR_MARSHAL_OP_GL_GET_BUFFER_POINTER_OES:
    case SR_MARSHAL_OP_GL_BUFFER_DATA:
    case SR_MARSHAL_OP_GL_DELETE_BUFFERS:
    case SR_MARSHAL_OP_GL_BUFFER_DATA_TRACKED:
    case SR_MARSHAL_OP_GL_BUFFER_SUB_DATA:
        if (sr_marshal_gl_dispatch) sr_marshal_gl_dispatch(frame, operation);
        else fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
        return;
    case SR_MARSHAL_OP_ACCEPT:
    case SR_MARSHAL_OP_BIND:
    case SR_MARSHAL_OP_CONNECT:
    case SR_MARSHAL_OP_GETPEERNAME:
    case SR_MARSHAL_OP_GETSOCKNAME:
        dispatch_sockaddr(frame, operation); return;
    case SR_MARSHAL_OP_EGL_GET_CONFIGS:
        dispatch_egl_get_configs(frame); return;
    case SR_MARSHAL_OP_ANATIVEWINDOW_LOCK:
        dispatch_window_lock(frame); return;
    case SR_MARSHAL_OP_ANATIVEWINDOW_UNLOCK_AND_POST:
        dispatch_window_post(frame); return;
    case SR_MARSHAL_OP_GL_SHADER_SOURCE:
        dispatch_gl_shader_source(frame); return;
    case SR_MARSHAL_OP_FGETS:
        dispatch_fgets(frame); return;
    case SR_MARSHAL_OP_FREAD:
        dispatch_fread_write(frame, 0); return;
    case SR_MARSHAL_OP_FWRITE:
        dispatch_fread_write(frame, 1); return;
    case SR_MARSHAL_OP_FREEADDRINFO:
        dispatch_freeaddrinfo(frame); return;
    case SR_MARSHAL_OP_GETADDRINFO:
        dispatch_getaddrinfo(frame); return;
    case SR_MARSHAL_OP_GETHOSTBYADDR: {
        if (frame->core[1] > MARSHAL_GRAPH_LIMIT ||
            (frame->core[1] != 0 &&
             !sr_rt_window_readable(frame->core[0], frame->core[1]))) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return;
        }
        errno = 0;
        struct hostent *host = SR_HOST_CALL(gethostbyaddr)(frame->window + frame->core[0],
                                             (socklen_t)frame->core[1],
                                             (int)frame->core[2]);
        int host_errno = sr_rt_capture_host_errno();
        frame->result[0] = marshal_hostent(frame, host); frame->result[1] = 0;
        if (frame->status == 0) sr_rt_marshal_sync_errno(frame, host_errno);
        return;
    }
    case SR_MARSHAL_OP_GETHOSTBYNAME: {
        const char *name = sr_rt_marshal_guest_pointer(frame, frame->core[0], 0, 1);
        if (frame->status != 0) return;
        errno = 0;
        struct hostent *host = SR_HOST_CALL(gethostbyname)(name);
        int host_errno = sr_rt_capture_host_errno();
        frame->result[0] = marshal_hostent(frame, host); frame->result[1] = 0;
        if (frame->status == 0) sr_rt_marshal_sync_errno(frame, host_errno);
        return;
    }
    case SR_MARSHAL_OP_GETPWUID: {
        errno = 0;
        struct passwd *host = SR_HOST_CALL(getpwuid)((uid_t)frame->core[0]);
        int host_errno = sr_rt_capture_host_errno();
        frame->result[0] = marshal_passwd(frame, host); frame->result[1] = 0;
        if (frame->status == 0) sr_rt_marshal_sync_errno(frame, host_errno);
        return;
    }
    case SR_MARSHAL_OP_CLOCK_GETTIME:
        status = sr_hle_clock_gettime32(&hle, (int)frame->core[0], frame->core[1]);
        hle.result[0] = (uint32_t)status; hle.result[1] = 0; hle_commit(frame, &hle); return;
    case SR_MARSHAL_OP_GETTIMEOFDAY:
        status = sr_hle_gettimeofday32(&hle, frame->core[0]);
        if (status == 0 && frame->core[1] != 0) {
            if (!sr_rt_window_writable(frame->core[1], 8)) hle.status = SR_TRAP_WINDOW_RANGE;
            else memset(frame->window + frame->core[1], 0, 8);
        }
        hle.result[0] = (uint32_t)status; hle.result[1] = 0; hle_commit(frame, &hle); return;
    case SR_MARSHAL_OP_GMTIME_R:
        status = sr_hle_gmtime_r32(&hle, frame->core[0], frame->core[1]);
        hle.result[0] = status == 0 ? frame->core[1] : 0; hle.result[1] = 0;
        hle_commit(frame, &hle); return;
    case SR_MARSHAL_OP_MBRTOWC:
        dispatch_mbrtowc(frame); return;
    case SR_MARSHAL_OP_SELECT: {
        uint32_t timeout;
        if (frame_stack_u32(frame, 0, &timeout) != 0) return;
        status = sr_hle_select32(&hle, (int)frame->core[0], frame->core[1],
                                 frame->core[2], frame->core[3], timeout);
        hle.result[0] = (uint32_t)status; hle.result[1] = 0; hle_commit(frame, &hle); return;
    }
    case SR_MARSHAL_OP_STRFTIME:
        hle.result[0] = sr_hle_strftime32(&hle, frame->core[0], frame->core[1],
                                          frame->core[2], frame->core[3]);
        hle.result[1] = 0; hle_commit(frame, &hle); return;
    /* LP32 result semantics: EOVERFLOW, 32-bit clamping, 4-byte time_t. */
    case SR_MARSHAL_OP_LSEEK: {
        int32_t offset = -1;
        status = sr_hle_lseek32(&hle, (int)frame->core[0], (int32_t)frame->core[1],
                                (int)frame->core[2], &offset);
        hle.result[0] = status == 0 ? (uint32_t)offset : UINT32_MAX; hle.result[1] = 0;
        hle_commit(frame, &hle); return;
    }
    case SR_MARSHAL_OP_STRTOL:
    case SR_MARSHAL_OP_STRTOUL:
        hle.result[0] = (uint32_t)sr_hle_strtol32(&hle, frame->core[0], frame->core[1],
                                                  (int)frame->core[2],
                                                  operation == SR_MARSHAL_OP_STRTOUL);
        hle.result[1] = 0; hle_commit(frame, &hle); return;
    case SR_MARSHAL_OP_STRTOIMAX:
    case SR_MARSHAL_OP_STRTOUMAX:
        dispatch_integer_parse(frame, operation == SR_MARSHAL_OP_STRTOUMAX); return;
    case SR_MARSHAL_OP_LRAND48:
    case SR_MARSHAL_OP_SRAND48:
        dispatch_random48(frame, operation == SR_MARSHAL_OP_SRAND48); return;
    case SR_MARSHAL_OP_MBRLEN:
        dispatch_mbrlen(frame); return;
    case SR_MARSHAL_OP_MBSRTOWCS:
    case SR_MARSHAL_OP_WCSRTOMBS:
        dispatch_restartable_string(frame, operation == SR_MARSHAL_OP_WCSRTOMBS); return;
    case SR_MARSHAL_OP_WCSCPY:
        dispatch_wcscpy(frame); return;
    case SR_MARSHAL_OP_TIME: {
        int32_t now = -1;
        status = sr_hle_time32(&hle, frame->core[0], &now);
        hle.result[0] = status == 0 ? (uint32_t)now : UINT32_MAX; hle.result[1] = 0;
        hle_commit(frame, &hle); return;
    }
    case SR_MARSHAL_OP_PTHREAD_ATTR_DESTROY:
        status = sr_hle_attr_destroy(frame->core[0]); break;
    case SR_MARSHAL_OP_PTHREAD_ATTR_INIT:
        status = sr_hle_attr_init(frame->core[0]); break;
    case SR_MARSHAL_OP_PTHREAD_ATTR_SETDETACHSTATE:
        status = sr_hle_attr_setdetachstate(frame->core[0], (int)frame->core[1]); break;
    case SR_MARSHAL_OP_PTHREAD_ATTR_SETSTACKSIZE:
        status = sr_hle_attr_setstacksize(frame->core[0], frame->core[1]); break;
    case SR_MARSHAL_OP_PTHREAD_ATTR_GETDETACHSTATE:
    case SR_MARSHAL_OP_PTHREAD_ATTR_GETSTACK: {
        const bool stack = operation == SR_MARSHAL_OP_PTHREAD_ATTR_GETSTACK;
        uint32_t *first, *second = NULL, values[2] = {0};
        int state = 0;
        if (frame_u32(frame, frame->core[1], 1, &first) != 0 ||
            (stack && frame_u32(frame, frame->core[2], 1, &second) != 0)) return;
        status = stack ? sr_hle_attr_getstack(frame->core[0], &values[0], &values[1]) :
                         sr_hle_attr_getdetachstate(frame->core[0], &state);
        if (!stack) values[0] = (uint32_t)state;
        if (status == 0) memcpy(first, &values[0], sizeof(*first));
        if (status == 0 && stack) memcpy(second, &values[1], sizeof(*second));
        break;
    }
    case SR_MARSHAL_OP_PTHREAD_GETATTR_NP:
        status = sr_hle_getattr_np(frame->core[0], frame->core[1]); break;
    case SR_MARSHAL_OP_MEMALIGN: {
        /* The block belongs to the guest heap, so the game can free() it. */
        uint64_t alignment = 8;
        while (alignment < frame->core[0]) alignment *= 2;
        errno = 0;
        frame->result[0] = sr_rt_heap_memalign(alignment, frame->core[1]);
        frame->result[1] = 0;
        if (frame->result[0] == 0) sr_rt_marshal_sync_errno(frame, errno);
        return;
    }
    case SR_MARSHAL_OP_SIGSUSPEND: {
        uint32_t *mask;
        if (frame_u32(frame, frame->core[0], 0, &mask) != 0) return;
        status = sr_hle_sigsuspend(*mask);
        frame->result[0] = UINT32_MAX; frame->result[1] = 0;
        sr_rt_marshal_sync_errno(frame, status);
        return;
    }
    case SR_MARSHAL_OP_PTHREAD_COND_INIT:
    case SR_MARSHAL_OP_PTHREAD_COND_DESTROY:
    case SR_MARSHAL_OP_PTHREAD_COND_SIGNAL:
    case SR_MARSHAL_OP_PTHREAD_COND_BROADCAST: {
        uint32_t *word = pthread_word(frame, frame->core[0]);
        enum sr_hle_cond_action action =
            operation == SR_MARSHAL_OP_PTHREAD_COND_INIT ? SR_HLE_COND_INIT :
            operation == SR_MARSHAL_OP_PTHREAD_COND_DESTROY ? SR_HLE_COND_DESTROY :
            operation == SR_MARSHAL_OP_PTHREAD_COND_SIGNAL ? SR_HLE_COND_SIGNAL :
            SR_HLE_COND_BROADCAST;
        status = word ? sr_hle_cond_word(frame->core[0], word, action, frame->core[1]) : EINVAL;
        break;
    }
    case SR_MARSHAL_OP_PTHREAD_COND_TIMEDWAIT:
    case SR_MARSHAL_OP_PTHREAD_COND_WAIT: {
        uint32_t *cond = pthread_word(frame, frame->core[0]);
        uint32_t *mutex = pthread_word(frame, frame->core[1]);
        if (!cond || !mutex) { status = EINVAL; break; }
        struct timespec deadline, *when = NULL;
        if (operation == SR_MARSHAL_OP_PTHREAD_COND_TIMEDWAIT) {
            if (sr_hle_timespec_to_host(&hle, frame->core[2], &deadline) != 0) {
                hle_commit(frame, &hle); return;
            }
            when = &deadline;
        }
        status = sr_hle_cond_wait_words(frame->core[0], cond, frame->core[1], mutex, when);
        break;
    }
    case SR_MARSHAL_OP_PTHREAD_GETSPECIFIC:
        frame->result[0] = sr_hle_pthread_getspecific(frame->core[0]);
        frame->result[1] = 0; return;
    case SR_MARSHAL_OP_PTHREAD_SELF:
        frame->result[0] = sr_rt_hle_pthread_self(); frame->result[1] = 0;
        if (!frame->result[0]) fail(frame, SR_TRAP_HANDLE_INVALID);
        return;
    case SR_MARSHAL_OP_PTHREAD_EXIT: {
        if (frame->status != 0) return;
        int saved = errno;
        /* Thread results are opaque ARM32 values, as in create/join. A mod
         * hook may return despite the public noreturn prototype: trap then. */
        void (*terminate)(void *) = (void (*)(void *))SR_HOST_CALL(pthread_exit);
        terminate((void *)(uintptr_t)frame->core[0]);
        errno = saved;
        fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    case SR_MARSHAL_OP_PTHREAD_DETACH: {
        if (frame->status != 0) return;
        int saved = errno;
        status = sr_hle_pthread_detach(frame->core[0]);
        errno = saved;
        if (status < 0) fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
        pthread_result(frame, status); return;
    }
    case SR_MARSHAL_OP_PTHREAD_JOIN: {
        uint32_t result = 0;
        status = sr_hle_pthread_join(frame->core[0], frame->core[1] ? &result : NULL);
        if (status == 0 && frame->core[1] != 0) {
            uint32_t *out;
            if (frame_u32(frame, frame->core[1], 1, &out) != 0) return;
            memcpy(out, &result, sizeof(result));
        }
        break;
    }
    case SR_MARSHAL_OP_PTHREAD_KEY_CREATE: {
        uint32_t *out;
        if (frame_u32(frame, frame->core[0], 1, &out) != 0) return;
        status = sr_hle_pthread_key_create(out, frame->core[1]); break;
    }
    case SR_MARSHAL_OP_PTHREAD_KEY_DELETE:
        status = sr_hle_pthread_key_delete(frame->core[0]); break;
    case SR_MARSHAL_OP_PTHREAD_KILL:
        status = sr_hle_pthread_kill(frame->core[0], (int)frame->core[1]); break;
    case SR_MARSHAL_OP_PTHREAD_MUTEX_INIT:
    case SR_MARSHAL_OP_PTHREAD_MUTEX_DESTROY:
    case SR_MARSHAL_OP_PTHREAD_MUTEX_LOCK:
    case SR_MARSHAL_OP_PTHREAD_MUTEX_TRYLOCK:
    case SR_MARSHAL_OP_PTHREAD_MUTEX_UNLOCK: {
        uint32_t *word = pthread_word(frame, frame->core[0]);
        enum sr_hle_mutex_action action =
            operation == SR_MARSHAL_OP_PTHREAD_MUTEX_INIT ? SR_HLE_MUTEX_INIT :
            operation == SR_MARSHAL_OP_PTHREAD_MUTEX_DESTROY ? SR_HLE_MUTEX_DESTROY :
            operation == SR_MARSHAL_OP_PTHREAD_MUTEX_LOCK ? SR_HLE_MUTEX_LOCK :
            operation == SR_MARSHAL_OP_PTHREAD_MUTEX_TRYLOCK ? SR_HLE_MUTEX_TRYLOCK :
            SR_HLE_MUTEX_UNLOCK;
        status = word ? sr_hle_mutex_word(frame->core[0], word, action, frame->core[1]) : EINVAL;
        break;
    }
    case SR_MARSHAL_OP_PTHREAD_MUTEXATTR_INIT:
        status = sr_hle_mutexattr_init(frame->core[0]); break;
    case SR_MARSHAL_OP_PTHREAD_MUTEXATTR_DESTROY: {
        if (frame->status != 0) return;
        /* The native side record owns the attribute. Bionic's observable
         * guest effect is an output-only, four-byte -1, even on LP64 hosts. */
        int saved = errno;
        uint32_t *output;
        if (frame_u32(frame, frame->core[0], 1, &output) != 0) {
            errno = saved; return;
        }
        status = sr_hle_mutexattr_destroy(frame->core[0]);
        if (status < 0) fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
        else if (status == 0 && frame_u32(frame, frame->core[0], 1, &output) == 0) {
            const uint32_t destroyed = UINT32_MAX;
            memcpy(output, &destroyed, sizeof(destroyed));
        }
        errno = saved;
        pthread_result(frame, status); return;
    }
    case SR_MARSHAL_OP_PTHREAD_MUTEXATTR_SETTYPE:
        status = sr_hle_mutexattr_settype(frame->core[0], (int)frame->core[1]); break;
    case SR_MARSHAL_OP_PTHREAD_ONCE: {
        uint32_t *word = pthread_word(frame, frame->core[0]);
        status = word ? sr_hle_once_word(frame->core[0], word, frame->core[1]) : EINVAL;
        break;
    }
    case SR_MARSHAL_OP_PTHREAD_SETSPECIFIC:
        status = sr_hle_pthread_setspecific(frame->core[0], frame->core[1]); break;
    case SR_MARSHAL_OP_POLL:
        dispatch_poll(frame); return;
    case SR_MARSHAL_OP_QSORT:
        dispatch_qsort(frame); return;
    case SR_MARSHAL_OP_RECVMSG:
        dispatch_message(frame, 1); return;
    case SR_MARSHAL_OP_SEM_DESTROY:
        status = sr_hle_sem_destroy(frame->core[0]); break;
    case SR_MARSHAL_OP_SEM_INIT:
        status = sr_hle_sem_init(frame->core[0], (int)frame->core[1], frame->core[2]); break;
    case SR_MARSHAL_OP_SEM_POST:
        status = sr_hle_sem_post(frame->core[0]); break;
    case SR_MARSHAL_OP_SEM_WAIT:
        status = sr_hle_sem_wait(frame->core[0]); break;
    case SR_MARSHAL_OP_SEM_TRYWAIT:
        status = sr_hle_sem_trywait(frame->core[0]); break;
    case SR_MARSHAL_OP_SEM_TIMEDWAIT: {
        struct timespec deadline;
        if (sr_hle_timespec_to_host(&hle, frame->core[1], &deadline) != 0) {
            hle_commit(frame, &hle); return;
        }
        status = sr_hle_sem_timedwait(frame->core[0], &deadline); break;
    }
    case SR_MARSHAL_OP_SEM_GETVALUE: {
        uint32_t *output;
        int value = 0;
        if (frame_u32(frame, frame->core[1], 1, &output) != 0) return;
        status = sr_hle_sem_getvalue(frame->core[0], &value);
        if (status == 0) memcpy(output, &value, sizeof(value));
        break;
    }
    case SR_MARSHAL_OP_SENDMSG:
        dispatch_message(frame, 0); return;
    case SR_MARSHAL_OP_SETVBUF:
        dispatch_setvbuf(frame); return;
    case SR_MARSHAL_OP_WRITEV:
        dispatch_writev(frame); return;
    case SR_MARSHAL_OP_WCRTOMB:
        dispatch_wcrtomb(frame); return;
    case SR_MARSHAL_OP_WCSFTIME:
        dispatch_wcsftime(frame); return;
    default:
        fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    if (operation == SR_MARSHAL_OP_SEM_DESTROY || operation == SR_MARSHAL_OP_SEM_INIT ||
        operation == SR_MARSHAL_OP_SEM_POST || operation == SR_MARSHAL_OP_SEM_WAIT ||
        operation == SR_MARSHAL_OP_SEM_TRYWAIT || operation == SR_MARSHAL_OP_SEM_TIMEDWAIT ||
        operation == SR_MARSHAL_OP_SEM_GETVALUE) {
        /* sem_* uses -1/errno, unlike pthread_*'s positive error number. */
        frame->result[0] = status ? UINT32_MAX : 0;
        frame->result[1] = 0;
        if (status) sr_rt_marshal_sync_errno(frame, status);
    } else pthread_result(frame, status);
}

/* Each import's own host function, learned from its handler's first
 * SR_HOST_CALL. While the live import slot still holds it (no mod patched the
 * slot) and this thread has no open scope, the handler calls that function
 * either way, so the call skips the scope and every thread-local access. */
#define SR_MARSHAL_COUNT(name, imported) + 1
static void *import_defaults[1 SR_MARSHAL_IMPORTS(SR_MARSHAL_COUNT)];
#undef SR_MARSHAL_COUNT

#if !defined(__ANDROID__)
static void import_scope_leave(void *scope) {
    sr_hle_import_leave(scope);
}
#endif

void sr_rt_marshal_dispatch_import(struct sr_marshal_frame *frame,
                                    uint32_t operation, void *target) {
    /* Local compatibility owners never enter a native import scope. */
    switch (operation) {
    case SR_MARSHAL_OP_CXX_NEW:
    case SR_MARSHAL_OP_CXX_NEW_ARRAY:
    case SR_MARSHAL_OP_CXX_DELETE:
    case SR_MARSHAL_OP_CXX_DELETE_ARRAY: {
        /* Bionic system new delegates bytes to malloc/free and is fatal on
         * failure. Native process pointers cannot be truncated or copied into
         * a guest allocation. Array cookies/destructors belong to the caller. */
        if (frame == NULL || frame->status) return;
        if (target != NULL) { fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return; }
        int saved = errno;
        if (operation == SR_MARSHAL_OP_CXX_DELETE || operation == SR_MARSHAL_OP_CXX_DELETE_ARRAY) {
            sr_rt_heap_free(frame->core[0]);
            frame->result[0] = frame->result[1] = 0;
        } else {
            uint32_t guest = sr_rt_heap_malloc((uint64_t)frame->core[0]);
            if (guest == 0) fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
            else { frame->result[0] = guest; frame->result[1] = 0; }
        }
        errno = saved;
        return;
    }
    case SR_MARSHAL_OP_ATOMIC_CMPXCHG:
    case SR_MARSHAL_OP_ATOMIC_DEC:
    case SR_MARSHAL_OP_ATOMIC_INC:
    case SR_MARSHAL_OP_ATOMIC_SWAP:
        if (target != NULL) fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
        else dispatch_atomic(frame, operation);
        return;
    }
    const char *symbol;
    switch (operation) {
#define SR_MARSHAL_NAME(name, imported) case SR_MARSHAL_OP_##name: symbol = #imported; break;
        SR_MARSHAL_IMPORTS(SR_MARSHAL_NAME)
#undef SR_MARSHAL_NAME
    default: fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    void *known = __atomic_load_n(&import_defaults[operation], __ATOMIC_RELAXED);
    if (known != NULL && (target == NULL || target == known) && !sr_hle_import_scope_open()) {
        marshal_dispatch(frame, operation);
        return;
    }
    struct sr_host_import_scope scope = {.symbol = symbol, .target = target,
                                         .learned = &import_defaults[operation]};
    sr_hle_import_enter(&scope);
#if !defined(__ANDROID__)
    if (operation == SR_MARSHAL_OP_PTHREAD_DETACH ||
        operation == SR_MARSHAL_OP_PTHREAD_EXIT ||
        operation == SR_MARSHAL_OP_PTHREAD_JOIN ||
        operation == SR_MARSHAL_OP_PTHREAD_KILL) {
        /* Lifetime hooks can cancel a Linux caller. Release both their own
         * claims and the outer import scope, including nested scope stacks. */
        pthread_cleanup_push(import_scope_leave, &scope);
        marshal_dispatch(frame, operation);
        pthread_cleanup_pop(1);
    } else
#endif
    {
        marshal_dispatch(frame, operation);
        sr_hle_import_leave(&scope);
    }
}

void sr_rt_marshal_dispatch(struct sr_marshal_frame *frame, uint32_t operation) {
    sr_rt_marshal_dispatch_import(frame, operation, NULL);
}

static void callback_failed(const char *kind, uint32_t target, int status) {
    sr_rt_log(SR_LOG_ERROR, "%s callback failed: target=0x%08x status=%d", kind, target, status);
    abort();
}

static void dispatch_callback(const char *kind, struct sr_guest_call *call) {
    int status = sr_rt_call_guest(call);
    if (status != SR_CALL_OK) callback_failed(kind, call->target, status);
}

static int call_alooper(struct callback_slot value, int descriptor, int events) {
    struct sr_guest_call call = {
        .target = value.target,
        .arguments = {(uint32_t)descriptor, (uint32_t)events, value.data},
    };
    dispatch_callback("ALooper", &call);
    return (int)call.result[0];
}

static struct callback_slot legacy_callback(unsigned slot) {
    struct callback_slot value;
    pthread_mutex_lock(&callback_lock); value = callback_slots[slot];
    pthread_mutex_unlock(&callback_lock);
    return value;
}

static void call_storage(struct callback_slot value, const char *path, int state) {
    struct sr_marshal_frame frame = {.window = sr_rt_window_base(),
                                     .context = sr_rt_thread_context_current()};
    uint32_t guest_path = path != NULL ? stage_string(&frame, path, 0) : 0;
    if (frame.status != 0) callback_failed("storage path", value.target, (int)frame.status);
    struct sr_guest_call call = {
        .target = value.target,
        .arguments = {guest_path, (uint32_t)state, value.data},
    };
    dispatch_callback("storage", &call);
}

/* The Android APIs return this opaque value verbatim to the callback.
   The guest code address and user data fit in one host word. */
static struct callback_slot unpack_callback(void *data) {
    _Static_assert(sizeof(uintptr_t) == 8, "callback data requires a 64-bit host");
    uint64_t packed = (uintptr_t)data;
    return (struct callback_slot){.target = (uint32_t)(packed >> 32), .data = (uint32_t)packed};
}

static int alooper_callback(int descriptor, int events, void *data) {
    return call_alooper(unpack_callback(data), descriptor, events);
}

static void storage_callback(const char *path, int state, void *data) {
    call_storage(unpack_callback(data), path, state);
}

#define CALLBACK_SLOT(n) \
    static int alooper_##n(int descriptor, int events, void *data) \
        { (void)data; return call_alooper(legacy_callback(n), descriptor, events); } \
    static void storage_##n(const char *path, int state, void *data) \
        { (void)data; call_storage(legacy_callback(n), path, state); }
CALLBACK_SLOT(0) CALLBACK_SLOT(1) CALLBACK_SLOT(2) CALLBACK_SLOT(3)
CALLBACK_SLOT(4) CALLBACK_SLOT(5) CALLBACK_SLOT(6) CALLBACK_SLOT(7)
CALLBACK_SLOT(8) CALLBACK_SLOT(9) CALLBACK_SLOT(10) CALLBACK_SLOT(11)
CALLBACK_SLOT(12) CALLBACK_SLOT(13) CALLBACK_SLOT(14) CALLBACK_SLOT(15)

static int (*const alooper_callbacks[CALLBACK_SLOTS])(int, int, void *) = {
    alooper_0, alooper_1, alooper_2, alooper_3, alooper_4, alooper_5, alooper_6, alooper_7,
    alooper_8, alooper_9, alooper_10, alooper_11, alooper_12, alooper_13, alooper_14, alooper_15,
};
static void (*const storage_callbacks[CALLBACK_SLOTS])(const char *, int, void *) = {
    storage_0, storage_1, storage_2, storage_3, storage_4, storage_5, storage_6, storage_7,
    storage_8, storage_9, storage_10, storage_11, storage_12, storage_13, storage_14, storage_15,
};

static int qsort_callback(const void *left, const void *right) {
    uint8_t *base = sr_rt_window_base();
    uintptr_t a = (uintptr_t)left, b = (uintptr_t)right, low = (uintptr_t)base;
    if (qsort_target == 0 || a < low || b < low || a - low > UINT32_MAX ||
        b - low > UINT32_MAX) callback_failed("qsort", qsort_target, SR_CALL_INDIRECT_MISS);
    struct sr_guest_call call = {
        .target = qsort_target,
        .arguments = {(uint32_t)(a - low), (uint32_t)(b - low)},
    };
    dispatch_callback("qsort", &call);
    return (int)call.result[0];
}

void *sr_rt_marshal_callback_bind(struct sr_marshal_frame *frame,
                                  uint32_t target, uint32_t guest_data,
                                  uint32_t kind) {
    if (target == 0) return NULL;
    if (kind == SR_CALLBACK_QSORT) {
        qsort_target = target;
        return (void *)(uintptr_t)qsort_callback;
    }
    if (kind == (SR_CALLBACK_ALOOPER | SR_CALLBACK_PACKED_DATA))
        return (void *)(uintptr_t)alooper_callback;
    if (kind == (SR_CALLBACK_STORAGE | SR_CALLBACK_PACKED_DATA))
        return (void *)(uintptr_t)storage_callback;
    if (kind != SR_CALLBACK_ALOOPER && kind != SR_CALLBACK_STORAGE) {
        fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return NULL;
    }
    pthread_mutex_lock(&callback_lock);
    unsigned slot;
    for (slot = 0; slot < CALLBACK_SLOTS; ++slot) {
        if (callback_slots[slot].target == target && callback_slots[slot].data == guest_data &&
            callback_slots[slot].kind == kind) break;
        if (callback_slots[slot].target == 0) {
            callback_slots[slot] = (struct callback_slot){target, guest_data, kind}; break;
        }
    }
    pthread_mutex_unlock(&callback_lock);
    if (slot == CALLBACK_SLOTS) {
        fail(frame, SR_TRAP_HANDLE_INVALID); return NULL;
    }
    return kind == SR_CALLBACK_ALOOPER ? (void *)(uintptr_t)alooper_callbacks[slot] :
        (void *)(uintptr_t)storage_callbacks[slot];
}
