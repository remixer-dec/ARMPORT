#include "sr_marshal.h"
#include "sr_hle_internal.h"

#include <errno.h>
#include <netdb.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <wchar.h>
#if defined(__ANDROID__)
#include <android/log.h>
#endif

#define CALLBACK_SLOTS 16U
#define RETURN_STRING_LIMIT (UINT32_C(1) << 20)

/* Error text must not overwrite a mounted path retained by guest code. */
static _Thread_local uint32_t return_string_guest[2];
static _Thread_local uint32_t return_string_capacity[2];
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

static uint32_t stage_string(struct sr_marshal_frame *frame, const char *text, unsigned channel) {
    size_t length = strnlen(text, RETURN_STRING_LIMIT);
    if (length == RETURN_STRING_LIMIT) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    uint32_t required = (uint32_t)length + 1;
    if (required > return_string_capacity[channel]) {
        uint32_t resized = sr_rt_heap_realloc(return_string_guest[channel], required);
        if (resized == 0) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
        }
        return_string_guest[channel] = resized;
        return_string_capacity[channel] = required;
    }
    if (!sr_rt_window_writable(return_string_guest[channel], required)) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
    }
    memcpy((uint8_t *)sr_rt_window_base() + return_string_guest[channel], text, required);
    return return_string_guest[channel];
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

static uint32_t guest_initializer(struct sr_marshal_frame *frame, uint32_t guest) {
    uint32_t *value;
    if (frame_u32(frame, guest, 0, &value) != 0) return 0;
    uint32_t result;
    memcpy(&result, value, sizeof(result));
    return result;
}

static void pthread_result(struct sr_marshal_frame *frame, int status) {
    frame->result[0] = (uint32_t)status; frame->result[1] = 0;
}

#define MARSHAL_GRAPH_LIMIT (UINT32_C(1) << 20)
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
    size_t aliases = 0, addresses = 0, total = 20, name_length;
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
    put_u32(bytes + 0, host->h_name != NULL ? hostent_storage.guest + (uint32_t)cursor : 0);
    put_u32(bytes + 4, hostent_storage.guest + (uint32_t)alias_table);
    put_u32(bytes + 8, (uint32_t)host->h_addrtype);
    put_u32(bytes + 12, (uint32_t)host->h_length);
    put_u32(bytes + 16, hostent_storage.guest + (uint32_t)address_table);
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

static uint32_t marshal_passwd(struct sr_marshal_frame *frame,
                               const struct passwd *host) {
    if (host == NULL) return 0;
    const char *strings[] = {host->pw_name, host->pw_passwd, host->pw_gecos,
                             host->pw_dir, host->pw_shell};
    size_t lengths[5], total = 28;
    for (size_t index = 0; index < 5; ++index)
        if (bounded_length(strings[index], &lengths[index]) != 0 ||
            size_add(&total, lengths[index]) != 0) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return 0;
        }
    uint8_t *bytes = thread_storage_reserve(frame, &passwd_storage, total);
    if (bytes == NULL) return 0;
    memset(bytes, 0, total);
    put_u32(bytes + 8, (uint32_t)host->pw_uid); put_u32(bytes + 12, (uint32_t)host->pw_gid);
    static const unsigned offsets[] = {0, 4, 16, 20, 24};
    size_t cursor = 28;
    for (size_t index = 0; index < 5; ++index) {
        if (strings[index] != NULL) {
            put_u32(bytes + offsets[index], passwd_storage.guest + (uint32_t)cursor);
            memcpy(bytes + cursor, strings[index], lengths[index]); cursor += lengths[index];
        }
    }
    return passwd_storage.guest;
}

struct guest_addrinfo32 {
    int32_t flags, family, socktype, protocol;
    uint32_t address_length, address, canonical_name, next;
};
_Static_assert(sizeof(struct guest_addrinfo32) == 32, "ARM32 addrinfo layout");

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
    if (frame->status == 0) sr_rt_marshal_sync_errno(frame, host_errno);
}

static void dispatch_sockaddr(struct sr_marshal_frame *frame, uint32_t operation) {
    errno = 0;
    if (operation == SR_MARSHAL_OP_BIND || operation == SR_MARSHAL_OP_CONNECT) {
        socklen_t length = (socklen_t)frame->core[2];
        void *address = guest_span(frame, frame->core[1], length, 0);
        if (frame->status != 0) return;
        int result = operation == SR_MARSHAL_OP_BIND ?
            SR_HOST_CALL(bind)((int)frame->core[0], address, length) :
            SR_HOST_CALL(connect)((int)frame->core[0], address, length);
        syscall_result(frame, result, sr_rt_capture_host_errno()); return;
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
    int result;
    if (operation == SR_MARSHAL_OP_ACCEPT)
        result = SR_HOST_CALL(accept)((int)frame->core[0], address, guest_length ? &length : NULL);
    else if (operation == SR_MARSHAL_OP_GETPEERNAME)
        result = SR_HOST_CALL(getpeername)((int)frame->core[0], address, guest_length ? &length : NULL);
    else
        result = SR_HOST_CALL(getsockname)((int)frame->core[0], address, guest_length ? &length : NULL);
    int host_errno = sr_rt_capture_host_errno();
    if (guest_length != NULL) {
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
    errno = 0;
    ssize_t result = SR_HOST_CALL(writev)((int)frame->core[0], vectors, (int)count);
    int host_errno = sr_rt_capture_host_errno();
    free(vectors); syscall_result(frame, result, host_errno);
}

struct guest_msghdr32 {
    uint32_t name, name_length, vectors, vector_count;
    uint32_t control, control_length;
    int32_t flags;
};
_Static_assert(sizeof(struct guest_msghdr32) == 28, "ARM32 msghdr layout");

static void dispatch_message(struct sr_marshal_frame *frame, int receive) {
    struct guest_msghdr32 *guest = guest_span(frame, frame->core[1], sizeof(*guest), receive);
    if (guest == NULL) return;
    struct guest_msghdr32 input;
    memcpy(&input, guest, sizeof(input));
    struct iovec *vectors = marshal_iovecs(frame, input.vectors, input.vector_count, receive);
    void *name = input.name_length == 0 ? NULL :
        guest_span(frame, input.name, input.name_length, receive);
    void *control = input.control_length == 0 ? NULL :
        guest_span(frame, input.control, input.control_length, receive);
    if (frame->status != 0) { free(vectors); return; }
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_name = name; message.msg_namelen = (socklen_t)input.name_length;
    message.msg_iov = vectors; message.msg_iovlen = input.vector_count;
    message.msg_control = control; message.msg_controllen = input.control_length;
    message.msg_flags = input.flags;
    errno = 0;
    ssize_t result = receive ? SR_HOST_CALL(recvmsg)((int)frame->core[0], &message, (int)frame->core[2]) :
                               SR_HOST_CALL(sendmsg)((int)frame->core[0], &message, (int)frame->core[2]);
    int host_errno = sr_rt_capture_host_errno();
    if (receive && result >= 0) {
        if (message.msg_namelen > UINT32_MAX || message.msg_controllen > UINT32_MAX) {
            result = -1; host_errno = EOVERFLOW;
        } else {
            input.name_length = (uint32_t)message.msg_namelen;
            input.control_length = (uint32_t)message.msg_controllen;
            input.flags = message.msg_flags;
            memcpy(guest, &input, sizeof(input));
        }
    }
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
    errno = 0;
    int result = SR_HOST_CALL(poll)(descriptors, count, (int)frame->core[2]);
    syscall_result(frame, result, sr_rt_capture_host_errno());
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

static FILE *resolve_file(struct sr_marshal_frame *frame, uint32_t guest) {
    FILE *file = sr_rt_marshal_file_resolve(frame, guest);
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
    FILE *file = resolve_file(frame, frame->core[3]);
    size_t bytes;
    if (file == NULL || buffer_product(frame, frame->core[1], frame->core[2], &bytes) != 0)
        return;
    void *buffer = bytes == 0 ? NULL : guest_span(frame, frame->core[0], bytes, !write);
    if (frame->status != 0) return;
    errno = 0;
    size_t result = write ? SR_HOST_CALL(fwrite)(buffer, frame->core[1], frame->core[2], file) :
                            SR_HOST_CALL(fread)(buffer, frame->core[1], frame->core[2], file);
    int host_errno = sr_rt_capture_host_errno();
    if (result > UINT32_MAX) { result = UINT32_MAX; host_errno = EOVERFLOW; }
    sr_rt_marshal_file_sync(frame, frame->core[3]);
    frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    if (frame->status == 0) sr_rt_marshal_sync_errno(frame, host_errno);
}

static void dispatch_fgets(struct sr_marshal_frame *frame) {
    FILE *file = resolve_file(frame, frame->core[2]);
    int capacity = (int)frame->core[1];
    char *buffer = capacity > 0 ? guest_span(frame, frame->core[0], (size_t)capacity, 1) : NULL;
    if (file == NULL || frame->status != 0) return;
    errno = 0;
    char *result = SR_HOST_CALL(fgets)(buffer, capacity, file);
    int host_errno = sr_rt_capture_host_errno();
    sr_rt_marshal_file_sync(frame, frame->core[2]);
    frame->result[0] = result != NULL ? frame->core[0] : 0; frame->result[1] = 0;
    sr_rt_marshal_sync_errno(frame, host_errno);
}

static void dispatch_setvbuf(struct sr_marshal_frame *frame) {
    FILE *file = resolve_file(frame, frame->core[0]);
    char *buffer = frame->core[1] == 0 ? NULL :
        guest_span(frame, frame->core[1], frame->core[3], 1);
    if (file == NULL || frame->status != 0) return;
    errno = 0;
    int result = SR_HOST_CALL(setvbuf)(file, buffer, (int)frame->core[2], frame->core[3]);
    int host_errno = sr_rt_capture_host_errno();
    sr_rt_marshal_file_sync(frame, frame->core[0]);
    syscall_result(frame, result, host_errno);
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

union aligned_marshal_storage {
    max_align_t alignment;
    uint8_t bytes[128];
};

static mbstate_t *marshal_mbstate_in(struct sr_marshal_frame *frame, uint32_t guest,
                                     union aligned_marshal_storage *storage) {
    if (guest == 0) return NULL;
    _Static_assert(sizeof(mbstate_t) <= 8, "declared mbstate32 target is too small");
    memset(storage, 0, sizeof(*storage));
    if (sr_rt_marshal_wide_in(frame, "mbstate32", guest, storage->bytes, 8) != 0)
        return NULL;
    return (mbstate_t *)(void *)storage->bytes;
}

static void marshal_mbstate_out(struct sr_marshal_frame *frame, uint32_t guest,
                                union aligned_marshal_storage *storage) {
    if (guest != 0 && frame->status == 0)
        (void)sr_rt_marshal_wide_out(frame, "mbstate32", storage->bytes, 8, guest);
}

static void multibyte_result(struct sr_marshal_frame *frame, size_t result,
                             int host_errno) {
    if (result <= UINT32_MAX) frame->result[0] = (uint32_t)result;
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
    for (uint32_t index = 0; index < MARSHAL_GRAPH_LIMIT / 4U; ++index) {
        uint64_t address = (uint64_t)guest + index * 4U;
        if (address > UINT32_MAX || !sr_rt_window_readable((uint32_t)address, 4)) {
            fail(frame, SR_TRAP_WINDOW_RANGE); return EFAULT;
        }
        uint32_t value; memcpy(&value, frame->window + (uint32_t)address, 4);
        if (value == 0) { *units = (size_t)index + 1U; return 0; }
    }
    fail(frame, SR_TRAP_WINDOW_RANGE); return EOVERFLOW;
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

static void marshal_dispatch(struct sr_marshal_frame *frame, uint32_t operation) {
    if (frame == NULL) return;
    struct sr_hle_frame hle = hle_frame(frame);
    int status = 0;
    uint32_t initializer;
    switch (operation) {
    case SR_MARSHAL_OP_ACCEPT:
    case SR_MARSHAL_OP_BIND:
    case SR_MARSHAL_OP_CONNECT:
    case SR_MARSHAL_OP_GETPEERNAME:
    case SR_MARSHAL_OP_GETSOCKNAME:
        dispatch_sockaddr(frame, operation); return;
    case SR_MARSHAL_OP_EGL_GET_CONFIGS:
        dispatch_egl_get_configs(frame); return;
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
    case SR_MARSHAL_OP_PTHREAD_COND_BROADCAST:
        initializer = guest_initializer(frame, frame->core[0]);
        if (frame->status != 0) return;
        status = sr_hle_cond_signal(frame->core[0], initializer, 1); break;
    case SR_MARSHAL_OP_PTHREAD_COND_DESTROY:
        status = sr_hle_cond_destroy(frame->core[0]); break;
    case SR_MARSHAL_OP_PTHREAD_COND_INIT:
        status = sr_hle_cond_init(frame->core[0], frame->core[1]); break;
    case SR_MARSHAL_OP_PTHREAD_COND_SIGNAL:
        initializer = guest_initializer(frame, frame->core[0]);
        if (frame->status != 0) return;
        status = sr_hle_cond_signal(frame->core[0], initializer, 0); break;
    case SR_MARSHAL_OP_PTHREAD_COND_TIMEDWAIT: {
        uint32_t cond_init = guest_initializer(frame, frame->core[0]);
        uint32_t mutex_init = guest_initializer(frame, frame->core[1]);
        struct timespec deadline;
        if (frame->status != 0 ||
            sr_hle_timespec_to_host(&hle, frame->core[2], &deadline) != 0) {
            hle_commit(frame, &hle); return;
        }
        status = sr_hle_cond_wait(frame->core[0], cond_init, frame->core[1],
                                  mutex_init, &deadline); break;
    }
    case SR_MARSHAL_OP_PTHREAD_COND_WAIT: {
        uint32_t cond_init = guest_initializer(frame, frame->core[0]);
        uint32_t mutex_init = guest_initializer(frame, frame->core[1]);
        if (frame->status != 0) return;
        status = sr_hle_cond_wait(frame->core[0], cond_init, frame->core[1],
                                  mutex_init, NULL); break;
    }
    case SR_MARSHAL_OP_PTHREAD_GETSPECIFIC:
        frame->result[0] = sr_hle_pthread_getspecific(frame->core[0]);
        frame->result[1] = 0; return;
    case SR_MARSHAL_OP_PTHREAD_SELF:
        frame->result[0] = sr_rt_hle_pthread_self(); frame->result[1] = 0;
        if (!frame->result[0]) fail(frame, SR_TRAP_HANDLE_INVALID);
        return;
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
    case SR_MARSHAL_OP_PTHREAD_MUTEX_DESTROY:
        status = sr_hle_mutex_destroy(frame->core[0]); break;
    case SR_MARSHAL_OP_PTHREAD_MUTEX_INIT:
        status = sr_hle_mutex_init(frame->core[0], frame->core[1]); break;
    case SR_MARSHAL_OP_PTHREAD_MUTEX_LOCK:
    case SR_MARSHAL_OP_PTHREAD_MUTEX_TRYLOCK:
    case SR_MARSHAL_OP_PTHREAD_MUTEX_UNLOCK:
        initializer = guest_initializer(frame, frame->core[0]);
        if (frame->status != 0) return;
        status = operation == SR_MARSHAL_OP_PTHREAD_MUTEX_LOCK ?
            sr_hle_mutex_lock(frame->core[0], initializer) :
            operation == SR_MARSHAL_OP_PTHREAD_MUTEX_TRYLOCK ?
            sr_hle_mutex_trylock(frame->core[0], initializer) :
            sr_hle_mutex_unlock(frame->core[0], initializer);
        break;
    case SR_MARSHAL_OP_PTHREAD_MUTEXATTR_INIT:
        status = sr_hle_mutexattr_init(frame->core[0]); break;
    case SR_MARSHAL_OP_PTHREAD_MUTEXATTR_SETTYPE:
        status = sr_hle_mutexattr_settype(frame->core[0], (int)frame->core[1]); break;
    case SR_MARSHAL_OP_PTHREAD_ONCE:
        status = sr_hle_once(frame->core[0], frame->core[1]); break;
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
        operation == SR_MARSHAL_OP_SEM_POST || operation == SR_MARSHAL_OP_SEM_WAIT) {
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

void sr_rt_marshal_dispatch_import(struct sr_marshal_frame *frame,
                                    uint32_t operation, void *target) {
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
    marshal_dispatch(frame, operation);
    sr_hle_import_leave(&scope);
}

void sr_rt_marshal_dispatch(struct sr_marshal_frame *frame, uint32_t operation) {
    sr_rt_marshal_dispatch_import(frame, operation, NULL);
}

static int call_alooper(unsigned slot, int descriptor, int events) {
    struct callback_slot value;
    pthread_mutex_lock(&callback_lock); value = callback_slots[slot];
    pthread_mutex_unlock(&callback_lock);
    struct sr_guest_call call = {
        .target = value.target,
        .arguments = {(uint32_t)descriptor, (uint32_t)events, value.data},
    };
    return sr_rt_call_guest(&call) == SR_CALL_OK ? (int)call.result[0] : 0;
}

static void call_storage(unsigned slot, const char *path, int state) {
    struct callback_slot value;
    pthread_mutex_lock(&callback_lock); value = callback_slots[slot];
    pthread_mutex_unlock(&callback_lock);
    struct sr_marshal_frame frame = {.window = sr_rt_window_base(),
                                     .context = sr_rt_thread_context_current()};
    uint32_t guest_path = path != NULL ? stage_string(&frame, path, 0) : 0;
    if (frame.status != 0) return;
    struct sr_guest_call call = {
        .target = value.target,
        .arguments = {guest_path, (uint32_t)state, value.data},
    };
    (void)sr_rt_call_guest(&call);
}

#define CALLBACK_SLOT(n) \
    static int alooper_##n(int descriptor, int events, void *data) \
        { (void)data; return call_alooper(n, descriptor, events); } \
    static void storage_##n(const char *path, int state, void *data) \
        { (void)data; call_storage(n, path, state); }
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
        b - low > UINT32_MAX) return 0;
    struct sr_guest_call call = {
        .target = qsort_target,
        .arguments = {(uint32_t)(a - low), (uint32_t)(b - low)},
    };
    return sr_rt_call_guest(&call) == SR_CALL_OK ? (int)call.result[0] : 0;
}

void *sr_rt_marshal_callback_bind(struct sr_marshal_frame *frame,
                                  uint32_t target, uint32_t guest_data,
                                  uint32_t kind) {
    if (target == 0) return NULL;
    if (kind == SR_CALLBACK_QSORT) {
        qsort_target = target;
        return (void *)(uintptr_t)qsort_callback;
    }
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
