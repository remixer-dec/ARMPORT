#include "sr_marshal.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

struct handle_entry {
    void *host;
    uint64_t owner;
    uint32_t scope;
    uint16_t kind;
    uint8_t generation;
    uint8_t lifetime;
    uint8_t live;
};

static struct handle_entry handles[SR_MARSHAL_HANDLE_CAPACITY];
static pthread_mutex_t handle_lock = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local uint32_t local_scope;

static uint64_t current_owner(void) {
    pthread_t self = pthread_self();
    uint64_t value = 0;
    memcpy(&value, &self, sizeof(self) < sizeof(value) ? sizeof(self) : sizeof(value));
    return value;
}

static uint32_t token(unsigned index, unsigned generation) {
    return SR_MARSHAL_HANDLE_MAGIC |
        ((generation << SR_MARSHAL_HANDLE_GENERATION_SHIFT) &
         SR_MARSHAL_HANDLE_GENERATION_MASK) | index;
}

static int decode(uint32_t guest, unsigned *index, unsigned *generation) {
    if ((guest & UINT32_C(0xff000000)) != SR_MARSHAL_HANDLE_MAGIC) return -1;
    *index = guest & SR_MARSHAL_HANDLE_INDEX_MASK;
    *generation = (guest & SR_MARSHAL_HANDLE_GENERATION_MASK) >>
        SR_MARSHAL_HANDLE_GENERATION_SHIFT;
    return *index > 0 && *index < SR_MARSHAL_HANDLE_CAPACITY && *generation != 0 ? 0 : -1;
}

void sr_marshal_handles_reset(void) {
    pthread_mutex_lock(&handle_lock);
    memset(handles, 0, sizeof(handles));
    /* Generation zero is never encoded.  Prebound stdio tokens are process
       handles and occupy stable slots 1..3. */
    for (unsigned index = 1; index <= 3; ++index) {
        handles[index].host = index == 1 ? stdin : index == 2 ? stdout : stderr;
        handles[index].kind = SR_HANDLE_FILE;
        handles[index].generation = 1;
        handles[index].lifetime = SR_LIFETIME_PROCESS;
        handles[index].live = 1;
    }
    pthread_mutex_unlock(&handle_lock);
    local_scope = 0;
}

uint32_t sr_marshal_handle_create(void *host, enum sr_marshal_handle_kind kind,
                                  enum sr_marshal_lifetime lifetime) {
    if (host == NULL || kind <= SR_HANDLE_INVALID || kind > SR_HANDLE_PASSWD ||
        lifetime < SR_LIFETIME_BORROWED || lifetime > SR_LIFETIME_PROCESS) return 0;
    pthread_mutex_lock(&handle_lock);
    uint32_t result = 0;
    for (unsigned index = 4; index < SR_MARSHAL_HANDLE_CAPACITY; ++index) {
        if (!handles[index].live && handles[index].generation < UINT8_MAX) {
            uint8_t generation = (uint8_t)(handles[index].generation + 1U);
            handles[index] = (struct handle_entry){
                .host = host, .owner = current_owner(), .scope = local_scope,
                .kind = (uint16_t)kind, .generation = generation,
                .lifetime = (uint8_t)lifetime, .live = 1,
            };
            result = token(index, generation);
            break;
        }
    }
    pthread_mutex_unlock(&handle_lock);
    return result;
}

void *sr_marshal_handle_resolve(uint32_t guest, enum sr_marshal_handle_kind kind) {
    if (guest == 0) return NULL;
    unsigned index, generation;
    if (decode(guest, &index, &generation) != 0) return NULL;
    pthread_mutex_lock(&handle_lock);
    struct handle_entry *entry = &handles[index];
    void *result = entry->live && entry->generation == generation && entry->kind == kind ?
        entry->host : NULL;
    pthread_mutex_unlock(&handle_lock);
    return result;
}

int sr_marshal_handle_release(uint32_t guest, enum sr_marshal_handle_kind kind) {
    unsigned index, generation;
    if (decode(guest, &index, &generation) != 0) return -1;
    pthread_mutex_lock(&handle_lock);
    struct handle_entry *entry = &handles[index];
    int status = -1;
    if (entry->live && entry->generation == generation && entry->kind == kind &&
        entry->lifetime != SR_LIFETIME_PROCESS) {
        entry->host = NULL; entry->owner = 0; entry->scope = 0;
        entry->kind = 0; entry->lifetime = 0; entry->live = 0;
        status = 0;
    }
    pthread_mutex_unlock(&handle_lock);
    return status;
}

uint32_t sr_marshal_handle_global(uint32_t local, enum sr_marshal_handle_kind kind) {
    void *host = sr_marshal_handle_resolve(local, kind);
    return host == NULL ? 0 : sr_marshal_handle_create(host, kind, SR_LIFETIME_JNI_GLOBAL);
}

void sr_marshal_local_frame_push(void) {
    if (local_scope != UINT32_MAX) ++local_scope;
}

void sr_marshal_local_frame_pop(void) {
    if (local_scope == 0) return;
    const uint64_t owner = current_owner();
    pthread_mutex_lock(&handle_lock);
    for (unsigned index = 4; index < SR_MARSHAL_HANDLE_CAPACITY; ++index) {
        struct handle_entry *entry = &handles[index];
        if (entry->live && entry->lifetime == SR_LIFETIME_JNI_LOCAL &&
            entry->owner == owner && entry->scope >= local_scope) {
            entry->host = NULL; entry->owner = 0; entry->scope = 0;
            entry->kind = 0; entry->lifetime = 0; entry->live = 0;
        }
    }
    pthread_mutex_unlock(&handle_lock);
    --local_scope;
}

uint32_t sr_marshal_stdio_handle(unsigned descriptor) {
    return descriptor < 3 ? token(descriptor + 1, 1) : 0;
}

size_t sr_marshal_handle_live_count(void) {
    size_t result = 0;
    pthread_mutex_lock(&handle_lock);
    for (unsigned index = 1; index < SR_MARSHAL_HANDLE_CAPACITY; ++index)
        result += handles[index].live != 0;
    pthread_mutex_unlock(&handle_lock);
    return result;
}
