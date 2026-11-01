#include "sr_marshal.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

struct handle_entry {
    void *host;
    sr_marshal_handle_cleanup cleanup;
    void *context;
    uint64_t owner;
    uint32_t scope;
    uint16_t kind;
    uint8_t generation;
    uint8_t lifetime;
    uint8_t live;
};

static struct handle_entry handles[SR_MARSHAL_HANDLE_CAPACITY];
/* DIR generations advance independently of other kinds. Retired streams never
 * resurrect after wrap, and exhausted DIR generations do not consume the
 * capacity used by ordinary/JNI/mod handles. */
static uint8_t directory_generations[SR_MARSHAL_HANDLE_CAPACITY];
static pthread_mutex_t handle_lock = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local uint32_t local_scope;
/* Standalone handle consumers may omit the optional time adapter. */
extern void sr_marshal_time_reset(void) __attribute__((weak));
extern void sr_marshal_zlib_reset(void) __attribute__((weak));

/* Caller holds the lock. Preserve the generation and retire before running a
 * destructor: JNI cleanup may reenter runtime services. */
static void retire(struct handle_entry *entry) {
    struct handle_entry old = *entry;
    *entry = (struct handle_entry){.generation = old.generation};
    if (old.cleanup != NULL) {
        pthread_mutex_unlock(&handle_lock);
        old.cleanup(old.context, old.host);
        pthread_mutex_lock(&handle_lock);
    }
}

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
    for (unsigned index = 4; index < SR_MARSHAL_HANDLE_CAPACITY; ++index)
        if (handles[index].live) retire(&handles[index]);
    memset(handles, 0, sizeof(handles));
    memset(directory_generations, 0, sizeof(directory_generations));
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
    if (sr_marshal_time_reset != NULL) sr_marshal_time_reset();
    if (sr_marshal_zlib_reset != NULL) sr_marshal_zlib_reset();
}

uint32_t sr_marshal_handle_create(void *host, enum sr_marshal_handle_kind kind,
                                  enum sr_marshal_lifetime lifetime) {
    return sr_marshal_handle_create_managed(host, kind, lifetime, NULL, NULL);
}

uint32_t sr_marshal_handle_create_managed(void *host, enum sr_marshal_handle_kind kind,
    enum sr_marshal_lifetime lifetime, sr_marshal_handle_cleanup cleanup, void *context) {
    if (host == NULL || kind <= SR_HANDLE_INVALID || kind > SR_HANDLE_DIR ||
        lifetime < SR_LIFETIME_BORROWED || lifetime > SR_LIFETIME_PROCESS) return 0;
    if (cleanup != NULL &&
        (lifetime != SR_LIFETIME_JNI_LOCAL && lifetime != SR_LIFETIME_JNI_GLOBAL &&
         !(kind == SR_HANDLE_DIR && lifetime == SR_LIFETIME_OWNED))) return 0;
    pthread_mutex_lock(&handle_lock);
    uint32_t result = 0;
    /* Borrowing preserves resource identity. JNI references have distinct
       scopes/refcounts and must never participate in this interning rule. */
    if (lifetime == SR_LIFETIME_BORROWED) {
        for (unsigned index = 1; index < SR_MARSHAL_HANDLE_CAPACITY; ++index) {
            const struct handle_entry *entry = &handles[index];
            if (entry->live && entry->host == host && entry->kind == kind &&
                (entry->lifetime == SR_LIFETIME_BORROWED ||
                 entry->lifetime == SR_LIFETIME_OWNED || entry->lifetime == SR_LIFETIME_PROCESS)) {
                result = token(index, entry->generation);
                break;
            }
        }
    }
    /* Next-fit with wrapping generations: a long session recycles slots forever,
       and a stale token only aliases after the whole table turned over 255 times. */
    static unsigned cursor = 4;
    for (unsigned step = 4; step < SR_MARSHAL_HANDLE_CAPACITY; ++step) {
        if (result) break;
        unsigned index = cursor;
        cursor = cursor + 1 < SR_MARSHAL_HANDLE_CAPACITY ? cursor + 1 : 4;
        if (!handles[index].live) {
            /* DIR ownership must never resurrect a stale stream after wrap.
             * Older handle families retain their existing recycling contract. */
            if (kind == SR_HANDLE_DIR && directory_generations[index] == UINT8_MAX) continue;
            uint8_t generation = kind == SR_HANDLE_DIR ? ++directory_generations[index] :
                (uint8_t)(handles[index].generation % UINT8_MAX + 1U);
            handles[index] = (struct handle_entry){
                .host = host, .owner = current_owner(), .scope = local_scope,
                .cleanup = cleanup, .context = context,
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

uint32_t sr_marshal_handle_find(void *host, enum sr_marshal_handle_kind kind) {
    if (host == NULL) return 0;
    uint32_t result = 0;
    pthread_mutex_lock(&handle_lock);
    for (unsigned index = 1; index < SR_MARSHAL_HANDLE_CAPACITY; ++index) {
        const struct handle_entry *entry = &handles[index];
        if (entry->live && entry->host == host && entry->kind == kind &&
            (entry->lifetime == SR_LIFETIME_BORROWED ||
             entry->lifetime == SR_LIFETIME_OWNED || entry->lifetime == SR_LIFETIME_PROCESS)) {
            result = token(index, entry->generation); break;
        }
    }
    pthread_mutex_unlock(&handle_lock);
    return result;
}

/* Native destruction revokes every spelling of the same resource, including
   aliases made before an owning token or a game-visible view existed. */
void sr_marshal_handle_forget(void *host, enum sr_marshal_handle_kind kind) {
    if (host == NULL) return;
    pthread_mutex_lock(&handle_lock);
    for (unsigned index = 1; index < SR_MARSHAL_HANDLE_CAPACITY; ++index) {
        struct handle_entry *entry = &handles[index];
        if (entry->live && entry->host == host && entry->kind == kind) {
            retire(entry);
        }
    }
    pthread_mutex_unlock(&handle_lock);
}

static int release(uint32_t guest, enum sr_marshal_handle_kind kind,
    enum sr_marshal_lifetime lifetime, sr_marshal_handle_cleanup fallback, void *context) {
    unsigned index, generation;
    if (decode(guest, &index, &generation) != 0) return -1;
    pthread_mutex_lock(&handle_lock);
    struct handle_entry *entry = &handles[index];
    int status = -1;
    if (entry->live && entry->generation == generation && entry->kind == kind &&
        entry->lifetime != SR_LIFETIME_PROCESS && (lifetime == 0 || entry->lifetime == lifetime)) {
        /* An earlier borrowed alias may predate the owning token. Revoke it
           when the resource is released, without merging owning/JNI refs. */
        if (entry->lifetime == SR_LIFETIME_OWNED || entry->lifetime == SR_LIFETIME_BORROWED) {
            for (unsigned alias = 4; alias < SR_MARSHAL_HANDLE_CAPACITY; ++alias) {
                struct handle_entry *borrow = &handles[alias];
                if (borrow != entry && borrow->live && borrow->host == entry->host &&
                    borrow->kind == kind && borrow->lifetime == SR_LIFETIME_BORROWED) {
                    borrow->host = NULL; borrow->owner = 0; borrow->scope = 0;
                    borrow->kind = 0; borrow->lifetime = 0; borrow->live = 0;
                }
            }
        }
        if (entry->cleanup == NULL) { entry->cleanup = fallback; entry->context = context; }
        retire(entry);
        status = 0;
    }
    pthread_mutex_unlock(&handle_lock);
    return status;
}

int sr_marshal_handle_release(uint32_t guest, enum sr_marshal_handle_kind kind) {
    return release(guest, kind, 0, NULL, NULL);
}

int sr_marshal_handle_release_jni(uint32_t guest, enum sr_marshal_handle_kind kind,
    enum sr_marshal_lifetime lifetime, sr_marshal_handle_cleanup fallback, void *context) {
    if (lifetime != SR_LIFETIME_JNI_LOCAL && lifetime != SR_LIFETIME_JNI_GLOBAL) return -1;
    return release(guest, kind, lifetime, fallback, context);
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
            retire(entry);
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
