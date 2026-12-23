#include "sr_hle_internal.h"
#include "sr_fp_status.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>

#define SR_SIDE_SHARDS 64U
#define SR_SIDE_BUCKETS 64U
#define SR_GUEST_KEYS 128U
#define SR_GUEST_THREADS 256U
#define SR_SIGNAL_LIMIT 64
/* Android's ARM32 pthread contract has an 8 KiB minimum. Host stack
 * requirements belong to the translated execution, not the guest ABI. */
#define SR_GUEST_THREAD_STACK_MIN 8192U

enum side_kind { SIDE_MUTEX = 1, SIDE_ONCE = 2, SIDE_COND = 3,
                 SIDE_ATTR = 4, SIDE_MUTEXATTR = 5 };
struct side_object {
    struct side_object *next;
    uint32_t guest;
    uint32_t kind;
    uint32_t state, token;
    bool ready;
    bool destroying;
    uint32_t users;
    pthread_t creator;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    pthread_attr_t attr;
    uint32_t stack_low, stack_size;
    pthread_mutexattr_t mutexattr;
    pthread_once_t once;
};

struct side_shard {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    uint32_t next_token;
    struct side_object *buckets[SR_SIDE_BUCKETS];
};

static struct side_shard side_shards[SR_SIDE_SHARDS];
static pthread_once_t side_once = PTHREAD_ONCE_INIT;
static int side_init_error;

static void side_initialize(void) {
    for (unsigned i = 0; i < SR_SIDE_SHARDS; ++i) {
        struct side_shard *shard = &side_shards[i];
        side_init_error = pthread_mutex_init(&shard->lock, NULL);
        if (side_init_error) return;
        side_init_error = pthread_cond_init(&shard->ready, NULL);
        if (side_init_error) {
            pthread_mutex_destroy(&shard->lock);
            return;
        }
    }
}

static uint32_t side_hash(uint32_t guest, enum side_kind kind) {
    uint32_t value = (guest >> 2) ^ ((uint32_t)kind * UINT32_C(0x9e3779b9));
    value ^= value >> 16;
    value *= UINT32_C(0x7feb352d);
    return value ^ (value >> 15);
}

static struct side_shard *side_shard(uint32_t guest, enum side_kind kind) {
    return &side_shards[side_hash(guest, kind) & (SR_SIDE_SHARDS - 1U)];
}

/* Hold the shard lock while reading or updating its address index. */
static struct side_object **side_slot(struct side_shard *shard, uint32_t guest,
                                      enum side_kind kind) {
    unsigned bucket = (side_hash(guest, kind) / SR_SIDE_SHARDS) & (SR_SIDE_BUCKETS - 1U);
    struct side_object **slot = &shard->buckets[bucket];
    while (*slot && ((*slot)->guest != guest || (*slot)->kind != (uint32_t)kind))
        slot = &(*slot)->next;
    return slot;
}

static void side_release(void *opaque) {
    struct side_object *item = opaque;
    struct side_shard *shard = side_shard(item->guest, item->kind);
    pthread_mutex_lock(&shard->lock);
    --item->users;
    pthread_mutex_unlock(&shard->lock);
}

static void side_unlock(void *opaque) {
    pthread_mutex_unlock(opaque);
}

static void side_wait_ready(struct side_shard *shard) {
    pthread_cleanup_push(side_unlock, &shard->lock);
    pthread_cond_wait(&shard->ready, &shard->lock);
    pthread_cleanup_pop(0);
}

static int decode_mutex_initializer(uint32_t value, int *type) {
    switch (value) {
    case 0x0000: *type = PTHREAD_MUTEX_NORMAL; return 0;
    case 0x4000: *type = PTHREAD_MUTEX_RECURSIVE; return 0;
    case 0x8000: *type = PTHREAD_MUTEX_ERRORCHECK; return 0;
    default: return EINVAL;
    }
}

/* Plain process-private mutexes have no native allocation behind the object.
 * An abandoned locked mutex can be dropped once no native operation uses it. */
static int side_destroy_native(struct side_object *item) {
    int saved = errno;
    int status;
    switch (item->kind) {
    case SIDE_MUTEX: status = SR_HOST_CALL(pthread_mutex_destroy)(&item->mutex); break;
    case SIDE_COND: status = SR_HOST_CALL(pthread_cond_destroy)(&item->cond); break;
    case SIDE_ATTR: status = SR_HOST_CALL(pthread_attr_destroy)(&item->attr); break;
    case SIDE_MUTEXATTR: {
        pthread_mutexattr_t snapshot = item->mutexattr;
        status = SR_HOST_CALL(pthread_mutexattr_destroy)(&item->mutexattr);
        if (status) item->mutexattr = snapshot;
        break;
    }
    default: status = EINVAL; break;
    }
    errno = saved;
    return status;
}

static struct side_object *side_get_word(uint32_t guest, enum side_kind kind,
                                         uint32_t initializer, uint32_t *word,
                                         bool reset, int *error) {
    *error = EINVAL;
    if (guest == 0) return NULL;
    pthread_once(&side_once, side_initialize);
    if (side_init_error) { *error = side_init_error; return NULL; }
    struct side_shard *shard = side_shard(guest, kind);
    pthread_mutex_lock(&shard->lock);
    for (;;) {
        if (word && !reset) initializer = __atomic_load_n(word, __ATOMIC_ACQUIRE);
        struct side_object *item = *side_slot(shard, guest, kind);
        if (!item) break;
        if (item->destroying) {
            pthread_mutex_unlock(&shard->lock); *error = EBUSY; return NULL;
        }
        if (item->ready) {
            if (reset || (word && item->token != initializer)) {
                if (item->users) {
                    pthread_mutex_unlock(&shard->lock); *error = EBUSY; return NULL;
                }
                item->destroying = true;
                pthread_mutex_unlock(&shard->lock);
                int status = 0;
                if (kind == SIDE_ONCE) status = pthread_mutex_destroy(&item->mutex);
                else status = side_destroy_native(item);
                pthread_mutex_lock(&shard->lock);
                if (status && !(kind == SIDE_MUTEX && status == EBUSY)) {
                    item->destroying = false;
                    pthread_mutex_unlock(&shard->lock); *error = status; return NULL;
                }
                *side_slot(shard, guest, kind) = item->next;
                free(item);
                break;
            }
            ++item->users;
            pthread_mutex_unlock(&shard->lock); *error = 0; return item;
        }
        if (pthread_equal(item->creator, pthread_self())) {
            pthread_mutex_unlock(&shard->lock); *error = EDEADLK; return NULL;
        }
        side_wait_ready(shard);
    }
    struct side_object *created = calloc(1, sizeof(*created));
    if (created == NULL) { pthread_mutex_unlock(&shard->lock); *error = ENOMEM; return NULL; }
    created->guest = guest; created->kind = kind;
    if (word) {
        /* Static initializers occupy the low halfword. This distinct token
         * identifies the native object while the guest storage owns its life. */
        shard->next_token = (shard->next_token % UINT32_C(0x7ffffffe)) + 1;
        created->token = UINT32_C(0x80000000) | shard->next_token;
    }
    created->creator = pthread_self();
    *side_slot(shard, guest, kind) = created;
    /* A native import hook may reenter the game. Reserve identity under the
     * table lock, then invoke user code without holding that internal lock. */
    pthread_mutex_unlock(&shard->lock);
    int status = 0;
    if (kind == SIDE_MUTEX || kind == SIDE_ONCE) {
        pthread_mutexattr_t attribute;
        status = pthread_mutexattr_init(&attribute);
        if (status == 0) {
            int type = PTHREAD_MUTEX_RECURSIVE;
            if (kind == SIDE_MUTEX) status = decode_mutex_initializer(initializer, &type);
            if (status == 0) status = pthread_mutexattr_settype(&attribute, type);
            if (status == 0) status = kind == SIDE_MUTEX ?
                SR_HOST_CALL(pthread_mutex_init)(&created->mutex, &attribute) :
                pthread_mutex_init(&created->mutex, &attribute);
            pthread_mutexattr_destroy(&attribute);
        }
        created->once = (pthread_once_t)PTHREAD_ONCE_INIT;
    }
    if (kind == SIDE_COND) {
        if (initializer != 0) status = EINVAL;
        else status = SR_HOST_CALL(pthread_cond_init)(&created->cond, NULL);
    }
    if (kind == SIDE_ATTR) status = SR_HOST_CALL(pthread_attr_init)(&created->attr);
    if (kind == SIDE_MUTEXATTR) {
        status = SR_HOST_CALL(pthread_mutexattr_init)(&created->mutexattr);
        created->state = PTHREAD_MUTEX_NORMAL;
    }
    if (status == 0 && word) {
        /* A provider hook can revoke the mapping or reenter the guest. */
        if (!sr_rt_window_writable(guest, 4)) status = EFAULT;
        else if (reset) __atomic_store_n(word, created->token, __ATOMIC_RELEASE);
        else if (!__atomic_compare_exchange_n(word, &initializer, created->token, false,
                                              __ATOMIC_RELEASE, __ATOMIC_RELAXED)) status = EAGAIN;
        if (status != 0) {
            if (kind == SIDE_ONCE) pthread_mutex_destroy(&created->mutex);
            else side_destroy_native(created);
        }
    }
    pthread_mutex_lock(&shard->lock);
    if (status != 0) {
        *side_slot(shard, guest, kind) = created->next;
        free(created);
        created = NULL;
    } else {
        created->ready = true;
        created->users = 1;
    }
    pthread_cond_broadcast(&shard->ready);
    pthread_mutex_unlock(&shard->lock);
    *error = status;
    return created;
}

static struct side_object *side_get(uint32_t guest, enum side_kind kind,
                                    uint32_t initializer, int *error) {
    return side_get_word(guest, kind, initializer, NULL, false, error);
}

static struct side_object *mutexattr_acquire(uint32_t guest, int *error) {
    *error = EINVAL;
    if (!guest) return NULL;
    pthread_once(&side_once, side_initialize);
    if (side_init_error) { *error = side_init_error; return NULL; }
    struct side_shard *shard = side_shard(guest, SIDE_MUTEXATTR);
    pthread_mutex_lock(&shard->lock);
    struct side_object *item = *side_slot(shard, guest, SIDE_MUTEXATTR);
    if (item && (!item->ready || item->destroying)) {
        item = NULL;
        *error = EBUSY;
    } else if (item) {
        ++item->users;
        *error = 0;
    }
    pthread_mutex_unlock(&shard->lock);
    return item;
}

static int side_destroy_word(uint32_t guest, enum side_kind kind, uint32_t *word) {
    if (!guest) return EINVAL;
    pthread_once(&side_once, side_initialize);
    if (side_init_error) return side_init_error;
    struct side_shard *shard = side_shard(guest, kind);
    pthread_mutex_lock(&shard->lock);
    struct side_object *item = *side_slot(shard, guest, kind);
    if (!item) {
        pthread_mutex_unlock(&shard->lock);
        return kind == SIDE_MUTEX || kind == SIDE_COND ? 0 : EINVAL;
    }
    if (!item->ready || item->destroying || item->users) {
        pthread_mutex_unlock(&shard->lock);
        return EBUSY;
    }
    bool abandoned = word && __atomic_load_n(word, __ATOMIC_RELAXED) != item->token;
    item->destroying = true;
    pthread_mutex_unlock(&shard->lock);

    /* Import hooks may call back into guest code. The destroying flag keeps
     * this entry reserved while the native operation runs outside the index. */
    int status = side_destroy_native(item);
    pthread_mutex_lock(&shard->lock);
    if (status == EBUSY && kind == SIDE_MUTEX && abandoned) status = 0;
    if (status == 0) {
        if (word && sr_rt_window_writable(guest, 4)) {
            uint32_t token = item->token;
            __atomic_compare_exchange_n(word, &token, 0, false,
                                        __ATOMIC_RELEASE, __ATOMIC_RELAXED);
        }
        *side_slot(shard, guest, kind) = item->next;
        free(item);
    } else {
        item->destroying = false;
    }
    pthread_mutex_unlock(&shard->lock);
    return status;
}

static int side_destroy(uint32_t guest, enum side_kind kind) {
    return side_destroy_word(guest, kind, NULL);
}

typedef int (*side_mutex_operation)(pthread_mutex_t *);

static int run_side_mutex(uint32_t guest, uint32_t initializer, uint32_t *word,
                          side_mutex_operation operation) {
    int status;
    struct side_object *item = side_get_word(guest, SIDE_MUTEX, initializer, word, false, &status);
    if (!item) return status;
    pthread_cleanup_push(side_release, item);
    status = operation(&item->mutex);
    pthread_cleanup_pop(1);
    return status;
}

static int side_init(uint32_t guest, enum side_kind kind, uint32_t initializer) {
    int status;
    struct side_object *item = side_get(guest, kind, initializer, &status);
    if (item) side_release(item);
    return status;
}

int sr_hle_mutex_lock(uint32_t guest_object, uint32_t initializer) {
    return run_side_mutex(guest_object, initializer, NULL, SR_HOST_CALL(pthread_mutex_lock));
}

static int init_side_mutex(uint32_t guest_object, uint32_t guest_attribute, uint32_t *word) {
    uint32_t initializer = 0;
    if (guest_attribute != 0) {
        int error;
        struct side_object *attribute = mutexattr_acquire(guest_attribute, &error);
        if (!attribute) return error;
        uint32_t type = __atomic_load_n(&attribute->state, __ATOMIC_ACQUIRE);
        if (type == PTHREAD_MUTEX_RECURSIVE) initializer = 0x4000;
        else if (type == PTHREAD_MUTEX_ERRORCHECK) initializer = 0x8000;
        side_release(attribute);
    }
    int status;
    struct side_object *item = side_get_word(guest_object, SIDE_MUTEX, initializer, word, true, &status);
    if (item) side_release(item);
    return status;
}

int sr_hle_mutex_init(uint32_t guest_object, uint32_t guest_attribute) {
    return init_side_mutex(guest_object, guest_attribute, NULL);
}

int sr_hle_mutex_word(uint32_t guest, uint32_t *word, enum sr_hle_mutex_action action,
                      uint32_t attribute) {
    switch (action) {
    case SR_HLE_MUTEX_INIT: return init_side_mutex(guest, attribute, word);
    case SR_HLE_MUTEX_DESTROY: return side_destroy_word(guest, SIDE_MUTEX, word);
    case SR_HLE_MUTEX_LOCK: return run_side_mutex(guest, 0, word, SR_HOST_CALL(pthread_mutex_lock));
    case SR_HLE_MUTEX_TRYLOCK: return run_side_mutex(guest, 0, word, SR_HOST_CALL(pthread_mutex_trylock));
    case SR_HLE_MUTEX_UNLOCK: return run_side_mutex(guest, 0, word, SR_HOST_CALL(pthread_mutex_unlock));
    }
    return EINVAL;
}

int sr_hle_mutex_trylock(uint32_t guest_object, uint32_t initializer) {
    return run_side_mutex(guest_object, initializer, NULL, SR_HOST_CALL(pthread_mutex_trylock));
}

int sr_hle_mutex_unlock(uint32_t guest_object, uint32_t initializer) {
    return run_side_mutex(guest_object, initializer, NULL, SR_HOST_CALL(pthread_mutex_unlock));
}

int sr_hle_mutex_destroy(uint32_t guest_object) {
    return side_destroy(guest_object, SIDE_MUTEX);
}

static int wait_side_cond(uint32_t guest_cond, uint32_t cond_initializer, uint32_t *cond_word,
                          uint32_t guest_mutex, uint32_t mutex_initializer, uint32_t *mutex_word,
                          const struct timespec *deadline) {
    int status;
    struct side_object *cond = side_get_word(guest_cond, SIDE_COND, cond_initializer, cond_word, false, &status);
    if (!cond) return status;
    pthread_cleanup_push(side_release, cond);
    struct side_object *mutex = side_get_word(guest_mutex, SIDE_MUTEX, mutex_initializer, mutex_word, false, &status);
    if (mutex) {
        pthread_cleanup_push(side_release, mutex);
        status = deadline ? SR_HOST_CALL(pthread_cond_timedwait)(&cond->cond, &mutex->mutex, deadline) :
                            SR_HOST_CALL(pthread_cond_wait)(&cond->cond, &mutex->mutex);
        pthread_cleanup_pop(1);
    }
    pthread_cleanup_pop(1);
    return status;
}

int sr_hle_cond_wait(uint32_t guest_cond, uint32_t cond_initializer,
                     uint32_t guest_mutex, uint32_t mutex_initializer,
                     const struct timespec *deadline) {
    return wait_side_cond(guest_cond, cond_initializer, NULL, guest_mutex, mutex_initializer, NULL,
                          deadline);
}

int sr_hle_cond_wait_words(uint32_t guest_cond, uint32_t *cond_word,
                           uint32_t guest_mutex, uint32_t *mutex_word,
                           const struct timespec *deadline) {
    return wait_side_cond(guest_cond, 0, cond_word, guest_mutex, 0, mutex_word, deadline);
}

int sr_hle_cond_init(uint32_t guest_object, uint32_t guest_attribute) {
    if (guest_attribute != 0) return ENOTSUP;
    int status = side_destroy(guest_object, SIDE_COND);
    return status ? status : side_init(guest_object, SIDE_COND, 0);
}

static int signal_side_cond(uint32_t guest_object, uint32_t initializer, uint32_t *word,
                            int broadcast) {
    int status;
    struct side_object *item = side_get_word(guest_object, SIDE_COND, initializer, word, false, &status);
    if (!item) return status;
    pthread_cleanup_push(side_release, item);
    status = broadcast ? SR_HOST_CALL(pthread_cond_broadcast)(&item->cond) :
                         SR_HOST_CALL(pthread_cond_signal)(&item->cond);
    pthread_cleanup_pop(1);
    return status;
}

int sr_hle_cond_signal(uint32_t guest_object, uint32_t initializer, int broadcast) {
    return signal_side_cond(guest_object, initializer, NULL, broadcast);
}

int sr_hle_cond_word(uint32_t guest, uint32_t *word, enum sr_hle_cond_action action,
                     uint32_t attribute) {
    switch (action) {
    case SR_HLE_COND_INIT: {
        if (attribute) return ENOTSUP;
        int status;
        struct side_object *item = side_get_word(guest, SIDE_COND, 0, word, true, &status);
        if (item) side_release(item);
        return status;
    }
    case SR_HLE_COND_DESTROY: return side_destroy_word(guest, SIDE_COND, word);
    case SR_HLE_COND_SIGNAL: return signal_side_cond(guest, 0, word, 0);
    case SR_HLE_COND_BROADCAST: return signal_side_cond(guest, 0, word, 1);
    }
    return EINVAL;
}

int sr_hle_cond_destroy(uint32_t guest_object) {
    return side_destroy(guest_object, SIDE_COND);
}

int sr_hle_attr_init(uint32_t guest_object) {
    return side_init(guest_object, SIDE_ATTR, 0);
}

int sr_hle_attr_setdetachstate(uint32_t guest_object, int state) {
    int status;
    struct side_object *item = side_get(guest_object, SIDE_ATTR, 0, &status);
    if (!item) return status;
    status = SR_HOST_CALL(pthread_attr_setdetachstate)(&item->attr, state);
    side_release(item);
    return status;
}

int sr_hle_attr_setstacksize(uint32_t guest_object, uint32_t stack_size) {
    if (stack_size < SR_GUEST_THREAD_STACK_MIN) return EINVAL;
    int status;
    struct side_object *item = side_get(guest_object, SIDE_ATTR, 0, &status);
    if (!item) return status;
    /* Guest frames have a separate stack and native HLE calls need a reserve. */
    size_t host_size = stack_size;
    if (host_size < SR_THREAD_STACK_DEFAULT) host_size = SR_THREAD_STACK_DEFAULT;
    if (host_size < (size_t)PTHREAD_STACK_MIN) host_size = PTHREAD_STACK_MIN;
    status = SR_HOST_CALL(pthread_attr_setstacksize)(&item->attr, host_size);
    if (!status) __atomic_store_n(&item->state, stack_size, __ATOMIC_RELEASE);
    side_release(item);
    return status;
}

int sr_hle_attr_getdetachstate(uint32_t guest_object, int *state) {
    int status;
    struct side_object *item = side_get(guest_object, SIDE_ATTR, 0, &status);
    if (!item) return status;
    status = SR_HOST_CALL(pthread_attr_getdetachstate)(&item->attr, state);
    side_release(item);
    return status;
}

/* The stack is the guest's own. The host stack of the same thread is outside
 * the ARM32 address space and holds no game frames. */
int sr_hle_attr_getstack(uint32_t guest_object, uint32_t *low, uint32_t *size) {
    int status;
    struct side_object *item = side_get(guest_object, SIDE_ATTR, 0, &status);
    if (!item) return status;
    *low = item->stack_low;
    *size = item->stack_size;
    if (*size == 0) {
        *size = __atomic_load_n(&item->state, __ATOMIC_ACQUIRE);
        if (*size == 0) *size = SR_THREAD_STACK_DEFAULT;
    }
    side_release(item);
    return 0;
}

int sr_hle_attr_destroy(uint32_t guest_object) {
    return side_destroy(guest_object, SIDE_ATTR);
}

int sr_hle_mutexattr_init(uint32_t guest_object) {
    return side_init(guest_object, SIDE_MUTEXATTR, 0);
}

int sr_hle_mutexattr_settype(uint32_t guest_object, int type) {
    if (type != PTHREAD_MUTEX_NORMAL && type != PTHREAD_MUTEX_RECURSIVE &&
        type != PTHREAD_MUTEX_ERRORCHECK) return EINVAL;
    int status;
    struct side_object *item = mutexattr_acquire(guest_object, &status);
    if (!item) return status;
    status = SR_HOST_CALL(pthread_mutexattr_settype)(&item->mutexattr, type);
    if (!status) __atomic_store_n(&item->state, (uint32_t)type, __ATOMIC_RELEASE);
    side_release(item);
    return status;
}

int sr_hle_mutexattr_destroy(uint32_t guest_object) {
    return side_destroy(guest_object, SIDE_MUTEXATTR);
}

struct once_call {
    struct once_call *previous;
    uint32_t callback;
    int status;
};
static _Thread_local struct once_call *once_call;

static void once_callback(void) {
    struct sr_guest_call call = {.target = once_call->callback};
    once_call->status = sr_rt_call_guest(&call);
}

static void once_cancel(void *opaque) {
    struct side_object *object = opaque;
    once_call = once_call->previous;
    object->state = 0;
    pthread_mutex_unlock(&object->mutex);
    side_release(object);
}

int sr_hle_once_word(uint32_t guest_object, uint32_t *word, uint32_t guest_callback) {
    int error;
    struct side_object *object = side_get_word(guest_object, SIDE_ONCE, 0, word, false, &error);
    if (object == NULL) return error;
    pthread_mutex_lock(&object->mutex);
    if (object->state == 1) {
        pthread_mutex_unlock(&object->mutex);
        side_release(object);
        return EDEADLK;
    }
    object->state = 1;
    struct once_call call = {.previous = once_call, .callback = guest_callback,
                             .status = SR_CALL_OK};
    once_call = &call;
    int result;
    pthread_cleanup_push(once_cancel, object);
    result = SR_HOST_CALL(pthread_once)(&object->once, once_callback);
    pthread_cleanup_pop(0);
    once_call = call.previous;
    if (call.status != SR_CALL_OK) object->once = (pthread_once_t)PTHREAD_ONCE_INIT;
    object->state = result == 0 && call.status == SR_CALL_OK ? 2 : 0;
    pthread_mutex_unlock(&object->mutex);
    side_release(object);
    if (call.status != SR_CALL_OK)
        sr_hle_log(SR_LOG_ERROR,"HLE pthread_once callback=0x%08x status=%d",guest_callback,call.status);
    return call.status == SR_CALL_OK ? result : EFAULT;
}

int sr_hle_once(uint32_t guest_object, uint32_t guest_callback) {
    return sr_hle_once_word(guest_object, NULL, guest_callback);
}

struct key_record { bool used; pthread_key_t host; uint32_t destructor; };
struct key_value { uint32_t value; uint32_t destructor; };
static struct key_record keys[SR_GUEST_KEYS];
static pthread_mutex_t key_lock = PTHREAD_MUTEX_INITIALIZER;
/* Older standalone HLE consumers may lack the scoped native-TLS entry. */
extern int sr_rt_call_guest_thread_destructor(struct sr_guest_call *) __attribute__((weak));

static void key_destructor(void *opaque) {
    struct key_value *value = opaque;
    if (value == NULL) return;
    if (value->destructor != 0) {
        struct sr_guest_call call = {.target = value->destructor, .arguments = {value->value}};
        if (sr_rt_call_guest_thread_destructor != NULL)
            (void)sr_rt_call_guest_thread_destructor(&call);
        else (void)sr_rt_call_guest(&call);
    }
    free(value);
}

int sr_hle_pthread_key_create(uint32_t *guest_key, uint32_t guest_destructor) {
    if (guest_key == NULL) return EINVAL;
    pthread_mutex_lock(&key_lock);
    int result = EAGAIN;
    for (uint32_t index = 1; index < SR_GUEST_KEYS; ++index) {
        if (!keys[index].used) {
            result = SR_HOST_CALL(pthread_key_create)(&keys[index].host, key_destructor);
            if (result == 0) {
                keys[index].used = true; keys[index].destructor = guest_destructor; *guest_key = index;
            }
            break;
        }
    }
    pthread_mutex_unlock(&key_lock); return result;
}

int sr_hle_pthread_key_delete(uint32_t guest_key) {
    if (guest_key == 0 || guest_key >= SR_GUEST_KEYS) return EINVAL;
    pthread_mutex_lock(&key_lock);
    int result = keys[guest_key].used ? SR_HOST_CALL(pthread_key_delete)(keys[guest_key].host) : EINVAL;
    if (result == 0) memset(&keys[guest_key], 0, sizeof(keys[guest_key]));
    pthread_mutex_unlock(&key_lock); return result;
}

uint32_t sr_hle_pthread_getspecific(uint32_t guest_key) {
    if (guest_key == 0 || guest_key >= SR_GUEST_KEYS || !keys[guest_key].used) return 0;
    struct key_value *value = SR_HOST_CALL(pthread_getspecific)(keys[guest_key].host);
    return value != NULL ? value->value : 0;
}

int sr_hle_pthread_setspecific(uint32_t guest_key, uint32_t guest_value) {
    if (guest_key == 0 || guest_key >= SR_GUEST_KEYS || !keys[guest_key].used) return EINVAL;
    struct key_value *old = pthread_getspecific(keys[guest_key].host);
    if (guest_value == 0) { int status = SR_HOST_CALL(pthread_setspecific)(keys[guest_key].host, NULL); if (!status) free(old); return status; }
    struct key_value *value = malloc(sizeof(*value));
    if (value == NULL) return ENOMEM;
    *value = (struct key_value){guest_value, keys[guest_key].destructor};
    int status = SR_HOST_CALL(pthread_setspecific)(keys[guest_key].host, value);
    if (status != 0) free(value); else free(old);
    return status;
}

/* LP32 tokens identify registry lifetimes, never truncated host pthread_t.
   Joinable records live until join; detached/external records retire at exit.
   Exhausted generations are not recycled into an old observable identity. */
#define THREAD_INDEX_BITS 8U
#define THREAD_INDEX_MASK ((1U << THREAD_INDEX_BITS) - 1U)
#define THREAD_GENERATION_MAX (UINT32_MAX >> THREAD_INDEX_BITS)
struct thread_start {
    uint32_t target, argument, token, stack_size;
    pthread_mutex_t lock;
    pthread_cond_t ready;
    bool started;
    int error;
};
struct thread_use {
    struct thread_use *next;
    uint32_t token;
    pthread_t owner;
};
struct thread_record {
    bool used, detached, external, joining, detaching, exited;
    uint32_t users;
    uint32_t generation;
    pthread_t host;
    pthread_t detach_owner;
    struct thread_use *uses;
};
static struct thread_record threads[SR_GUEST_THREADS];
static pthread_mutex_t thread_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t thread_idle = PTHREAD_COND_INITIALIZER;
static pthread_key_t thread_identity_key;
static pthread_once_t thread_identity_once = PTHREAD_ONCE_INIT;
static int thread_identity_error;

static struct thread_record *thread_find(uint32_t token) {
    uint32_t slot = token & THREAD_INDEX_MASK, generation = token >> THREAD_INDEX_BITS;
    return slot && slot < SR_GUEST_THREADS && generation && threads[slot].used &&
        threads[slot].generation == generation ? &threads[slot] : NULL;
}

static uint32_t thread_reserve(void) {
    for (uint32_t slot = 1; slot < SR_GUEST_THREADS; ++slot) {
        struct thread_record *record = &threads[slot];
        if (!record->used && record->generation < THREAD_GENERATION_MAX) {
            uint32_t generation = record->generation + 1;
            *record = (struct thread_record){.used=true, .generation=generation};
            return generation << THREAD_INDEX_BITS | slot;
        }
    }
    return 0;
}

static void thread_retire(struct thread_record *record) {
    uint32_t generation = record->generation;
    *record = (struct thread_record){.generation=generation};
}

static void thread_identity_exit(void *opaque) {
    uint32_t token = (uint32_t)(uintptr_t)opaque;
    pthread_mutex_lock(&thread_lock);
    struct thread_record *record = thread_find(token);
    if (record) record->exited = true;
    /* A detached native pthread_t stops being valid after exit. Keep this
     * final TLS destructor alive until any already-claimed kill has returned.
     * The condition wait releases the table lock across native mod hooks. */
    while (record && record->detached && record->users) {
        pthread_cond_wait(&thread_idle, &thread_lock);
        record = thread_find(token);
    }
    if (record && record->detached && !record->detaching) thread_retire(record);
    pthread_mutex_unlock(&thread_lock);
}

static void thread_identity_init(void) {
    thread_identity_error = pthread_key_create(&thread_identity_key, thread_identity_exit);
}

uint32_t sr_rt_hle_pthread_self(void) {
    int saved = errno;
    pthread_t self = SR_HOST_CALL(pthread_self)();
    pthread_once(&thread_identity_once, thread_identity_init);
    if (thread_identity_error) { errno = saved; return 0; }
    uint32_t token = (uint32_t)(uintptr_t)pthread_getspecific(thread_identity_key);
    if (!token) {
        pthread_mutex_lock(&thread_lock);
        token = thread_reserve();
        struct thread_record *record = thread_find(token);
        if (record) {
            record->host = self; record->detached = record->external = true;
            if (pthread_setspecific(thread_identity_key, (void *)(uintptr_t)token)) {
                thread_retire(record); token = 0;
            }
        }
        pthread_mutex_unlock(&thread_lock);
    }
    errno = saved; return token;
}

void *sr_rt_hle_thread_current(uint32_t token) {
    pthread_mutex_lock(&thread_lock);
    void *result = thread_find(token);
    pthread_mutex_unlock(&thread_lock);
    return result;
}

static void *thread_entry(void *opaque) {
    struct thread_start *pending = opaque;
    pthread_mutex_lock(&pending->lock);
    const uint32_t target = pending->target, argument = pending->argument;
    const uint32_t token = pending->token;
    int error = pthread_setspecific(thread_identity_key, (void *)(uintptr_t)token);
    struct sr_thread_context *context = NULL;
    if (!error) {
        context = sr_rt_thread_context_create(pending->stack_size + SR_GUEST_TLS_BYTES);
        if (!context) error = errno ? errno : ENOMEM;
    }
    pending->error = error;
    pending->started = true;
    pthread_cond_signal(&pending->ready);
    pthread_mutex_unlock(&pending->lock);
    /* The parent owns pending after publication; never touch it again. */
    if (error) return NULL;
    struct sr_guest_call call = {.target = target, .arguments = {argument}};
    int status = sr_rt_call_guest(&call);
    return status == SR_CALL_OK ? (void *)(uintptr_t)call.result[0] : NULL;
}

static int thread_create(uint32_t *guest_thread, const pthread_attr_t *attribute,
                         uint32_t target, uint32_t argument, uint32_t stack_size) {
    if (!guest_thread || !target) return EINVAL;
    if (!stack_size) stack_size = SR_THREAD_STACK_DEFAULT;
    if (stack_size < SR_GUEST_THREAD_STACK_MIN) return EINVAL;
    if (stack_size > SR_GUEST_STACKS_HI - SR_GUEST_STACKS_LO -
                     SR_WINDOW_GRANULE - SR_GUEST_TLS_BYTES) return EINVAL;
    pthread_once(&thread_identity_once, thread_identity_init);
    if (thread_identity_error) return thread_identity_error;
    int detach_state = PTHREAD_CREATE_JOINABLE;
    int status = attribute ? pthread_attr_getdetachstate(attribute, &detach_state) : 0;
    if (status) return status;
    struct thread_start *start = calloc(1, sizeof(*start));
    if (!start) return ENOMEM;
    status = pthread_mutex_init(&start->lock, NULL);
    if (status) { free(start); return status; }
    status = pthread_cond_init(&start->ready, NULL);
    if (status) { pthread_mutex_destroy(&start->lock); free(start); return status; }
#if !defined(__ANDROID__)
    /* Bionic does not provide pthread cancellation. Linux hosts must not
     * cancel the parent while it owns the child-start handshake. */
    int old_cancel_state;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_cancel_state);
#endif
    pthread_mutex_lock(&start->lock);
    pthread_mutex_lock(&thread_lock);
    uint32_t token = thread_reserve();
    struct thread_record *record = thread_find(token);
    start->target = target; start->argument = argument;
    start->token = token; start->stack_size = stack_size;
    if (record) record->detached = detach_state == PTHREAD_CREATE_DETACHED;
    status = record ? pthread_create(&record->host, attribute, thread_entry, start) : EAGAIN;
    const bool launched = status == 0;
    pthread_t host = launched ? record->host : (pthread_t)0;
    if (status && record) thread_retire(record);
    pthread_mutex_unlock(&thread_lock);
    if (!status) {
        while (!start->started) pthread_cond_wait(&start->ready, &start->lock);
        status = start->error;
    }
    pthread_mutex_unlock(&start->lock);
    pthread_cond_destroy(&start->ready);
    pthread_mutex_destroy(&start->lock);
    free(start);
    if (!status) *guest_thread = token;
    else if (host) {
        if (detach_state == PTHREAD_CREATE_JOINABLE) pthread_join(host, NULL);
        pthread_mutex_lock(&thread_lock);
        record = thread_find(token);
        if (record) thread_retire(record);
        pthread_mutex_unlock(&thread_lock);
    }
#if !defined(__ANDROID__)
    pthread_setcancelstate(old_cancel_state, NULL);
#endif
    return status;
}

/* Shared native-mod service: entry and argument are ARM32 game values.
 * Native code must never call a game entry as a host pthread callback. */
int sr_rt_hle_thread_create(uint32_t *token, uint32_t target,
                             uint32_t stack_size, uint32_t argument) {
    if (!sr_rt_guest_entry(target)) return EINVAL;
    if (stack_size < SR_THREAD_STACK_DEFAULT) stack_size = SR_THREAD_STACK_DEFAULT;
    pthread_attr_t attr;
    int status = pthread_attr_init(&attr);
    if (status) return status;
    size_t host_size = stack_size;
    if (host_size < (size_t)PTHREAD_STACK_MIN) host_size = PTHREAD_STACK_MIN;
    status = pthread_attr_setstacksize(&attr, host_size);
    if (!status) status = thread_create(token, &attr, target, argument, stack_size);
    pthread_attr_destroy(&attr);
    return status;
}

void sr_hle_pthread_create(struct sr_hle_frame *frame) {
    uint32_t *guest_thread = sr_hle_guest(frame, frame->core[0], 4, true);
    if (!guest_thread) return;
    struct side_object *item = NULL;
    uint32_t stack_size = SR_THREAD_STACK_DEFAULT;
    if (frame->core[1]) {
        int error;
        item = side_get(frame->core[1], SIDE_ATTR, 0, &error);
        if (!item) { sr_hle_finish(frame, (uint32_t)error); return; }
        uint32_t requested = __atomic_load_n(&item->state, __ATOMIC_ACQUIRE);
        if (requested) stack_size = requested;
    }
    int status = thread_create(guest_thread, item ? &item->attr : NULL,
                               frame->core[2], frame->core[3], stack_size);
    if (item) side_release(item);
    if (status)
        sr_hle_log(SR_LOG_ERROR,"HLE pthread_create target=0x%08x error=%d",frame->core[2],status);
    sr_hle_finish(frame, (uint32_t)status);
}

/* Only the calling thread can be described: another thread may exit, and its
 * stack be reused, before the caller looks at the answer. */
int sr_hle_getattr_np(uint32_t guest_thread, uint32_t guest_object) {
    const struct sr_thread_context *context = sr_rt_thread_context_current();
    if (context == NULL || guest_thread != sr_rt_hle_pthread_self()) return ESRCH;
    pthread_mutex_lock(&thread_lock);
    const struct thread_record *record = thread_find(guest_thread);
    const int state = record && record->detached ? PTHREAD_CREATE_DETACHED : PTHREAD_CREATE_JOINABLE;
    pthread_mutex_unlock(&thread_lock);
    int status = side_init(guest_object, SIDE_ATTR, 0);
    if (status) return status;
    struct side_object *item = side_get(guest_object, SIDE_ATTR, 0, &status);
    if (!item) return status;
    status = pthread_attr_setdetachstate(&item->attr, state);
    item->stack_low = context->stack_low;
    item->stack_size = context->stack_high - context->stack_low;
    __atomic_store_n(&item->state, item->stack_size, __ATOMIC_RELEASE);
    side_release(item);
    return status;
}

static void thread_join_cancel(void *opaque) {
    uint32_t token = *(uint32_t *)opaque;
    pthread_mutex_lock(&thread_lock);
    struct thread_record *record = thread_find(token);
    if (record) record->joining = false;
    pthread_cond_broadcast(&thread_idle);
    pthread_mutex_unlock(&thread_lock);
}

/* Claimed kills and an in-flight detach still use the native pthread_t. A
 * valid join or detach waits for them rather than failing spuriously. */
#if defined(SR_TEST_EXTRA_CONTRACTS)
extern void sr_test_thread_claim_wait(uint32_t) __attribute__((weak));
#endif
static void thread_claim_wait(uint32_t token) {
#if defined(SR_TEST_EXTRA_CONTRACTS)
    if (sr_test_thread_claim_wait) sr_test_thread_claim_wait(token);
#else
    (void)token;
#endif
    pthread_cond_wait(&thread_idle, &thread_lock);
}
static struct thread_record *thread_wait_unclaimed(uint32_t token, bool detaching) {
    struct thread_record *record = thread_find(token);
    while (record && !record->detached && !record->external && !record->joining &&
           (record->users || (detaching && record->detaching))) {
        pthread_t self = pthread_self();
        if (record->detaching && pthread_equal(record->detach_owner, self)) break;
        struct thread_use *use = record->uses;
        while (use && !pthread_equal(use->owner, self)) use = use->next;
        if (use) break;
        thread_claim_wait(token);
        record = thread_find(token);
    }
    return record;
}

int sr_hle_pthread_join(uint32_t guest_thread, uint32_t *guest_result) {
    pthread_t host;
#if !defined(__ANDROID__)
    int old_cancel_state;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_cancel_state);
#endif
    pthread_mutex_lock(&thread_lock);
    struct thread_record *record = thread_wait_unclaimed(guest_thread, true);
    if (!record) {
        pthread_mutex_unlock(&thread_lock);
#if !defined(__ANDROID__)
        pthread_setcancelstate(old_cancel_state, NULL);
#endif
        return ESRCH;
    }
    if (record->detached || record->external || record->joining || record->detaching || record->users) {
        pthread_mutex_unlock(&thread_lock);
#if !defined(__ANDROID__)
        pthread_setcancelstate(old_cancel_state, NULL);
#endif
        return EINVAL;
    }
    record->joining = true; host = record->host;
    pthread_mutex_unlock(&thread_lock);
    void *result = NULL;
    int status;
    pthread_cleanup_push(thread_join_cancel, &guest_thread);
#if !defined(__ANDROID__)
    pthread_setcancelstate(old_cancel_state, NULL);
#endif
    status = SR_HOST_CALL(pthread_join)(host, &result);
    pthread_cleanup_pop(0);
    pthread_mutex_lock(&thread_lock);
    record = thread_find(guest_thread);
    if (record) { if (!status) thread_retire(record); else record->joining = false; }
    pthread_cond_broadcast(&thread_idle);
    pthread_mutex_unlock(&thread_lock);
    if (!status && guest_result != NULL) *guest_result = (uint32_t)(uintptr_t)result;
    return status;
}

int sr_hle_pthread_detach(uint32_t guest_thread) {
    int saved = errno, status;
#if !defined(__ANDROID__)
    /* The real operation is not a cancellation point. A native hook can be,
     * so defer Linux cancellation until native effect and registry agree. */
    int old_cancel_state;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_cancel_state);
#endif
    pthread_t host = (pthread_t)0;
    pthread_mutex_lock(&thread_lock);
    struct thread_record *record = thread_wait_unclaimed(guest_thread, false);
    if (!record) status = ESRCH;
    else if (record->detached || record->external || record->joining ||
             record->detaching || record->users) status = EINVAL;
    else { record->detaching = true; record->detach_owner = pthread_self(); host = record->host; status = 0; }
    pthread_mutex_unlock(&thread_lock);
    if (!status) {
        status = SR_HOST_CALL(pthread_detach)(host);
        pthread_mutex_lock(&thread_lock);
        record = thread_find(guest_thread);
        /* Exit records the event while the reservation pins this lifetime. */
        if (record) {
            record->detaching = false;
            if (!status) record->detached = true;
            if (record->detached && record->exited) thread_retire(record);
        }
        pthread_cond_broadcast(&thread_idle);
        pthread_mutex_unlock(&thread_lock);
    }
#if !defined(__ANDROID__)
    pthread_setcancelstate(old_cancel_state, NULL);
#endif
    errno = saved;
    return status;
}

static void thread_use_release(void *opaque) {
    struct thread_use *use = opaque;
    pthread_mutex_lock(&thread_lock);
    struct thread_record *record = thread_find(use->token);
    if (record) {
        struct thread_use **at = &record->uses;
        while (*at && *at != use) at = &(*at)->next;
        if (*at) *at = use->next;
        --record->users;
        if (!record->users) pthread_cond_broadcast(&thread_idle);
    }
    pthread_mutex_unlock(&thread_lock);
}

int sr_hle_pthread_kill(uint32_t guest_thread, int signal_number) {
    int saved = errno;
    pthread_t host;
    struct thread_use use = {.token = guest_thread, .owner = pthread_self()};
#if !defined(__ANDROID__)
    int old_cancel_state;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_cancel_state);
#endif
    pthread_mutex_lock(&thread_lock);
    struct thread_record *record = thread_find(guest_thread);
    /* Detach completes promptly; a join is reaping the thread, so its
     * pthread_t may already be gone (the join linearizes first). */
    while (record && record->detaching) {
        if (pthread_equal(record->detach_owner, use.owner)) break;
        thread_claim_wait(guest_thread);
        record = thread_find(guest_thread);
    }
    int status = !record || record->joining ||
        (record->detached && record->exited) ? ESRCH : record->detaching ? EINVAL : 0;
    if (!status) { ++record->users; use.next = record->uses; record->uses = &use; host = record->host; }
    pthread_mutex_unlock(&thread_lock);
    if (!status) {
#if !defined(__ANDROID__)
        pthread_cleanup_push(thread_use_release, &use);
        pthread_setcancelstate(old_cancel_state, NULL);
#endif
        status = SR_HOST_CALL(pthread_kill)(host, signal_number);
#if !defined(__ANDROID__)
        pthread_cleanup_pop(1);
#else
        thread_use_release(&use);
#endif
    }
#if !defined(__ANDROID__)
    else pthread_setcancelstate(old_cancel_state, NULL);
#endif
    errno = saved;
    return status;
}

#define SR_GUEST_SEMAPHORES 1024U
struct sem_record { uint32_t guest; sem_t host; bool used; };
static struct sem_record semaphores[SR_GUEST_SEMAPHORES];
static pthread_mutex_t semaphore_lock = PTHREAD_MUTEX_INITIALIZER;

static struct sem_record *sem_find(uint32_t guest) {
    for (uint32_t index = 0; index < SR_GUEST_SEMAPHORES; ++index)
        if (semaphores[index].used && semaphores[index].guest == guest)
            return &semaphores[index];
    return NULL;
}

int sr_hle_sem_init(uint32_t guest_object, int process_shared, unsigned value) {
    if (guest_object == 0) return EINVAL;
    /* Side-table storage is process-local, never shared guest storage. */
    if (process_shared) return ENOTSUP;
    pthread_mutex_lock(&semaphore_lock);
    if (sem_find(guest_object) != NULL) {
        pthread_mutex_unlock(&semaphore_lock); return EBUSY;
    }
    struct sem_record *slot = NULL;
    for (uint32_t index = 0; index < SR_GUEST_SEMAPHORES; ++index)
        if (!semaphores[index].used) { slot = &semaphores[index]; break; }
    int status = slot == NULL ? ENOMEM : 0;
    if (slot != NULL && SR_HOST_CALL(sem_init)(&slot->host, process_shared, value) != 0) status = errno;
    if (status == 0) { slot->guest = guest_object; slot->used = true; }
    pthread_mutex_unlock(&semaphore_lock);
    return status;
}

int sr_hle_sem_wait(uint32_t guest_object) {
    pthread_mutex_lock(&semaphore_lock);
    struct sem_record *item = sem_find(guest_object);
    pthread_mutex_unlock(&semaphore_lock);
    if (item == NULL) return EINVAL;
    return SR_HOST_CALL(sem_wait)(&item->host) == 0 ? 0 : errno;
}

int sr_hle_sem_post(uint32_t guest_object) {
    pthread_mutex_lock(&semaphore_lock);
    struct sem_record *item = sem_find(guest_object);
    pthread_mutex_unlock(&semaphore_lock);
    return item == NULL ? EINVAL : (SR_HOST_CALL(sem_post)(&item->host) == 0 ? 0 : errno);
}

int sr_hle_sem_destroy(uint32_t guest_object) {
    pthread_mutex_lock(&semaphore_lock);
    struct sem_record *item = sem_find(guest_object);
    int status = item == NULL ? EINVAL : (SR_HOST_CALL(sem_destroy)(&item->host) == 0 ? 0 : errno);
    if (status == 0) memset(item, 0, sizeof(*item));
    pthread_mutex_unlock(&semaphore_lock);
    return status;
}

static sem_t *sem_host(uint32_t guest_object) {
    pthread_mutex_lock(&semaphore_lock);
    struct sem_record *item = sem_find(guest_object);
    pthread_mutex_unlock(&semaphore_lock);
    return item == NULL ? NULL : &item->host;
}

int sr_hle_sem_getvalue(uint32_t guest_object, int *value) {
    sem_t *host = sem_host(guest_object);
    return host == NULL ? EINVAL : SR_HOST_CALL(sem_getvalue)(host, value) == 0 ? 0 : errno;
}

int sr_hle_sem_trywait(uint32_t guest_object) {
    sem_t *host = sem_host(guest_object);
    return host == NULL ? EINVAL : SR_HOST_CALL(sem_trywait)(host) == 0 ? 0 : errno;
}

int sr_hle_sem_timedwait(uint32_t guest_object, const struct timespec *deadline) {
    sem_t *host = sem_host(guest_object);
    return host == NULL ? EINVAL : SR_HOST_CALL(sem_timedwait)(host, deadline) == 0 ? 0 : errno;
}

/* The Android armeabi-v7a userspace struct sigaction: one-word sa_mask
 * (signals 1..32) before sa_flags; not the kernel rt_sigaction layout. */
struct sigaction32 {
    uint32_t handler;
    uint32_t mask;
    uint32_t flags;
    uint32_t restorer;
};
_Static_assert(sizeof(struct sigaction32) == SR_G32_SIGACTION_SIZE &&
               offsetof(struct sigaction32, handler) == SR_G32_SIGACTION_HANDLER &&
               offsetof(struct sigaction32, mask) == SR_G32_SIGACTION_MASK &&
               offsetof(struct sigaction32, flags) == SR_G32_SIGACTION_FLAGS &&
               offsetof(struct sigaction32, restorer) == SR_G32_SIGACTION_RESTORER,
               "ARM32 Bionic sigaction layout");
_Static_assert(SR_JMPBUF_BYTES <= SR_G32_SIGJMP_BUF_SIZE,
               "the inline sigsetjmp record must fit an ARM32 sigjmp_buf");
/* Flags with one meaning on both ABIs that the host action can honour. The
 * runtime's own delivery always uses SA_SIGINFO; SA_ONSTACK would select a
 * host alternate stack the guest never installed; SA_RESTORER is libc's. */
#define GUEST_SIGACTION_FLAGS (SA_RESTART | SA_NODEFER | SA_RESETHAND | \
                               SA_NOCLDSTOP | SA_NOCLDWAIT)
static _Atomic uint32_t guest_handlers[SR_SIGNAL_LIMIT];
static _Atomic uint32_t guest_action_masks[SR_SIGNAL_LIMIT];
static _Atomic uint32_t guest_action_flags[SR_SIGNAL_LIMIT];

/* One ARM32 instruction stores below sp and writes sp back at once; its
   translation stores first (stmdb/vpush sp!, str [sp, #-imm]!), at most this
   far below the sp it has not yet written. */
#define SR_SIGNAL_RED_ZONE 4352U

/* Where a guest handler may build: below the live ARM32 sp. The published sp
   is exact at host boundaries; translated code between them holds the live
   sp in w27. Lower is always safe, since only dead stack lies below. */
static uint32_t guest_signal_base(const struct sr_thread_context *context, const ucontext_t *frame,
                                  uint32_t interrupted) {
    uint32_t sp = context->guest_sp;
    if (frame != NULL) interrupted = (uint32_t)frame->uc_mcontext.regs[27];
    if (interrupted != 0) {
        if (interrupted >= context->stack_low && interrupted < sp) sp = interrupted;
    }
    if (sp < context->stack_low) return 0;
    return sp - context->stack_low > SR_SIGNAL_RED_ZONE + 256U ? sp - SR_SIGNAL_RED_ZONE : sp;
}

/* On ARM32 the kernel stores the interrupted registers on the stack the
   handler runs on, and a garbage collector that stops threads with a signal
   scans them there. The same values live here in host registers, or in the
   native frames between translated code and the interrupted instruction.
   Stores the ones that may be heap pointers below base; returns the new base. */
#define SR_SIGNAL_SAVED_WORDS 1024U
#define SR_SIGNAL_NATIVE_BYTES 65536U

static uint32_t guest_signal_registers(const struct sr_thread_context *context,
                                       const ucontext_t *frame, uint32_t base) {
    const uint32_t bytes = SR_SIGNAL_SAVED_WORDS * 4U;
    if (base < context->stack_low || base - context->stack_low < 4U * bytes) return base;
    const uint32_t bottom = ((base & ~UINT32_C(7)) - bytes);
    if (!sr_rt_window_writable(bottom, bytes)) return base;
    uint32_t *saved = (uint32_t *)((uint8_t *)sr_rt_window_base() + bottom);
    memset(saved, 0, bytes);
    unsigned count = 0;
    for (unsigned i = 0; i <= 26; ++i) {
        const uint64_t value = frame->uc_mcontext.regs[i];
        if (value >= SR_GUEST_HEAP_LO && value < SR_GUEST_HEAP_HI) saved[count++] = (uint32_t)value;
    }
    /* Records lie on this thread's native stack, newest lowest: every frame
       below the oldest one belongs to a call made from translated code. */
    const uintptr_t low = ((uintptr_t)frame->uc_mcontext.sp + 7U) & ~(uintptr_t)7;
    uintptr_t high = low;
    const struct sr_shadow_record *record =
        (const struct sr_shadow_record *)(uintptr_t)context->shadow_stack_pointer;
    while (record != NULL && (uintptr_t)record > high &&
           (uintptr_t)record - low <= SR_SIGNAL_NATIVE_BYTES) {
        high = (uintptr_t)record;
        record = record->link;
    }
    for (uintptr_t at = low; at < high && count < SR_SIGNAL_SAVED_WORDS; at += 8) {
        const uint64_t value = *(const volatile uint64_t *)at;
        if (value >= SR_GUEST_HEAP_LO && value < SR_GUEST_HEAP_HI) saved[count++] = (uint32_t)value;
    }
    return bottom;
}

static void guest_signal_dispatch(uint32_t target, int signal_number,
                                  siginfo_t *info, void *opaque, bool strict, uint32_t interrupted, uint32_t native_fpsr) {
    int saved_errno = errno;
    if (target > 1) {
        uint32_t guest_info = 0;
        struct sr_thread_context *context = sr_rt_thread_context_current();
        uint32_t interrupted_fpscr = 0, interrupted_mode = 0;
        if (context != NULL && (context->reserved0 & SR_FP_STATUS_LAZY) != 0) {
            interrupted_mode = context->reserved0;
            const ucontext_t *frame = (const ucontext_t *)opaque;
            interrupted_fpscr = frame != NULL ? sr_fp_status_signal(context->fpscr_image,
                interrupted_mode, frame->uc_mcontext.__reserved,
                sizeof(frame->uc_mcontext.__reserved)) :
                sr_fp_status_materialized(context->fpscr_image, native_fpsr, interrupted_mode);
            context->fpscr_image = interrupted_fpscr;
            context->reserved0 &= ~(SR_FP_STATUS_LAZY | SR_FP_LANES_CACHED);
        }
        uint32_t base = context != NULL ? guest_signal_base(context, opaque, interrupted) : 0;
        if (base != 0 && opaque != NULL && signal_number != SIGSEGV && signal_number != SIGBUS &&
            signal_number != SIGILL && signal_number != SIGFPE)
            base = guest_signal_registers(context, opaque, base);
        if (context != NULL && base >= context->stack_low + 128) {
            guest_info = (base - 128U) & ~UINT32_C(7);
            if (sr_rt_window_writable(guest_info, 128)) {
                uint8_t *bytes = (uint8_t *)sr_rt_window_base() + guest_info;
                memset(bytes, 0, 128);
                int32_t header[3] = {signal_number, info != NULL ? info->si_errno : 0,
                                     info != NULL ? info->si_code : 0};
                memcpy(bytes, header, sizeof(header));
                if (info != NULL && info->si_addr != NULL) {
                    const uint8_t *address = info->si_addr, *window = sr_rt_window_base();
                    uint32_t fault = address >= window && (uint64_t)(address - window) < (UINT64_C(1) << 32) ?
                        (uint32_t)(address - window) : sr_rt_host_to_guest(address);
                    memcpy(bytes + 12, &fault, sizeof(fault));
                }
            } else guest_info = 0;
        }
        struct sr_guest_call call = {
            .target = target, .arguments = {(uint32_t)signal_number, guest_info, 0}
        };
        /* Marks the host signal frame so a guest siglongjmp out of the
           handler may discard it (SR-C4); exceptions still trap. */
        struct sr_shadow_record delivery = {.kind = SR_SHADOW_SIGNAL};
        uint32_t published = 0;
        if (context != NULL) {
            /* The handler's frame goes below its siginfo block. */
            published = context->guest_sp;
            if (base != 0) context->guest_sp = guest_info != 0 ? guest_info : base & ~UINT32_C(7);
            sr_rt_shadow_push(context, &delivery);
        }
        int callback_status = sr_rt_call_guest(&call);
        if (strict && callback_status != SR_CALL_OK) sr_rt_signal_unsupported((uint32_t)signal_number);
        if (context != NULL) {
            sr_rt_shadow_pop(context, &delivery);
            context->guest_sp = published;
        }
        if (context != NULL && (interrupted_mode & SR_FP_STATUS_LAZY) != 0) {
            /* Normal signal return resumes the interrupted FP environment.
             * A guest longjmp does not reach this restoration. */
            context->fpscr_image = interrupted_fpscr;
            context->reserved0 = interrupted_mode;
        }
    }
    errno = saved_errno;
    if (signal_number == SIGSEGV || signal_number == SIGBUS || signal_number == SIGILL ||
        signal_number == SIGFPE) sr_rt_signal_unsupported((uint32_t)signal_number);
}

static void guest_signal_handler(int signal_number, siginfo_t *info, void *opaque) {
    uint32_t target = signal_number >= 0 && signal_number < SR_SIGNAL_LIMIT ?
        atomic_load_explicit(&guest_handlers[signal_number], memory_order_relaxed) : 0;
    if (signal_number == SIGSEGV || signal_number == SIGBUS || signal_number == SIGILL ||
        signal_number == SIGFPE) {
        /* The game's crash handler may itself stop the process; name the fault
           it was called for first. */
        const mcontext_t *machine = &((const ucontext_t *)opaque)->uc_mcontext;
        const uint32_t pc = sr_rt_host_to_guest((const void *)(uintptr_t)machine->pc);
        const uint8_t *window = sr_rt_window_base(), *fault = info->si_addr;
        const bool inside = fault >= window && (uint64_t)(fault - window) < (UINT64_C(1) << 32);
        sr_hle_log(SR_LOG_ERROR, "signal %d goes to the game's handler 0x%08x: pc=0x%08x lr=0x%08x"
                   " sp=0x%08x fault=%s0x%llx", signal_number, target, pc,
                   (uint32_t)machine->regs[10], (uint32_t)machine->regs[27], inside ? "" : "native ",
                   (unsigned long long)(inside ? (uintptr_t)(fault - window) : (uintptr_t)fault));
    }
    guest_signal_dispatch(target, signal_number, info, opaque, false, 0, 0);
}

/* Each native function denotes one immutable guest target for the process
 * lifetime. Old handlers may already be executing on another thread when a
 * registration is replaced. Reusing those slots would retarget live callbacks.
 * CAS publication makes registration safe even when reentered by a signal. */
#define BSD_SIGNAL_SLOTS 64U
static _Atomic uint32_t bsd_targets[BSD_SIGNAL_SLOTS];
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal callback publication must be lock free");
/* A one-argument BSD callback has no public ucontext parameter. Capture the
 * interrupted callee-saved guest SP before a compiler prologue can use x27.
 * This cold assembly entry adds no work to normal guest or mod calls. */
#define BSD_SLOT(n) extern void bsd_handler_##n(int); \
    __asm__(".text\n.p2align 2\n.local bsd_handler_" #n "\n" \
            ".type bsd_handler_" #n ", %function\nbsd_handler_" #n ":\n" \
            "hint #34\nmov w1, w27\nmrs x3, fpsr\nmov w2, #" #n "\nb sr_hle_bsd_signal_deliver\n" \
            ".size bsd_handler_" #n ", .-bsd_handler_" #n "\n");
BSD_SLOT(0) BSD_SLOT(1) BSD_SLOT(2) BSD_SLOT(3) BSD_SLOT(4) BSD_SLOT(5) BSD_SLOT(6) BSD_SLOT(7)
BSD_SLOT(8) BSD_SLOT(9) BSD_SLOT(10) BSD_SLOT(11) BSD_SLOT(12) BSD_SLOT(13) BSD_SLOT(14) BSD_SLOT(15)
BSD_SLOT(16) BSD_SLOT(17) BSD_SLOT(18) BSD_SLOT(19) BSD_SLOT(20) BSD_SLOT(21) BSD_SLOT(22) BSD_SLOT(23)
BSD_SLOT(24) BSD_SLOT(25) BSD_SLOT(26) BSD_SLOT(27) BSD_SLOT(28) BSD_SLOT(29) BSD_SLOT(30) BSD_SLOT(31)
BSD_SLOT(32) BSD_SLOT(33) BSD_SLOT(34) BSD_SLOT(35) BSD_SLOT(36) BSD_SLOT(37) BSD_SLOT(38) BSD_SLOT(39)
BSD_SLOT(40) BSD_SLOT(41) BSD_SLOT(42) BSD_SLOT(43) BSD_SLOT(44) BSD_SLOT(45) BSD_SLOT(46) BSD_SLOT(47)
BSD_SLOT(48) BSD_SLOT(49) BSD_SLOT(50) BSD_SLOT(51) BSD_SLOT(52) BSD_SLOT(53) BSD_SLOT(54) BSD_SLOT(55)
BSD_SLOT(56) BSD_SLOT(57) BSD_SLOT(58) BSD_SLOT(59) BSD_SLOT(60) BSD_SLOT(61) BSD_SLOT(62) BSD_SLOT(63)
#undef BSD_SLOT
static void (*const bsd_handlers[BSD_SIGNAL_SLOTS])(int) = {
    bsd_handler_0, bsd_handler_1, bsd_handler_2, bsd_handler_3, bsd_handler_4, bsd_handler_5, bsd_handler_6, bsd_handler_7,
    bsd_handler_8, bsd_handler_9, bsd_handler_10, bsd_handler_11, bsd_handler_12, bsd_handler_13, bsd_handler_14, bsd_handler_15,
    bsd_handler_16, bsd_handler_17, bsd_handler_18, bsd_handler_19, bsd_handler_20, bsd_handler_21, bsd_handler_22, bsd_handler_23,
    bsd_handler_24, bsd_handler_25, bsd_handler_26, bsd_handler_27, bsd_handler_28, bsd_handler_29, bsd_handler_30, bsd_handler_31,
    bsd_handler_32, bsd_handler_33, bsd_handler_34, bsd_handler_35, bsd_handler_36, bsd_handler_37, bsd_handler_38, bsd_handler_39,
    bsd_handler_40, bsd_handler_41, bsd_handler_42, bsd_handler_43, bsd_handler_44, bsd_handler_45, bsd_handler_46, bsd_handler_47,
    bsd_handler_48, bsd_handler_49, bsd_handler_50, bsd_handler_51, bsd_handler_52, bsd_handler_53, bsd_handler_54, bsd_handler_55,
    bsd_handler_56, bsd_handler_57, bsd_handler_58, bsd_handler_59, bsd_handler_60, bsd_handler_61, bsd_handler_62, bsd_handler_63,
};
SR_HLE_HIDDEN __attribute__((used))
void sr_hle_bsd_signal_deliver(int signal_number, uint32_t interrupted, unsigned slot, uint32_t native_fpsr) {
    guest_signal_dispatch(atomic_load_explicit(&bsd_targets[slot], memory_order_acquire),
                          signal_number, NULL, NULL, true, interrupted, native_fpsr);
}
static int bsd_previous_guest(void (*native)(int), uint32_t *guest) {
    for (unsigned i = 0; i < BSD_SIGNAL_SLOTS; ++i) {
        if (native == bsd_handlers[i]) {
            *guest = atomic_load_explicit(&bsd_targets[i], memory_order_acquire);
            return *guest > 1 ? 0 : -1;
        }
    }
    return -1;
}

int sr_hle_bsd_signal(int signal_number, uint32_t target, uint32_t *previous) {
    typedef void (*handler_type)(int);
    handler_type native;
    if (target == 0) native = SIG_DFL;
    else if (target == 1) native = SIG_IGN;
    else if (target == UINT32_MAX) return -1; /* SIG_ERR is not a handler. */
    else {
        unsigned slot;
        for (slot = 0; slot < BSD_SIGNAL_SLOTS; ++slot) {
            uint32_t value = atomic_load_explicit(&bsd_targets[slot], memory_order_acquire);
            if (value == target) break;
            if (!value && atomic_compare_exchange_strong_explicit(&bsd_targets[slot],
                    &value, target, memory_order_acq_rel, memory_order_acquire)) break;
            if (value == target) break;
        }
        if (slot == BSD_SIGNAL_SLOTS) { errno = ENOMEM; *previous = UINT32_MAX; return 0; }
        native = bsd_handlers[slot];
    }
    /* Bionic LP64 retains signal with the same BSD/SA_RESTART semantics but
     * omits bsd_signal. Generated imports keep a weak, patchable legacy GOT
     * slot; NULL uses this native fallback without inventing a host pointer. */
    handler_type (*provider)(int, handler_type) =
        (handler_type (*)(int, handler_type))sr_hle_import_target("bsd_signal", (void *)&signal);
    handler_type old = provider(signal_number, native);
    if (old == SIG_DFL) *previous = 0;
    else if (old == SIG_IGN) *previous = 1;
    else if (old == SIG_ERR) *previous = UINT32_MAX;
    else if (bsd_previous_guest(old, previous) == 0) { /* immutable callback */ }
    else if ((void *)old == (void *)guest_signal_handler &&
             signal_number > 0 && signal_number < SR_SIGNAL_LIMIT)
        *previous = atomic_load_explicit(&guest_handlers[signal_number], memory_order_relaxed);
    else return -1; /* Never truncate an arbitrary native handler into ARM32. */
    return 0;
}

static void guest_mask_to_host(uint32_t guest, sigset_t *host) {
    sigemptyset(host);
    for (int signal_number = 1; signal_number <= 32; ++signal_number)
        if (guest & (UINT32_C(1) << (signal_number - 1))) sigaddset(host, signal_number);
}

static uint32_t host_mask_to_guest(const sigset_t *host) {
    uint32_t guest = 0;
    for (int signal_number = 1; signal_number <= 32; ++signal_number)
        if (sigismember(host, signal_number) == 1) guest |= UINT32_C(1) << (signal_number - 1);
    return guest;
}

/* Signals 33 and up belong to the platform: they keep the mask they have. */
int sr_hle_sigsuspend(uint32_t guest_mask) {
    sigset_t mask;
    int status = pthread_sigmask(SIG_SETMASK, NULL, &mask);
    if (status) return status;
    for (int signal_number = 1; signal_number <= 32; ++signal_number) {
        if (guest_mask & (UINT32_C(1) << (signal_number - 1))) sigaddset(&mask, signal_number);
        else sigdelset(&mask, signal_number);
    }
    return SR_HOST_CALL(sigsuspend)(&mask) == 0 ? 0 : errno;
}

void sr_hle_sigaction(struct sr_hle_frame *frame) {
    int signal_number = (int)frame->core[0];
    if (signal_number <= 0 || signal_number >= SR_SIGNAL_LIMIT) {
        sr_hle_finish(frame, (uint32_t)-1); sr_hle_sync_errno(frame, EINVAL); return;
    }
    struct sigaction32 *input = frame->core[1] != 0 ?
        sr_hle_guest(frame, frame->core[1], sizeof(*input), false) : NULL;
    struct sigaction32 *output = frame->core[2] != 0 ?
        sr_hle_guest(frame, frame->core[2], sizeof(*output), true) : NULL;
    if (frame->status != SR_HLE_OK) return;
    uint32_t previous = atomic_load(&guest_handlers[signal_number]);
    uint32_t previous_mask = atomic_load(&guest_action_masks[signal_number]);
    uint32_t previous_flags = atomic_load(&guest_action_flags[signal_number]);
    /* Input/output may alias. Stage before publishing the old action. */
    struct sigaction32 staged = input != NULL ? *input : (struct sigaction32){0};
    struct sigaction old;
    if (input != NULL) {
        struct sigaction action;
        memset(&action, 0, sizeof(action));
        guest_mask_to_host(staged.mask, &action.sa_mask);
        action.sa_flags = (int)(staged.flags & GUEST_SIGACTION_FLAGS);
        if (staged.handler <= 1) action.sa_handler = staged.handler == 0 ? SIG_DFL : SIG_IGN;
        else { action.sa_sigaction = guest_signal_handler; action.sa_flags |= SA_SIGINFO; }
        /* Publish the target before the kernel can deliver to it. */
        uint32_t replaced = atomic_exchange(&guest_handlers[signal_number], staged.handler);
        if (sigaction(signal_number, &action, output != NULL ? &old : NULL) != 0) {
            int error = errno;
            atomic_store(&guest_handlers[signal_number], replaced);
            sr_hle_finish(frame, (uint32_t)-1); sr_hle_sync_errno(frame, error); return;
        }
        atomic_store(&guest_action_masks[signal_number], staged.mask);
        atomic_store(&guest_action_flags[signal_number],
                     staged.flags & (GUEST_SIGACTION_FLAGS | SA_SIGINFO | SA_ONSTACK));
    } else if (output != NULL && sigaction(signal_number, NULL, &old) != 0) {
        sr_hle_finish(frame, (uint32_t)-1); sr_hle_sync_errno(frame, errno); return;
    }
    if (output != NULL) {
        /* bsd_signal may have replaced a sigaction handler; report the
         * native action, not a stale guest_handlers entry. */
        struct sigaction32 reported = {0};
        if (!(old.sa_flags & SA_SIGINFO) && old.sa_handler == SIG_DFL) previous = 0;
        else if (!(old.sa_flags & SA_SIGINFO) && old.sa_handler == SIG_IGN) previous = 1;
        else if ((old.sa_flags & SA_SIGINFO) && old.sa_sigaction == guest_signal_handler) {
            reported.flags = previous_flags; reported.mask = previous_mask;
        } else (void)bsd_previous_guest(old.sa_handler, &previous);
        reported.handler = previous;
        if (!((old.sa_flags & SA_SIGINFO) && old.sa_sigaction == guest_signal_handler)) {
            reported.flags = (uint32_t)old.sa_flags & GUEST_SIGACTION_FLAGS;
            reported.mask = host_mask_to_guest(&old.sa_mask);
        }
        *output = reported;
    }
    sr_hle_finish(frame, 0); sr_hle_sync_errno(frame, errno);
}

void sr_hle_siglongjmp(struct sr_hle_frame *frame) {
    /* The buffer was written by the inline sigsetjmp lowering (sr_setjmp);
       the runtime resumes at its landing pad and never returns here. */
    sr_rt_longjmp(frame->context, frame->core[0], frame->core[1]);
}
