#include "sr_hle_internal.h"

#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define SR_SIDE_OBJECTS 1024U
#define SR_GUEST_KEYS 128U
#define SR_GUEST_THREADS 256U
#define SR_SIGNAL_LIMIT 64

enum side_kind { SIDE_MUTEX = 1, SIDE_ONCE = 2, SIDE_COND = 3,
                 SIDE_ATTR = 4, SIDE_MUTEXATTR = 5 };
struct side_object {
    uint32_t guest;
    uint32_t kind;
    uint32_t state;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    pthread_attr_t attr;
};

static pthread_mutex_t side_lock = PTHREAD_MUTEX_INITIALIZER;
static struct side_object *side_objects[SR_SIDE_OBJECTS];

static int decode_mutex_initializer(uint32_t value, int *type) {
    switch (value) {
    case 0x0000: *type = PTHREAD_MUTEX_NORMAL; return 0;
    case 0x4000: *type = PTHREAD_MUTEX_RECURSIVE; return 0;
    case 0x8000: *type = PTHREAD_MUTEX_ERRORCHECK; return 0;
    default: return EINVAL;
    }
}

static struct side_object *side_get(uint32_t guest, enum side_kind kind,
                                    uint32_t initializer, int *error) {
    *error = 0;
    if (guest == 0) { *error = EINVAL; return NULL; }
    pthread_mutex_lock(&side_lock);
    uint32_t free_slot = SR_SIDE_OBJECTS;
    for (uint32_t index = 0; index < SR_SIDE_OBJECTS; ++index) {
        struct side_object *item = side_objects[index];
        if (item != NULL && item->guest == guest && item->kind == (uint32_t)kind) {
            pthread_mutex_unlock(&side_lock); return item;
        }
        if (item == NULL && free_slot == SR_SIDE_OBJECTS) free_slot = index;
    }
    if (free_slot == SR_SIDE_OBJECTS) { pthread_mutex_unlock(&side_lock); *error = ENOMEM; return NULL; }
    struct side_object *created = calloc(1, sizeof(*created));
    if (created == NULL) { pthread_mutex_unlock(&side_lock); *error = ENOMEM; return NULL; }
    created->guest = guest; created->kind = kind;
    pthread_mutexattr_t attribute;
    int status = pthread_mutexattr_init(&attribute);
    if (status == 0 && kind == SIDE_MUTEX) {
        int type;
        status = decode_mutex_initializer(initializer, &type);
        if (status == 0) status = pthread_mutexattr_settype(&attribute, type);
    }
    if (status == 0 && (kind == SIDE_MUTEX || kind == SIDE_ONCE))
        status = pthread_mutex_init(&created->mutex, &attribute);
    pthread_mutexattr_destroy(&attribute);
    if (status == 0 && kind == SIDE_COND) {
        if (initializer != 0) status = EINVAL;
        else status = pthread_cond_init(&created->cond, NULL);
    }
    if (status == 0 && kind == SIDE_ATTR) status = pthread_attr_init(&created->attr);
    if (status == 0 && kind == SIDE_MUTEXATTR) created->state = PTHREAD_MUTEX_NORMAL;
    if (status != 0) { free(created); pthread_mutex_unlock(&side_lock); *error = status; return NULL; }
    side_objects[free_slot] = created;
    pthread_mutex_unlock(&side_lock);
    return created;
}

int sr_hle_mutex_lock(uint32_t guest_object, uint32_t initializer) {
    int error; struct side_object *object = side_get(guest_object, SIDE_MUTEX, initializer, &error);
    return object != NULL ? pthread_mutex_lock(&object->mutex) : error;
}

int sr_hle_mutex_init(uint32_t guest_object, uint32_t guest_attribute) {
    uint32_t initializer = 0;
    if (guest_attribute != 0) {
        int error;
        struct side_object *attribute = side_get(guest_attribute, SIDE_MUTEXATTR, 0, &error);
        if (attribute == NULL) return error;
        if (attribute->state == PTHREAD_MUTEX_RECURSIVE) initializer = 0x4000;
        else if (attribute->state == PTHREAD_MUTEX_ERRORCHECK) initializer = 0x8000;
    }
    int error;
    return side_get(guest_object, SIDE_MUTEX, initializer, &error) != NULL ? 0 : error;
}

int sr_hle_mutex_trylock(uint32_t guest_object, uint32_t initializer) {
    int error; struct side_object *object = side_get(guest_object, SIDE_MUTEX, initializer, &error);
    return object != NULL ? pthread_mutex_trylock(&object->mutex) : error;
}

int sr_hle_mutex_unlock(uint32_t guest_object, uint32_t initializer) {
    int error; struct side_object *object = side_get(guest_object, SIDE_MUTEX, initializer, &error);
    return object != NULL ? pthread_mutex_unlock(&object->mutex) : error;
}

int sr_hle_mutex_destroy(uint32_t guest_object) {
    pthread_mutex_lock(&side_lock);
    for (uint32_t index = 0; index < SR_SIDE_OBJECTS; ++index) {
        struct side_object *item = side_objects[index];
        if (item != NULL && item->guest == guest_object && item->kind == SIDE_MUTEX) {
            int status = pthread_mutex_destroy(&item->mutex);
            if (status == 0) { side_objects[index] = NULL; free(item); }
            pthread_mutex_unlock(&side_lock); return status;
        }
    }
    pthread_mutex_unlock(&side_lock); return EINVAL;
}

int sr_hle_cond_wait(uint32_t guest_cond, uint32_t cond_initializer,
                     uint32_t guest_mutex, uint32_t mutex_initializer,
                     const struct timespec *deadline) {
    int error;
    struct side_object *cond = side_get(guest_cond, SIDE_COND, cond_initializer, &error);
    if (cond == NULL) return error;
    struct side_object *mutex = side_get(guest_mutex, SIDE_MUTEX, mutex_initializer, &error);
    if (mutex == NULL) return error;
    return deadline != NULL ? pthread_cond_timedwait(&cond->cond, &mutex->mutex, deadline) :
                              pthread_cond_wait(&cond->cond, &mutex->mutex);
}

int sr_hle_cond_init(uint32_t guest_object, uint32_t guest_attribute) {
    if (guest_attribute != 0) return ENOTSUP;
    int error;
    return side_get(guest_object, SIDE_COND, 0, &error) != NULL ? 0 : error;
}

int sr_hle_cond_signal(uint32_t guest_object, uint32_t initializer, int broadcast) {
    int error; struct side_object *cond = side_get(guest_object, SIDE_COND, initializer, &error);
    if (cond == NULL) return error;
    return broadcast ? pthread_cond_broadcast(&cond->cond) : pthread_cond_signal(&cond->cond);
}

int sr_hle_cond_destroy(uint32_t guest_object) {
    pthread_mutex_lock(&side_lock);
    for (uint32_t index = 0; index < SR_SIDE_OBJECTS; ++index) {
        struct side_object *item = side_objects[index];
        if (item != NULL && item->guest == guest_object && item->kind == SIDE_COND) {
            int status = pthread_cond_destroy(&item->cond);
            if (status == 0) { side_objects[index] = NULL; free(item); }
            pthread_mutex_unlock(&side_lock); return status;
        }
    }
    pthread_mutex_unlock(&side_lock); return EINVAL;
}

int sr_hle_attr_init(uint32_t guest_object) {
    int error; return side_get(guest_object, SIDE_ATTR, 0, &error) != NULL ? 0 : error;
}

int sr_hle_attr_setdetachstate(uint32_t guest_object, int state) {
    int error; struct side_object *item = side_get(guest_object, SIDE_ATTR, 0, &error);
    return item != NULL ? pthread_attr_setdetachstate(&item->attr, state) : error;
}

int sr_hle_attr_setstacksize(uint32_t guest_object, uint32_t stack_size) {
    int error; struct side_object *item = side_get(guest_object, SIDE_ATTR, 0, &error);
    return item != NULL ? pthread_attr_setstacksize(&item->attr, stack_size) : error;
}

static int side_destroy_simple(uint32_t guest_object, enum side_kind kind) {
    pthread_mutex_lock(&side_lock);
    for (uint32_t index = 0; index < SR_SIDE_OBJECTS; ++index) {
        struct side_object *item = side_objects[index];
        if (item != NULL && item->guest == guest_object && item->kind == (uint32_t)kind) {
            int status = kind == SIDE_ATTR ? pthread_attr_destroy(&item->attr) : 0;
            if (status == 0) { side_objects[index] = NULL; free(item); }
            pthread_mutex_unlock(&side_lock); return status;
        }
    }
    pthread_mutex_unlock(&side_lock); return EINVAL;
}

int sr_hle_attr_destroy(uint32_t guest_object) {
    return side_destroy_simple(guest_object, SIDE_ATTR);
}

int sr_hle_mutexattr_init(uint32_t guest_object) {
    int error; return side_get(guest_object, SIDE_MUTEXATTR, 0, &error) != NULL ? 0 : error;
}

int sr_hle_mutexattr_settype(uint32_t guest_object, int type) {
    if (type != PTHREAD_MUTEX_NORMAL && type != PTHREAD_MUTEX_RECURSIVE &&
        type != PTHREAD_MUTEX_ERRORCHECK) return EINVAL;
    int error; struct side_object *item = side_get(guest_object, SIDE_MUTEXATTR, 0, &error);
    if (item == NULL) return error;
    item->state = (uint32_t)type; return 0;
}

int sr_hle_mutexattr_destroy(uint32_t guest_object) {
    return side_destroy_simple(guest_object, SIDE_MUTEXATTR);
}

int sr_hle_once(uint32_t guest_object, uint32_t guest_callback) {
    int error; struct side_object *object = side_get(guest_object, SIDE_ONCE, 0, &error);
    if (object == NULL) return error;
    pthread_mutex_lock(&object->mutex);
    if (object->state == 2) { pthread_mutex_unlock(&object->mutex); return 0; }
    if (object->state == 1) { pthread_mutex_unlock(&object->mutex); return EDEADLK; }
    object->state = 1;
    struct sr_guest_call call = {.target = guest_callback};
    int status = sr_rt_call_guest(&call);
    object->state = status == SR_CALL_OK ? 2 : 0;
    pthread_mutex_unlock(&object->mutex);
    return status == SR_CALL_OK ? 0 : EFAULT;
}

struct key_record { bool used; pthread_key_t host; uint32_t destructor; };
struct key_value { uint32_t value; uint32_t destructor; };
static struct key_record keys[SR_GUEST_KEYS];
static pthread_mutex_t key_lock = PTHREAD_MUTEX_INITIALIZER;

static void key_destructor(void *opaque) {
    struct key_value *value = opaque;
    if (value == NULL) return;
    if (value->destructor != 0) {
        struct sr_guest_call call = {.target = value->destructor, .arguments = {value->value}};
        (void)sr_rt_call_guest(&call);
    }
    free(value);
}

int sr_hle_pthread_key_create(uint32_t *guest_key, uint32_t guest_destructor) {
    if (guest_key == NULL) return EINVAL;
    pthread_mutex_lock(&key_lock);
    int result = EAGAIN;
    for (uint32_t index = 1; index < SR_GUEST_KEYS; ++index) {
        if (!keys[index].used) {
            result = pthread_key_create(&keys[index].host, key_destructor);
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
    int result = keys[guest_key].used ? pthread_key_delete(keys[guest_key].host) : EINVAL;
    if (result == 0) memset(&keys[guest_key], 0, sizeof(keys[guest_key]));
    pthread_mutex_unlock(&key_lock); return result;
}

uint32_t sr_hle_pthread_getspecific(uint32_t guest_key) {
    if (guest_key == 0 || guest_key >= SR_GUEST_KEYS || !keys[guest_key].used) return 0;
    struct key_value *value = pthread_getspecific(keys[guest_key].host);
    return value != NULL ? value->value : 0;
}

int sr_hle_pthread_setspecific(uint32_t guest_key, uint32_t guest_value) {
    if (guest_key == 0 || guest_key >= SR_GUEST_KEYS || !keys[guest_key].used) return EINVAL;
    struct key_value *old = pthread_getspecific(keys[guest_key].host);
    if (guest_value == 0) { int status = pthread_setspecific(keys[guest_key].host, NULL); if (!status) free(old); return status; }
    struct key_value *value = malloc(sizeof(*value));
    if (value == NULL) return ENOMEM;
    *value = (struct key_value){guest_value, keys[guest_key].destructor};
    int status = pthread_setspecific(keys[guest_key].host, value);
    if (status != 0) free(value); else free(old);
    return status;
}

/* LP32 tokens identify registry lifetimes, never truncated host pthread_t.
   Joinable records live until join; detached/external records retire at exit.
   Exhausted generations are not recycled into an old observable identity. */
#define THREAD_INDEX_BITS 8U
#define THREAD_INDEX_MASK ((1U << THREAD_INDEX_BITS) - 1U)
#define THREAD_GENERATION_MAX (UINT32_MAX >> THREAD_INDEX_BITS)
struct thread_start { uint32_t target; uint32_t argument; uint32_t token; };
struct thread_record {
    bool used, detached, external, joining;
    uint32_t generation;
    pthread_t host;
};
static struct thread_record threads[SR_GUEST_THREADS];
static pthread_mutex_t thread_lock = PTHREAD_MUTEX_INITIALIZER;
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
    if (record && record->detached) thread_retire(record);
    pthread_mutex_unlock(&thread_lock);
}

static void thread_identity_init(void) {
    thread_identity_error = pthread_key_create(&thread_identity_key, thread_identity_exit);
}

uint32_t sr_rt_hle_pthread_self(void) {
    int saved = errno;
    pthread_once(&thread_identity_once, thread_identity_init);
    if (thread_identity_error) { errno = saved; return 0; }
    uint32_t token = (uint32_t)(uintptr_t)pthread_getspecific(thread_identity_key);
    if (!token) {
        pthread_mutex_lock(&thread_lock);
        token = thread_reserve();
        struct thread_record *record = thread_find(token);
        if (record) {
            record->host = pthread_self(); record->detached = record->external = true;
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
    struct thread_start start = *(struct thread_start *)opaque;
    free(opaque);
    /* Publication precedes all guest callbacks, including pthread_self. */
    pthread_mutex_lock(&thread_lock);
    int valid = thread_find(start.token) != NULL;
    pthread_mutex_unlock(&thread_lock);
    if (!valid) return NULL;
    if (pthread_setspecific(thread_identity_key, (void *)(uintptr_t)start.token)) {
        thread_identity_exit((void *)(uintptr_t)start.token);
        return NULL;
    }
    struct sr_thread_context *context = sr_rt_thread_context_current();
    if (context == NULL) return NULL;
    struct sr_guest_call call = {.target = start.target, .arguments = {start.argument}};
    int status = sr_rt_call_guest(&call);
    return status == SR_CALL_OK ? (void *)(uintptr_t)call.result[0] : NULL;
}

void sr_hle_pthread_create(struct sr_hle_frame *frame) {
    uint32_t *guest_thread = sr_hle_guest(frame, frame->core[0], 4, true);
    if (guest_thread == NULL) return;
    pthread_attr_t *attribute = NULL;
    if (frame->core[1] != 0) {
        int error;
        struct side_object *item = side_get(frame->core[1], SIDE_ATTR, 0, &error);
        if (item == NULL) { sr_hle_finish(frame, (uint32_t)error); return; }
        attribute = &item->attr;
    }
    pthread_once(&thread_identity_once, thread_identity_init);
    if (thread_identity_error) { sr_hle_finish(frame, (uint32_t)thread_identity_error); return; }
    int detach_state = PTHREAD_CREATE_JOINABLE;
    if (attribute) {
        int error = pthread_attr_getdetachstate(attribute, &detach_state);
        if (error) { sr_hle_finish(frame, (uint32_t)error); return; }
    }
    struct thread_start *start = malloc(sizeof(*start));
    if (start == NULL) { sr_hle_finish(frame, ENOMEM); return; }
    pthread_mutex_lock(&thread_lock);
    uint32_t token = thread_reserve();
    struct thread_record *record = thread_find(token);
    *start = (struct thread_start){frame->core[2], frame->core[3], token};
    if (record) record->detached = detach_state == PTHREAD_CREATE_DETACHED;
    int status = record ? pthread_create(&record->host, attribute, thread_entry, start) : EAGAIN;
    if (status == 0) *guest_thread = token;
    else { if (record) thread_retire(record); free(start); }
    pthread_mutex_unlock(&thread_lock);
    sr_hle_finish(frame, (uint32_t)status);
}

static void thread_join_cancel(void *opaque) {
    uint32_t token = *(uint32_t *)opaque;
    pthread_mutex_lock(&thread_lock);
    struct thread_record *record = thread_find(token);
    if (record) record->joining = false;
    pthread_mutex_unlock(&thread_lock);
}

int sr_hle_pthread_join(uint32_t guest_thread, uint32_t *guest_result) {
    pthread_t host;
    pthread_mutex_lock(&thread_lock);
    struct thread_record *record = thread_find(guest_thread);
    if (!record) {
        pthread_mutex_unlock(&thread_lock); return ESRCH;
    }
    if (record->detached || record->external || record->joining) {
        pthread_mutex_unlock(&thread_lock); return EINVAL;
    }
    record->joining = true; host = record->host;
    pthread_mutex_unlock(&thread_lock);
    void *result = NULL;
    int status;
    pthread_cleanup_push(thread_join_cancel, &guest_thread);
    status = pthread_join(host, &result);
    pthread_cleanup_pop(0);
    pthread_mutex_lock(&thread_lock);
    record = thread_find(guest_thread);
    if (record) { if (!status) thread_retire(record); else record->joining = false; }
    pthread_mutex_unlock(&thread_lock);
    if (!status && guest_result != NULL) *guest_result = (uint32_t)(uintptr_t)result;
    return status;
}

int sr_hle_pthread_kill(uint32_t guest_thread, int signal_number) {
    pthread_mutex_lock(&thread_lock);
    struct thread_record *record = thread_find(guest_thread);
    int status = record ? pthread_kill(record->host, signal_number) : ESRCH;
    pthread_mutex_unlock(&thread_lock);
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
    if (slot != NULL && sem_init(&slot->host, process_shared, value) != 0) status = errno;
    if (status == 0) { slot->guest = guest_object; slot->used = true; }
    pthread_mutex_unlock(&semaphore_lock);
    return status;
}

int sr_hle_sem_wait(uint32_t guest_object) {
    pthread_mutex_lock(&semaphore_lock);
    struct sem_record *item = sem_find(guest_object);
    pthread_mutex_unlock(&semaphore_lock);
    if (item == NULL) return EINVAL;
    return sem_wait(&item->host) == 0 ? 0 : errno;
}

int sr_hle_sem_post(uint32_t guest_object) {
    pthread_mutex_lock(&semaphore_lock);
    struct sem_record *item = sem_find(guest_object);
    pthread_mutex_unlock(&semaphore_lock);
    return item == NULL ? EINVAL : (sem_post(&item->host) == 0 ? 0 : errno);
}

int sr_hle_sem_destroy(uint32_t guest_object) {
    pthread_mutex_lock(&semaphore_lock);
    struct sem_record *item = sem_find(guest_object);
    int status = item == NULL ? EINVAL : (sem_destroy(&item->host) == 0 ? 0 : errno);
    if (status == 0) memset(item, 0, sizeof(*item));
    pthread_mutex_unlock(&semaphore_lock);
    return status;
}

struct sigaction32 {
    uint32_t handler;
    uint32_t flags;
    uint32_t restorer;
    uint32_t mask_low;
    uint32_t mask_high;
};
static _Atomic uint32_t guest_handlers[SR_SIGNAL_LIMIT];

static void guest_signal_handler(int signal_number, siginfo_t *info, void *opaque) {
    (void)opaque;
    uint32_t target = signal_number >= 0 && signal_number < SR_SIGNAL_LIMIT ?
        atomic_load_explicit(&guest_handlers[signal_number], memory_order_relaxed) : 0;
    if (target > 1) {
        uint32_t guest_info = 0;
        struct sr_thread_context *context = sr_rt_thread_context_current();
        if (context != NULL && context->guest_sp >= context->stack_low + 128) {
            guest_info = (context->guest_sp - 128U) & ~UINT32_C(7);
            if (sr_rt_window_writable(guest_info, 128)) {
                uint8_t *bytes = (uint8_t *)sr_rt_window_base() + guest_info;
                memset(bytes, 0, 128);
                int32_t header[3] = {signal_number, info != NULL ? info->si_errno : 0,
                                     info != NULL ? info->si_code : 0};
                memcpy(bytes, header, sizeof(header));
                if (info != NULL && info->si_addr != NULL) {
                    uint32_t fault = sr_rt_host_to_guest(info->si_addr);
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
        if (context != NULL) sr_rt_shadow_push(context, &delivery);
        (void)sr_rt_call_guest(&call);
        if (context != NULL) sr_rt_shadow_pop(context, &delivery);
    }
    if (signal_number == SIGSEGV || signal_number == SIGBUS || signal_number == SIGILL ||
        signal_number == SIGFPE) sr_rt_signal_unsupported((uint32_t)signal_number);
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
    if (output != NULL) *output = (struct sigaction32){.handler = previous};
    if (input != NULL) {
        struct sigaction action;
        memset(&action, 0, sizeof(action)); sigemptyset(&action.sa_mask);
        if (input->handler <= 1) action.sa_handler = input->handler == 0 ? SIG_DFL : SIG_IGN;
        else { action.sa_sigaction = guest_signal_handler; action.sa_flags = SA_SIGINFO; }
        if (sigaction(signal_number, &action, NULL) != 0) {
            sr_hle_finish(frame, (uint32_t)-1); sr_hle_sync_errno(frame, errno); return;
        }
        atomic_store(&guest_handlers[signal_number], input->handler);
    }
    sr_hle_finish(frame, 0); sr_hle_sync_errno(frame, errno);
}

void sr_hle_siglongjmp(struct sr_hle_frame *frame) {
    /* The buffer was written by the inline sigsetjmp lowering (sr_setjmp);
       the runtime resumes at its landing pad and never returns here. */
    sr_rt_longjmp(frame->context, frame->core[0], frame->core[1]);
}
