/* Typed ARM32 OpenSL ES boundary to Android's native ARM64 implementation.
 * Guest interfaces contain 32-bit adapter tokens; host interfaces stay in a
 * side table. PCM buffers remain in the stable guest window until consumed.
 * An interface without adapters is reported to the guest as unsupported, the
 * answer OpenSL ES defines for it. Unsupported pointer-bearing formats fail
 * before host calls.
 */
#include "sr_hle_internal.h"
#include "sr_opensl.h"
#include "sr_opensl_abi.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define SL_BRIDGE_ARRAY 32U
enum { K_OBJECT, K_ENGINE, K_QUEUE, K_CONFIG, K_PLAY, K_RECORD, K_VOLUME, K_SEEK, K_CHANNEL,
       K_RATE, K_COUNT, K_UNSUPPORTED = K_COUNT };
#define SL_ENUM(name,n) OP_##name=n,
enum { SR_SL_OPERATIONS(SL_ENUM) };
#define SL_NAME(name,n) [n]=#name,
static const char *const operation_names[] = { SR_SL_OPERATIONS(SL_NAME) };
#define SL_DECLARE(name,n) extern void sr_sl_##name(void);
SR_SL_OPERATIONS(SL_DECLARE)
#define SL_ADDRESS(name,n) [n]=sr_sl_##name,
static void (*const adapters[])(void) = { SR_SL_OPERATIONS(SL_ADDRESS) };
typedef SLresult (*create_engine_fn)(SLObjectItf *,SLuint32,const SLEngineOption *,
                                     SLuint32,const SLInterfaceID *,const SLboolean *);
static _Atomic(create_engine_fn) create_engine;
struct sl_id { const char *name; unsigned kind; SLInterfaceID host; uint32_t value, symbol;
               struct SLInterfaceID_ bytes; };
/* Free slots receive the interface IDs that have no adapters. */
static struct sl_id ids[80] = {
    {.name="SL_IID_ENGINE",.kind=K_ENGINE},
    {.name="SL_IID_ANDROIDSIMPLEBUFFERQUEUE",.kind=K_QUEUE},
    {.name="SL_IID_ANDROIDCONFIGURATION",.kind=K_CONFIG},
    {.name="SL_IID_PLAY",.kind=K_PLAY}, {.name="SL_IID_RECORD",.kind=K_RECORD},
    /* Android gives a player one queue under both IDs, with one method layout. */
    {.name="SL_IID_BUFFERQUEUE",.kind=K_QUEUE},
    {.name="SL_IID_VOLUME",.kind=K_VOLUME}, {.name="SL_IID_SEEK",.kind=K_SEEK},
    {.name="SL_IID_MUTESOLO",.kind=K_CHANNEL}, {.name="SL_IID_PLAYBACKRATE",.kind=K_RATE},
};
struct sl_interface {
    unsigned kind;
    uint32_t guest;
    const void *host;
    struct sl_interface *root, *next, *sibling;
    bool alive;
    unsigned users; /* Root only, protected by lock. */
    bool registering;
    uintptr_t callback_id;
};
struct sl_callback {
    uintptr_t id;
    struct sl_callback *next;
    struct sl_interface *interface;
    uint32_t target, context;
};
#define SL_BUCKETS 256U
static struct sl_interface *handles[SL_BUCKETS];
static struct sl_callback *callbacks[SL_BUCKETS];
/* Native code carries an opaque ID, never a pointer to reclaimable storage. */
static uintptr_t next_callback_id;
struct sl_dispatch {
    unsigned count;
    struct sl_interface *roots[3]; /* Engine and up to two data locators. */
};
static uint32_t tables[K_COUNT];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static void unsupported(struct sr_hle_frame *f) { sr_hle_fail(f,SR_TRAP_IMPORT_UNIMPLEMENTED); }
static uint32_t argument(struct sr_hle_frame *f, unsigned n) {
    if (n>=4 && (f->guest_sp==0 || f->guest_sp>UINT32_MAX-(n-4)*4)) {
        sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return 0;
    }
    struct sr_hle_cursor c={.frame=f,.word=n}; return sr_hle_cursor_u32(&c);
}
static unsigned handle_bucket(uint32_t guest) {
    return ((guest >> 2) ^ (guest >> 10)) % SL_BUCKETS;
}

static struct sl_interface *lookup(struct sr_hle_frame *f, struct sl_dispatch *scope,
                                   uint32_t guest, unsigned kind) {
    struct sl_interface *result = NULL;
    pthread_mutex_lock(&lock);
    for (struct sl_interface *item = handles[handle_bucket(guest)]; item; item = item->next) {
        if (item->guest != guest || item->kind != kind ||
            !item->root->alive) continue;
        result = item;
        scope->roots[scope->count++] = item->root;
        ++item->root->users;
        break;
    }
    pthread_mutex_unlock(&lock);
    if (result == NULL) sr_hle_finish(f, SL_RESULT_PRECONDITIONS_VIOLATED);
    return result;
}

static struct sl_callback **callback_slot(uintptr_t id) {
    struct sl_callback **slot = &callbacks[id % SL_BUCKETS];
    while (*slot && (*slot)->id != id) slot = &(*slot)->next;
    return slot;
}

static void remove_callback(uintptr_t id) {
    if (!id) return;
    struct sl_callback **slot = callback_slot(id);
    struct sl_callback *cookie = *slot;
    if (cookie != NULL) {
        *slot = cookie->next;
        free(cookie);
    }
}

static void dispatch_release(struct sl_dispatch *scope) {
    SLObjectItf destroy[3];
    unsigned count = 0;
    if (!scope->count) return;
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < scope->count; ++i) {
        struct sl_interface *root = scope->roots[i];
        if (--root->users || root->alive) continue;
        destroy[count++] = (SLObjectItf)root->host;
        for (struct sl_interface *item = root; item;) {
            struct sl_interface *next = item->sibling;
            struct sl_interface **slot = &handles[handle_bucket(item->guest)];
            while (*slot != item) slot = &(*slot)->next;
            *slot = item->next;
            remove_callback(item->callback_id);
            free(item);
            item = next;
        }
    }
    pthread_mutex_unlock(&lock);
    /* Never call into the provider with the registry locked. Any callbacks
     * still queued carry IDs that no longer resolve. */
    for (unsigned i = 0; i < count; ++i) (*destroy[i])->Destroy(destroy[i]);
}

static void *output_sized(struct sr_hle_frame *f,uint32_t guest,size_t size) {
    void *value=sr_hle_guest(f,guest,size,true);
    if (value==NULL) sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);
    return value;
}
static uint32_t *output(struct sr_hle_frame *f,uint32_t guest) { return output_sized(f,guest,4); }

/* Offsets come from the official host declarations. Each corresponding guest
   function pointer occupies exactly four bytes regardless of the host width. */
#define METHOD(type,field,op) [offsetof(struct type,field)/sizeof(void *)]=OP_##op+1
static const unsigned object_methods[sizeof(struct SLObjectItf_)/sizeof(void *)] = {
    METHOD(SLObjectItf_,Realize,realize), METHOD(SLObjectItf_,Resume,resume),
    METHOD(SLObjectItf_,GetState,object_state), METHOD(SLObjectItf_,GetInterface,interface),
    METHOD(SLObjectItf_,AbortAsyncOperation,abort), METHOD(SLObjectItf_,Destroy,destroy),
};
static const unsigned engine_methods[sizeof(struct SLEngineItf_)/sizeof(void *)] = {
    METHOD(SLEngineItf_,CreateAudioPlayer,player), METHOD(SLEngineItf_,CreateAudioRecorder,recorder),
    METHOD(SLEngineItf_,CreateOutputMix,mix),
};
static const unsigned queue_methods[sizeof(struct SLAndroidSimpleBufferQueueItf_)/sizeof(void *)] = {
    METHOD(SLAndroidSimpleBufferQueueItf_,Enqueue,enqueue),
    METHOD(SLAndroidSimpleBufferQueueItf_,Clear,clear),
    METHOD(SLAndroidSimpleBufferQueueItf_,GetState,queue_state),
    METHOD(SLAndroidSimpleBufferQueueItf_,RegisterCallback,queue_callback),
};
static const unsigned config_methods[sizeof(struct SLAndroidConfigurationItf_)/sizeof(void *)] = {
    METHOD(SLAndroidConfigurationItf_,SetConfiguration,config_set),
    METHOD(SLAndroidConfigurationItf_,GetConfiguration,config_get),
};
#define TRANSPORT_METHODS(type,prefix,first,second,third) \
 METHOD(type,first,prefix##_set), METHOD(type,second,prefix##_get), \
 METHOD(type,third,prefix##_duration), METHOD(type,GetPosition,prefix##_position), \
 METHOD(type,RegisterCallback,prefix##_callback), METHOD(type,SetCallbackEventsMask,prefix##_mask_set), \
 METHOD(type,GetCallbackEventsMask,prefix##_mask_get), METHOD(type,SetMarkerPosition,prefix##_marker_set), \
 METHOD(type,ClearMarkerPosition,prefix##_marker_clear), METHOD(type,GetMarkerPosition,prefix##_marker_get), \
 METHOD(type,SetPositionUpdatePeriod,prefix##_period_set), METHOD(type,GetPositionUpdatePeriod,prefix##_period_get)
static const unsigned play_methods[sizeof(struct SLPlayItf_)/sizeof(void *)] = {
    TRANSPORT_METHODS(SLPlayItf_,play,SetPlayState,GetPlayState,GetDuration)
};
static const unsigned record_methods[sizeof(struct SLRecordItf_)/sizeof(void *)] = {
    METHOD(SLRecordItf_,SetRecordState,record_set), METHOD(SLRecordItf_,GetRecordState,record_get),
    METHOD(SLRecordItf_,SetDurationLimit,record_duration_set), METHOD(SLRecordItf_,GetPosition,record_position),
    METHOD(SLRecordItf_,RegisterCallback,record_callback), METHOD(SLRecordItf_,SetCallbackEventsMask,record_mask_set),
    METHOD(SLRecordItf_,GetCallbackEventsMask,record_mask_get), METHOD(SLRecordItf_,SetMarkerPosition,record_marker_set),
    METHOD(SLRecordItf_,ClearMarkerPosition,record_marker_clear), METHOD(SLRecordItf_,GetMarkerPosition,record_marker_get),
    METHOD(SLRecordItf_,SetPositionUpdatePeriod,record_period_set), METHOD(SLRecordItf_,GetPositionUpdatePeriod,record_period_get),
};
static const unsigned volume_methods[sizeof(struct SLVolumeItf_)/sizeof(void *)] = {
    METHOD(SLVolumeItf_,SetVolumeLevel,volume_set), METHOD(SLVolumeItf_,GetVolumeLevel,volume_get),
    METHOD(SLVolumeItf_,GetMaxVolumeLevel,volume_max),
    METHOD(SLVolumeItf_,SetMute,volume_mute_set), METHOD(SLVolumeItf_,GetMute,volume_mute_get),
    METHOD(SLVolumeItf_,EnableStereoPosition,volume_stereo_set),
    METHOD(SLVolumeItf_,IsEnabledStereoPosition,volume_stereo_get),
    METHOD(SLVolumeItf_,SetStereoPosition,volume_pan_set), METHOD(SLVolumeItf_,GetStereoPosition,volume_pan_get),
};
static const unsigned seek_methods[sizeof(struct SLSeekItf_)/sizeof(void *)] = {
    METHOD(SLSeekItf_,SetPosition,seek_position), METHOD(SLSeekItf_,SetLoop,seek_loop_set),
    METHOD(SLSeekItf_,GetLoop,seek_loop_get),
};
static const unsigned channel_methods[sizeof(struct SLMuteSoloItf_)/sizeof(void *)] = {
    METHOD(SLMuteSoloItf_,SetChannelMute,channel_mute_set), METHOD(SLMuteSoloItf_,GetChannelMute,channel_mute_get),
    METHOD(SLMuteSoloItf_,SetChannelSolo,channel_solo_set), METHOD(SLMuteSoloItf_,GetChannelSolo,channel_solo_get),
    METHOD(SLMuteSoloItf_,GetNumChannels,channel_count),
};
static const unsigned rate_methods[sizeof(struct SLPlaybackRateItf_)/sizeof(void *)] = {
    METHOD(SLPlaybackRateItf_,SetRate,rate_set), METHOD(SLPlaybackRateItf_,GetRate,rate_get),
    METHOD(SLPlaybackRateItf_,SetPropertyConstraints,rate_constrain),
    METHOD(SLPlaybackRateItf_,GetProperties,rate_properties),
    METHOD(SLPlaybackRateItf_,GetCapabilitiesOfRate,rate_capabilities),
    METHOD(SLPlaybackRateItf_,GetRateRange,rate_range),
};
struct method_table { const unsigned *methods; size_t count; };
#define TABLE(name) {name##_methods,sizeof(name##_methods)/sizeof(unsigned)}
static const struct method_table methods[K_COUNT] = {
    TABLE(object),TABLE(engine),TABLE(queue),TABLE(config),TABLE(play),TABLE(record),
    TABLE(volume),TABLE(seek),TABLE(channel),TABLE(rate)
};

/* Keep the four-byte guest token allocated so stale pointers cannot alias
   a new player. Native metadata is reclaimed after the last in-flight call. */
static uint32_t publish(struct sr_hle_frame *f,const void *host,unsigned kind,struct sl_interface *root) {
    if (host==NULL) { sr_hle_fail(f,SR_TRAP_HANDLE_INVALID); return 0; }
    pthread_mutex_lock(&lock);
    if (root != NULL) {
        if (!root->alive) {
            pthread_mutex_unlock(&lock);
            return 0;
        }
        for (struct sl_interface *item = root->sibling; item; item = item->sibling) {
            if (item->host == host && item->kind == kind) {
                uint32_t guest = item->guest;
                pthread_mutex_unlock(&lock);
                return guest;
            }
        }
    }
    if (tables[kind]==0) {
        size_t count=methods[kind].count;
        uint32_t table=sr_rt_heap_calloc(count,4);
        if (table==0) { pthread_mutex_unlock(&lock); unsupported(f); return 0; }
        uint32_t *words=(uint32_t *)((uint8_t *)sr_rt_window_base()+table);
        for (size_t i=0;i<count;i++) {
            unsigned op=methods[kind].methods[i]; op=op ? op-1 : OP_unsupported;
            words[i]=sr_rt_register_hostcall(adapters[op]);
            if (words[i]==0) {
                sr_rt_heap_free(table); pthread_mutex_unlock(&lock); unsupported(f); return 0;
            }
        }
        tables[kind]=table;
    }
    struct sl_interface *value=calloc(1,sizeof(*value));
    uint32_t guest=value!=NULL ? sr_rt_heap_calloc(1,4) : 0;
    if (guest==0) { free(value); pthread_mutex_unlock(&lock); return 0; }
    value->host=host;value->kind=kind;value->guest=guest;value->root=root!=NULL ? root : value;
    value->alive = true;
    if (root) {
        value->sibling = root->sibling;
        root->sibling = value;
    }
    memcpy((uint8_t *)sr_rt_window_base()+guest,&tables[kind],4);
    unsigned bucket = handle_bucket(guest);
    value->next = handles[bucket];
    handles[bucket] = value;
    pthread_mutex_unlock(&lock);
    return guest;
}

int sr_hle_opensl_symbol(void *provider,const char *name,void *symbol,uint32_t *guest) {
    (void)provider;
    if (symbol==NULL) return 0;
    pthread_mutex_lock(&lock);
    if (strcmp(name,"slCreateEngine")==0) {
        create_engine_fn old=atomic_load_explicit(&create_engine,memory_order_relaxed);
        if (old!=NULL && old!=(create_engine_fn)symbol) {
            pthread_mutex_unlock(&lock); return -1;
        }
        atomic_store_explicit(&create_engine,(create_engine_fn)symbol,memory_order_release);
        *guest=sr_rt_register_hostcall(sr_sl_create);
        pthread_mutex_unlock(&lock); return *guest!=0 ? 1 : -1;
    }
    for (unsigned i=0;i<sizeof(ids)/sizeof(ids[0]);i++) {
        if (ids[i].name==NULL && strncmp(name,"SL_IID_",7)==0) {
            ids[i].name=strdup(name);ids[i].kind=K_UNSUPPORTED;
            if (ids[i].name==NULL) break;
        }
        if (ids[i].name==NULL || strcmp(ids[i].name,name)!=0) continue;
        SLInterfaceID iid=*(const SLInterfaceID *)symbol;
        if (iid==NULL || (ids[i].host!=NULL && memcmp(ids[i].host,iid,sizeof(*iid))!=0)) {
            pthread_mutex_unlock(&lock); return -1;
        }
        if (ids[i].symbol==0) {
            uint32_t bytes=sr_rt_heap_calloc(1,sizeof(*iid)+4);
            if (bytes==0) { pthread_mutex_unlock(&lock); return -1; }
            ids[i].value=bytes;ids[i].symbol=bytes+sizeof(*iid);
            uint8_t *window=sr_rt_window_base();
            memcpy(window+bytes,iid,sizeof(*iid));memcpy(window+ids[i].symbol,&bytes,4);
        }
        memcpy(&ids[i].bytes,iid,sizeof(*iid));ids[i].host=&ids[i].bytes;*guest=ids[i].symbol;
        pthread_mutex_unlock(&lock); return 1;
    }
    pthread_mutex_unlock(&lock);return 0;
}

/* NULL with a clean status means that the interface has no adapters. */
static SLInterfaceID interface_id(struct sr_hle_frame *f,uint32_t guest,unsigned *kind) {
    const void *bytes=sr_hle_guest(f,guest,sizeof(struct SLInterfaceID_),false);
    if (bytes==NULL) { sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return NULL; }
    SLInterfaceID result=NULL;const char *name="unknown ID";
    pthread_mutex_lock(&lock);
    for (unsigned i=0;i<sizeof(ids)/sizeof(ids[0]);i++)
        if (ids[i].host!=NULL && memcmp(bytes,ids[i].host,sizeof(struct SLInterfaceID_))==0) {
            name=ids[i].name;
            if (ids[i].kind!=K_UNSUPPORTED) { result=ids[i].host;if (kind!=NULL) *kind=ids[i].kind; }
            break;
        }
    pthread_mutex_unlock(&lock);
    if (result==NULL) sr_hle_log(SR_LOG_ERROR,"OpenSL interface has no bridge: %s",name);
    return result;
}
/* An optional interface without adapters is left out of the host request. */
static bool requested(struct sr_hle_frame *f,uint32_t *wanted,uint32_t addresses,uint32_t required,
                       SLInterfaceID *host_ids,SLboolean *host_required) {
    uint32_t count=*wanted;
    if (count>SL_BRIDGE_ARRAY) { unsupported(f);return false; }
    if (count==0) return true;
    const uint32_t *in=sr_hle_guest(f,addresses,count*4,false);
    const uint32_t *flags=sr_hle_guest(f,required,count*4,false);
    if (in==NULL || flags==NULL) { sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return false; }
    *wanted=0;
    for (unsigned i=0;i<count;i++) {
        SLInterfaceID iid=interface_id(f,in[i],NULL);
        if (f->status!=SR_HLE_OK) return false;
        if (iid==NULL && flags[i]) { sr_hle_finish(f,SL_RESULT_FEATURE_UNSUPPORTED);return false; }
        if (iid==NULL) continue;
        host_ids[*wanted]=iid;host_required[(*wanted)++]=flags[i];
    }
    return true;
}
struct sl_data {
    SLDataSource description;
    union { SLDataLocator_OutputMix mix; SLDataLocator_IODevice io;
            SLDataLocator_BufferQueue queue; } locator;
    uint32_t format[8];
};
static bool data_description(struct sr_hle_frame *f, struct sl_dispatch *scope,
                             uint32_t guest, struct sl_data *d) {
    const uint32_t *in=sr_hle_guest(f,guest,8,false);
    if (in==NULL) { sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return false; }
    uint32_t locator_address=in[0],format_address=in[1];
    const uint32_t *tag=sr_hle_guest(f,locator_address,4,false);
    if (tag==NULL) { sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return false; }
    const uint32_t *locator;
    if (*tag==SL_DATALOCATOR_OUTPUTMIX) {
        locator=sr_hle_guest(f,locator_address,8,false);
        if (locator==NULL) return false;
        struct sl_interface *mix=lookup(f,scope,locator[1],K_OBJECT);
        if (mix==NULL) return false;
        d->locator.mix=(SLDataLocator_OutputMix){*tag,(SLObjectItf)mix->host};
    } else if (*tag==SL_DATALOCATOR_BUFFERQUEUE || *tag==SL_DATALOCATOR_ANDROIDSIMPLEBUFFERQUEUE) {
        locator=sr_hle_guest(f,locator_address,8,false);
        if (locator==NULL) return false;
        d->locator.queue=(SLDataLocator_BufferQueue){*tag,locator[1]};
    } else if (*tag==SL_DATALOCATOR_IODEVICE) {
        locator=sr_hle_guest(f,locator_address,16,false);
        if (locator==NULL) return false;
        SLObjectItf device=NULL;
        if (locator[3]!=0) {
            struct sl_interface *object=lookup(f,scope,locator[3],K_OBJECT);
            if (object==NULL) return false;
            device=(SLObjectItf)object->host;
        }
        d->locator.io=(SLDataLocator_IODevice){*tag,locator[1],locator[2],device};
    } else { unsupported(f);return false; }
    d->description.pLocator=&d->locator;
    d->description.pFormat=NULL;
    if (format_address!=0) {
        const uint32_t *format=sr_hle_guest(f,format_address,4,false);
        if (format==NULL) return false;
        unsigned size=*format==SL_DATAFORMAT_PCM ? 28 : *format==SL_ANDROID_DATAFORMAT_PCM_EX ? 32 : 0;
        if (size==0) { unsupported(f);return false; }
        format=sr_hle_guest(f,format_address,size,false);
        if (format==NULL) return false;
        memcpy(d->format,format,size);d->description.pFormat=d->format;
    }
    return true;
}

static void callback_guest(void *opaque, uint32_t event, bool event_argument) {
    struct sr_guest_call call = {0};
    pthread_mutex_lock(&lock);
    struct sl_callback *cookie = *callback_slot((uintptr_t)opaque);
    if (cookie && cookie->interface->root->alive) {
        call.target = cookie->target;
        call.arguments[0] = cookie->interface->guest;
        call.arguments[1] = cookie->context;
    }
    pthread_mutex_unlock(&lock);
    if (!call.target) return;
    if (event_argument) call.arguments[2] = event;
    int status = sr_rt_call_guest(&call);
    if (status != SR_CALL_OK) {
        sr_hle_log(SR_LOG_ERROR,"OpenSL callback failed: handle=0x%08x target=0x%08x status=%d",
                   call.arguments[0], call.target, status);
        /* Entry failures occur before guest code runs. A missed audio
         * notification is recoverable. A corrupt guest return is fatal. */
        if (status == SR_CALL_STACK_IMBALANCE) abort();
    }
}
static void queue_callback(SLAndroidSimpleBufferQueueItf self,void *ctx) {
    (void)self;callback_guest(ctx,0,false);
}
static void play_callback(SLPlayItf self,void *ctx,SLuint32 event) {
    (void)self;callback_guest(ctx,event,true);
}
static void record_callback(SLRecordItf self,void *ctx,SLuint32 event) {
    (void)self;callback_guest(ctx,event,true);
}
static SLresult register_callback(struct sr_hle_frame *f,struct sl_interface *value) {
    uint32_t callback = f->core[1];
    if (callback && sr_rt_guest_entry(callback) == NULL) return SL_RESULT_PARAMETER_INVALID;
    uintptr_t id = 0;
    pthread_mutex_lock(&lock);
    if (value->registering || !value->root->alive) {
        pthread_mutex_unlock(&lock);
        return SL_RESULT_PRECONDITIONS_VIOLATED;
    }
    if (callback) {
        struct sl_callback *cookie = next_callback_id != UINTPTR_MAX ? malloc(sizeof(*cookie)) : NULL;
        if (!cookie) {
            pthread_mutex_unlock(&lock);
            return SL_RESULT_MEMORY_FAILURE;
        }
        id = ++next_callback_id;
        struct sl_callback **slot = &callbacks[id % SL_BUCKETS];
        *cookie = (struct sl_callback){id, *slot, value, callback, f->core[2]};
        *slot = cookie;
    }
    value->registering = true;
    pthread_mutex_unlock(&lock);
    void *context = (void *)id;
    SLresult result;
    if (value->kind==K_QUEUE) {
        SLAndroidSimpleBufferQueueItf host=(SLAndroidSimpleBufferQueueItf)value->host;
        result=(*host)->RegisterCallback(host,callback ? queue_callback : NULL,context);
    } else if (value->kind==K_PLAY) {
        SLPlayItf host=(SLPlayItf)value->host;
        result=(*host)->RegisterCallback(host,callback ? play_callback : NULL,context);
    } else {
        SLRecordItf host=(SLRecordItf)value->host;
        result=(*host)->RegisterCallback(host,callback ? record_callback : NULL,context);
    }
    pthread_mutex_lock(&lock);
    value->registering = false;
    if (result == SL_RESULT_SUCCESS &&
        value->root->alive) {
        remove_callback(value->callback_id);
        value->callback_id = id;
    } else {
        remove_callback(id);
    }
    pthread_mutex_unlock(&lock);
    return result;
}

void sr_hle_opensl_dispatch(struct sr_hle_frame *f,uint32_t op) {
    if (f==NULL || f->status!=SR_HLE_OK) return;
    struct sl_dispatch scope __attribute__((cleanup(dispatch_release))) = {0};
    uint32_t a=f->core[0],b=f->core[1],c=f->core[2],d=f->core[3];
    SLresult result=0;
    if (op==OP_create || op==OP_player || op==OP_recorder || op==OP_mix) {
        uint32_t *out=output(f,op==OP_create ? a : b);
        if (out==NULL) return;
        SLInterfaceID list[SL_BRIDGE_ARRAY];SLboolean required[SL_BRIDGE_ARRAY];
        uint32_t n=op==OP_create ? d : op==OP_mix ? c : argument(f,4);
        uint32_t list_guest=argument(f,op==OP_mix ? 3 : op==OP_create ? 4 : 5);
        uint32_t flags_guest=argument(f,op==OP_mix ? 4 : op==OP_create ? 5 : 6);
        if (f->status!=SR_HLE_OK) return;
        *out=0; /* A failed creation leaves a null handle, as the native API does. */
        if (!requested(f,&n,list_guest,flags_guest,list,required)) return;
        SLObjectItf object=NULL;
        if (op==OP_create) {
            create_engine_fn create=atomic_load_explicit(&create_engine,memory_order_acquire);
            if (b>SL_BRIDGE_ARRAY || create==NULL) { unsupported(f);return; }
            const SLEngineOption *options=b ? sr_hle_guest(f,c,b*sizeof(SLEngineOption),false) : NULL;
            if (b && options==NULL) { sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return; }
            result=create(&object,b,options,n,list,required);
        } else {
            struct sl_interface *value=lookup(f,&scope,a,K_ENGINE);
            if (value==NULL) return;
            SLEngineItf engine=(SLEngineItf)value->host;
            if (op==OP_mix) result=(*engine)->CreateOutputMix(engine,&object,n,list,required);
            else {
                struct sl_data source={0},sink={0};
                if (!data_description(f,&scope,c,&source) || !data_description(f,&scope,d,&sink)) return;
                if (op==OP_player)
                    result=(*engine)->CreateAudioPlayer(engine,&object,&source.description,(SLDataSink *)&sink.description,n,list,required);
                else result=(*engine)->CreateAudioRecorder(engine,&object,&source.description,(SLDataSink *)&sink.description,n,list,required);
            }
        }
        if (result==SL_RESULT_SUCCESS) {
            uint32_t guest=publish(f,object,K_OBJECT,NULL);
            if (guest!=0) memcpy(out,&guest,4);
            else {
                if (object!=NULL) (*object)->Destroy(object);
                result = SL_RESULT_MEMORY_FAILURE;
            }
        }
    } else if (op>=OP_realize && op<=OP_abort) {
        struct sl_interface *value=lookup(f,&scope,a,K_OBJECT);
        if (value==NULL) return;
        SLObjectItf host=(SLObjectItf)value->host;
        if (op==OP_realize) result=(*host)->Realize(host,b);
        else if (op==OP_resume) result=(*host)->Resume(host,b);
        else if (op==OP_object_state) {
            uint32_t *out=output(f,b);if (out==NULL) return;
            result=(*host)->GetState(host,out);
        } else if (op==OP_interface) {
            uint32_t *out=output(f,c);if (out==NULL) return;
            unsigned kind;SLInterfaceID iid=interface_id(f,b,&kind);
            if (f->status!=SR_HLE_OK) return;
            *out=0;
            const void *interface=NULL;
            result=iid==NULL ? SL_RESULT_FEATURE_UNSUPPORTED : (*host)->GetInterface(host,iid,&interface);
            if (result==SL_RESULT_SUCCESS) {
                uint32_t guest=publish(f,interface,kind,value);
                if (guest!=0) memcpy(out,&guest,4);
                else result = SL_RESULT_RESOURCE_LOST;
            }
        } else if (op==OP_destroy) {
            pthread_mutex_lock(&lock);
            value->alive = false;
            pthread_mutex_unlock(&lock);
        } else (*host)->AbortAsyncOperation(host);
    } else if (op>=OP_enqueue && op<=OP_queue_callback) {
        struct sl_interface *value=lookup(f,&scope,a,K_QUEUE);if (value==NULL) return;
        SLAndroidSimpleBufferQueueItf host=(SLAndroidSimpleBufferQueueItf)value->host;
        if (op==OP_enqueue) {
            const void *buffer=sr_hle_guest(f,b,c,false);
            if (buffer==NULL) { sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return; }
            result=(*host)->Enqueue(host,buffer,c);
        } else if (op==OP_clear) result=(*host)->Clear(host);
        else if (op==OP_queue_state) {
            void *out=sr_hle_guest(f,b,sizeof(SLAndroidSimpleBufferQueueState),true);
            if (out==NULL) { sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return; }
            result=(*host)->GetState(host,out);
        } else result=register_callback(f,value);
    } else if (op==OP_config_set || op==OP_config_get) {
        struct sl_interface *value=lookup(f,&scope,a,K_CONFIG);if (value==NULL) return;
        char *key=sr_hle_string(f,b);
        if (key==NULL) { sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return; }
        if (strcmp(key,"androidPlaybackStreamType") && strcmp(key,"androidRecordingPreset") &&
            strcmp(key,"androidPerformanceMode")) { unsupported(f);return; }
        SLAndroidConfigurationItf host=(SLAndroidConfigurationItf)value->host;
        if (op==OP_config_set) {
            const void *input=sr_hle_guest(f,c,d,false);
            if (input==NULL) { sr_hle_fail(f,SR_TRAP_WINDOW_RANGE);return; }
            result=(*host)->SetConfiguration(host,(const SLchar *)key,input,d);
        } else {
            uint32_t *size=output(f,c);if (size==NULL) return;
            void *out=d ? sr_hle_guest(f,d,*size,true) : NULL;
            if (f->status!=SR_HLE_OK) return;
            result=(*host)->GetConfiguration(host,(const SLchar *)key,size,out);
        }
    } else if (op>=OP_play_set && op<=OP_record_period_get) {
        bool record=op>=OP_record_set;
        unsigned index=op-(record ? OP_record_set : OP_play_set);
        struct sl_interface *value=lookup(f,&scope,a,record ? K_RECORD : K_PLAY);if (value==NULL) return;
        SLPlayItf play=(SLPlayItf)value->host;SLRecordItf rec=(SLRecordItf)value->host;
        uint32_t *out=NULL;
        if (index==1 || (index==2 && !record) || index==3 || index==6 || index==9 || index==11) {
            out=output(f,b);if (out==NULL) return;
        }
#define TRANSPORT_CALL(field,...) (record ? (*rec)->field(rec,__VA_ARGS__) : (*play)->field(play,__VA_ARGS__))
        switch (index) {
        case 0: result=record ? (*rec)->SetRecordState(rec,b) : (*play)->SetPlayState(play,b);break;
        case 1: result=record ? (*rec)->GetRecordState(rec,out) : (*play)->GetPlayState(play,out);break;
        case 2: result=record ? (*rec)->SetDurationLimit(rec,b) : (*play)->GetDuration(play,out);break;
        case 3: result=TRANSPORT_CALL(GetPosition,out);break;
        case 4: result=register_callback(f,value);break;
        case 5: result=TRANSPORT_CALL(SetCallbackEventsMask,b);break;
        case 6: result=TRANSPORT_CALL(GetCallbackEventsMask,out);break;
        case 7: result=TRANSPORT_CALL(SetMarkerPosition,b);break;
        case 8: result=record ? (*rec)->ClearMarkerPosition(rec) : (*play)->ClearMarkerPosition(play);break;
        case 9: result=TRANSPORT_CALL(GetMarkerPosition,out);break;
        case 10: result=TRANSPORT_CALL(SetPositionUpdatePeriod,b);break;
        case 11: result=TRANSPORT_CALL(GetPositionUpdatePeriod,out);break;
        default: unsupported(f);return;
        }
    } else if (op>=OP_volume_set && op<=OP_volume_pan_get) {
        struct sl_interface *value=lookup(f,&scope,a,K_VOLUME);if (value==NULL) return;
        SLVolumeItf host=(SLVolumeItf)value->host;
        void *out=NULL;
        if (op==OP_volume_get || op==OP_volume_max || op==OP_volume_pan_get) out=output_sized(f,b,2);
        else if (op==OP_volume_mute_get || op==OP_volume_stereo_get) out=output(f,b);
        if (f->status!=SR_HLE_OK) return;
        switch (op) {
        case OP_volume_set: result=(*host)->SetVolumeLevel(host,(SLmillibel)b);break;
        case OP_volume_get: result=(*host)->GetVolumeLevel(host,out);break;
        case OP_volume_max: result=(*host)->GetMaxVolumeLevel(host,out);break;
        case OP_volume_mute_set: result=(*host)->SetMute(host,b);break;
        case OP_volume_mute_get: result=(*host)->GetMute(host,out);break;
        case OP_volume_stereo_set: result=(*host)->EnableStereoPosition(host,b);break;
        case OP_volume_stereo_get: result=(*host)->IsEnabledStereoPosition(host,out);break;
        case OP_volume_pan_set: result=(*host)->SetStereoPosition(host,(SLpermille)b);break;
        default: result=(*host)->GetStereoPosition(host,out);break;
        }
    } else if (op>=OP_seek_position && op<=OP_seek_loop_get) {
        struct sl_interface *value=lookup(f,&scope,a,K_SEEK);if (value==NULL) return;
        SLSeekItf host=(SLSeekItf)value->host;
        if (op==OP_seek_position) result=(*host)->SetPosition(host,b,c);
        else if (op==OP_seek_loop_set) result=(*host)->SetLoop(host,b,c,d);
        else {
            uint32_t *enabled=output(f,b),*start=output(f,c),*end=output(f,d);
            if (f->status!=SR_HLE_OK) return;
            result=(*host)->GetLoop(host,enabled,start,end);
        }
    } else if (op>=OP_channel_mute_set && op<=OP_channel_count) {
        struct sl_interface *value=lookup(f,&scope,a,K_CHANNEL);if (value==NULL) return;
        SLMuteSoloItf host=(SLMuteSoloItf)value->host;
        void *out=NULL;
        if (op==OP_channel_count) out=output_sized(f,b,1);
        else if (op==OP_channel_mute_get || op==OP_channel_solo_get) out=output(f,c);
        if (f->status!=SR_HLE_OK) return;
        switch (op) {
        case OP_channel_mute_set: result=(*host)->SetChannelMute(host,(SLuint8)b,c);break;
        case OP_channel_mute_get: result=(*host)->GetChannelMute(host,(SLuint8)b,out);break;
        case OP_channel_solo_set: result=(*host)->SetChannelSolo(host,(SLuint8)b,c);break;
        case OP_channel_solo_get: result=(*host)->GetChannelSolo(host,(SLuint8)b,out);break;
        default: result=(*host)->GetNumChannels(host,out);break;
        }
    } else if (op>=OP_rate_set && op<=OP_rate_range) {
        struct sl_interface *value=lookup(f,&scope,a,K_RATE);if (value==NULL) return;
        SLPlaybackRateItf host=(SLPlaybackRateItf)value->host;
        if (op==OP_rate_set) result=(*host)->SetRate(host,(SLpermille)b);
        else if (op==OP_rate_constrain) result=(*host)->SetPropertyConstraints(host,b);
        else if (op==OP_rate_get) {
            SLpermille *rate=output_sized(f,b,2);if (rate==NULL) return;
            result=(*host)->GetRate(host,rate);
        } else if (op==OP_rate_properties) {
            uint32_t *out=output(f,b);if (out==NULL) return;
            result=(*host)->GetProperties(host,out);
        } else if (op==OP_rate_capabilities) {
            uint32_t *out=output(f,c);if (out==NULL) return;
            result=(*host)->GetCapabilitiesOfRate(host,(SLpermille)b,out);
        } else {
            uint32_t step_guest=argument(f,4),capabilities_guest=argument(f,5);
            if (f->status!=SR_HLE_OK) return;
            SLpermille *low=output_sized(f,c,2),*high=output_sized(f,d,2),*step=output_sized(f,step_guest,2);
            uint32_t *capabilities=output(f,capabilities_guest);
            if (f->status!=SR_HLE_OK) return;
            result=(*host)->GetRateRange(host,(SLuint8)b,low,high,step,capabilities);
        }
    } else { unsupported(f);return; }
    /* Setup is low frequency; successful queue/transport calls stay silent. */
    if (result!=SL_RESULT_SUCCESS || op<=OP_mix)
        sr_hle_log(result ? SR_LOG_ERROR : SR_LOG_INFO,
                   "OpenSL op=%s handle=0x%08x result=%u",
                   operation_names[op],a,(unsigned)result);
    sr_hle_finish(f,result);
}
