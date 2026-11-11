/* Independent native backend with official, 64-bit OpenSL ES interfaces.
 * Checks the ARM32 wire layouts against native typed arguments and results. */
#include "sr_opensl.h"
#include "sr_opensl_abi.h"
#define SL_TEST_ENUM(name,n) TEST_##name=n,
enum { SR_SL_OPERATIONS(SL_TEST_ENUM) };
static struct SLInterfaceID_ test_ids[5] = {{.time_low=1},{.time_low=2},{.time_low=3},
                                          {.time_low=4},{.time_low=5}};
static SLInterfaceID test_id_pointers[5] = {&test_ids[0],&test_ids[1],&test_ids[2],&test_ids[3],&test_ids[4]};
static SLresult test_native_result;
static unsigned test_create_calls,test_player_calls,test_destroy_calls,test_queue_bytes;
static slAndroidSimpleBufferQueueCallback test_queue_cb;
static void *test_queue_context;
static struct sr_guest_call test_last_callback;
static unsigned test_callback_count;
static pthread_mutex_t test_callback_lock=PTHREAD_MUTEX_INITIALIZER;
static const struct SLObjectItf_ test_object_vtable;
static const struct SLEngineItf_ test_engine_vtable;
static const struct SLPlayItf_ test_play_vtable;
static const struct SLAndroidSimpleBufferQueueItf_ test_queue_vtable;
static const struct SLAndroidConfigurationItf_ test_config_vtable;
static const struct SLObjectItf_ *test_engine_object=&test_object_vtable;
static const struct SLObjectItf_ *test_player_object=&test_object_vtable;
static const struct SLObjectItf_ *test_mix_object=&test_object_vtable;
static const struct SLEngineItf_ *test_engine_interface=&test_engine_vtable;
static const struct SLPlayItf_ *test_play_interface=&test_play_vtable;
static const struct SLAndroidSimpleBufferQueueItf_ *test_queue_interface=&test_queue_vtable;
static const struct SLAndroidConfigurationItf_ *test_config_interface=&test_config_vtable;

static void test_observe_callback(const struct sr_guest_call *call) {
    pthread_mutex_lock(&test_callback_lock);test_last_callback=*call;test_callback_count++;
    pthread_mutex_unlock(&test_callback_lock);
}
static SLresult test_native_create(SLObjectItf *out,SLuint32 n,const SLEngineOption *options,
                                   SLuint32 count,const SLInterfaceID *iid,const SLboolean *required) {
    (void)options;(void)iid;(void)required;
    ++test_create_calls;CHECK(n==0 && count==0);
    if (test_native_result==0) *out=&test_engine_object;
    return test_native_result;
}
static SLresult test_native_realize(SLObjectItf self,SLboolean async) {
    CHECK(self==&test_engine_object || self==&test_player_object || self==&test_mix_object);
    CHECK(async==0);return 0;
}
static void test_native_destroy(SLObjectItf self) {
    (void)self;++test_destroy_calls;
}
static SLresult test_native_interface(SLObjectItf self,SLInterfaceID iid,void *out) {
    (void)self;
    const void *host=NULL;
    if (memcmp(iid,&test_ids[0],sizeof(*iid))==0) host=&test_engine_interface;
    if (memcmp(iid,&test_ids[1],sizeof(*iid))==0) host=&test_queue_interface;
    if (memcmp(iid,&test_ids[2],sizeof(*iid))==0) host=&test_config_interface;
    if (memcmp(iid,&test_ids[3],sizeof(*iid))==0) host=&test_play_interface;
    if (host==NULL) return SL_RESULT_FEATURE_UNSUPPORTED;
    *(const void **)out=host;return 0;
}
static SLresult test_native_mix(SLEngineItf self,SLObjectItf *out,SLuint32 n,
                                const SLInterfaceID *ids_in,const SLboolean *required) {
    (void)ids_in;(void)required;CHECK(self==&test_engine_interface && n==0);
    *out=&test_mix_object;return 0;
}
static SLresult test_native_player(SLEngineItf self,SLObjectItf *out,SLDataSource *source,
                                   SLDataSink *sink,SLuint32 n,const SLInterfaceID *ids_in,
                                   const SLboolean *required) {
    ++test_player_calls;
    CHECK(self==&test_engine_interface && n==2);
    CHECK(memcmp(ids_in[0],&test_ids[1],sizeof(test_ids[1]))==0);
    CHECK(memcmp(ids_in[1],&test_ids[2],sizeof(test_ids[2]))==0);
    CHECK(required[0]==1 && required[1]==1);
    const SLDataLocator_BufferQueue *queue=source->pLocator;
    const SLDataFormat_PCM *pcm=source->pFormat;
    const SLDataLocator_OutputMix *mix=sink->pLocator;
    CHECK(queue->locatorType==SL_DATALOCATOR_ANDROIDSIMPLEBUFFERQUEUE && queue->numBuffers==3);
    CHECK(pcm->formatType==SL_DATAFORMAT_PCM && pcm->numChannels==2 && pcm->samplesPerSec==48000000);
    CHECK(pcm->bitsPerSample==16 && pcm->containerSize==16 && pcm->channelMask==3 && pcm->endianness==2);
    CHECK(mix->locatorType==SL_DATALOCATOR_OUTPUTMIX && mix->outputMix==&test_mix_object);
    CHECK(sink->pFormat==NULL);
    *out=&test_player_object;return 0;
}
static SLresult test_native_enqueue(SLAndroidSimpleBufferQueueItf self,const void *buffer,SLuint32 size) {
    CHECK(self==&test_queue_interface && buffer==memory+0x4000 && size==64);
    CHECK(((const uint8_t *)buffer)[0]==0x5a);test_queue_bytes+=size;return test_native_result;
}
static SLresult test_native_register(SLAndroidSimpleBufferQueueItf self,
                                    slAndroidSimpleBufferQueueCallback cb,void *ctx) {
    CHECK(self==&test_queue_interface);
    if (test_native_result==0) { test_queue_cb=cb;test_queue_context=ctx; }
    return test_native_result;
}
static SLresult test_native_play_state(SLPlayItf self,SLuint32 *out) {
    CHECK(self==&test_play_interface);*out=SL_PLAYSTATE_PLAYING;return 0;
}
static SLresult test_native_config(SLAndroidConfigurationItf self,const SLchar *key,
                                   const void *value,SLuint32 size) {
    CHECK(self==&test_config_interface && strcmp((const char *)key,"androidPlaybackStreamType")==0);
    CHECK(size==4 && *(const uint32_t *)value==3);return 0;
}
static const struct SLObjectItf_ test_object_vtable={.Realize=test_native_realize,
    .GetInterface=test_native_interface,.Destroy=test_native_destroy};
static const struct SLEngineItf_ test_engine_vtable={.CreateAudioPlayer=test_native_player,.CreateOutputMix=test_native_mix};
static const struct SLPlayItf_ test_play_vtable={.GetPlayState=test_native_play_state};
static const struct SLAndroidSimpleBufferQueueItf_ test_queue_vtable={.Enqueue=test_native_enqueue,.RegisterCallback=test_native_register};
static const struct SLAndroidConfigurationItf_ test_config_vtable={.SetConfiguration=test_native_config};

static uint32_t test_load_word(uint32_t address) {
    uint32_t value;memcpy(&value,memory+address,4);return value;
}
static void test_store_word(uint32_t address,uint32_t value) { memcpy(memory+address,&value,4); }
static struct sr_hle_frame test_sl_call(unsigned op,uint32_t a,uint32_t b,uint32_t c,uint32_t d) {
    struct sr_hle_frame f=frame();f.core[0]=a;f.core[1]=b;f.core[2]=c;f.core[3]=d;
    sr_hle_opensl_dispatch(&f,op);return f;
}
static void *test_invoke_queue(void *unused) {
    (void)unused;test_queue_cb(&test_queue_interface,test_queue_context);return NULL;
}
static int test_opensl_contract(void) {
    test_callback_count=0;
    CHECK(sizeof(void *)==8 && (uintptr_t)test_native_create>UINT32_MAX);
    const char *names[]={"SL_IID_ENGINE","SL_IID_ANDROIDSIMPLEBUFFERQUEUE",
                         "SL_IID_ANDROIDCONFIGURATION","SL_IID_PLAY","SL_IID_RECORD"};
    uint32_t symbols[5];
    for (unsigned i=0;i<5;i++) {
        CHECK(sr_hle_opensl_symbol(NULL,names[i],&test_id_pointers[i],&symbols[i])==1);
        uint32_t pointer=test_load_word(symbols[i]);
        CHECK(memcmp(memory+pointer,&test_ids[i],sizeof(test_ids[i]))==0);
    }
    uint32_t entry=0;CHECK(sr_hle_opensl_symbol(NULL,"slCreateEngine",test_native_create,&entry)==1 && entry!=0);
    CHECK(sr_hle_opensl_symbol(NULL,"unsupported",test_native_create,&entry)==0);
    test_store_word(0x8000,0);test_store_word(0x8004,0);
    struct sr_hle_frame f=test_sl_call(TEST_create,0x3000,0,0,0);
    CHECK(f.status==0 && f.result[0]==0 && test_create_calls==1);
    uint32_t object=test_load_word(0x3000);
    CHECK(object!=0 && object!=((uintptr_t)&test_engine_object&UINT32_MAX));
    CHECK(test_load_word(object)!=0);
    f=test_sl_call(TEST_realize,object,0,0,0);CHECK(f.status==0 && f.result[0]==0);
    f=test_sl_call(TEST_interface,object,test_load_word(symbols[0]),0x3004,0);
    CHECK(f.status==0 && f.result[0]==0);uint32_t engine=test_load_word(0x3004);
    f=test_sl_call(TEST_mix,engine,0x3008,0,0);CHECK(f.status==0 && f.result[0]==0);
    uint32_t mix=test_load_word(0x3008);
    uint32_t queue[]={SL_DATALOCATOR_ANDROIDSIMPLEBUFFERQUEUE,3};memcpy(memory+0x3100,queue,sizeof(queue));
    uint32_t pcm[]={SL_DATAFORMAT_PCM,2,48000000,16,16,3,2};memcpy(memory+0x3120,pcm,sizeof(pcm));
    uint32_t locator[]={SL_DATALOCATOR_OUTPUTMIX,mix};memcpy(memory+0x3140,locator,sizeof(locator));
    test_store_word(0x3160,0x3100);test_store_word(0x3164,0x3120);
    test_store_word(0x3180,0x3140);test_store_word(0x3184,0);
    test_store_word(0x3200,test_load_word(symbols[1]));test_store_word(0x3204,test_load_word(symbols[2]));
    test_store_word(0x3220,1);test_store_word(0x3224,1);
    test_store_word(0x8000,2);test_store_word(0x8004,0x3200);test_store_word(0x8008,0x3220);
    f=test_sl_call(TEST_player,engine,0x300c,0x3160,0x3180);
    CHECK(f.status==0 && f.result[0]==0 && test_player_calls==1);
    uint32_t player=test_load_word(0x300c);
    f=test_sl_call(TEST_interface,player,test_load_word(symbols[1]),0x3010,0);CHECK(f.status==0);
    uint32_t guest_queue=test_load_word(0x3010);
    f=test_sl_call(TEST_interface,player,test_load_word(symbols[3]),0x3014,0);CHECK(f.status==0);
    uint32_t play=test_load_word(0x3014);
    f=test_sl_call(TEST_interface,player,test_load_word(symbols[2]),0x3018,0);CHECK(f.status==0);
    uint32_t config=test_load_word(0x3018);
    memcpy(memory+0x3240,"androidPlaybackStreamType",25);test_store_word(0x3260,3);
    f=test_sl_call(TEST_config_set,config,0x3240,0x3260,4);CHECK(f.status==0 && f.result[0]==0);
    f=test_sl_call(TEST_play_get,play,0x3030,0,0);
    CHECK(f.status==0 && test_load_word(0x3030)==SL_PLAYSTATE_PLAYING);
    memset(memory+0x4000,0x5a,64);f=test_sl_call(TEST_enqueue,guest_queue,0x4000,64,0);
    CHECK(f.status==0 && f.result[0]==0 && test_queue_bytes==64);
    f=test_sl_call(TEST_queue_callback,guest_queue,0x2000,0xdeadbeef,0);CHECK(f.status==0 && f.result[0]==0);
    f=test_sl_call(TEST_queue_callback,guest_queue,0xdead0000,0,0);CHECK(f.status==0 && f.result[0]==SL_RESULT_PARAMETER_INVALID);
    pthread_t thread;CHECK(pthread_create(&thread,NULL,test_invoke_queue,NULL)==0);CHECK(pthread_join(thread,NULL)==0);
    CHECK(test_callback_count==1 && test_last_callback.target==0x2000);
    test_callback_failure=SR_CALL_NO_CONTEXT;
    test_invoke_queue(NULL);CHECK(test_callback_count==1);
    test_callback_failure=SR_CALL_OK;
    CHECK(test_last_callback.arguments[0]==guest_queue && test_last_callback.arguments[1]==0xdeadbeef);
    test_native_result=SL_RESULT_RESOURCE_ERROR;
    f=test_sl_call(TEST_enqueue,guest_queue,0x4000,64,0);
    CHECK(f.status==0 && f.result[0]==SL_RESULT_RESOURCE_ERROR);
    f=test_sl_call(TEST_queue_callback,guest_queue,0x2004,0x1234,0);
    CHECK(f.status==0 && f.result[0]==SL_RESULT_RESOURCE_ERROR);
    test_invoke_queue(NULL);CHECK(test_last_callback.target==0x2000 && test_last_callback.arguments[1]==0xdeadbeef);
    test_native_result=0;
    slAndroidSimpleBufferQueueCallback stale_cb=test_queue_cb;
    void *stale_context=test_queue_context;
    for (unsigned n=0;n<5000;++n) {
        f=test_sl_call(TEST_queue_callback,guest_queue,0x2004,n,0);
        CHECK(f.status==0 && f.result[0]==0);
    }
    stale_cb(&test_queue_interface,stale_context);CHECK(test_callback_count==2);
    test_invoke_queue(NULL);CHECK(test_callback_count==3 && test_last_callback.arguments[1]==4999);
    f=test_sl_call(TEST_queue_callback,guest_queue,0,0,0);
    CHECK(f.status==0 && f.result[0]==0 && test_queue_cb==NULL);
    stale_cb(&test_queue_interface,stale_context);CHECK(test_callback_count==3);
    f=test_sl_call(TEST_queue_callback,guest_queue,0x2000,0,0);
    CHECK(f.status==0 && f.result[0]==0);
    test_store_word(0x3100,SL_DATALOCATOR_URI);
    f=test_sl_call(TEST_player,engine,0x300c,0x3160,0x3180);
    CHECK(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED && test_player_calls==1);
    f=test_sl_call(TEST_enqueue,play,0x4000,64,0);CHECK(f.status==0 && f.result[0]==SL_RESULT_PRECONDITIONS_VIOLATED);
    f=test_sl_call(TEST_create,0,0,0,0);CHECK(f.status==SR_TRAP_WINDOW_RANGE && test_create_calls==1);
    f=test_sl_call(TEST_destroy,player,0,0,0);CHECK(f.status==0 && test_destroy_calls==1);
    f=test_sl_call(TEST_play_get,play,0x3030,0,0);CHECK(f.status==0 && f.result[0]==SL_RESULT_PRECONDITIONS_VIOLATED);
    test_invoke_queue(NULL);CHECK(test_callback_count==3);
    test_store_word(0x3100,SL_DATALOCATOR_ANDROIDSIMPLEBUFFERQUEUE);
    for (unsigned n=0;n<10000;++n) {
        f=test_sl_call(TEST_player,engine,0x300c,0x3160,0x3180);
        CHECK(f.status==0 && f.result[0]==0);
        uint32_t current=test_load_word(0x300c);
        CHECK(current!=player);
        f=test_sl_call(TEST_interface,current,test_load_word(symbols[1]),0x3010,0);
        CHECK(f.status==0 && f.result[0]==0);
        f=test_sl_call(TEST_queue_callback,test_load_word(0x3010),0x2004,n,0);
        CHECK(f.status==0 && f.result[0]==0);
        f=test_sl_call(TEST_destroy,current,0,0,0);
        CHECK(f.status==0);
    }
    CHECK(test_destroy_calls==10001);
    return 0;
}
