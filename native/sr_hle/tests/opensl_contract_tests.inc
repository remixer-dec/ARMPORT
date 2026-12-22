/* Independent native backend with official, 64-bit OpenSL ES interfaces.
 * Checks the ARM32 wire layouts against native typed arguments and results. */
#include "sr_opensl.h"
#include "sr_opensl_abi.h"
#define SL_TEST_ENUM(name,n) TEST_##name=n,
enum { SR_SL_OPERATIONS(SL_TEST_ENUM) };
#define TEST_IDS 11
static struct SLInterfaceID_ test_ids[TEST_IDS] = {{.time_low=1},{.time_low=2},{.time_low=3},
    {.time_low=4},{.time_low=5},{.time_low=6},{.time_low=7},{.time_low=8},{.time_low=9},{.time_low=10},
    {.time_low=11}};
static SLInterfaceID test_id_pointers[TEST_IDS] = {&test_ids[0],&test_ids[1],&test_ids[2],&test_ids[3],
    &test_ids[4],&test_ids[5],&test_ids[6],&test_ids[7],&test_ids[8],&test_ids[9],&test_ids[10]};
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
/* Each method checks its typed arguments; narrow outputs must stay narrow. */
static const struct SLVolumeItf_ test_volume_vtable;
static const struct SLSeekItf_ test_seek_vtable;
static const struct SLMuteSoloItf_ test_channel_vtable;
static const struct SLPlaybackRateItf_ test_rate_vtable;
static const struct SLVolumeItf_ *test_volume=&test_volume_vtable;
static const struct SLSeekItf_ *test_seek=&test_seek_vtable;
static const struct SLMuteSoloItf_ *test_channel=&test_channel_vtable;
static const struct SLPlaybackRateItf_ *test_rate=&test_rate_vtable;
#define EXPECT(condition) do { if (!(condition)) return SL_RESULT_INTERNAL_ERROR; } while (0)
static SLresult test_volume_set(SLVolumeItf s,SLmillibel v) { EXPECT(s==&test_volume && v==-1234);return 0; }
static SLresult test_volume_get(SLVolumeItf s,SLmillibel *v) { EXPECT(s==&test_volume);*v=-1234;return 0; }
static SLresult test_volume_max(SLVolumeItf s,SLmillibel *v) { EXPECT(s==&test_volume);*v=300;return 0; }
static SLresult test_volume_mute(SLVolumeItf s,SLboolean v) { EXPECT(s==&test_volume && v==1);return 0; }
static SLresult test_volume_muted(SLVolumeItf s,SLboolean *v) { EXPECT(s==&test_volume);*v=1;return 0; }
static SLresult test_volume_stereo(SLVolumeItf s,SLboolean v) { EXPECT(s==&test_volume && v==0);return 0; }
static SLresult test_volume_is_stereo(SLVolumeItf s,SLboolean *v) { EXPECT(s==&test_volume);*v=0;return 0; }
static SLresult test_volume_pan(SLVolumeItf s,SLpermille v) { EXPECT(s==&test_volume && v==-500);return 0; }
static SLresult test_volume_panned(SLVolumeItf s,SLpermille *v) { EXPECT(s==&test_volume);*v=-500;return 0; }
static const struct SLVolumeItf_ test_volume_vtable={test_volume_set,test_volume_get,test_volume_max,
    test_volume_mute,test_volume_muted,test_volume_stereo,test_volume_is_stereo,test_volume_pan,test_volume_panned};
static SLresult test_seek_to(SLSeekItf s,SLmillisecond at,SLuint32 mode) {
    EXPECT(s==&test_seek && at==70000 && mode==SL_SEEKMODE_ACCURATE);return 0;
}
static SLresult test_loop(SLSeekItf s,SLboolean on,SLmillisecond from,SLmillisecond to) {
    EXPECT(s==&test_seek && on==1 && from==5 && to==SL_TIME_UNKNOWN);return 0;
}
static SLresult test_looped(SLSeekItf s,SLboolean *on,SLmillisecond *from,SLmillisecond *to) {
    EXPECT(s==&test_seek);*on=1;*from=5;*to=SL_TIME_UNKNOWN;return 0;
}
static const struct SLSeekItf_ test_seek_vtable={test_seek_to,test_loop,test_looped};
static SLresult test_channel_set(SLMuteSoloItf s,SLuint8 n,SLboolean v) {
    EXPECT(s==&test_channel && n==1 && v==1);return 0;
}
static SLresult test_channel_muted(SLMuteSoloItf s,SLuint8 n,SLboolean *v) {
    EXPECT(s==&test_channel && n==1);*v=1;return 0;
}
static SLresult test_channel_soloed(SLMuteSoloItf s,SLuint8 n,SLboolean *v) {
    EXPECT(s==&test_channel && n==0);*v=0;return 0;
}
static SLresult test_channels(SLMuteSoloItf s,SLuint8 *n) { EXPECT(s==&test_channel);*n=2;return 0; }
static const struct SLMuteSoloItf_ test_channel_vtable={test_channel_set,test_channel_muted,
    test_channel_set,test_channel_soloed,test_channels};
static SLresult test_rate_set(SLPlaybackRateItf s,SLpermille v) { EXPECT(s==&test_rate && v==-2000);return 0; }
static SLresult test_rate_get(SLPlaybackRateItf s,SLpermille *v) { EXPECT(s==&test_rate);*v=-2000;return 0; }
static SLresult test_rate_constrain(SLPlaybackRateItf s,SLuint32 v) { EXPECT(s==&test_rate && v==4);return 0; }
static SLresult test_rate_properties(SLPlaybackRateItf s,SLuint32 *v) { EXPECT(s==&test_rate);*v=8;return 0; }
static SLresult test_rate_capabilities(SLPlaybackRateItf s,SLpermille r,SLuint32 *v) {
    EXPECT(s==&test_rate && r==-2000);*v=12;return 0;
}
static SLresult test_rate_range(SLPlaybackRateItf s,SLuint8 n,SLpermille *low,SLpermille *high,
                                SLpermille *step,SLuint32 *capabilities) {
    EXPECT(s==&test_rate && n==3);*low=-2000;*high=2000;*step=1;*capabilities=9;return 0;
}
static const struct SLPlaybackRateItf_ test_rate_vtable={test_rate_set,test_rate_get,test_rate_constrain,
    test_rate_properties,test_rate_capabilities,test_rate_range};
static SLresult test_native_interface(SLObjectItf self,SLInterfaceID iid,void *out) {
    (void)self;
    const void *host=NULL;
    if (memcmp(iid,&test_ids[0],sizeof(*iid))==0) host=&test_engine_interface;
    if (memcmp(iid,&test_ids[1],sizeof(*iid))==0) host=&test_queue_interface;
    if (memcmp(iid,&test_ids[2],sizeof(*iid))==0) host=&test_config_interface;
    if (memcmp(iid,&test_ids[3],sizeof(*iid))==0) host=&test_play_interface;
    if (memcmp(iid,&test_ids[5],sizeof(*iid))==0) host=&test_queue_interface;
    if (memcmp(iid,&test_ids[6],sizeof(*iid))==0) host=&test_volume;
    if (memcmp(iid,&test_ids[7],sizeof(*iid))==0) host=&test_seek;
    if (memcmp(iid,&test_ids[8],sizeof(*iid))==0) host=&test_channel;
    if (memcmp(iid,&test_ids[9],sizeof(*iid))==0) host=&test_rate;
    CHECK(memcmp(iid,&test_ids[10],sizeof(*iid))!=0); /* Has no adapters. */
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
#define SL_TEST_DECLARE(name,n) extern void sr_sl_##name(void);
SR_SL_OPERATIONS(SL_TEST_DECLARE)
#define SL_TEST_ADAPTER(name,n) sr_sl_##name,
static uint32_t test_sl_get(uint32_t object,uint32_t symbol) {
    test_store_word(0x3300,0xdeadbeef);
    struct sr_hle_frame f=test_sl_call(TEST_interface,object,test_load_word(symbol),0x3300,0);
    return f.status==0 && f.result[0]==0 ? test_load_word(0x3300) : 0;
}
#define SL_OK(...) do { f=test_sl_call(__VA_ARGS__);CHECK(f.status==0 && f.result[0]==0); } while (0)
/* Methods reach the slot that the ARM32 vtable gives them. */
static int test_sl_slots(uint32_t handle,unsigned first,unsigned count) {
    static void (*const adapters[])(void)={SR_SL_OPERATIONS(SL_TEST_ADAPTER)};
    for (unsigned i=0;i<count;i++)
        CHECK(test_load_word(test_load_word(handle)+i*4)==sr_rt_register_hostcall(adapters[first+i]));
    return 0;
}
static int test_opensl_controls(uint32_t player,const uint32_t *symbols,uint32_t queue) {
    struct sr_hle_frame f;
    CHECK(test_sl_get(player,symbols[5])==queue); /* Both queue IDs name one interface. */
    uint32_t volume=test_sl_get(player,symbols[6]),seek=test_sl_get(player,symbols[7]);
    uint32_t channel=test_sl_get(player,symbols[8]),rate=test_sl_get(player,symbols[9]);
    CHECK(volume && seek && channel && rate);
    if (test_sl_slots(volume,TEST_volume_set,9) || test_sl_slots(seek,TEST_seek_position,3) ||
        test_sl_slots(channel,TEST_channel_mute_set,5) || test_sl_slots(rate,TEST_rate_set,6)) return 1;
    /* The caller need not extend a narrow argument beyond its own width. */
    SL_OK(TEST_volume_set,volume,0x5a5a0000U|(uint16_t)-1234,0,0);
    test_store_word(0x3304,0x77777777);
    SL_OK(TEST_volume_get,volume,0x3304,0,0);CHECK(test_load_word(0x3304)==(0x77770000U|(uint16_t)-1234));
    SL_OK(TEST_volume_max,volume,0x3306,0,0);CHECK(test_load_word(0x3304)==(300U<<16|(uint16_t)-1234));
    SL_OK(TEST_volume_mute_set,volume,1,0,0);
    SL_OK(TEST_volume_mute_get,volume,0x3304,0,0);CHECK(test_load_word(0x3304)==1);
    SL_OK(TEST_volume_stereo_set,volume,0,0,0);
    SL_OK(TEST_volume_stereo_get,volume,0x3304,0,0);CHECK(test_load_word(0x3304)==0);
    SL_OK(TEST_volume_pan_set,volume,(uint32_t)-500,0,0);
    SL_OK(TEST_volume_pan_get,volume,0x3304,0,0);CHECK(test_load_word(0x3304)==(uint16_t)-500);
    SL_OK(TEST_seek_position,seek,70000,SL_SEEKMODE_ACCURATE,0);
    SL_OK(TEST_seek_loop_set,seek,1,5,SL_TIME_UNKNOWN);
    SL_OK(TEST_seek_loop_get,seek,0x3304,0x3308,0x330c);
    CHECK(test_load_word(0x3304)==1 && test_load_word(0x3308)==5 && test_load_word(0x330c)==SL_TIME_UNKNOWN);
    SL_OK(TEST_channel_mute_set,channel,0x101,1,0);
    SL_OK(TEST_channel_mute_get,channel,1,0x3304,0);CHECK(test_load_word(0x3304)==1);
    SL_OK(TEST_channel_solo_set,channel,1,1,0);
    SL_OK(TEST_channel_solo_get,channel,0,0x3304,0);CHECK(test_load_word(0x3304)==0);
    test_store_word(0x3304,0x77777777);
    SL_OK(TEST_channel_count,channel,0x3304,0,0);CHECK(test_load_word(0x3304)==0x77777702);
    SL_OK(TEST_rate_set,rate,(uint32_t)-2000,0,0);
    test_store_word(0x3304,0);
    SL_OK(TEST_rate_get,rate,0x3304,0,0);CHECK(test_load_word(0x3304)==(uint16_t)-2000);
    SL_OK(TEST_rate_constrain,rate,4,0,0);
    SL_OK(TEST_rate_properties,rate,0x3304,0,0);CHECK(test_load_word(0x3304)==8);
    SL_OK(TEST_rate_capabilities,rate,(uint32_t)-2000,0x3304,0);CHECK(test_load_word(0x3304)==12);
    test_store_word(0x8000,0x3308);test_store_word(0x8004,0x330c);
    SL_OK(TEST_rate_range,rate,3,0x3304,0x3306);
    CHECK(test_load_word(0x3304)==(2000U<<16|(uint16_t)-2000));
    CHECK((test_load_word(0x3308)&0xffff)==1 && test_load_word(0x330c)==9);
    f=test_sl_call(TEST_volume_get,volume,0,0,0);CHECK(f.status==SR_TRAP_WINDOW_RANGE);
    f=test_sl_call(TEST_volume_set,seek,0,0,0);
    CHECK(f.status==0 && f.result[0]==SL_RESULT_PRECONDITIONS_VIOLATED);
    /* An interface without adapters is an API result, never a stop. */
    test_store_word(0x3304,0xdeadbeef);
    f=test_sl_call(TEST_interface,player,test_load_word(symbols[10]),0x3304,0);
    CHECK(f.status==0 && f.result[0]==SL_RESULT_FEATURE_UNSUPPORTED && test_load_word(0x3304)==0);
    return 0;
}
static void *test_invoke_queue(void *unused) {
    (void)unused;test_queue_cb(&test_queue_interface,test_queue_context);return NULL;
}
static int test_opensl_contract(void) {
    test_callback_count=0;
    CHECK(sizeof(void *)==8 && (uintptr_t)test_native_create>UINT32_MAX);
    const char *names[]={"SL_IID_ENGINE","SL_IID_ANDROIDSIMPLEBUFFERQUEUE",
                         "SL_IID_ANDROIDCONFIGURATION","SL_IID_PLAY","SL_IID_RECORD",
                         "SL_IID_BUFFERQUEUE","SL_IID_VOLUME","SL_IID_SEEK","SL_IID_MUTESOLO",
                         "SL_IID_PLAYBACKRATE","SL_IID_ENVIRONMENTALREVERB"};
    uint32_t symbols[TEST_IDS];
    for (unsigned i=0;i<TEST_IDS;i++) {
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
    if (test_opensl_controls(player,symbols,guest_queue)) return 1;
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
    /* A required interface without adapters fails the creation; an optional one is left out. */
    test_store_word(0x3208,test_load_word(symbols[10]));test_store_word(0x3228,1);
    test_store_word(0x8000,3);test_store_word(0x8004,0x3200);test_store_word(0x8008,0x3220);
    test_store_word(0x3304,0xdeadbeef);
    f=test_sl_call(TEST_player,engine,0x3304,0x3160,0x3180);
    CHECK(f.status==0 && f.result[0]==SL_RESULT_FEATURE_UNSUPPORTED && test_load_word(0x3304)==0);
    CHECK(test_player_calls==1);
    test_store_word(0x3228,0);
    f=test_sl_call(TEST_player,engine,0x3304,0x3160,0x3180);
    CHECK(f.status==0 && f.result[0]==0 && test_player_calls==2);
    f=test_sl_call(TEST_destroy,test_load_word(0x3304),0,0,0);CHECK(f.status==0 && test_destroy_calls==1);
    test_player_calls=1;test_destroy_calls=0;
    test_store_word(0x8000,2);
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
