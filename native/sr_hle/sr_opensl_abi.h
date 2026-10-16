#ifndef ARMPORT_SR_OPENSL_ABI_H
#define ARMPORT_SR_OPENSL_ABI_H
/* Core declarations are the unmodified Khronos/Android NDK r23 headers.
 * Android's small PCM queue and configuration ABI is repeated below for the
 * Linux semantic gate; Android builds use the platform declarations directly. */
#ifdef __ANDROID__
#include <SLES/OpenSLES_Android.h>
#else
#define SL_API_DEPRECATED(level)
#include "opensl/OpenSLES.h"
#define SL_DATALOCATOR_ANDROIDSIMPLEBUFFERQUEUE ((SLuint32)0x800007BD)
#define SL_ANDROID_DATAFORMAT_PCM_EX ((SLuint32)4)
struct SLAndroidSimpleBufferQueueItf_;
typedef const struct SLAndroidSimpleBufferQueueItf_ * const * SLAndroidSimpleBufferQueueItf;
typedef void (*slAndroidSimpleBufferQueueCallback)(SLAndroidSimpleBufferQueueItf, void *);
typedef struct { SLuint32 count, index; } SLAndroidSimpleBufferQueueState;
struct SLAndroidSimpleBufferQueueItf_ {
    SLresult (*Enqueue)(SLAndroidSimpleBufferQueueItf,const void *,SLuint32);
    SLresult (*Clear)(SLAndroidSimpleBufferQueueItf);
    SLresult (*GetState)(SLAndroidSimpleBufferQueueItf,SLAndroidSimpleBufferQueueState *);
    SLresult (*RegisterCallback)(SLAndroidSimpleBufferQueueItf,slAndroidSimpleBufferQueueCallback,void *);
};
struct SLAndroidConfigurationItf_;
typedef const struct SLAndroidConfigurationItf_ * const * SLAndroidConfigurationItf;
struct SLAndroidConfigurationItf_ {
    SLresult (*SetConfiguration)(SLAndroidConfigurationItf,const SLchar *,const void *,SLuint32);
    SLresult (*GetConfiguration)(SLAndroidConfigurationItf,const SLchar *,SLuint32 *,void *);
    SLresult (*AcquireJavaProxy)(SLAndroidConfigurationItf,SLuint32,void **);
    SLresult (*ReleaseJavaProxy)(SLAndroidConfigurationItf,SLuint32);
};
#endif
#endif
