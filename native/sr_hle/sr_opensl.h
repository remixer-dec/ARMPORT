#ifndef ARMPORT_SR_OPENSL_H
#define ARMPORT_SR_OPENSL_H
#ifndef __ASSEMBLER__
#include "sr_hle.h"
#endif

/* Each token refers to a typed AAPCS adapter, never to a native API address. */
#define SR_SL_OPERATIONS(X) \
 X(create,0) X(realize,1) X(resume,2) X(object_state,3) X(interface,4) \
 X(destroy,5) X(abort,6) X(player,7) X(recorder,8) X(mix,9) \
 X(enqueue,10) X(clear,11) X(queue_state,12) X(queue_callback,13) \
 X(config_set,14) X(config_get,15) \
 X(play_set,16) X(play_get,17) X(play_duration,18) X(play_position,19) \
 X(play_callback,20) X(play_mask_set,21) X(play_mask_get,22) \
 X(play_marker_set,23) X(play_marker_clear,24) X(play_marker_get,25) \
 X(play_period_set,26) X(play_period_get,27) \
 X(record_set,28) X(record_get,29) X(record_duration_set,30) X(record_position,31) \
 X(record_callback,32) X(record_mask_set,33) X(record_mask_get,34) \
 X(record_marker_set,35) X(record_marker_clear,36) X(record_marker_get,37) \
 X(record_period_set,38) X(record_period_get,39) X(unsupported,40)

#ifndef __ASSEMBLER__
__attribute__((visibility("hidden")))
int sr_hle_opensl_symbol(void *provider, const char *name, void *symbol, uint32_t *guest);
__attribute__((visibility("hidden")))
void sr_hle_opensl_dispatch(struct sr_hle_frame *frame, uint32_t operation);
#endif
#endif
