#pragma once
#include "sr_hook.h"
#include "sr_runtime.h"
// The real by-value guest call (sr_hook.c) is sr_rt_call_guest without stack
// words; mocks of sr_rt_call_guest stand behind it.
extern "C" sr_hook_guest_result sr_hook_call_guest4(uint32_t target, uint32_t r0, uint32_t r1,
                                                    uint32_t r2, uint32_t r3) {
    sr_guest_call call{};
    call.target=target; call.arguments[0]=r0; call.arguments[1]=r1; call.arguments[2]=r2; call.arguments[3]=r3;
    const int status=sr_rt_call_guest(&call);
    return {uint64_t(call.result[0]) | uint64_t(call.result[1])<<32, status};
}
