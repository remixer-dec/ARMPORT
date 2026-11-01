#pragma once
// Legacy service mocks provide individual words. Real span admission, atomic
// failure, nesting and permissions are exercised against sr_hook.c separately.
#include "sr_hook.h"
#include "guest_call4_mock.hpp"
#include <cstdlib>
extern "C" int sr_hook_stack_read_words(uint32_t index, uint32_t* values, uint32_t count) {
    if (!values || index>=60 || !count || count>60-index) return 0;
    for (uint32_t i=0;i<count;++i) if (!sr_hook_stack_read(index+i,values+i)) return 0;
    return 1;
}
extern "C" int sr_hook_stack_write_words(uint32_t index, const uint32_t* values, uint32_t count) {
    if (!values || index>=60 || !count || count>60-index) return 0;
    for (uint32_t i=0;i<count;++i) if (!sr_hook_stack_write(index+i,values[i])) return 0;
    return 1;
}
extern "C" int sr_hook_stack_exchange_words(uint32_t index, const uint32_t* values,
                                           uint32_t* saved, uint32_t count) {
    return sr_hook_stack_read_words(index,saved,count) && sr_hook_stack_write_words(index,values,count);
}
// A copy stands for the live span: adapters copy it immediately.
extern "C" const uint32_t* sr_hook_stack_view(uint32_t index, uint32_t count) {
    static thread_local uint32_t view[60];
    return sr_hook_stack_read_words(index,view,count) ? view : nullptr;
}
// The mocked words stand for the hooked caller's stack arguments: an attached
// original call. Detached placement is exercised against sr_hook.c.
extern "C" uint64_t sr_hook_call_original(sr_hook_function original, const uint32_t* words, uint32_t count) {
    uint32_t saved[60];
    if (!original || !words || count<4 || count>64 ||
        (count>4 && !sr_hook_stack_exchange_words(0,words+4,saved,count-4))) std::abort();
    const uint64_t result=original(words[0],words[1],words[2],words[3]);
    if (count>4 && !sr_hook_stack_write_words(0,saved,count-4)) std::abort();
    return result;
}
extern "C" uint64_t sr_hook_call_original4(sr_hook_function original, uint32_t r0, uint32_t r1,
                                           uint32_t r2, uint32_t r3) {
    const uint32_t words[4]={r0,r1,r2,r3};
    return sr_hook_call_original(original,words,4);
}
