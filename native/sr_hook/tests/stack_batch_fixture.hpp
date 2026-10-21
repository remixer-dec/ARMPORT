#pragma once
// Legacy service mocks provide individual words. Real span admission, atomic
// failure, nesting and permissions are exercised against sr_hook.c separately.
#include "sr_hook.h"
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
