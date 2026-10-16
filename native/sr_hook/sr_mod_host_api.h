#pragma once
#include "sr_mod_memory.h"
#include "sr_mod_handle.hpp"
#include <stdint.h>
struct sr_guest_call;
using sr_mod_context_provider = void* (*)();
using sr_mod_guest_caller = int (*)(sr_guest_call*);
using sr_mod_entry_lookup = void* (*)(uint32_t);
using sr_mod_activity_creation_waiter = int (*)(uint32_t);
struct sr_mod_activity_startup {
    uint32_t guest;
    uintptr_t host_offset;
    uint32_t activity_offset, ready_offset, status_offset, source_object_bytes;
};
extern "C" int sr_mod_launcher_bind_memory(const sr_mod_memory_backend*,
                                          sr_mod_context_provider, sr_mod_guest_caller);
extern "C" int sr_mod_launcher_bind_game(uintptr_t, sr_mod_entry_lookup);
extern "C" int sr_mod_launcher_bind_handles(const sr_mod_handle_backend*);
extern "C" int sr_mod_launcher_bind_creation(sr_mod_activity_creation_waiter);

using sr_mod_guest_thread_creator = int (*)(uint32_t*, uint32_t, uint32_t, uint32_t);
extern "C" int sr_mod_launcher_bind_threads(sr_mod_guest_thread_creator);
