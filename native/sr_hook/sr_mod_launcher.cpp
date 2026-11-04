/* Compiled into the native mod host; coordinates come from the admitted
   product artifact, never from mod names or a helper-symbol catalog. */
#include "sr_mod_host_api.h"
#include "sr_mod_compat.h"
#include "sr_mod_patch.h"
#include "sr_hook.h"
#include "sr_mod_data.hpp"
#include "modding/game_threads.h"
#include "modframework/runtime.h"
#include "sr-mod-product-binding.h"
#include <cerrno>
#include <iterator>
#include <cstring>
#include <cstdlib>
#include <jni.h>
#include <android/log.h>
extern "C" const unsigned char sr_product_code_map[], sr_product_code_map_end[];
extern "C" const unsigned char sr_product_code_facts[] __attribute__((weak));
extern "C" const unsigned char sr_product_code_facts_end[] __attribute__((weak));

namespace {
sr_mod_memory_backend memory{};
sr_mod_context_provider context = nullptr;
sr_mod_guest_caller call_guest = nullptr;
bool memory_bound = false;
sr_mod_guest_thread_creator thread_creator = nullptr;
sr_mod_activity_creation_waiter creation_waiter = nullptr;
sr_hook_function original_status = nullptr;
struct sr_hook* status_hook = nullptr;
void* window() { return memory.window; }
uint64_t status_query(uint32_t app, uint32_t r1, uint32_t r2, uint32_t r3) {
    const uint64_t result = original_status(app, r1, r2, r3);
    if (static_cast<uint32_t>(result) != 0) return result;
    const auto& abi = sr_product_activity_startup;
    if (!app || !memory.readable(app, abi.source_object_bytes)) std::abort();
    auto* bytes = static_cast<const unsigned char*>(memory.window) + app;
    uint32_t ready = 0, activity = 0;
    std::memcpy(&ready, bytes + abi.ready_offset, 4);
    std::memcpy(&activity, bytes + abi.activity_offset, 4);
    if (!ready) return result;
    const int waited = creation_waiter(activity);
    if (waited < 0) std::abort();
    // Creation can complete between the first query and the registry lock.
    // Re-read even when no wait was necessary; subsequent stopped states
    // still come entirely from the original query.
    return original_status(app, r1, r2, r3);
}
}
extern "C" __attribute__((visibility("default")))
int sr_mod_launcher_bind_creation(sr_mod_activity_creation_waiter waiter) {
    if (!waiter || creation_waiter) return EINVAL;
    creation_waiter = waiter;
    return 0;
}
extern "C" __attribute__((visibility("default")))
int sr_mod_launcher_bind_memory(const sr_mod_memory_backend* backend,
                               sr_mod_context_provider thread, sr_mod_guest_caller call) {
    if (memory_bound || !sr_mod_compat_bind_memory(backend, thread, call)) return EINVAL;
    memory = *backend; context = thread; call_guest = call; memory_bound = true;
    return modframework::Runtime::instance().set_game_compatibility(sr_mod_compat_contract()) ? 0 : EINVAL;
}
extern "C" __attribute__((visibility("default")))
int sr_mod_launcher_bind_handles(const sr_mod_handle_backend* backend) {
    return memory_bound && sr_mod_handles_bind(backend) ? 0 : EINVAL;
}
extern "C" __attribute__((visibility("default")))
int sr_mod_launcher_bind_game(uintptr_t host, sr_mod_entry_lookup lookup) {
    if (!memory_bound || !host || !lookup) return ENODEV;
    for (const auto& entry : sr_product_entries) {
        if (entry.host_offset > UINTPTR_MAX - host ||
            lookup(entry.guest) != reinterpret_cast<void*>(host + entry.host_offset)) return EINVAL;
    }
    if (!sr_mod_compat_bind(sr_product_library, sr_product_guest_base, host,
        sr_product_entries, std::size(sr_product_entries), lookup, window, context,
        memory.readable, memory.writable, sr_product_regions, std::size(sr_product_regions),
        call_guest, memory.allocate, memory.release_allocation,
        sr_product_import_calls, sr_product_import_call_count)) return EINVAL;
    {
        // Byte patches need the instruction map; without it they reject.
        static uint32_t guests[std::size(sr_product_entries)];
        static uintptr_t hosts[std::size(sr_product_entries)];
        for (size_t index = 0; index < std::size(sr_product_entries); ++index) {
            guests[index] = sr_product_entries[index].guest;
            hosts[index] = sr_product_entries[index].host_offset;
        }
        if (!sr_mod_patch_bind(sr_product_code_map, static_cast<size_t>(sr_product_code_map_end - sr_product_code_map),
                               host, sr_product_guest_base, guests, hosts, std::size(sr_product_entries)))
            __android_log_print(ANDROID_LOG_ERROR, "SR-M1P", "instruction map does not match the game; byte patches disabled");
        // Rewrites that rely on source facts need them before any patch.
        else if (!sr_mod_patch_bind_facts(sr_product_code_facts,
                     sr_product_code_facts ? static_cast<size_t>(sr_product_code_facts_end - sr_product_code_facts) : 0)) {
            sr_mod_patch_bind(nullptr, 0, 0, 0, nullptr, nullptr, 0);
            __android_log_print(ANDROID_LOG_ERROR, "SR-M1P", "instruction facts do not match the map; byte patches disabled");
        }
    }
    if (sr_product_activity_startup.guest) {
        const auto& abi = sr_product_activity_startup;
        if (!creation_waiter || abi.host_offset > UINTPTR_MAX - host ||
            lookup(abi.guest) != reinterpret_cast<void*>(host + abi.host_offset)) return EINVAL;
        return sr_hook_install(reinterpret_cast<void*>(host + abi.host_offset), status_query,
                               &original_status, &status_hook);
    }
    return 0;
}
// Own JNI entry point: a dependency's JNI_OnLoad belongs to its Java bindings.
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* environment = nullptr;
    return vm && vm->GetEnv(reinterpret_cast<void**>(&environment), JNI_VERSION_1_6) == JNI_OK && environment
               ? JNI_VERSION_1_6 : JNI_ERR;
}

extern "C" __attribute__((visibility("default")))
int sr_mod_launcher_bind_threads(sr_mod_guest_thread_creator create) {
    if (!create || thread_creator) return EINVAL;
    thread_creator = create;
    return 0;
}
namespace modding {
// The argument is the game's opaque word: Network_manager::start_server_search passes its
// search kind (1, 2), which no pointer check admits.
std::uint32_t create_game_thread(std::uint32_t entry, std::uint32_t stack_size, std::uint32_t argument) {
    std::uint32_t token = 0;
    if (!thread_creator) return 0;
    int error = thread_creator(&token, entry, stack_size, argument);
    if (error) __android_log_print(ANDROID_LOG_ERROR, "SR-ModHost", "game thread creation failed (%d)", error);
    return error ? 0 : token;
}
}
