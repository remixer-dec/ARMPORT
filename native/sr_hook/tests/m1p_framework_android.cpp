/* Test variant host: reuse ModFramework and ByteDance, with SR ABI binding. */
#include "sr_hook.h"
#include "sr_mod_compat.h"
#include "modframework/runtime.h"
#include "modding/hooks.h"
#include "shadowhook.h"
#include "m1p-plan.h"
#include <android/log.h>
#include <dlfcn.h>
#include <jni.h>
#include <link.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <iterator>
#include <cerrno>
#include <unistd.h>
#include <sys/syscall.h>
#define _Static_assert static_assert
#include "sr_hle.h"
#include "sr_marshal.h"
#undef _Static_assert

using modframework::Runtime;
#define LOG(...) __android_log_print(ANDROID_LOG_INFO, "SR-M1P", __VA_ARGS__)
static uintptr_t mb_base, fm_base;
static void* (*lookup)(uint32_t);
static char private_root[512];
static sr_hook_function replace_original, chain_original, second_original;
static std::atomic<unsigned long> replace_calls{}, chain_calls{}, second_calls{}, swap_calls{};
static bool started, retired;
static void* entries[2];
static uint8_t before[2][16];
static uintptr_t got_before[M1P_GOT_COUNT];

/* Opt-in, bounded native boundary observation. No guest instructions or
 * result values change; these are not mod function hooks. */
static int (*call_guest_original)(sr_guest_call*);
static void (*create_thread_original)(sr_hle_frame*);
static std::atomic<unsigned> diagnostic_records{};
static std::atomic<unsigned> diagnostic_creates{};
static thread_local unsigned diagnostic_api_count;
static thread_local uint32_t diagnostic_worker;
static void (*hle_original)(sr_hle_frame*, uint32_t);
/* Both boundary frames share the declared 48-byte thunk ABI. */
static void (*marshal_original)(sr_marshal_frame*, uint32_t);
template<class Frame>
static void observe_api(Frame* frame, uint32_t op, const char* family,
                        void (*original)(Frame*, uint32_t)) {
    const int incoming_errno = errno;
    bool record = diagnostic_worker != 0 && diagnostic_api_count++ < 512;
    uint32_t core[4]; std::memcpy(core, frame->core, sizeof(core));
    if (record) LOG("startup api=enter tid=%ld worker=0x%08x family=%s op=%u args=%08x,%08x,%08x,%08x",
        syscall(SYS_gettid), diagnostic_worker, family, op, core[0], core[1], core[2], core[3]);
    errno = incoming_errno;
    original(frame, op);
    const int result_errno = errno;
    if (record) LOG("startup api=exit tid=%ld family=%s op=%u result=%08x,%08x status=%u",
        syscall(SYS_gettid), family, op, frame->result[0], frame->result[1], frame->status);
    errno = result_errno;
}
static void observed_hle(sr_hle_frame* frame, uint32_t op) { observe_api(frame, op, "hle", hle_original); }
static void observed_marshal(sr_marshal_frame* frame, uint32_t op) { observe_api(frame, op, "marshal", marshal_original); }
static int observed_guest_call(sr_guest_call* call) {
    const int incoming_errno = errno;
    long tid = syscall(SYS_gettid);
    /* Initializers on the activity thread must not consume the worker budget. */
    bool record = tid != getpid() && diagnostic_records.fetch_add(1) < 128;
    if (record) LOG("startup call=enter tid=%ld target=0x%08x arg0=0x%08x", tid, call->target, call->arguments[0]);
    uint32_t saved = diagnostic_worker;
    if (!saved && tid != getpid()) diagnostic_worker = call->target;
    errno = incoming_errno;
    int status = call_guest_original(call);
    const int result_errno = errno;
    diagnostic_worker = saved;
    if (record) LOG("startup call=exit tid=%ld target=0x%08x status=%d result=0x%08x", tid, call->target, status, call->result[0]);
    errno = result_errno;
    return status;
}
static void observed_thread_create(sr_hle_frame* frame) {
    uint32_t target = frame->core[2], argument = frame->core[3];
    create_thread_original(frame);
    const int result_errno = errno;
    if (diagnostic_creates.fetch_add(1) < 64)
        LOG("startup thread=create tid=%ld target=0x%08x arg=0x%08x result=%u status=%u",
            syscall(SYS_gettid), target, argument, frame->result[0], frame->status);
    errno = result_errno;
}

/* Android's lookup may otherwise find a dependency's JNI_OnLoad, which belongs
 * to that dependency's Java API registration. Own this library's entry point. */
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (!vm || vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || !env)
        return JNI_ERR;
    LOG("gate=jni helper=owned version=1.6");
    return JNI_VERSION_1_6;
}

[[noreturn]] static void fail(const char* reason) {
    LOG("gate=FAIL reason=%s framework=%s", reason, Runtime::instance().last_error().c_str());
    std::abort();
}
static int find_images(dl_phdr_info* info, size_t, void*) {
    const char* name = std::strrchr(info->dlpi_name, '/');
    name = name ? name + 1 : info->dlpi_name;
    if (!std::strcmp(name, "libMBExpMobile.so")) mb_base = info->dlpi_addr;
    if (!std::strcmp(name, "libfmodex.so")) fm_base = info->dlpi_addr;
    return 0;
}
static uint64_t replace_body(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    ++replace_calls;
    return replace_original(a, b, c, d);
}
static uint64_t chain_body(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    ++chain_calls;
    return chain_original(a, b, c, d);
}
static uint64_t second_body(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    ++second_calls;
    return second_original(a, b, c, d);
}
static bool prepared() { return true; }
static bool replace_loaded() {
    return Runtime::instance().hook_built_in_function("builtin.m1p-replace", "libMBExpMobile.so",
        M1P_REPLACE_RVA, reinterpret_cast<void*>(replace_body), reinterpret_cast<void**>(&replace_original));
}
static bool chain_loaded() {
    return Runtime::instance().hook_built_in_function("builtin.m1p-chain", "libMBExpMobile.so",
        M1P_CHAIN_RVA, reinterpret_cast<void*>(chain_body), reinterpret_cast<void**>(&chain_original));
}
static bool second_loaded() {
    return Runtime::instance().hook_built_in_function("builtin.m1p-second", "libMBExpMobile.so",
        M1P_CHAIN_RVA, reinterpret_cast<void*>(second_body), reinterpret_cast<void**>(&second_original));
}
static bool conflict_loaded() {
    void* unused = nullptr;
    if (Runtime::instance().hook_built_in_function("builtin.m1p-conflict", "libMBExpMobile.so",
        M1P_REPLACE_RVA, reinterpret_cast<void*>(second_body), &unused)) return false;
    if (Runtime::instance().last_error().find("function hook conflict") == std::string::npos) return false;
    LOG("gate=policy CHAIN_plus_CHAIN=accepted REPLACE_plus_CHAIN=rejected");
    return true;
}
static unsigned swapped(void* display, void* surface);
using Swap = modding::Hook<swapped>;
static unsigned swapped(void* display, void* surface) {
    unsigned result = Swap::previous(display, surface);
    unsigned long frames = ++swap_calls;
    if (!started) {
        size_t matched = 0;
        for (const auto& row : m1p_map)
            if (lookup(row.guest) == reinterpret_cast<void*>(mb_base + row.host_offset)) ++matched;
        LOG("gate=hook_map matched=%zu total=%zu", matched, std::size(m1p_map));
        if (matched != std::size(m1p_map)) fail("HOOK_MAP_MISMATCH");
        entries[0] = lookup(0x10000000U + M1P_REPLACE_RVA);
        entries[1] = lookup(0x10000000U + M1P_CHAIN_RVA);
        if (!entries[0] || !entries[1]) fail("TARGET_MAP");
        for (unsigned i = 0; i < 2; ++i) std::memcpy(before[i], entries[i], 16);
        if (!Runtime::instance().on_game_libraries_loaded()) fail("FRAMEWORK_START");
        started = true;
        LOG("gate=installed functions=2 import=eglSwapBuffers framework=existing");
    }
    if (!retired && frames % 30 == 0) {
        LOG("counters replace=%lu chain=%lu second=%lu swap=%lu", replace_calls.load(),
            chain_calls.load(), second_calls.load(), frames);
        char path[600], command[32]{};
        std::snprintf(path, sizeof(path), "%s/m1p-command", private_root);
        FILE* file = std::fopen(path, "r");
        if (file) {
            char* read = std::fgets(command, sizeof(command), file);
            std::fclose(file); unlink(path);
            if (read && !std::strncmp(command, "uninstall", 9)) {
                if (!Runtime::instance().uninstall_function_hooks() || Swap::unhook()) fail("UNINSTALL");
                for (unsigned i = 0; i < 2; ++i)
                    if (std::memcmp(before[i], entries[i], 16)) fail("PATCH_BYTES_NOT_RESTORED");
                for (unsigned i = 0; i < M1P_GOT_COUNT; ++i)
                    if (*reinterpret_cast<uintptr_t*>(mb_base + m1p_got[i]) != got_before[i])
                        fail("GOT_NOT_RESTORED");
                retired = true;
                LOG("gate=uninstall functions_restored=2 got_slots_restored=%u", M1P_GOT_COUNT);
            }
        }
    }
    return result;
}
extern "C" JNIEXPORT void JNICALL
Java_com_taleworlds_mbwarband_m1p_MBNativeActivity_prepare(JNIEnv* env, jclass, jstring directory) {
    const char* text = env->GetStringUTFChars(directory, nullptr);
    if (!text || std::strlen(text) >= sizeof(private_root)) fail("PRIVATE_ROOT");
    std::strcpy(private_root, text); env->ReleaseStringUTFChars(directory, text);
    dl_iterate_phdr(find_images, nullptr);
    void* mb = dlopen("libMBExpMobile.so", RTLD_NOW | RTLD_NOLOAD);
    lookup = mb ? reinterpret_cast<void* (*)(uint32_t)>(dlsym(mb, "sr_guest_to_host")) : nullptr;
    if (!mb_base || !fm_base || !lookup) fail("PRODUCT_IMAGES");
    auto* binding = sr_mod_compat_bind("libMBExpMobile.so", 0x10000000, mb_base,
        m1p_map, std::size(m1p_map), lookup,
        reinterpret_cast<void* (*)()>(fm_base + M1P_SR_RT_WINDOW_BASE_OFFSET),
        reinterpret_cast<void* (*)()>(fm_base + M1P_SR_RT_THREAD_CONTEXT_CURRENT_OFFSET),
        reinterpret_cast<int (*)(uint32_t, uint32_t)>(fm_base + M1P_SR_RT_WINDOW_READABLE_OFFSET),
        reinterpret_cast<int (*)(uint32_t, uint32_t)>(fm_base + M1P_SR_RT_WINDOW_WRITABLE_OFFSET),
        m1p_regions, std::size(m1p_regions),
        reinterpret_cast<int (*)(sr_guest_call*)>(fm_base + M1P_SR_RT_CALL_GUEST_OFFSET),
        reinterpret_cast<uint32_t (*)(uint64_t)>(fm_base + M1P_SR_RT_HEAP_MALLOC_OFFSET),
        reinterpret_cast<void (*)(uint32_t)>(fm_base + M1P_SR_RT_HEAP_FREE_OFFSET));
    auto& runtime = Runtime::instance();
    if (!binding || !runtime.set_game_compatibility(binding) ||
        !runtime.initialize_hook_backends(false) || bytehook_init(BYTEHOOK_MODE_MANUAL, false))
        fail("BACKEND_INIT");
    char diagnostics[600];
    std::snprintf(diagnostics, sizeof(diagnostics), "%s/m1p-startup-diagnostics", private_root);
    if (access(diagnostics, F_OK) == 0) {
        if (!shadowhook_hook_func_addr(reinterpret_cast<void*>(fm_base + M1P_SR_RT_CALL_GUEST_OFFSET),
                reinterpret_cast<void*>(observed_guest_call), reinterpret_cast<void**>(&call_guest_original)) ||
            !shadowhook_hook_func_addr(reinterpret_cast<void*>(fm_base + M1P_SR_HLE_PTHREAD_CREATE_OFFSET),
                reinterpret_cast<void*>(observed_thread_create), reinterpret_cast<void**>(&create_thread_original)) ||
            !shadowhook_hook_func_addr(reinterpret_cast<void*>(fm_base + M1P_SR_RT_HLE_DISPATCH_OFFSET),
                reinterpret_cast<void*>(observed_hle), reinterpret_cast<void**>(&hle_original)) ||
            !shadowhook_hook_func_addr(reinterpret_cast<void*>(fm_base + M1P_SR_RT_MARSHAL_DISPATCH_OFFSET),
                reinterpret_cast<void*>(observed_marshal), reinterpret_cast<void**>(&marshal_original)))
            fail("STARTUP_DIAGNOSTIC_BINDING");
        LOG("startup diagnostics=enabled native_boundaries=4 worker_limit=128 create_limit=64 api_limit=512_per_thread");
    }
    std::vector<modframework::BuiltInSelection> selections;
    const char* ids[] = {"builtin.m1p-replace", "builtin.m1p-chain", "builtin.m1p-second", "builtin.m1p-conflict"};
    for (unsigned i = 0; i < 4; ++i) {
        modframework::BuiltInSelection selection{};
        selection.id = ids[i]; selection.version = "1"; selection.enabled = true;
        selection.hooks.push_back({"function", modframework::HookMechanism::kShadowHookUnique,
            i == 0 ? MF_HOOK_REPLACE : MF_HOOK_CHAIN, "", "libMBExpMobile.so", "",
            static_cast<uint64_t>((i == 0 || i == 3) ? M1P_REPLACE_RVA : M1P_CHAIN_RVA),
            std::numeric_limits<uint32_t>::max(), true});
        selections.push_back(std::move(selection));
    }
    if (!runtime.configure(private_root, private_root, "/sdcard/mnb", "X18-O2", false,
        {}, std::move(selections), {})) fail("FRAMEWORK_CONFIGURE");
    bool (*loaded[])() = {replace_loaded, chain_loaded, second_loaded, conflict_loaded};
    for (unsigned i = 0; i < 4; ++i)
        if (!runtime.register_built_in({ids[i], "1", prepared, loaded[i]})) fail("BUILTIN_REGISTER");
    if (!runtime.prepare()) fail("FRAMEWORK_PREPARE");
    for (unsigned i = 0; i < M1P_GOT_COUNT; ++i)
        got_before[i] = *reinterpret_cast<uintptr_t*>(mb_base + m1p_got[i]);
    if (!Swap::install("libMBExpMobile.so", "eglSwapBuffers", "libEGL.so")) fail("IMPORT_INSTALL");
    LOG("prepared variant=com.taleworlds.mbwarband.m1p product_replacement=no");
}
