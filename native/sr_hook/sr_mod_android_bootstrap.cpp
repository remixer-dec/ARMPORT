/* JNI service binding. Embedded builds use the already-loaded native owner;
   legacy standalone builds load the host into the runtime's reserved window. */
#include "sr_mod_library.h"
#include "sr_mod_host_api.h"
#include <android/log.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <jni.h>
#include <link.h>
#ifdef SR_MOD_EMBEDDED_RUNTIME
#include "sr-runtime-provider.h"
#include "sr_stock_audio_diagnostics.h"
#endif

namespace {
sr_mod_library library{};
char failure[256]{};
bool attempted = false, ready = false, game_bound = false;
bool audio_diagnostics = false;
using BindMemory = int (*)(const sr_mod_memory_backend*, sr_mod_context_provider, sr_mod_guest_caller);
using BindGame = int (*)(uintptr_t, sr_mod_entry_lookup);
using BindHandles = int (*)(const sr_mod_handle_backend*);
using BindThreads = int (*)(sr_mod_guest_thread_creator);
using BindCreation = int (*)(sr_mod_activity_creation_waiter);
template<class Function> Function symbol(void* provider, const char* name) {
    return reinterpret_cast<Function>(dlsym(provider, name));
}
bool fail(const char* stage, int error) {
    std::snprintf(failure, sizeof(failure), "%s failed (%d)", stage, error);
    __android_log_print(ANDROID_LOG_ERROR, "SR-ModHost", "%s", failure);
    return false;
}
struct GameImage { uintptr_t base = 0; unsigned count = 0; };
int find_game(dl_phdr_info* info, size_t, void* argument) {
    const char* name = std::strrchr(info->dlpi_name, '/');
    name = name ? name + 1 : info->dlpi_name;
    if (std::strcmp(name, "libMBExpMobile.so")) return 0;
    auto& game = *static_cast<GameImage*>(argument);
    game.base = info->dlpi_addr; ++game.count; return 0;
}
}
#ifndef SR_MOD_EMBEDDED_RUNTIME
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* environment = nullptr;
    return vm && vm->GetEnv(reinterpret_cast<void**>(&environment), JNI_VERSION_1_6) == JNI_OK && environment
               ? JNI_VERSION_1_6 : JNI_ERR;
}
#endif
extern "C" JNIEXPORT jboolean JNICALL
Java_com_taleworlds_mbwarband_game_NativeCompatibility_loadHost(JNIEnv* environment, jobject, jstring path) {
    if (attempted) return ready ? JNI_TRUE : JNI_FALSE;
    attempted = true;
#ifdef SR_MOD_EMBEDDED_RUNTIME
    void* runtime = dlopen(SR_RUNTIME_PROVIDER, RTLD_NOW | RTLD_NOLOAD);
#else
    void* runtime = dlopen("libfmodex.so", RTLD_NOW | RTLD_NOLOAD);
#endif
    if (!runtime) return fail("runtime provider", ENODEV);
    sr_mod_memory_backend backend{};
    backend.struct_size = sizeof(backend); backend.granule = 65536;
    auto window = symbol<void* (*)()>(runtime, "sr_rt_window_base");
    backend.allocate = symbol<decltype(backend.allocate)>(runtime, "sr_rt_heap_malloc");
    backend.aligned_allocate = symbol<decltype(backend.aligned_allocate)>(runtime, "sr_rt_heap_memalign");
    backend.reallocate = symbol<decltype(backend.reallocate)>(runtime, "sr_rt_heap_realloc");
    backend.release_allocation = symbol<decltype(backend.release_allocation)>(runtime, "sr_rt_heap_free");
    backend.readable = symbol<decltype(backend.readable)>(runtime, "sr_rt_window_readable");
    backend.writable = symbol<decltype(backend.writable)>(runtime, "sr_rt_window_writable");
    backend.commit = symbol<decltype(backend.commit)>(runtime, "sr_rt_window_commit");
    backend.release_pages = symbol<decltype(backend.release_pages)>(runtime, "sr_rt_window_release");
    auto context = symbol<sr_mod_context_provider>(runtime, "sr_rt_thread_context_current");
    auto call = symbol<sr_mod_guest_caller>(runtime, "sr_rt_call_guest");
    if (!window || !backend.allocate || !backend.aligned_allocate || !backend.reallocate ||
        !backend.release_allocation || !backend.readable || !backend.writable ||
        !backend.commit || !backend.release_pages || !context || !call) return fail("runtime contract", ENOSYS);
    backend.window = window();
#ifdef SR_MOD_EMBEDDED_RUNTIME
    (void)environment; (void)path;
    library.handle = runtime;
    int error = 0;
#else
    if (!path) return fail("native host path", EINVAL);
    const char* filename = environment->GetStringUTFChars(path, nullptr);
    if (!filename) return fail("native host path", ENOMEM);
    int error = sr_mod_library_load(filename, &backend, &library);
    environment->ReleaseStringUTFChars(path, filename);
    if (error) return fail("native host placement", error);
#endif
    auto bind = symbol<BindMemory>(library.handle, "sr_mod_launcher_bind_memory");
    if (!bind) return fail("native host memory service", ENOSYS);
    error = bind(&backend, context, call);
    if (error) return fail("native host memory binding", error);
    sr_mod_handle_backend handles{};
    handles.context = context;
    handles.resolve = symbol<decltype(handles.resolve)>(runtime, "sr_rt_marshal_handle_resolve");
    handles.create = symbol<decltype(handles.create)>(runtime, "sr_rt_marshal_handle_create");
    handles.close_file = symbol<decltype(handles.close_file)>(runtime, "sr_rt_marshal_file_close");
    auto bind_handles = symbol<BindHandles>(library.handle, "sr_mod_launcher_bind_handles");
    if (!handles.resolve || !handles.create || !handles.close_file || !bind_handles) return fail("native handle services", ENOSYS);
    error = bind_handles(&handles);
    if (error) return fail("native handle binding", error);
    auto wait_created = symbol<sr_mod_activity_creation_waiter>(runtime, "sr_rt_export_activity_wait_created");
    auto bind_creation = symbol<BindCreation>(library.handle, "sr_mod_launcher_bind_creation");
    if (!wait_created || !bind_creation) return fail("activity creation service", ENOSYS);
    error = bind_creation(wait_created);
    if (error) return fail("activity creation binding", error);
    auto create_thread = symbol<sr_mod_guest_thread_creator>(runtime, "sr_rt_hle_thread_create");
    auto bind_threads = symbol<BindThreads>(library.handle, "sr_mod_launcher_bind_threads");
    if (!create_thread || !bind_threads) return fail("game thread service", ENOSYS);
    error = bind_threads(create_thread);
    if (error) return fail("game thread binding", error);
    ready = true;
#ifdef SR_MOD_EMBEDDED_RUNTIME
    __android_log_print(ANDROID_LOG_INFO, "SR-ModHost", "memory=READY runtime=embedded");
#else
    __android_log_print(ANDROID_LOG_INFO, "SR-ModHost", "memory=READY native_image_bytes=%u", library.size);
#endif
    return JNI_TRUE;
}
extern "C" JNIEXPORT jboolean JNICALL
Java_com_taleworlds_mbwarband_game_NativeCompatibility_bindGame(JNIEnv*, jobject) {
    if (!ready || game_bound) return fail("native host state", EINVAL);
    void* game = dlopen("libMBExpMobile.so", RTLD_NOW | RTLD_NOLOAD);
    auto lookup = game ? symbol<sr_mod_entry_lookup>(game, "sr_guest_to_host") : nullptr;
    auto bind = symbol<BindGame>(library.handle, "sr_mod_launcher_bind_game");
    GameImage image{}; dl_iterate_phdr(find_game, &image);
    if (!lookup || !bind || image.count != 1 || !image.base) return fail("game image contract", ENODEV);
    int error = bind(image.base, lookup);
    if (error) return fail("game address binding", error);
#ifdef SR_MOD_EMBEDDED_RUNTIME
    if (audio_diagnostics) sr_stock_audio_diagnostics::install();
#endif
    game_bound = true;
    __android_log_print(ANDROID_LOG_INFO, "SR-ModHost", "game_binding=READY");
    return JNI_TRUE;
}
extern "C" JNIEXPORT void JNICALL
Java_com_taleworlds_mbwarband_game_NativeCompatibility_enableAudioDiagnostics(JNIEnv*, jobject) {
    if (!ready || game_bound) return;
    audio_diagnostics = true;
#ifdef SR_MOD_EMBEDDED_RUNTIME
    sr_log_set_level(SR_LOG_INFO);
    __android_log_print(ANDROID_LOG_INFO, "StockAudio", "OpenSL setup logging enabled; FMOD probes pending game binding");
#endif
}
extern "C" JNIEXPORT jstring JNICALL
Java_com_taleworlds_mbwarband_game_NativeCompatibility_lastError(JNIEnv* environment, jobject) {
    return failure[0] ? environment->NewStringUTF(failure) : nullptr;
}
