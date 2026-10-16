// ARM32 source oracle: the original mod is linked unchanged. Only framework
// ownership, GL calls and the original game functions are deterministic doubles.
// No libc or Android process is required; bounded execution uses Unicorn.
#include <stdint.h>
#include <stdarg.h>

struct BuiltInSpec {
    const char* id;
    const char* version;
    bool (*prepare)();
    bool (*activate)();
    void* start;
};
using Replacement = int (*)(void*);
static Replacement entries[2];
static uint32_t installed, font_calls, texture_calls, buffer_deletes, renderbuffer_deletes;
static uint32_t last_buffer, last_renderbuffer, context = 101;
static bool enabled = true;
extern "C" uint32_t observations[16];
uint32_t observations[16];

static uint32_t& slot(void* object, uint32_t offset) {
    return *reinterpret_cast<uint32_t*>(static_cast<unsigned char*>(object)+offset);
}
static int font_original(void* font) { ++font_calls; slot(font,4)=17; return 67; }
static int texture_original(void*) { ++texture_calls; return 9; }
extern "C" void* framework_instance() asm("_ZN12modframework7Runtime8instanceEv");
extern "C" void* framework_instance() { return reinterpret_cast<void*>(0x20000000); }
extern "C" bool framework_register(void*, BuiltInSpec)
    asm("_ZN12modframework7Runtime17register_built_inENS_14BuiltInModSpecE");
extern "C" bool framework_register(void*, BuiltInSpec spec) { return spec.prepare() && spec.activate(); }
extern "C" bool framework_hook(void*, const char*, const char*, uintptr_t, void*, void**)
    asm("_ZN12modframework7Runtime22hook_built_in_functionEPKcS2_jPvPS3_");
extern "C" bool framework_hook(void*, const char*, const char*, uintptr_t offset,
                                 void* replacement, void** original) {
    if (!enabled) { *original=nullptr; return true; }
    if (installed >= 2 || offset != (installed ? 0x212cb4u : 0xcc77cu)) return false;
    entries[installed] = reinterpret_cast<Replacement>(replacement);
    *original = installed ? reinterpret_cast<void*>(texture_original) : reinterpret_cast<void*>(font_original);
    ++installed; return true;
}
extern "C" void* eglGetCurrentContext() { return reinterpret_cast<void*>(context); }
extern "C" void glDeleteBuffers(int count, const unsigned* objects) {
    if (count != 1) __builtin_trap();
    ++buffer_deletes; last_buffer=*objects;
}
extern "C" void glDeleteRenderbuffers(int count, const unsigned* objects) {
    if (count != 1) __builtin_trap();
    ++renderbuffer_deletes; last_renderbuffer=*objects;
}
extern "C" int __android_log_print(int, const char*, const char* format, ...) {
    if (format[0] == 'a') {
        va_list values; va_start(values,format);
        int count=va_arg(values,int); va_end(values);
        if (count != (enabled ? 2 : 0)) __builtin_trap();
    }
    return 0;
}
namespace builtin::gpu_resource_leak_fixes { bool register_with_framework(); }
extern "C" uint32_t run_reference(uint32_t disabled) {
    enabled = !disabled;
    if (!builtin::gpu_resource_leak_fixes::register_with_framework()) return 1;
    observations[0]=installed;
    if (!enabled) return installed ? 2 : 0;
    if (installed != 2) return 3;
    void* font=reinterpret_cast<void*>(0x10002000);
    auto* texture=reinterpret_cast<unsigned char*>(0x10002100);
    slot(font,4)=7; slot(font,8)=0x5aa5ff11;
    observations[1]=entries[0](font);
    observations[2]=buffer_deletes;
    observations[3]=entries[0](font);
    observations[4]=buffer_deletes;
    observations[5]=last_buffer;
    context=102;
    observations[6]=entries[0](font);
    observations[7]=entries[0](nullptr);
    texture[160]=1; slot(texture,168)=1; slot(texture,224)=90; slot(texture,228)=0xa55a11ff;
    observations[8]=entries[1](texture);
    observations[9]=slot(texture,224);
    texture[160]=0; slot(texture,224)=91;
    observations[10]=entries[1](texture);
    observations[11]=entries[1](nullptr);
    observations[12]=font_calls;
    observations[13]=texture_calls;
    observations[14]=buffer_deletes;
    observations[15]=renderbuffer_deletes;
    return (slot(font,8) != 0x5aa5ff11 || slot(texture,228) != 0xa55a11ff ||
            slot(texture,224) != 91 || last_renderbuffer != 90) ? 4 : 0;
}
