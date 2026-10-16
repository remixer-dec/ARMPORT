// Execute the unchanged GPU mod's native control object and the transformed
// Android A64 object in separate processes against the same game-shaped bytes.
#include "modframework/runtime.h"
#include "sr_hook.h"
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdarg>
#include <sys/mman.h>

namespace builtin::gpu_resource_leak_fixes { bool register_with_framework(); }
namespace {
uintptr_t base;
bool transformed;
bool enabled = true;
void* entries[2];
unsigned installed;
unsigned font_calls, texture_calls, buffer_deletes, renderbuffer_deletes;
unsigned last_buffer, last_renderbuffer;
uintptr_t context = 101;
constexpr uint32_t font_address = 0x10002000, texture_address = 0x10002100;
unsigned& slot(void* object, size_t offset) {
    return *reinterpret_cast<unsigned*>(static_cast<unsigned char*>(object)+offset);
}
int original_font(void* font) { ++font_calls; slot(font,4) = 17; return 67; }
int original_texture(void*) { ++texture_calls; return 9; }
uint64_t original_font_raw(uint32_t guest, uint32_t, uint32_t, uint32_t) {
    assert(guest == font_address);
    return original_font(reinterpret_cast<void*>(base+guest));
}
uint64_t original_texture_raw(uint32_t guest, uint32_t, uint32_t, uint32_t) {
    assert(guest == texture_address);
    return original_texture(reinterpret_cast<void*>(base+guest));
}
int invoke(unsigned index, uint32_t guest) {
    if (transformed) return static_cast<int>(reinterpret_cast<sr_hook_function>(entries[index])(guest,0,0,0));
    return reinterpret_cast<int (*)(void*)>(entries[index])(guest ? reinterpret_cast<void*>(base+guest) : nullptr);
}
}
extern "C" void* sr_rt_window_base() { return reinterpret_cast<void*>(base); }
extern "C" int sr_rt_window_readable(uint32_t guest, uint32_t size) {
    return size && guest >= 0x10002000 && uint64_t(guest)+size <= 0x10003000;
}
extern "C" int sr_rt_window_writable(uint32_t guest, uint32_t size) { return sr_rt_window_readable(guest,size); }
extern "C" void* eglGetCurrentContext() { return reinterpret_cast<void*>(context); }
extern "C" void glDeleteBuffers(int count, const unsigned* objects) {
    assert(count == 1); ++buffer_deletes; last_buffer = *objects;
}
extern "C" void glDeleteRenderbuffers(int count, const unsigned* objects) {
    assert(count == 1); ++renderbuffer_deletes; last_renderbuffer = *objects;
}
extern "C" int __android_log_print(int, const char*, const char* format, ...) {
    if (std::strcmp(format,"activated %d of 2 resource fixes") == 0) {
        va_list values; va_start(values,format);
        int count = va_arg(values,int); va_end(values);
        assert(count == (enabled ? 2 : 0));
    }
    return 0;
}
namespace modframework {
Runtime::Runtime() : implementation_(nullptr) {}
Runtime::~Runtime() = default;
Runtime& Runtime::instance() { static Runtime runtime; return runtime; }
bool Runtime::register_built_in(BuiltInModSpec mod) {
    return mod.prepare() && mod.on_game_libraries_loaded();
}
bool Runtime::hook_built_in_function(const char* owner, const char* library, uintptr_t offset,
                                      void* replacement, void** original) {
    assert(std::strcmp(owner,"builtin.gpu-resource-leak-fixes") == 0);
    assert(std::strcmp(library,"libMBExpMobile.so") == 0);
    if (!enabled) { *original = nullptr; return true; }
    assert(installed < 2);
    unsigned index = installed++;
    assert(offset == (index ? 0x212cb4u : 0xcc77cu));
    entries[index] = replacement;
    if (transformed) *original = index ? reinterpret_cast<void*>(original_texture_raw) : reinterpret_cast<void*>(original_font_raw);
    else *original = index ? reinterpret_cast<void*>(original_texture) : reinterpret_cast<void*>(original_font);
    return true;
}
}
int main(int argc, char** argv) {
    assert(argc == 2 || argc == 3); transformed = std::strcmp(argv[1],"candidate") == 0;
    enabled = argc == 2;
    void* mapping = mmap(nullptr,size_t{1}<<32,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    assert(mapping != MAP_FAILED); base = reinterpret_cast<uintptr_t>(mapping);
    assert(base > UINT32_MAX);
    assert(mprotect(reinterpret_cast<void*>(base+0x10002000),0x1000,PROT_READ|PROT_WRITE) == 0);
    void* font = reinterpret_cast<void*>(base+font_address);
    auto* texture = reinterpret_cast<unsigned char*>(base+texture_address);
    slot(font,4) = 7; slot(font,8) = 0x5aa5ff11;
    assert(builtin::gpu_resource_leak_fixes::register_with_framework());
    if (!enabled) {
        assert(installed == 0);
        std::printf("source-control: disabled hooks=0\n");
        assert(munmap(mapping,size_t{1}<<32) == 0);
        return 0;
    }
    assert(installed == 2);
    uint32_t observations[16]{};
    observations[0]=installed;
    observations[1]=invoke(0,font_address);
    assert(observations[1] == 67);
    observations[2]=buffer_deletes;
    assert(buffer_deletes == 0 && slot(font,4) == 17);
    observations[3]=invoke(0,font_address);
    assert(observations[3] == 67);
    observations[4]=buffer_deletes;
    observations[5]=last_buffer;
    assert(buffer_deletes == 1 && last_buffer == 17);
    context = 102;
    observations[6]=invoke(0,font_address);
    assert(observations[6] == 67 && buffer_deletes == 1);
    observations[7]=invoke(0,0);
    assert(observations[7] == 0 && font_calls == 3);
    texture[160] = 1; slot(texture,168) = 1; slot(texture,224) = 90;
    slot(texture,228) = 0xa55a11ff;
    observations[8]=invoke(1,texture_address);
    assert(observations[8] == 9);
    observations[9]=slot(texture,224);
    assert(renderbuffer_deletes == 1 && last_renderbuffer == 90 && slot(texture,224) == 0);
    texture[160] = 0; slot(texture,224) = 91;
    observations[10]=invoke(1,texture_address);
    assert(observations[10] == 9 && renderbuffer_deletes == 1 && slot(texture,224) == 91);
    observations[11]=invoke(1,0);
    assert(observations[11] == 0 && texture_calls == 2);
    observations[12]=font_calls; observations[13]=texture_calls;
    observations[14]=buffer_deletes; observations[15]=renderbuffer_deletes;
    assert(slot(font,8) == 0x5aa5ff11 && slot(texture,228) == 0xa55a11ff);
    std::printf("source-control: font=%u texture=%u buffer-deletes=%u renderbuffer-deletes=%u adjacent-fields=PASS\n",
                font_calls,texture_calls,buffer_deletes,renderbuffer_deletes);
    std::printf("observations:");
    for (unsigned index=0; index<16; ++index) std::printf("%s%u",index ? "," : "",observations[index]);
    std::printf("\n");
    assert(munmap(mapping,size_t{1}<<32) == 0);
}
