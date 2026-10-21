// Original ARM32 versus generated native hook, including source stack floats
// and a native temporary passed to the game's vector-growth helper.
#include <stdint.h>
#if defined(__aarch64__)
#include "sr_runtime.h"
#include "stack_batch_fixture.hpp"
#include <assert.h>
#include <stdio.h>
#include <sys/mman.h>
#define HOOK_SYMBOL "_ZN12modframework7Runtime22hook_built_in_functionEPKcS2_mPvPS3_"
#define DATA_SYMBOL "_ZN12modframework7Runtime26resolve_built_in_game_dataEPKcS2_mmb"
#define CALL_SYMBOL "_ZN12modframework7Runtime34resolve_built_in_guest_call_targetEPKcS2_m"
#else
#define HOOK_SYMBOL "_ZN12modframework7Runtime22hook_built_in_functionEPKcS2_jPvPS3_"
#define DATA_SYMBOL "_ZN12modframework7Runtime26resolve_built_in_game_dataEPKcS2_jjb"
#endif
struct BuiltInSpec { const char* id; const char* version; bool (*prepare)(); bool (*activate)(); void* start; };
static uintptr_t window;
static void* replacement;
static unsigned installed,emplaced,scratch_allocated,scratch_freed;
static bool enabled=true;
static uint32_t stack_arguments[2];
constexpr uint32_t controller=0x10002000,rects=0x10002400,width=0x103e6c38,height=0x103e6c3c;
constexpr uint32_t snapshot_words=43,case_count=8;
extern "C" uint32_t observations[snapshot_words*case_count];
uint32_t observations[snapshot_words*case_count];
static void* host(uint32_t address) { return reinterpret_cast<void*>(window+address); }
static uint32_t* words(uint32_t address) { return static_cast<uint32_t*>(host(address)); }
static void emplace(uint32_t* vector,const void* object) {
    ++emplaced;
    uint32_t begin=vector[0],end=vector[1];
    if (!begin) begin=end=rects;
    const auto* source=static_cast<const uint32_t*>(object);
    for (uint32_t i=0;i<7;++i) words(end)[i]=source[i];
    vector[0]=begin; vector[1]=end+28; vector[2]=begin+4*28;
}
extern "C" void* framework_instance() asm("_ZN12modframework7Runtime8instanceEv");
extern "C" void* framework_instance() { return reinterpret_cast<void*>(0x20000000); }
extern "C" bool framework_register(void*,BuiltInSpec) asm("_ZN12modframework7Runtime17register_built_inENS_14BuiltInModSpecE");
extern "C" bool framework_register(void*,BuiltInSpec spec) { return spec.prepare() && spec.activate(); }
extern "C" bool framework_hook(void*,const char*,const char*,uintptr_t,void*,void**) asm(HOOK_SYMBOL);
extern "C" bool framework_hook(void*,const char*,const char*,uintptr_t offset,void* target,void** previous) {
    if (offset!=0x2ca170 || installed) return false;
    if (!enabled) { *previous=nullptr; return true; }
    ++installed; replacement=target; *previous=reinterpret_cast<void*>(emplace); return true;
}
extern "C" void* framework_data(void*,const char*,const char*,uintptr_t,uintptr_t,bool) asm(DATA_SYMBOL);
extern "C" void* framework_data(void*,const char*,const char*,uintptr_t offset,uintptr_t size,bool writable) {
    if (size!=4 || !writable) return nullptr;
    if (offset==0x3e6c38) return host(width);
    if (offset==0x3e6c3c) return host(height);
    return nullptr;
}
#if defined(__aarch64__)
extern "C" uint32_t framework_call(void*,const char*,const char*,uintptr_t) asm(CALL_SYMBOL);
extern "C" uint32_t framework_call(void*,const char*,const char*,uintptr_t offset) { return offset==0x2e5ba4 ? 0x102e5ba4 : 0; }
extern "C" int sr_rt_call_guest(sr_guest_call* call) {
    if (!call || call->target!=0x102e5ba4 || call->stack_argument_count ||
        call->arguments[0]!=controller+8 || call->arguments[1]!=0x10002800) __builtin_trap();
    emplace(words(call->arguments[0]),host(call->arguments[1]));
    call->result[0]=call->result[1]=0; return SR_CALL_OK;
}
extern "C" uint32_t sr_mod_scratch_alloc(uint32_t size) {
    if (size!=28 || scratch_allocated!=scratch_freed) __builtin_trap();
    ++scratch_allocated; return 0x10002800;
}
extern "C" void sr_mod_scratch_free(uint32_t address) {
    if (address!=0x10002800 || scratch_allocated!=scratch_freed+1) __builtin_trap();
    ++scratch_freed;
}
#else
extern "C" void* framework_function(void*,const char*,const char*,uintptr_t)
    asm("_ZN12modframework7Runtime30resolve_built_in_game_functionEPKcS2_j");
extern "C" void* framework_function(void*,const char*,const char*,uintptr_t offset) {
    return offset==0x2e5ba4 ? reinterpret_cast<void*>(emplace) : nullptr;
}
#endif
extern "C" int __android_log_print(int,const char*,const char*,...) { return 0; }
extern "C" void* sr_rt_window_base() { return reinterpret_cast<void*>(window); }
extern "C" int sr_rt_window_readable(uint32_t address,uint32_t size) {
    return size && ((address>=0x10002000 && uint64_t(address)+size<=0x10003000) ||
                    (address>=0x103e6000 && uint64_t(address)+size<=0x103e7000));
}
extern "C" int sr_rt_window_writable(uint32_t address,uint32_t size) { return sr_rt_window_readable(address,size); }
extern "C" int sr_hook_stack_read(uint32_t index,uint32_t* value) {
    if (index>=2 || !value) return 0; *value=stack_arguments[index]; return 1;
}
extern "C" int sr_hook_stack_write(uint32_t index,uint32_t value) {
    if (index>=2) return 0; stack_arguments[index]=value; return 1;
}
static uint32_t bits(float value) { union { float f; uint32_t u; } copy{}; copy.f=value; return copy.u; }
static uint32_t invoke(bool null,uint32_t type,float x1,float y1,float x2,float y2) {
    stack_arguments[0]=bits(x2); stack_arguments[1]=bits(y2);
#if defined(__aarch64__)
    using Raw=uint64_t (*)(uint32_t,uint32_t,uint32_t,uint32_t);
    uint32_t result=static_cast<uint32_t>(reinterpret_cast<Raw>(replacement)(null ? 0 : controller,type,bits(x1),bits(y1)));
    if (stack_arguments[0]!=bits(x2) || stack_arguments[1]!=bits(y2)) __builtin_trap();
    return result;
#else
    using Typed=char* (*)(uint32_t*,uint32_t,float,float,float,float);
    return reinterpret_cast<uintptr_t>(reinterpret_cast<Typed>(replacement)(null ? nullptr : words(controller),type,x1,y1,x2,y2));
#endif
}
static void snapshot(uint32_t index,uint32_t result) {
    uint32_t* out=observations+index*snapshot_words; uint32_t used=0;
    out[used++]=result; out[used++]=installed; out[used++]=emplaced;
    for (uint32_t i=0;i<6;++i) out[used++]=words(controller)[i];
    for (uint32_t i=0;i<29;++i) out[used++]=words(rects)[i];
    out[used++]=words(width)[0]; out[used++]=words(height)[0];
    out[used++]=stack_arguments[0]; out[used++]=stack_arguments[1];
    out[used++]=0; // Source stack observation is recorded from input, not a native allocation count.
    if (used!=snapshot_words) __builtin_trap();
}
namespace builtin::touch_active_rect { bool register_with_framework(); }
extern "C" uint32_t run_reference(uint32_t disabled) {
    enabled=!disabled; words(width)[0]=720; words(height)[0]=1280;
    if (!builtin::touch_active_rect::register_with_framework()) return 1;
    if (!enabled) return installed ? 2 : 0;
    if (installed!=1) return 3;
    words(controller)[0]=0x55aa1111; words(controller)[1]=0x11eea55a;
    words(controller)[2]=words(controller)[3]=words(controller)[4]=rects;
    words(controller)[5]=0xaa551177; words(rects)[28]=0x77ee55aa;
    uint32_t result=invoke(true,37,.25f,.5f,.75f,1.0f); stack_arguments[0]=bits(.75f); stack_arguments[1]=bits(1.0f); snapshot(0,result);
    result=invoke(false,37,.25f,.5f,.75f,1.0f); snapshot(1,result);
    result=invoke(false,37,.1f,.2f,.3f,.4f); stack_arguments[0]=bits(.3f); stack_arguments[1]=bits(.4f); snapshot(2,result);
    result=invoke(false,12,.2f,.3f,.4f,.5f); stack_arguments[0]=bits(.4f); stack_arguments[1]=bits(.5f); snapshot(3,result);
    words(controller)[3]=words(controller)[4]=rects+2*28;
    result=invoke(false,19,-.2f,.3f,1.25f,-.5f); stack_arguments[0]=bits(1.25f); stack_arguments[1]=bits(-.5f); snapshot(4,result);
    words(width)[0]=0;
    result=invoke(false,12,-0.0f,.0f,1.0f,1.0f); stack_arguments[0]=bits(1.0f); stack_arguments[1]=bits(1.0f); snapshot(5,result);
    words(width)[0]=1080; words(height)[0]=1920;
    result=invoke(false,37,.25f,.5f,.75f,1.0f); stack_arguments[0]=bits(.75f); stack_arguments[1]=bits(1.0f); snapshot(6,result);
    result=invoke(false,19,0.0f,0.0f,1.0f,1.0f); stack_arguments[0]=bits(1.0f); stack_arguments[1]=bits(1.0f); snapshot(7,result);
    if (words(controller)[5]!=0xaa551177 || words(rects)[28]!=0x77ee55aa || scratch_allocated!=scratch_freed) return 4;
    return 0;
}
#if !defined(__aarch64__)
extern "C" void* memcpy(void* to,const void* from,unsigned size) {
    auto* destination=static_cast<volatile unsigned char*>(to);
    const auto* source=static_cast<const volatile unsigned char*>(from);
    for (unsigned i=0;i<size;++i) destination[i]=source[i]; return to;
}
extern "C" void __aeabi_memcpy(void* to,const void* from,unsigned size) { memcpy(to,from,size); }
extern "C" void __aeabi_memcpy4(void* to,const void* from,unsigned size) { memcpy(to,from,size); }
#else
int main(int argc,char**) {
    void* mapping=mmap(nullptr,uintptr_t{1}<<32,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    assert(mapping!=MAP_FAILED); window=reinterpret_cast<uintptr_t>(mapping); assert(window>UINT32_MAX);
    assert(!mprotect(host(0x10002000),4096,PROT_READ|PROT_WRITE));
    assert(!mprotect(host(0x103e6000),4096,PROT_READ|PROT_WRITE));
    assert(run_reference(argc==2)==0);
    for (uint32_t i=0;i<snapshot_words*case_count;++i) printf("%s%u",i ? "," : "",observations[i]);
    printf("\n"); assert(!munmap(mapping,uintptr_t{1}<<32));
}
#endif
