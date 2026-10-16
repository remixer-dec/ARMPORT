// Same deterministic game-shaped input bytes for original ARM32 source and
// generated ARM64 object. All serialized game pointers are explicitly uint32.
#include <stdint.h>
#include <initializer_list>
#if defined(__aarch64__)
#include <assert.h>
#include <stdio.h>
#include <sys/mman.h>
#define FRAMEWORK_HOOK "_ZN12modframework7Runtime22hook_built_in_functionEPKcS2_mPvPS3_"
#define FRAMEWORK_DATA "_ZN12modframework7Runtime26resolve_built_in_game_dataEPKcS2_mmb"
#else
#define FRAMEWORK_HOOK "_ZN12modframework7Runtime22hook_built_in_functionEPKcS2_jPvPS3_"
#define FRAMEWORK_DATA "_ZN12modframework7Runtime26resolve_built_in_game_dataEPKcS2_jjb"
#endif
struct BuiltInSpec {
    const char* id;
    const char* version;
    bool (*prepare)();
    bool (*activate)();
    void* start;
};
static uintptr_t window;
static void* replacement;
static uint32_t installed;
static bool enabled=true;
constexpr uint32_t controller=0x10002000, left=0x10002100, right=0x10002200;
constexpr uint32_t rects=0x10002400, events=0x10002700, keys=0x1044faa8, mode=0x104506ad;
constexpr uint32_t snapshot_words=72, case_count=8;
extern "C" uint32_t observations[snapshot_words*case_count];
uint32_t observations[snapshot_words*case_count];
static void* host(uint32_t address) { return reinterpret_cast<void*>(window+address); }
static uint32_t* words(uint32_t address) { return static_cast<uint32_t*>(host(address)); }
static void store_float(uint32_t address,float value) { *static_cast<float*>(host(address))=value; }
static uint32_t& key(uint32_t record,uint32_t index) { return words(keys)[8*record+index]; }
static void event(uint32_t record,uint32_t code) {
    key(record,778)=events+record*4; key(record,779)=events+record*4+4;
    words(events)[record]=code;
}
static void no_events() {
    for (uint32_t record=0; record<20; ++record) key(record,778)=key(record,779)=0;
}
static uint32_t invoke(bool null=false) {
#if defined(__aarch64__)
    using Raw=uint64_t (*)(uint32_t,uint32_t,uint32_t,uint32_t);
    return static_cast<uint32_t>(reinterpret_cast<Raw>(replacement)(null ? 0 : controller,0,0,0));
#else
    return reinterpret_cast<int (*)(uint32_t*)>(replacement)(null ? nullptr : words(controller));
#endif
}
static void snapshot(uint32_t index) {
    uint32_t* destination=observations+index*snapshot_words;
    uint32_t used=0;
    destination[used++]=installed;
    for (uint32_t i=0;i<17;++i) destination[used++]=words(left)[i];
    for (uint32_t i=0;i<17;++i) destination[used++]=words(right)[i];
    for (uint32_t i=0;i<22;++i) destination[used++]=words(rects)[i];
    for (uint32_t i=0;i<6;++i) destination[used++]=words(controller)[i];
    for (uint32_t record : {uint32_t{0},uint32_t{19}}) {
        destination[used++]=key(record,773);
        destination[used++]=key(record,774);
        destination[used++]=key(record,775);
        destination[used++]=key(record,776);
    }
    destination[used++]=*static_cast<uint8_t*>(host(mode));
    if (used != snapshot_words) __builtin_trap();
}
extern "C" void* framework_instance() asm("_ZN12modframework7Runtime8instanceEv");
extern "C" void* framework_instance() { return reinterpret_cast<void*>(0x20000000); }
extern "C" bool framework_register(void*,BuiltInSpec) asm("_ZN12modframework7Runtime17register_built_inENS_14BuiltInModSpecE");
extern "C" bool framework_register(void*,BuiltInSpec spec) { return spec.prepare() && spec.activate(); }
static int original(uint32_t*) { return 0; }
extern "C" bool framework_hook(void*,const char*,const char*,uintptr_t,void*,void**) asm(FRAMEWORK_HOOK);
extern "C" bool framework_hook(void*,const char*,const char*,uintptr_t offset,void* target,void** previous) {
    if (offset != 0x2ca348 || installed) return false;
    if (!enabled) { *previous=nullptr; return true; }
    replacement=target; *previous=reinterpret_cast<void*>(original); ++installed; return true;
}
extern "C" void* framework_data(void*,const char*,const char*,uintptr_t,uintptr_t,bool) asm(FRAMEWORK_DATA);
extern "C" void* framework_data(void*,const char*,const char*,uintptr_t offset,uintptr_t size,bool writable) {
    if (!writable) return nullptr;
    if (offset==0x44faa8 && size==932*4) return host(keys);
    if (offset==0x4506ad && size==1) return host(mode);
    return nullptr;
}
extern "C" int __android_log_print(int,const char*,const char*,...) { return 0; }
extern "C" void* sr_rt_window_base() { return reinterpret_cast<void*>(window); }
extern "C" int sr_rt_window_readable(uint32_t address,uint32_t size) {
    return size && ((address>=0x10002000 && uint64_t(address)+size<=0x10003000) ||
                    (address>=0x1044f000 && uint64_t(address)+size<=0x10451000));
}
extern "C" int sr_rt_window_writable(uint32_t address,uint32_t size) { return sr_rt_window_readable(address,size); }
namespace builtin::touch_history_fix { bool register_with_framework(); }
extern "C" uint32_t run_reference(uint32_t disabled) {
    enabled=!disabled;
    if (!builtin::touch_history_fix::register_with_framework()) return 1;
    if (!enabled) return installed ? 2 : 0;
    if (installed != 1) return 3;
    words(controller)[0]=left; words(controller)[1]=right;
    words(controller)[2]=rects; words(controller)[3]=rects+3*28; words(controller)[4]=rects+4*28;
    words(controller)[5]=0x55aa7711;
    for (uint32_t address : {left,right}) {
        words(address)[0]=uint32_t(-1); words(address)[3]=uint32_t(-1);
        for (uint32_t i=4;i<16;++i) store_float(address+i*4,-4.0f);
        words(address)[16]=0xa55aee11;
    }
    for (uint32_t i=0;i<3;++i) {
        uint32_t address=rects+i*28;
        words(address)[0]=i; words(address)[1]=uint32_t(-1);
        store_float(address+12,float(i*100)); store_float(address+16,float(i*100));
        store_float(address+20,float((i+1)*100)); store_float(address+24,float((i+1)*100));
    }
    words(rects)[21]=0xee1155aa;
    if (invoke(true)) return 4; snapshot(0);
    if (invoke()) return 5; snapshot(1);
    key(0,774)=25; key(0,775)=25; event(0,0);
    if (invoke()) return 6; snapshot(2);
    words(left)[1]=3; key(0,774)=50; key(0,775)=50; event(0,2);
    if (invoke()) return 7; snapshot(3);
    event(0,1);
    if (invoke()) return 8; snapshot(4);
    no_events(); key(19,774)=250; key(19,775)=250; event(19,0);
    if (invoke()) return 9; snapshot(5);
    event(19,3);
    if (invoke()) return 10; snapshot(6);
    no_events(); words(left)[0]=0; words(left)[1]=4; words(left)[3]=0;
    key(0,773)=1; key(0,774)=35; key(0,775)=45;
    *static_cast<uint8_t*>(host(mode))=1;
    if (invoke()) return 11; snapshot(7);
    if (words(left)[16]!=0xa55aee11 || words(right)[16]!=0xa55aee11 ||
        words(rects)[21]!=0xee1155aa || words(controller)[5]!=0x55aa7711) return 12;
    return 0;
}
#if defined(__aarch64__)
int main(int argc,char**) {
    void* mapping=mmap(nullptr,uintptr_t{1}<<32,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    assert(mapping!=MAP_FAILED); window=reinterpret_cast<uintptr_t>(mapping); assert(window>UINT32_MAX);
    assert(!mprotect(host(0x10002000),4096,PROT_READ|PROT_WRITE));
    assert(!mprotect(host(0x1044f000),8192,PROT_READ|PROT_WRITE));
    assert(run_reference(argc==2)==0);
    for (uint32_t i=0;i<snapshot_words*case_count;++i) printf("%s%u",i ? "," : "",observations[i]);
    printf("\n"); assert(!munmap(mapping,uintptr_t{1}<<32));
}
#endif
