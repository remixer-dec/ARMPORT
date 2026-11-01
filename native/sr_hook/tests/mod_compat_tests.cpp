#include "sr_mod_compat.h"
#include "sr_mod_patch.h"
#include "sr_mod_data.hpp"
#include "sr_mod_abi.hpp"
#include "stack_batch_fixture.hpp"
#include "sr_mod_guest_pointer.hpp"
#include "sr_mod_call.hpp"
#include "sr_hook.h"
#include "modframework/runtime.h"
#include <shadowhook.h>
#include <sys/mman.h>
#include <cassert>
#include <cstring>
#include <limits>
extern "C" void* sr_mod_malloc(size_t);
extern "C" void* sr_mod_calloc(size_t,size_t);
extern "C" void sr_mod_free(void*);

namespace {
uintptr_t base;
bool reads = true, writes = true, lookup_matches = true;
uint32_t denied_address;
sr_mod_entry entries[] = {{0x10001000, 0x1000}, {0x10002000, 0x2000}};
sr_mod_import_call imports[] = {{0x10000100, 0x800040, 0x3000}, {0x10000340, 0x800048, 0x3040}};
sr_mod_region regions[] = {{0x1000, 0x1000, false}, {0x2000, 0x1000, true}};
void* lookup(uint32_t guest) {
    if (!lookup_matches) return nullptr;
    for (auto& item : imports)
        if (item.target_guest==guest) return reinterpret_cast<void*>(0x4000000000+item.host_offset);
    for (auto& entry : entries)
        if (entry.guest == guest) return reinterpret_cast<void*>(0x4000000000 + entry.host_offset);
    return nullptr;
}
void* window() { return reinterpret_cast<void*>(base); }
void* context() { return nullptr; }
int readable(uint32_t address, uint32_t size) {
    return reads && size && address >= 0x10001000 &&
        uint64_t(address) + size <= 0x10004000 &&
        (!denied_address || denied_address < address || denied_address >= uint64_t(address)+size);
}
int writable(uint32_t address, uint32_t size) {
    return writes && readable(address, size) && address >= 0x10002000;
}
uint64_t original_mixed(uint32_t a, uint32_t p, uint32_t n, uint32_t b) {
    assert(a == 0xc0200000 && p == 0x10002200 && n == 0xfffffff9 && b == 1);
    return 0x10002300;
}
void* replacement_mixed(float a, void* p, int n, bool b);
using Mixed = sr_mod::NativeHook<&replacement_mixed>;
void* replacement_mixed(float a, void* p, int n, bool b) {
    assert(a == 1.25f && p == reinterpret_cast<void*>(base + 0x10002100) && n == -2 && !b);
    return Mixed::previous(-2.5f, reinterpret_cast<void*>(base + 0x10002200), -7, true);
}
float replacement_float(float a) { return a + 0.5f; }
using Float = sr_mod::NativeHook<&replacement_float>;
void* replacement_null(void* pointer) { assert(!pointer); return nullptr; }
using Null = sr_mod::NativeHook<&replacement_null>;
void* replacement_opaque(void*, const char*);
using Opaque = sr_mod::NativeHook<&replacement_opaque>;
uint64_t original_opaque(uint32_t address, uint32_t marker, uint32_t, uint32_t) {
    assert(marker == 0xfffffff0);
    return address;
}
void* replacement_opaque(void* address, const char* marker) {
    // Pass values through without dereferencing them, as independent source
    // behavior does for ignored/opaque pointer parameters.
    return Opaque::previous(address, marker);
}
int void_calls;
void replacement_void() { ++void_calls; }
using Void = sr_mod::NativeHook<&replacement_void>;
uint32_t stack_words[12];
bool scratch_live;
unsigned scratch_allocations,scratch_frees;
bool string_call_mode;
int guest_call(sr_guest_call* call) {
    assert(call && call->target==0x10001000);
    if (string_call_mode) {
        assert(call->arguments[0]==0x10002900 && call->stack_argument_count==0);
        assert(std::strcmp(reinterpret_cast<const char*>(base+call->arguments[1]),"copied")==0);
        *reinterpret_cast<int*>(base+call->arguments[0])=57;
        return SR_CALL_OK;
    }
    assert(call->arguments[0]==0x10002800 && call->arguments[1]==0x10002900);
    assert(call->arguments[2]==0x12345678 && call->arguments[3]==0x9abcdef0);
    assert(call->stack_argument_count==2 && call->stack_arguments[0]==0x3fa00000 && call->stack_arguments[1]==uint32_t(-3));
    assert(*reinterpret_cast<int*>(base+call->arguments[0])==19);
    assert(*reinterpret_cast<const int*>(base+call->arguments[1])==27);
    *reinterpret_cast<int*>(base+call->arguments[0])=23;
    call->result[0]=0x76543210; call->result[1]=0xfedcba98;
    return SR_CALL_OK;
}
struct CallTag {};
using Call=sr_mod::BorrowedGuestCall<uint64_t (*)(int*,const int*,uint64_t,float,int),CallTag,4,4,0,0,0>;
struct StringTag {};
using StringCall=sr_mod::BorrowedGuestCall<void (*)(void*,const char*),StringTag,144,sr_mod::c_string_span>;
bool stack_available = true;
uint64_t original_wide(uint32_t first, uint32_t, uint32_t low, uint32_t high) {
    assert(first == 19 && low == 0x55667788 && high == 0x11223344);
    assert(stack_words[0] == 0xc0200000); // -2.5f
    assert(stack_words[2] == 0 && stack_words[3] == 0x40040000); // 2.5 double
    assert(stack_words[4] == 0xfffffff9);
    return UINT64_C(0xfedcba9876543210);
}
uint64_t replacement_wide(int, uint64_t, float, double, int);
using Wide = sr_mod::NativeHook<&replacement_wide>;
uint64_t replacement_wide(int first, uint64_t wide, float scalar, double paired, int tail) {
    assert(first == 7 && wide == UINT64_C(0xaabbccddeeff0011));
    assert(scalar == 1.25f && paired == -2.5 && tail == -3);
    return Wide::previous(19, UINT64_C(0x1122334455667788), -2.5f, 2.5, -7);
}
}
extern "C" void* shadowhook_hook_func_addr(void*, void*, void**) { return nullptr; }
extern "C" int shadowhook_unhook(void*) { return 0; }
extern "C" int shadowhook_get_errno() { return 0; }
extern "C" const char* shadowhook_to_errmsg(int) { return "stub"; }
extern "C" int __android_log_print(int, const char*, const char*, ...) { return 0; }
extern "C" int sr_hook_install_backend(void*, sr_hook_function, sr_hook_function*, sr_hook**,
                                       sr_hook_backend_install, sr_hook_backend_uninstall) { return 1; }
extern "C" int sr_hook_install_direct(void*, void*, void**, sr_hook**) { return 1; }
extern "C" int sr_hook_install_leaf(void*, void*, sr_hook**) { return 1; }
// Patches have their own native gate; this binary checks addresses and calls.
mf_result_v1 sr_mod_patch_resolve(const char*, uint64_t, const void*, const void*, size_t,
                                  modframework::GamePatchPlan*) { return MF_ERROR_NOT_FOUND; }
// One GOT slot folded into translated code (SRCF).
bool sr_mod_patch_folded(uint32_t guest, size_t size) {
    return guest <= 0x10002020 && 0x10002020 < uint64_t{guest} + size;
}
extern "C" int sr_hook_uninstall(sr_hook*) { return 0; }
extern "C" int sr_hook_stack_read(uint32_t index, uint32_t* value) {
    if (!stack_available || !value || index >= 12) return 0;
    *value = stack_words[index]; return 1;
}
extern "C" int sr_hook_stack_write(uint32_t index, uint32_t value) {
    if (!stack_available || index >= 12) return 0;
    stack_words[index] = value; return 1;
}
static uint32_t scratch_alloc(uint64_t bytes) {
    assert(bytes>0 && bytes<=512 && !scratch_live); scratch_live=true; ++scratch_allocations; return 0x10002800;
}
static void scratch_free(uint32_t address) {
    assert(address==0x10002800 && scratch_live); scratch_live=false; ++scratch_frees;
}

int main() {
    auto* dormant=sr_mod_compat_contract();
    assert(dormant && !dormant->resolve_function("libMBExpMobile.so",nullptr,0x1000));
    assert(!dormant->resolve_data("libMBExpMobile.so",0x2000,4,true));
    assert(!sr_rt_window_base() && !sr_rt_window_readable(1,1));
    void* mapping = mmap(nullptr, size_t{1} << 32, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    assert(mapping != MAP_FAILED);
    base = reinterpret_cast<uintptr_t>(mapping);
    assert(mprotect(reinterpret_cast<void*>(base + 0x10001000), 0x3000, PROT_READ | PROT_WRITE) == 0);
    sr_mod_region bad[] = {{0x1000, 0x2000, true}, {0x2000, 0x1000, true}};
    assert(!sr_mod_compat_bind("libMBExpMobile.so", 0x10000000, 0x4000000000,
        entries, 2, lookup, window, context, readable, writable, bad, 2));
    sr_mod_import_call wrong[] = {{0x10000100, 0x800040, 0x3004}};
    assert(!sr_mod_compat_bind("libMBExpMobile.so", 0x10000000, 0x4000000000,
        entries, 2, lookup, window, context, readable, writable, regions, 2,guest_call,
        scratch_alloc,scratch_free,wrong,1));
    wrong[0]={0x10001000,0x800040,0x3000}; // cannot shadow a translated entry
    assert(!sr_mod_compat_bind("libMBExpMobile.so", 0x10000000, 0x4000000000,
        entries, 2, lookup, window, context, readable, writable, regions, 2,guest_call,
        scratch_alloc,scratch_free,wrong,1));
    auto* compat = sr_mod_compat_bind("libMBExpMobile.so", 0x10000000, 0x4000000000,
        entries, 2, lookup, window, context, readable, writable, regions, 2,guest_call,
        scratch_alloc,scratch_free,imports,2);
    assert(compat);
    assert(!sr_mod_compat_bind("libMBExpMobile.so", 0x10000000, 0x4000000000,
        entries, 2, lookup, window, context, readable));
    assert(compat->resolve_function("libMBExpMobile.so", nullptr, 0x1000) == lookup(0x10001000));
    assert(!compat->resolve_function("libMBExpMobile.so", nullptr, 0x1004));
    assert(!compat->resolve_function("libMBExpMobile.so", "symbol", 0x1000));
    assert(compat->resolve_guest_call("libMBExpMobile.so",0x1000)==0x10001000);
    assert(!compat->resolve_guest_call("libMBExpMobile.so",0x1004));
    assert(compat->resolve_guest_call("libMBExpMobile.so",0x100)==0x800040);
    assert(compat->resolve_guest_call("libMBExpMobile.so",0x340)==0x800048);
    assert(!compat->resolve_guest_call("libfmodex.so",0x100));
    assert(!compat->resolve_guest_call("libMBExpMobile.so",0x101));
    assert(!compat->resolve_guest_call("libMBExpMobile.so",0x104));
    assert(!compat->resolve_function("libMBExpMobile.so",nullptr,0x100));
    assert(!compat->is_function_entry(lookup(0x800040)));
    assert(!sr_rt_guest_entry(0x800040));
    lookup_matches = false;
    assert(!compat->resolve_function("libMBExpMobile.so", nullptr, 0x1000));
    assert(!compat->resolve_guest_call("libMBExpMobile.so",0x1000));
    assert(!compat->resolve_guest_call("libMBExpMobile.so",0x100));
    lookup_matches = true;
    auto data = compat->resolve_data;
    assert(data("libMBExpMobile.so", 0x2010, 4, true) == reinterpret_cast<void*>(base + 0x10002010));
    assert(data("libMBExpMobile.so", 0x1010, 4, false));
    assert(!data("libMBExpMobile.so", 0x1010, 4, true));
    // A folded word is readable but never handed out for writing.
    assert(data("libMBExpMobile.so", 0x2020, 4, false));
    assert(!data("libMBExpMobile.so", 0x2020, 4, true));
    assert(!data("libMBExpMobile.so", 0x2010, 0x14, true));
    assert(data("libMBExpMobile.so", 0x2010, 0x10, true));
    assert(!data("libfmodex.so", 0x2010, 4, true));
    assert(!data("libMBExpMobile.so", 0x3010, 4, false)); // committed, outside this image
    assert(!data("libMBExpMobile.so", 0x1fff, 2, false)); // crosses a source region
    assert(!data("libMBExpMobile.so", UINT64_MAX, 4, false));
    assert(!data("libMBExpMobile.so", 0x2000, SIZE_MAX, false));
    assert(!data("libMBExpMobile.so", 0x2000, 0, false));
    writes = false;
    assert(!data("libMBExpMobile.so", 0x2010, 4, true));
    writes = true; reads = false;
    assert(!data("libMBExpMobile.so", 0x2010, 4, false));
    reads = true;

    auto* object = reinterpret_cast<uint8_t*>(base + 0x10002000);
    uint32_t slots[] = {0x10002100, 0xdeadbeef, 0x10002200, 0x55aa55aa};
    std::memcpy(object, slots, sizeof(slots));
    sr_mod::Pointer32<int> pointer{};
    assert(sr_mod::read_field(object, 0, &pointer));
    assert(pointer.get() == reinterpret_cast<int*>(base + 0x10002100));
    assert(pointer.set(reinterpret_cast<int*>(base + 0x10002200)));
    assert(sr_mod::write_field(object, 0, pointer));
    uint32_t neighbor;
    assert(sr_mod::read_field(object, 4, &neighbor) && neighbor == 0xdeadbeef);
    // Generic services can reject one byte inside a permission granule. A
    // readable field must not silently replace the object's base contract.
    denied_address = 0x10002000;
    assert(sr_mod::decode_pointer(0x10002004, 4));
    assert(!sr_mod::read_field(object, 4, &neighbor) && neighbor == 0xdeadbeef);
    assert(!sr_mod::write_field(object, 4, uint32_t{17}));
    denied_address = 0x10002004;
    assert(!sr_mod::read_field(object, 4, &neighbor) && neighbor == 0xdeadbeef);
    assert(!sr_mod::write_field(object, 4, uint32_t{17}));
    denied_address = 0;
    uint32_t token = 123;
    assert(!sr_mod::encode_pointer(&token, &token) && token == 123); // no native-pointer truncation
    assert(!sr_mod::decode_pointer(0xfffffff0, 32));
    assert(!sr_mod::read_field(object, SIZE_MAX, &neighbor));
    writes = false;
    assert(!sr_mod::write_field(object, 0, pointer));
    writes = true;
    assert(pointer.set(nullptr) && pointer.address == 0 && !pointer.get());
    sr_mod::Vector32<sr_mod::Pointer32<int>> vector{{0x10002000}, {0x1000200c}, {0x10002010}};
    size_t count;
    assert(vector.size(&count) && count == 3);
    assert(vector.read(2, &pointer) && pointer.address == 0x10002200); // four-byte pointer stride
    denied_address = 0x10002008;
    assert(!vector.size(&count) && !vector.read(0, &pointer));
    denied_address = 0;
    assert(!vector.read(3, &pointer));
    vector.end.address = 0x1000200b;
    assert(!vector.size(&count));
    vector.end.address = 0x10002000;
    vector.capacity.address = 0x10001ffc;
    assert(!vector.size(&count));
    Mixed::previous_raw = reinterpret_cast<void*>(&original_mixed);
    assert(Mixed::entry(0x3fa00000, 0x10002100, 0xfffffffe, 0) == 0x10002300);
    assert(Float::entry(0x3f800000, 0, 0, 0) == 0x3fc00000);
    assert(Null::entry(0, 0, 0, 0) == 0);
    Opaque::previous_raw = reinterpret_cast<void*>(&original_opaque);
    reads = false;
    for (uint32_t address : {0U, 64U, 0x10003000U, 0xffffffffU}) {
        assert(Opaque::entry(address, 0xfffffff0, 0, 0) == address);
        assert(!sr_mod::decode_pointer(address, 1));
    }
    uint32_t foreign = 91;
    assert(!sr_mod::encode_address(&foreign, &foreign) && foreign == 91);
    assert(!sr_mod::encode_address(reinterpret_cast<void*>(base), &foreign));
    reads = true;
    assert(Void::entry(0, 0, 0, 0) == 0 && void_calls == 1);
    static_assert(Wide::offsets[0] == 0 && Wide::offsets[1] == 2 &&
                  Wide::offsets[2] == 4 && Wide::offsets[3] == 6 && Wide::offsets[4] == 8);
    stack_words[0]=0x3fa00000; stack_words[1]=0x5a5aa5a5;
    stack_words[2]=0; stack_words[3]=0xc0040000; stack_words[4]=0xfffffffd;
    uint32_t saved_stack[12]; std::memcpy(saved_stack,stack_words,sizeof(stack_words));
    Wide::previous_raw = reinterpret_cast<void*>(&original_wide);
    assert(Wide::entry(7,0xdeadbeef,0xeeff0011,0xaabbccdd) == UINT64_C(0xfedcba9876543210));
    assert(std::memcmp(saved_stack,stack_words,sizeof(stack_words)) == 0);
    struct GameVector {
        sr_mod::GuestPointer<int> begin, end, capacity;
    };
    static_assert(sizeof(GameVector) == 12 && alignof(GameVector) == 4);
    static_assert(offsetof(GameVector, end) == 4 && offsetof(GameVector, capacity) == 8);
    struct NativeState { int* begin; int* end; int* capacity; };
    static_assert(sizeof(NativeState) == 24); // native mod state stays native
    auto* guest_slots = reinterpret_cast<GameVector*>(base + 0x10002400);
    guest_slots->begin = reinterpret_cast<int*>(base + 0x10002500);
    guest_slots->end = reinterpret_cast<int*>(base + 0x10002508);
    guest_slots->capacity = reinterpret_cast<int*>(base + 0x10002510);
    int* cursor = guest_slots->begin;
    assert(cursor != guest_slots->end);
    cursor += 2; assert(cursor == guest_slots->end);
    ++guest_slots->end; assert(guest_slots->end.address == 0x1000250c);
    assert(guest_slots->capacity.address == 0x10002510); // no adjacent pointer overwrite
    assert(sr_mod::guest_pointer_cast<int*>(0x10002500u) == guest_slots->begin.get());
    assert(!sr_mod::guest_pointer_cast<int*>(0u));
    int local=19;
    *reinterpret_cast<int*>(base+0x10002900)=27;
    Call::target=0x10001000;
    assert(Call::entry(&local,reinterpret_cast<const int*>(base+0x10002900),UINT64_C(0x9abcdef012345678),1.25f,-3)==UINT64_C(0xfedcba9876543210));
    assert(local==23 && scratch_allocations==1 && scratch_frees==1 && !scratch_live);
    void* allocated=sr_mod_malloc(4);
    assert(allocated==reinterpret_cast<void*>(base+0x10002800) && scratch_live);
    uint32_t allocated_guest=0;
    assert(sr_mod::encode_pointer(allocated,&allocated_guest) && allocated_guest==0x10002800);
    sr_mod_free(allocated);
    assert(!scratch_live && scratch_allocations==2 && scratch_frees==2);
    *reinterpret_cast<int*>(base+0x10002800)=31;
    allocated=sr_mod_calloc(1,4);
    assert(allocated && !*static_cast<int*>(allocated));
    sr_mod_free(allocated);
    assert(!sr_mod_malloc(0) && !sr_mod_malloc(size_t(UINT32_MAX)+1));
    assert(!sr_mod_calloc(SIZE_MAX,4) && !sr_mod_calloc(1,SIZE_MAX));
    unsigned saved_allocations=scratch_allocations;
    void* private_allocation=std::malloc(16);
    assert(private_allocation);
    sr_mod_free(private_allocation);
    sr_mod_free(nullptr);
    assert(scratch_allocations==saved_allocations && scratch_frees==saved_allocations);
    string_call_mode=true; StringCall::target=0x10001000;
    StringCall::entry(reinterpret_cast<void*>(base+0x10002900),"copied");
    assert(*reinterpret_cast<int*>(base+0x10002900)==57);
    assert(scratch_allocations==saved_allocations+1 && scratch_frees==saved_allocations+1 && !scratch_live);
    std::memcpy(reinterpret_cast<void*>(base+0x10002a00),"copied",7);
    StringCall::entry(reinterpret_cast<void*>(base+0x10002900),reinterpret_cast<const char*>(base+0x10002a00));
    assert(scratch_allocations==saved_allocations+1 && scratch_frees==saved_allocations+1 && !scratch_live);
    assert(munmap(mapping, size_t{1} << 32) == 0);
}
