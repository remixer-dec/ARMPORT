#include "modframework/elf_loader.h"
#include <cassert>
#include <cstring>
#include <iostream>
#include <cstdint>
#include <sys/mman.h>
#include <unistd.h>

namespace {
uintptr_t window_base;
unsigned allocations=0, releases=0;
bool reject_allocation=false, reject_protection=false;
void* window_allocate(size_t size) {
    if (reject_allocation) return nullptr;
    assert(size && size%65536==0 && size<=1024*1024 && !allocations);
    ++allocations;
    void* pointer=reinterpret_cast<void*>(window_base+0x28000000);
    assert(mprotect(pointer,size,PROT_READ|PROT_WRITE)==0);
    return pointer;
}
int window_protect(void* pointer,size_t size,int protection) {
    if (reject_protection) return -1;
    assert((protection & (PROT_WRITE|PROT_EXEC)) != (PROT_WRITE|PROT_EXEC));
    return mprotect(pointer,size,protection);
}
void window_release(void* pointer,size_t size) {
    assert(mprotect(pointer,size,PROT_READ|PROT_WRITE)==0);
    ++releases;
}
}

extern "C" uint64_t external_add(uint64_t value) { return value + 17; }
extern "C" uint64_t loader_entry(uint64_t);

void* resolve(const char* symbol, void*) {
    return !std::strcmp(symbol, "external_add") ? reinterpret_cast<void*>(&external_add) : nullptr;
}
int main(int argc, char** argv) {
    assert(argc == 2 || argc==3);
    const bool in_window=argc==3;
    modframework::ImageMemoryServices services{65536,window_allocate,window_protect,window_release};
    if (in_window) {
        void* raw=mmap(nullptr,(size_t{1}<<32)+65536,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
        assert(raw!=MAP_FAILED);
        window_base=(reinterpret_cast<uintptr_t>(raw)+65535)&~uintptr_t(65535);
        reject_allocation=!std::strcmp(argv[2],"allocation-failure");
        reject_protection=!std::strcmp(argv[2],"permission-failure");
    }
    std::string error;
    auto object = modframework::LoadedElf::load(argv[1], resolve, nullptr, &error,in_window ? &services : nullptr);
    if (!object) {
        assert(!reject_allocation || (allocations==0 && releases==0));
        assert(!reject_protection || (allocations==1 && releases==1));
        std::cout << "REJECT " << error << '\n'; return 2;
    }
    auto entry = reinterpret_cast<uint64_t (*)(uint64_t)>(object->find_symbol("loader_entry"));
    auto counter = object->find_symbol("loader_counter");
    auto constant = object->find_symbol("loader_ro");
    assert(entry && counter && constant);
    assert(object->contains_executable_address(reinterpret_cast<void*>(entry)));
    assert(!object->contains_writable_range(reinterpret_cast<void*>(entry), 4));
    assert(object->contains_writable_range(counter, 8));
    assert(!object->contains_executable_address(counter));
    assert(object->contains_readable_range(constant, 8));
    assert(!object->contains_writable_range(constant, 8));
    if (in_window) {
        assert(reinterpret_cast<uintptr_t>(counter)>window_base && reinterpret_cast<uintptr_t>(counter)-window_base<UINT32_MAX);
        assert(reinterpret_cast<uintptr_t>(constant)>window_base && reinterpret_cast<uintptr_t>(constant)-window_base<UINT32_MAX);
    }
    for (uint64_t value : {0ull, 1ull, 65535ull, 0x100000003ull, 0xffffffffffffffffull})
        assert(entry(value) == loader_entry(value));
    object.reset();
    if (in_window) assert(allocations==1 && releases==1);
    std::cout << "PASS source_linked_and_loaded=5 permissions=RX_R_RW window=" << in_window << '\n';
}
