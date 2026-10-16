#include "sr_mod_library.h"
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <dlfcn.h>
#include <sys/mman.h>
#include <sys/resource.h>

namespace {
constexpr uint32_t granule = 65536, low = 0x28000000, extent = 64 * 1024 * 1024;
uintptr_t window;
uint32_t cursor = low;
unsigned releases = 0;
unsigned stack_allocations = 0;
unsigned char permission[extent / granule]{};
struct Allocation { uint32_t address = 0, size = 0; bool live = false; };
Allocation allocations[512];
bool fail_allocation = false;
sr_mod_memory_backend backend{};
uint32_t allocate_aligned(uint64_t alignment, uint64_t size) {
    if (fail_allocation || !alignment || (alignment & (alignment - 1)) || !size) return 0;
    uint64_t address = (uint64_t(cursor) + alignment - 1) & ~(alignment - 1);
    uint64_t capacity = (size + granule - 1) & ~uint64_t(granule - 1);
    if (address > uint64_t(low) + extent || capacity > uint64_t(low) + extent - address) return 0;
    Allocation* selected = nullptr;
    for (auto& allocation : allocations)
        if (!allocation.live && allocation.size >= capacity && allocation.address % alignment == 0) {
            selected = &allocation; address = allocation.address; capacity = allocation.size; break;
        }
    if (!selected) {
        for (auto& allocation : allocations)
            if (!allocation.address) { selected = &allocation; break; }
        if (!selected) return 0;
        selected->address = static_cast<uint32_t>(address);
        selected->size = static_cast<uint32_t>(capacity);
        cursor = static_cast<uint32_t>(address + capacity);
    }
    selected->live = true;
    assert(mprotect(reinterpret_cast<void*>(window + address), capacity, PROT_READ | PROT_WRITE) == 0);
    for (uint64_t page = address; page < address + capacity; page += granule)
        permission[(page - low) / granule] = PROT_READ | PROT_WRITE;
    if (size == 1024 * 1024 + 2 * granule) ++stack_allocations;
    return static_cast<uint32_t>(address);
}
uint32_t allocate(uint64_t size) { return allocate_aligned(16, size); }
void release(uint32_t address) {
    for (auto& allocation : allocations)
        if (allocation.address == address && allocation.live) {
            allocation.live = false; ++releases; return;
        }
    assert(false);
}
uint32_t reallocate(uint32_t, uint64_t) { return 0; }
int check_range(uint32_t address, uint32_t size, int required) {
    if (!size || address < low || uint64_t(address) + size > uint64_t(low) + extent) return 0;
    for (uint64_t page = (address - low) / granule;
         page <= (uint64_t(address) + size - 1 - low) / granule; ++page)
        if ((permission[page] & required) != required) return 0;
    return 1;
}
int readable(uint32_t address, uint32_t size) { return check_range(address, size, PROT_READ); }
int writable(uint32_t address, uint32_t size) { return check_range(address, size, PROT_READ | PROT_WRITE); }
int commit(uint32_t start, uint32_t end, int protection) {
    assert(start >= low && start < end && end <= low + extent && start % granule == 0 && end % granule == 0);
    if (mprotect(reinterpret_cast<void*>(window + start), end - start, protection)) return errno;
    for (uint32_t page = start; page < end; page += granule) permission[(page - low) / granule] = protection;
    return 0;
}
int release_pages(uint32_t start, uint32_t end) {
    void* address = reinterpret_cast<void*>(window + start);
    if (mmap(address, end - start, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != address)
        return errno;
    return commit(start, end, PROT_NONE);
}
}
int main(int argc, char** argv) {
    assert(argc == 2);
    rlimit core_limit{0, 0}; assert(setrlimit(RLIMIT_CORE, &core_limit) == 0);
    void* mapping = mmap(nullptr, (size_t{1} << 32) + granule, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    assert(mapping != MAP_FAILED);
    window = (reinterpret_cast<uintptr_t>(mapping) + granule - 1) & ~uintptr_t(granule - 1);
    backend = {sizeof(backend), granule, reinterpret_cast<void*>(window), allocate, allocate_aligned,
               reallocate, release, readable, writable, commit, release_pages};
    sr_mod_library loaded{};
    auto invalid = backend; invalid.granule = 4096;
    assert(sr_mod_library_load(argv[1], &invalid, &loaded) == EINVAL);
    fail_allocation = true;
    assert(sr_mod_library_load(argv[1], &backend, &loaded) == ENOMEM && !loaded.handle);
    fail_allocation = false;
    int error = sr_mod_library_load(argv[1], &backend, &loaded);
    if (error) { std::fprintf(stderr, "native_host_load error=%d detail=%s\n", error, dlerror()); return 1; }
    auto bind = reinterpret_cast<int (*)(const sr_mod_memory_backend*)>(dlsym(loaded.handle, "sr_mod_fixture_bind"));
    auto run = reinterpret_cast<int (*)()>(dlsym(loaded.handle, "sr_mod_fixture_run"));
    assert(bind && run && !bind(&backend) && !run());
    assert(stack_allocations == 1);
    // Existing-image lookup must reject, rather than silently accept storage
    // outside the newly allocated extent. Its rejected extent is reclaimed.
    unsigned before = releases;
    sr_mod_library duplicate{};
    assert(sr_mod_library_load(argv[1], &backend, &duplicate) == EEXIST && !duplicate.handle);
    assert(releases == before + 1);
    assert(!dlsym(loaded.handle, "_Znwm")); // Private new cannot interpose other libraries.
    std::printf("native_host=PASS callbacks=10000 stack_allocations=1 storage=global,literal,stack,heap fallback=rejected\n");
    // The admitted DSO/window and TLS stacks retain process lifetime.
}
