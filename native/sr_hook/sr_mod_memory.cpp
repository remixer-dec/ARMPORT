#include "sr_mod_memory.h"
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <sys/mman.h>

extern "C" void sr_mod_native_stack_call(void (*)(void*), void*, void*);
namespace {
sr_mod_memory_backend memory{};
std::atomic<bool> ready{false};
std::mutex binding_mutex;
constexpr size_t stack_bytes = 1024u * 1024u;
constexpr size_t maximum_stacks = 8;

bool address_of(const void* pointer, uint32_t* address) {
    uintptr_t base = reinterpret_cast<uintptr_t>(memory.window);
    uintptr_t value = reinterpret_cast<uintptr_t>(pointer);
    if (!pointer || value <= base || value-base > UINT32_MAX) return false;
    *address = static_cast<uint32_t>(value-base);
    return true;
}
void* pointer_at(uint32_t address, size_t size) {
    if (!address || size > UINT32_MAX || uint64_t(address)+size > UINT64_C(0x100000000) ||
        !memory.readable(address, static_cast<uint32_t>(size)) ||
        !memory.writable(address, static_cast<uint32_t>(size))) return nullptr;
    return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(memory.window)+address);
}
struct Stack {
    uint32_t allocation = 0, size = 0;
    uintptr_t low = 0, high = 0;
};
void dispose(Stack& stack) {
    if (!stack.allocation) return;
    // Restore both guards before returning the exclusively owned extent to
    // the heap. Its next owner must never inherit inaccessible cached pages.
    if (memory.commit(stack.allocation, stack.allocation+stack.size, 3)) std::abort();
    memory.release_allocation(stack.allocation);
    stack = {};
}
struct ThreadStacks {
    Stack stacks[maximum_stacks]{};
    size_t depth = 0;
    int active = -1;
    ~ThreadStacks() { for (auto& stack : stacks) dispose(stack); }
};
thread_local ThreadStacks thread_stacks;

int prepare(Stack& stack) {
    if (stack.allocation) return 0;
    const uint32_t size = static_cast<uint32_t>(stack_bytes+2*memory.granule);
    uint32_t allocation = memory.aligned_allocate(memory.granule, size);
    if (!allocation) return ENOMEM;
    if (allocation % memory.granule || uint64_t(allocation)+size > UINT32_MAX ||
        !pointer_at(allocation, size)) {
        memory.release_allocation(allocation);
        return EINVAL;
    }
    stack.allocation=allocation; stack.size=size;
    if (memory.release_pages(allocation, allocation+memory.granule) ||
        memory.release_pages(allocation+size-memory.granule, allocation+size)) {
        dispose(stack);
        return ENOMEM;
    }
    stack.low=reinterpret_cast<uintptr_t>(memory.window)+allocation+memory.granule;
    stack.high=reinterpret_cast<uintptr_t>(memory.window)+allocation+size-memory.granule;
    return 0;
}
}

extern "C" int sr_mod_memory_bind(const sr_mod_memory_backend* backend) {
    if (!backend || backend->struct_size != sizeof(*backend) ||
        backend->granule != 65536 || !backend->window ||
        reinterpret_cast<uintptr_t>(backend->window) > UINTPTR_MAX-UINT64_C(0x100000000) ||
        reinterpret_cast<uintptr_t>(backend->window) % backend->granule ||
        !backend->allocate || !backend->aligned_allocate || !backend->reallocate ||
        !backend->release_allocation || !backend->readable || !backend->writable ||
        !backend->commit || !backend->release_pages) return EINVAL;
    std::lock_guard<std::mutex> lock(binding_mutex);
    if (ready.load(std::memory_order_relaxed)) return EALREADY;
    memory=*backend;
    ready.store(true, std::memory_order_release);
    return 0;
}
extern "C" int sr_mod_memory_ready() { return ready.load(std::memory_order_acquire); }
extern "C" void* sr_mod_memory_allocate(size_t size, size_t alignment) {
    if (!sr_mod_memory_ready()) { errno=ENODEV; return nullptr; }
    if (!size) size=1;
    if (size>UINT32_MAX || !alignment || (alignment & (alignment-1)) || alignment > (size_t{1}<<31)) {
        errno=ENOMEM; return nullptr;
    }
    uint32_t address=alignment<=16 ? memory.allocate(size) : memory.aligned_allocate(alignment, size);
    if (!address) return nullptr;
    void* pointer=pointer_at(address, size);
    if (!pointer || reinterpret_cast<uintptr_t>(pointer) % alignment) {
        memory.release_allocation(address); errno=EFAULT; return nullptr;
    }
    return pointer;
}
extern "C" void* sr_mod_memory_reallocate(void* pointer, size_t size) {
    if (!sr_mod_memory_ready()) { errno=ENODEV; return nullptr; }
    if (!pointer) return sr_mod_memory_allocate(size, 16);
    uint32_t address;
    if (!address_of(pointer, &address)) { errno=EINVAL; return nullptr; }
    if (size>UINT32_MAX) { errno=ENOMEM; return nullptr; }
    uint32_t replacement=memory.reallocate(address, size);
    if (!size || !replacement) return nullptr;
    void* result=pointer_at(replacement, size);
    if (!result) std::abort(); // Never publish an allocator-contract violation.
    return result;
}
extern "C" int sr_mod_memory_free(void* pointer) {
    if (!pointer) return 1;
    if (!sr_mod_memory_ready()) return 0;
    uint32_t address;
    if (!address_of(pointer, &address)) return 0;
    memory.release_allocation(address); return 1;
}
extern "C" void* sr_mod_image_allocate(size_t size) {
    if (!sr_mod_memory_ready() || !size || size%memory.granule) { errno=EINVAL; return nullptr; }
    return sr_mod_memory_allocate(size,memory.granule);
}
extern "C" int sr_mod_image_protect(void* pointer, size_t size, int protection) {
    if (!sr_mod_memory_ready()) return ENODEV;
    uint32_t address;
    if (!address_of(pointer,&address) || address%memory.granule || !size ||
        size%memory.granule || size>UINT32_MAX-address ||
        (protection!=PROT_NONE && protection!=PROT_READ &&
         protection!=(PROT_READ|PROT_WRITE) && protection!=(PROT_READ|PROT_EXEC))) return EINVAL;
    int error=memory.commit(address,address+static_cast<uint32_t>(size),protection & (PROT_READ|PROT_WRITE));
    if (error) return error;
    if ((protection & PROT_EXEC) && mprotect(pointer,size,protection)) return errno ? errno : EACCES;
    return 0;
}
extern "C" void sr_mod_image_release(void* pointer, size_t size) {
    if (sr_mod_image_protect(pointer,size,PROT_READ|PROT_WRITE) || !sr_mod_memory_free(pointer)) std::abort();
}
extern "C" int sr_mod_native_run(void (*callback)(void*), void* argument) {
    if (!callback) return EINVAL;
    if (!sr_mod_memory_ready()) return ENODEV;
    auto& state=thread_stacks;
    unsigned char marker;
    uintptr_t caller_stack=reinterpret_cast<uintptr_t>(&marker);
    if (state.active>=0) {
        const auto& current=state.stacks[state.active];
        if (caller_stack>=current.low && caller_stack<current.high) {
            callback(argument); return 0;
        }
    }
    if (state.depth==maximum_stacks) return EOVERFLOW;
    size_t slot=state.depth;
    const int saved_errno=errno;
    int error=prepare(state.stacks[slot]);
    if (error) return error;
    ++state.depth;
    const int previous_active=state.active;
    state.active=static_cast<int>(slot);
    errno=saved_errno;
    sr_mod_native_stack_call(callback, argument, reinterpret_cast<void*>(state.stacks[slot].high));
    state.active=previous_active;
    --state.depth;
    return 0;
}
extern "C" void sr_mod_native_execute(void (*callback)(void*), void* argument) {
    if (sr_mod_native_run(callback, argument)) std::abort();
}
