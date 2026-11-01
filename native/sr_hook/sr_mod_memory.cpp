#include "sr_mod_memory.h"
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

namespace {
sr_mod_memory_backend memory{};
std::atomic<bool> ready{false};
std::mutex binding_mutex;
constexpr size_t stack_bytes = 1024u * 1024u;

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
__attribute__((no_sanitize("safe-stack"))) void dispose(Stack& stack) {
    if (!stack.allocation) return;
    // Restore both guards before returning the exclusively owned extent to
    // the heap. Its next owner must never inherit inaccessible cached pages.
    if (memory.commit(stack.allocation, stack.allocation+stack.size, 3)) std::abort();
    memory.release_allocation(stack.allocation);
    stack = {};
}
__attribute__((no_sanitize("safe-stack"))) int prepare(Stack& stack) {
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
extern "C" uintptr_t sr_mod_memory_window() {
    return ready.load(std::memory_order_acquire) ? reinterpret_cast<uintptr_t>(memory.window) : 0;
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

// Mod code (built-ins, framework, packages) is built for ARM64 with
// -fsanitize=safe-stack -mllvm -safestack-use-pointer-address: each local
// whose address may escape lives on a per-thread "unsafe" stack, which this
// file places inside the game window so the game can address it, while sp
// never leaves the thread's own stack. System libraries and ART check sp
// against that stack (Android 16+ attaches a GL thread to the JVM while it
// waits for a buffer), so mod code must never switch sp itself.
// Before the window is bound the unsafe stack is native memory. Afterwards
// every new frame starts in the window stack: each safe-stack frame keeps its
// own base and restores the pointer it found on return, so frames still live
// on the native stack stay valid and the pointer returns to them in order.
namespace {
struct UnsafeStack {
    uintptr_t pointer = 0;  // read and written by every safe-stack prologue and epilogue
    Stack window{};
    void* native = nullptr;  // pre-binding stack: guard page + stack_bytes
};
pthread_key_t unsafe_key;
pthread_once_t unsafe_once = PTHREAD_ONCE_INIT;
// Keeps pthread_once off the per-call path. The fast path uses only builtins
// and always-inline helpers: under -fsanitize=safe-stack clang never inlines
// a safe-stack function (std::atomic members, plain helpers) into this
// no_sanitize one, which made it three calls instead of one.
bool unsafe_key_ready = false;
size_t native_extent() { return stack_bytes+static_cast<size_t>(sysconf(_SC_PAGESIZE)); }
__attribute__((no_sanitize("safe-stack"), always_inline)) inline bool in_window(const UnsafeStack& state) {
    return state.pointer-state.window.low-1 < stack_bytes;  // (low, high]
}
__attribute__((no_sanitize("safe-stack"))) void release_unsafe_stack(void* pointer) {
    auto* state = static_cast<UnsafeStack*>(pointer);
    dispose(state->window);
    if (state->native) munmap(state->native, native_extent());
    std::free(state);
}
__attribute__((no_sanitize("safe-stack"))) void create_unsafe_key() {
    if (pthread_key_create(&unsafe_key, release_unsafe_stack)) std::abort();
    __atomic_store_n(&unsafe_key_ready, true, __ATOMIC_RELEASE);
}
__attribute__((no_sanitize("safe-stack"))) UnsafeStack* unsafe_stack_slow(UnsafeStack* state) {
    if (!state) {
        pthread_once(&unsafe_once, create_unsafe_key);
        state = static_cast<UnsafeStack*>(std::calloc(1, sizeof(UnsafeStack)));
        if (!state || pthread_setspecific(unsafe_key, state)) std::abort();
    }
    if (sr_mod_memory_ready()) {
        const int saved_errno = errno;
        const bool prepared = prepare(state->window) == 0;
        errno = saved_errno;
        // Outside the window stack no frame of it is live.
        if (prepared) {
            if (!in_window(*state)) state->pointer = state->window.high;
            return state;
        }
    }
    if (!state->native) {
        void* mapping = mmap(nullptr, native_extent(), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (mapping == MAP_FAILED || mprotect(mapping, native_extent()-stack_bytes, PROT_NONE)) std::abort();
        state->native = mapping;
        state->pointer = reinterpret_cast<uintptr_t>(mapping)+native_extent();
    }
    return state;
}
}
extern "C" __attribute__((no_sanitize("safe-stack"))) void** __safestack_pointer_address() {
    auto* state = __atomic_load_n(&unsafe_key_ready, __ATOMIC_ACQUIRE)
        ? static_cast<UnsafeStack*>(pthread_getspecific(unsafe_key)) : nullptr;
    if (__builtin_expect(!state || !in_window(*state), 0)) state = unsafe_stack_slow(state);
    return reinterpret_cast<void**>(&state->pointer);
}
