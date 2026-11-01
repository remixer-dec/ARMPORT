#include "sr_mod_memory.h"
#include "sr_mod_call.hpp"
#include "guest_call4_mock.hpp"
#include "modding/callbacks.h"
#include <algorithm>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <signal.h>
#include <string>
#include <thread>
#include <time.h>
#include <vector>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
constexpr uint32_t granule=65536, arena_low=0x28000000, arena_size=64*1024*1024;
uintptr_t base;
struct Allocation { uint32_t address=0, capacity=0, requested=0; bool live=false; };
Allocation allocations[512];
std::mutex allocator_mutex;
uint32_t cursor=arena_low;
bool fail_allocate=false;
std::atomic<unsigned> stack_allocations{0}, stack_frees{0};
std::atomic<unsigned char> permissions[arena_size/granule]{};
uint32_t retained_guest=0;
constexpr uint32_t stack_extent=1024*1024+2*granule;
bool guest_pointer(const void* pointer) {
    uintptr_t value=reinterpret_cast<uintptr_t>(pointer);
    return value>=base+arena_low && value<base+arena_low+arena_size;
}
uint32_t aligned_allocate(uint64_t alignment, uint64_t size) {
    std::lock_guard<std::mutex> lock(allocator_mutex);
    if (fail_allocate || !size || size>arena_size || !alignment || (alignment & (alignment-1))) return 0;
    uint64_t capacity=(size+granule-1)&~uint64_t(granule-1);
    Allocation* result=nullptr;
    for (auto& allocation: allocations)
        if (!allocation.live && allocation.capacity>=capacity && allocation.address%alignment==0) {
            result=&allocation; break;
        }
    if (!result) {
        for (auto& allocation: allocations)
            if (!allocation.address) { result=&allocation; break; }
        uint64_t address=(uint64_t(cursor)+alignment-1)&~(alignment-1);
        if (!result || address+capacity>uint64_t(arena_low)+arena_size) return 0;
        result->address=static_cast<uint32_t>(address);
        result->capacity=static_cast<uint32_t>(capacity);
        cursor=static_cast<uint32_t>(address+capacity);
    }
    result->requested=static_cast<uint32_t>(size); result->live=true;
    assert(mprotect(reinterpret_cast<void*>(base+result->address),result->capacity,PROT_READ|PROT_WRITE)==0);
    for (uint32_t address=result->address;address<result->address+result->capacity;address+=granule)
        permissions[(address-arena_low)/granule].store(PROT_READ|PROT_WRITE);
    if (size==stack_extent) ++stack_allocations;
    return result->address;
}
uint32_t allocate(uint64_t size) { return aligned_allocate(16,size); }
void release(uint32_t address) {
    std::lock_guard<std::mutex> lock(allocator_mutex);
    for (auto& allocation: allocations)
        if (allocation.address==address && allocation.live) {
            if (allocation.requested==stack_extent) ++stack_frees;
            allocation.live=false; return;
        }
    std::abort();
}
uint32_t reallocate(uint32_t address, uint64_t size) {
    if (!size) { release(address); return 0; }
    uint32_t old_size=0;
    {
        std::lock_guard<std::mutex> lock(allocator_mutex);
        for (auto& allocation: allocations)
            if (allocation.address==address && allocation.live) old_size=allocation.requested;
    }
    assert(old_size);
    uint32_t next=allocate(size);
    if (!next) return 0;
    std::memcpy(reinterpret_cast<void*>(base+next),reinterpret_cast<void*>(base+address),
                std::min<uint64_t>(old_size,size));
    release(address); return next;
}
int readable(uint32_t address,uint32_t size) {
    if (!size || address<arena_low || uint64_t(address)+size>uint64_t(arena_low)+arena_size) return 0;
    for (uint64_t page=(address-arena_low)/granule;page<=(uint64_t(address)+size-1-arena_low)/granule;++page)
        if (!(permissions[page].load() & PROT_READ)) return 0;
    return 1;
}
int writable(uint32_t address,uint32_t size) {
    if (!readable(address,size)) return 0;
    for (uint64_t page=(address-arena_low)/granule;page<=(uint64_t(address)+size-1-arena_low)/granule;++page)
        if (!(permissions[page].load() & PROT_WRITE)) return 0;
    return 1;
}
int commit(uint32_t low,uint32_t high,int protection) {
    assert((protection==0 || protection==1 || protection==3) && low%granule==0 && high%granule==0);
    int error=mprotect(reinterpret_cast<void*>(base+low),high-low,protection);
    if (!error) for (uint32_t address=low;address<high;address+=granule)
        permissions[(address-arena_low)/granule].store(static_cast<unsigned char>(protection));
    return error;
}
int release_pages(uint32_t low,uint32_t high) {
    assert(low%granule==0 && high%granule==0);
    return commit(low,high,PROT_NONE);
}
// Safe-stack build: escaping locals live in the window, sp never does. A
// local escapes when its address reaches code the compiler cannot see, as a
// game call or a hook's original does; a plain comparison is not an escape.
bool guest_local(const volatile void* pointer) { return guest_pointer(const_cast<const void*>(pointer)); }
bool (*volatile escape)(const volatile void*)=guest_local;
bool native_frame() { return !guest_pointer(__builtin_frame_address(0)); }
__attribute__((noinline)) int nested(int input) {
    volatile unsigned char local[32]{};
    assert(escape(local));
    assert(native_frame());
    return input+3;
}
__attribute__((noinline)) bool pre_binding_local() {
    volatile unsigned char local[32]{};
    return !escape(local);
}
struct CallTag {};
using DirectCall=sr_mod::GuestCall<void (*)(char*,const char*),CallTag,32,0>;
void direct_call() {
    char stack_buffer[32]="native stack";
    std::string value="value";
    DirectCall::target=0x10001000;
    DirectCall::entry(stack_buffer,value.c_str());
    assert(std::strcmp(stack_buffer,"changed")==0);
    auto* heap_buffer=new char[32];
    std::strcpy(heap_buffer,"native stack");
    DirectCall::entry(heap_buffer,value.c_str());
    assert(retained_guest==reinterpret_cast<uintptr_t>(heap_buffer)-base);
    // The exact allocation survives the adapter's return; no staged copy
    // is freed while the game may still retain its pointer.
}
uint64_t callback(int integer, double scalar, void* pointer) {
    volatile unsigned char local[32]{};
    assert(escape(local) && native_frame());
    assert(integer==-7 && scalar==1.25 && pointer==reinterpret_cast<void*>(uintptr_t{0x123456789}));
    // Both small-string inline storage and library-allocated large strings
    // must be usable by the game, without guessing a particular callee's span.
    std::string small="small", large(4096,'x');
    assert(escape(small.c_str()) && escape(large.c_str()));
    assert(modding::invoke_callback(nested,4)==7);
    errno=ERANGE;
    return UINT64_C(0xfedcba9876543210);
}
char* returned_allocation(int value) {
    auto* result=new char[8];
    std::memcpy(result,&value,sizeof(value)); return result;
}
using AllocationHook=sr_mod::NativeHook<&returned_allocation>;
// The commonest hook shape (Party::tick(void*, float)): its per-call cost
// through the adapter is the bridge's fixed cost.
uint32_t trivial_replacement(void* object, float seconds) {
    return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(object) & 0xff) + (seconds > 0 ? 1 : 0);
}
using TrivialHook=sr_mod::NativeHook<&trivial_replacement>;
template<class Call> double per_call_ns(Call call) {
    constexpr unsigned calls=1000000;
    double best=0;
    for (int round=0;round<5;++round) {
        timespec start{}, end{};
        clock_gettime(CLOCK_MONOTONIC,&start);
        for (unsigned i=0;i<calls;++i) call(i);
        clock_gettime(CLOCK_MONOTONIC,&end);
        const double ns=(double(end.tv_sec-start.tv_sec)*1e9+double(end.tv_nsec-start.tv_nsec))/calls;
        if (!round || ns<best) best=ns;
    }
    return best;
}
double core_hook_ns() {
    constexpr unsigned calls=1000000;
    uint32_t seconds; const float value=0.5f; std::memcpy(&seconds,&value,sizeof(seconds));
    double best=0;
    for (int round=0;round<5;++round) {
        timespec start{}, end{};
        clock_gettime(CLOCK_MONOTONIC,&start);
        uint64_t sum=0;
        for (unsigned i=0;i<calls;++i) sum+=TrivialHook::entry(arena_low+(i&0xf0),seconds,0,0);
        clock_gettime(CLOCK_MONOTONIC,&end);
        assert(sum>=calls);
        const double ns=(double(end.tv_sec-start.tv_sec)*1e9+double(end.tv_nsec-start.tv_nsec))/calls;
        if (!round || ns<best) best=ns;
    }
    return best;
}
void crash_guard(void* pointer) { *static_cast<volatile char*>(pointer)=1; }
void expect_fault(void* pointer) {
    pid_t child=fork(); assert(child>=0);
    if (!child) { crash_guard(pointer); _exit(0); }
    int status; assert(waitpid(child,&status,0)==child);
    assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGSEGV);
}
}

int main(int argc,char** argv) {
    const bool faults=argc==1;
    assert(faults || (argc==2 && std::strcmp(argv[1],"--no-faults")==0));
    rlimit core_limit{0,0}; assert(setrlimit(RLIMIT_CORE,&core_limit)==0);
    void* outside=::operator new(48);
    assert(!sr_mod_memory_ready());
    assert(pre_binding_local()); // Native unsafe stack until the window is bound.
    size_t length=(size_t{1}<<32)+granule;
    void* mapping=mmap(nullptr,length,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    assert(mapping!=MAP_FAILED);
    base=(reinterpret_cast<uintptr_t>(mapping)+granule-1)&~uintptr_t(granule-1);
    sr_mod_memory_backend backend{sizeof(backend),granule,reinterpret_cast<void*>(base),
        allocate,aligned_allocate,reallocate,release,readable,writable,commit,release_pages};
    auto bad=backend; bad.granule/=2;
    assert(sr_mod_memory_bind(&bad)==EINVAL);
    bad=backend; bad.reallocate=nullptr;
    assert(sr_mod_memory_bind(&bad)==EINVAL);
    assert(sr_mod_memory_bind(&backend)==0);
    assert(sr_mod_memory_bind(&backend)==EALREADY);
    ::operator delete(outside); // Pre-binding native allocations stay valid.
    void* zero=::operator new(0,std::nothrow);
    assert(zero && guest_pointer(zero)); ::operator delete(zero);
    struct alignas(128) Private { void* pointer; uint64_t value; };
    static_assert(sizeof(void*)==8);
    auto* aligned=new(std::nothrow) Private{};
    assert(aligned && guest_pointer(aligned) && reinterpret_cast<uintptr_t>(aligned)%128==0);
    aligned->pointer=reinterpret_cast<void*>(uintptr_t{0x123456789});
    assert(aligned->pointer==reinterpret_cast<void*>(uintptr_t{0x123456789}));
    delete aligned;
    void* data=sr_mod_memory_allocate(16,16); assert(data);
    std::memcpy(data,"preserve",9);
    fail_allocate=true;
    assert(!sr_mod_memory_reallocate(data,128) && std::strcmp(static_cast<char*>(data),"preserve")==0);
    assert(!::operator new(64,std::nothrow));
    fail_allocate=false;
    data=sr_mod_memory_reallocate(data,128);
    assert(data && std::strcmp(static_cast<char*>(data),"preserve")==0);
    assert(!sr_mod_memory_reallocate(data,0));
    assert(!sr_mod_memory_allocate(SIZE_MAX,16));
    assert(!sr_mod_memory_allocate(4,3));
    assert(!sr_mod_memory_reallocate(&backend,16));
    assert(!sr_mod_memory_free(&backend));
    void* image=sr_mod_image_allocate(3*granule); assert(image);
    uint32_t image_guest=static_cast<uint32_t>(reinterpret_cast<uintptr_t>(image)-base);
    assert(sr_mod_image_protect(image,granule,PROT_READ|PROT_EXEC)==0);
    assert(sr_mod_image_protect(static_cast<char*>(image)+granule,granule,PROT_READ)==0);
    assert(readable(image_guest,2*granule) && !writable(image_guest,2*granule));
    assert(writable(image_guest+2*granule,granule));
    assert(sr_mod_image_protect(image,granule,PROT_READ|PROT_WRITE|PROT_EXEC)==EINVAL);
    assert(sr_mod_image_protect(static_cast<char*>(image)+1,granule,PROT_READ)==EINVAL);
    sr_mod_image_release(image,3*granule);
    assert(writable(image_guest,3*granule)); // The allocator's next owner gets restored pages.
    errno=EDOM;
    assert(modding::invoke_callback(callback,-7,1.25,reinterpret_cast<void*>(uintptr_t{0x123456789}))==UINT64_C(0xfedcba9876543210));
    assert(errno==ERANGE && stack_allocations==1);
    for (unsigned i=0;i<10000;++i) assert(modding::invoke_callback(nested,4)==7);
    assert(stack_allocations==1); // One unsafe stack per thread, kept across calls.
    modding::invoke_callback(direct_call);
    assert(std::strcmp(reinterpret_cast<char*>(base+retained_guest),"changed")==0);
    delete[] reinterpret_cast<char*>(base+retained_guest);
    uint32_t returned_guest=static_cast<uint32_t>(AllocationHook::entry(19,0,0,0));
    assert(returned_guest && *reinterpret_cast<int*>(base+returned_guest)==19);
    delete[] reinterpret_cast<char*>(base+returned_guest);
    uint32_t stack_address=0;
    for (auto& allocation: allocations)
        if (allocation.live && allocation.requested==stack_extent) stack_address=allocation.address;
    assert(stack_address);
    if (faults) {
        expect_fault(reinterpret_cast<void*>(base+stack_address));
        expect_fault(reinterpret_cast<void*>(base+stack_address+stack_extent-1));
    }
    const double hook_ns=core_hook_ns();
    const double unsafe_stack_ns=per_call_ns([](unsigned) { (void)*static_cast<void* volatile*>(__safestack_pointer_address()); });
    std::thread one([] { assert(modding::invoke_callback(nested,1)==4); });
    std::thread two([] { assert(modding::invoke_callback(nested,2)==5); });
    one.join(); two.join();
    assert(stack_allocations==3 && stack_frees==2);
    std::printf("native_memory=PASS stack_reuse=10000 guards=%u thread_cleanup=2 pointer_bytes=8 core_hook_ns=%.1f unsafe_stack_ns=%.1f\n",
                faults?2u:0u,hook_ns,unsafe_stack_ns);
    // Main-thread TLS cleanup follows main; keep its process-lifetime backend
    // and window alive until then. The OS releases the reservation on exit.
}

extern "C" void* sr_rt_window_base() { return reinterpret_cast<void*>(base); }
extern "C" int sr_rt_window_readable(uint32_t address,uint32_t size) { return readable(address,size); }
extern "C" int sr_rt_window_writable(uint32_t address,uint32_t size) { return writable(address,size); }
extern "C" int sr_rt_call_guest(sr_guest_call* call) {
    assert(call->target==0x10001000 && call->stack_argument_count==0);
    auto* data=reinterpret_cast<char*>(base+call->arguments[0]);
    auto* value=reinterpret_cast<char*>(base+call->arguments[1]);
    assert(guest_pointer(data) && guest_pointer(value));
    assert(std::strcmp(data,"native stack")==0 && std::strcmp(value,"value")==0);
    std::strcpy(data,"changed"); retained_guest=call->arguments[0]; return SR_CALL_OK;
}
