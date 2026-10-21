#include "sr_mod_resource_abi.hpp"
#include "stack_batch_fixture.hpp"
#include "sr_mod_call.hpp"
#include <cassert>
#include <cstdio>
#include <thread>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
void* display=reinterpret_cast<void*>(uintptr_t{0x123456789abc});
void* surface=reinterpret_cast<void*>(uintptr_t{0x987654321abc});
alignas(16) unsigned char window[128]{};
uint32_t dt,st,stack[8]{};
void* context() { return reinterpret_cast<void*>(uintptr_t{0x1234}); }
void* resolve(sr_marshal_frame* frame,uint32_t token,uint32_t kind) {
    void* result=sr_marshal_handle_resolve(token,static_cast<sr_marshal_handle_kind>(kind));
    if (!result) frame->status=1;
    return result;
}
uint32_t create(sr_marshal_frame* frame,void* host,uint32_t kind,uint32_t lifetime) {
    auto result=sr_marshal_handle_create(host,static_cast<sr_marshal_handle_kind>(kind),static_cast<sr_marshal_lifetime>(lifetime));
    if (!result) frame->status=1;
    return result;
}
int close_file(void*) { return 0; }
template<class F> void rejects(F f) {
    auto child=fork(); assert(child>=0);
    if (!child) { const rlimit limit{0,0}; setrlimit(RLIMIT_CORE,&limit); f(); _exit(0); }
    int status; assert(waitpid(child,&status,0)==child);
    assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGABRT);
}
int source(void* d,void* s,int value,double gain,uint64_t wide,const char* pointer) {
    assert(d==display && s==surface && pointer==reinterpret_cast<char*>(window+16));
    return value+static_cast<int>(gain)+static_cast<int>(wide>>32);
}
using Mixed=sr_mod::ResourceCoreCodec<SR_HANDLE_INVALID,SR_HANDLE_EGL_DISPLAY,SR_HANDLE_EGL_SURFACE,
    SR_HANDLE_INVALID,SR_HANDLE_INVALID,SR_HANDLE_INVALID,SR_HANDLE_INVALID>;
struct MixedTag {};
using Call=sr_mod::ResourceGuestCall<int (*)(void*,void*,int,double,uint64_t,const char*),MixedTag,Mixed,0,0,0,0,0,1>;
using Hook=sr_mod::NativeHook<&source,MixedTag,Mixed>;
using Resources=sr_mod::ResourceCoreCodec<SR_HANDLE_EGL_SURFACE,SR_HANDLE_EGL_DISPLAY,SR_HANDLE_EGL_SURFACE>;
struct ReturnTag {};
using ReturnCall=sr_mod::ResourceGuestCall<void* (*)(void*,void*),ReturnTag,Resources,0,0>;
void* resource_source(void* d,void* s) { assert(d==display && s==surface); return s; }
using ReturnHook=sr_mod::NativeHook<&resource_source,ReturnTag,Resources>;
uint64_t previous(uint32_t d,uint32_t s,uint32_t r2,uint32_t r3) {
    assert(d==dt && s==st && r2==0 && r3==0);
    return uint64_t(st)|(uint64_t{0xdeadbeef}<<32); // r1 is undefined for a pointer result.
}
}
extern "C" void* sr_rt_window_base() { return window; }
extern "C" int sr_rt_window_readable(uint32_t offset,uint32_t bytes) { return offset && offset<sizeof(window) && bytes<=sizeof(window)-offset; }
extern "C" int sr_rt_window_writable(uint32_t offset,uint32_t bytes) { return sr_rt_window_readable(offset,bytes); }
extern "C" int sr_hook_stack_read(uint32_t index,uint32_t* word) { if(index>=8) return 0; *word=stack[index]; return 1; }
extern "C" int sr_hook_stack_write(uint32_t index,uint32_t word) { if(index>=8) return 0; stack[index]=word; return 1; }
extern "C" int sr_rt_call_guest(sr_guest_call* call) {
    assert(call->arguments[0]==dt && call->arguments[1]==st);
    if(call->target==0x2000) {
        assert(!call->stack_argument_count);
        call->result[0]=st; call->result[1]=0xdeadbeef; return SR_CALL_OK;
    }
    assert(call->target==0x1000 && call->arguments[2]==7 && call->arguments[3]==0);
    assert(call->stack_argument_count==5 && call->stack_arguments[4]==16);
    uint64_t bits=uint64_t(call->stack_arguments[0])|(uint64_t(call->stack_arguments[1])<<32);
    double gain; std::memcpy(&gain,&bits,sizeof(gain));
    uint64_t wide=uint64_t(call->stack_arguments[2])|(uint64_t(call->stack_arguments[3])<<32);
    // Independent base AAPCS decode, using the real resource table directly.
    call->result[0]=source(sr_marshal_handle_resolve(call->arguments[0],SR_HANDLE_EGL_DISPLAY),
        sr_marshal_handle_resolve(call->arguments[1],SR_HANDLE_EGL_SURFACE),7,gain,wide,
        reinterpret_cast<char*>(window+call->stack_arguments[4]));
    return SR_CALL_OK;
}
int main() {
    sr_marshal_handles_reset();
    const sr_mod_handle_backend backend{context,resolve,create,close_file}; assert(sr_mod_handles_bind(&backend));
    dt=sr_mod_handle_encode(display,SR_HANDLE_EGL_DISPLAY); st=sr_mod_handle_encode(surface,SR_HANDLE_EGL_SURFACE);
    Call::target=0x1000; ReturnCall::target=0x2000;
    const uint64_t wide=UINT64_C(0x1234567890abcdef);
    for(unsigned i=0;i<10000;++i) assert(Call::entry(display,surface,7,3.5,wide,reinterpret_cast<char*>(window+16))==source(display,surface,7,3.5,wide,reinterpret_cast<char*>(window+16)));
    assert(sr_marshal_handle_live_count()==5);
    uint64_t gain_bits; double gain=3.5; std::memcpy(&gain_bits,&gain,sizeof(gain));
    stack[0]=static_cast<uint32_t>(gain_bits); stack[1]=gain_bits>>32;
    stack[2]=static_cast<uint32_t>(wide); stack[3]=wide>>32; stack[4]=16;
    assert(Hook::entry(dt,st,7,0)==static_cast<uint32_t>(source(display,surface,7,gain,wide,reinterpret_cast<char*>(window+16))));
    assert(ReturnCall::entry(display,surface)==surface && ReturnHook::entry(dt,st,0,0)==st);
    ReturnHook::previous_raw=reinterpret_cast<void*>(previous);
    assert(ReturnHook::previous(display,surface)==surface);
    std::thread a([] { for(unsigned i=0;i<10000;++i) assert(sr_mod_handle_encode(surface,SR_HANDLE_EGL_SURFACE)==st); });
    std::thread b([] { for(unsigned i=0;i<10000;++i) assert(sr_mod_handle_encode(surface,SR_HANDLE_EGL_SURFACE)==st); });
    a.join(); b.join(); assert(sr_marshal_handle_live_count()==5);
    assert((Resources::argument_decode<0,void*>(0)==nullptr));
    assert((Resources::argument_encode<0>(static_cast<void*>(nullptr))==0));
    assert((Resources::result_decode<void*>(uint64_t{0xdeadbeef}<<32)==nullptr));
    rejects([] { Resources::argument_decode<0,void*>(st); });
    rejects([] { Call::entry(display,surface,7,3.5,1,reinterpret_cast<char*>(uintptr_t{0x123456789})); });
    assert(sr_marshal_handle_release(st,SR_HANDLE_EGL_SURFACE)==0);
    rejects([] { Resources::result_decode<void*>(st); });
    uint32_t fresh=sr_mod_handle_encode(surface,SR_HANDLE_EGL_SURFACE); assert(fresh && fresh!=st);
    std::puts("resource_abi=PASS directions=4 mixed_aapcs_stack=PASS token_identity=PASS wrong_kind_and_stale=REJECTED");
}
