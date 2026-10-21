/* Included after the actual generated companion: test its native declarations
   and routing against a handwritten ARM32 byte/word oracle, not its offsets. */
#include <cassert>
#include "stack_batch_fixture.hpp"
#include <cstdio>
#include <climits>
namespace {
alignas(16) unsigned char memory[128]{};
uint32_t stack_words[6]{};
void* entries[2]{};
void* originals[2]{};
uint64_t expected_wide=UINT64_C(0x123456789abcdef0);
uint32_t expected_usage=UINT32_C(0x80000003);
void check_words(uint32_t context,uint32_t width,uint32_t height,uint32_t levels) {
    assert(context==16 && width==128 && height==256 && levels==3);
    assert(stack_words[0]==expected_usage && stack_words[1]==19 && stack_words[2]==23 && stack_words[3]==32);
    assert(stack_words[4]==static_cast<uint32_t>(expected_wide));
    assert(stack_words[5]==static_cast<uint32_t>(expected_wide>>32));
}
uint64_t source_previous(uint32_t c,uint32_t w,uint32_t h,uint32_t l) {
    check_words(c,w,h,l);
    return UINT64_C(0xdeadbeefffffffed); // one-word signed result -19, upper word ignored
}
void check_native(void* c,unsigned w,unsigned h,unsigned l,int f,int p,unsigned* t,uint64_t wide) {
    assert(c==memory+16 && w==128 && h==256 && l==3 && f==19 && p==23);
    assert(t==reinterpret_cast<unsigned*>(memory+32) && wide==expected_wide);
}
}
extern "C" int sr_mod_object_width_test_replacement_0(void* c,unsigned w,unsigned h,unsigned l,
        unsigned long usage,int f,int p,unsigned* t,uint64_t wide) {
    check_native(c,w,h,l,f,p,t,wide);
    assert(usage==expected_usage && usage<=UINT32_MAX);
    using Previous=int (*)(void*,unsigned,unsigned,unsigned,unsigned long,int,int,unsigned*,uint64_t);
    return reinterpret_cast<Previous>(originals[0])(c,w,h,l,usage,f,p,t,wide);
}
extern "C" int sr_mod_object_width_test_replacement_1(void* c,unsigned w,unsigned h,unsigned l,
        long usage,int f,int p,unsigned* t,uint64_t wide) {
    check_native(c,w,h,l,f,p,t,wide);
    assert(usage==static_cast<int32_t>(expected_usage));
    using Previous=int (*)(void*,unsigned,unsigned,unsigned,long,int,int,unsigned*,uint64_t);
    return reinterpret_cast<Previous>(originals[1])(c,w,h,l,usage,f,p,t,wide);
}
extern "C" void* sr_rt_window_base() { return memory; }
extern "C" int sr_rt_window_readable(uint32_t a,uint32_t n) { return a && a<sizeof(memory) && n<=sizeof(memory)-a; }
extern "C" int sr_rt_window_writable(uint32_t a,uint32_t n) { return sr_rt_window_readable(a,n); }
extern "C" int sr_hook_stack_read(uint32_t i,uint32_t* word) { if(i>=6) return 0; *word=stack_words[i]; return 1; }
extern "C" int sr_hook_stack_write(uint32_t i,uint32_t word) { if(i>=6) return 0; stack_words[i]=word; return 1; }
bool modframework::Runtime::hook_built_in_function(const char*,const char*,uintptr_t offset,void* entry,void** previous) {
    assert(offset<2); entries[offset]=entry; *previous=reinterpret_cast<void*>(&source_previous); return true;
}
#ifdef TEST_FILTER_REGISTRATION
bool modframework::Runtime::hook_built_in_filter(const char*,const char*,uintptr_t offset,
        void* direct,void** direct_previous,void* chain,void** chain_previous) {
    assert(direct==reinterpret_cast<void*>(&source_previous));
    if(offset==2) { *direct_previous=direct; return true; }
    assert(offset<2 && *direct_previous==nullptr);
    entries[offset]=chain; *chain_previous=reinterpret_cast<void*>(&source_previous); return true;
}
#endif
uint32_t modframework::Runtime::resolve_built_in_guest_call_target(const char*,const char*,uintptr_t offset) {
    assert(offset==0x1234); return 0x5678;
}
extern "C" int sr_rt_call_guest(sr_guest_call* call) {
    assert(call->target==0x5678 && call->stack_argument_count==6);
    check_words(call->arguments[0],call->arguments[1],call->arguments[2],call->arguments[3]);
    // Independently check the supplied call frame, not the live hook stack.
    const uint32_t expected[]={expected_usage,19,23,32,static_cast<uint32_t>(expected_wide),static_cast<uint32_t>(expected_wide>>32)};
    for(unsigned i=0;i<6;++i) assert(call->stack_arguments[i]==expected[i]);
    call->result[0]=static_cast<uint32_t>(expected_wide); call->result[1]=expected_wide>>32;
    return SR_CALL_OK;
}
int main() {
    static_assert(sizeof(unsigned long)==8 && sizeof(long)==8 && sizeof(void*)==8);
    auto* runtime=reinterpret_cast<modframework::Runtime*>(uintptr_t{0x1234});
#ifdef TEST_FILTER_REGISTRATION
    void* direct_previous=nullptr;
    void* chain_previous=nullptr;
    assert(sr_mod_object_width_test_bind_filter(runtime,"owner","game",2,
        reinterpret_cast<void*>(&source_previous),&direct_previous,
        reinterpret_cast<void*>(&sr_mod_object_width_test_replacement_0),&chain_previous));
    assert(direct_previous==reinterpret_cast<void*>(&source_previous) && chain_previous==nullptr);
    direct_previous=nullptr;
    for(unsigned i=0;i<2;++i) {
        void* replacement=i==0 ? reinterpret_cast<void*>(&sr_mod_object_width_test_replacement_0)
                              : reinterpret_cast<void*>(&sr_mod_object_width_test_replacement_1);
        assert(sr_mod_object_width_test_bind_filter(runtime,"owner","game",i,
            reinterpret_cast<void*>(&source_previous),&direct_previous,replacement,&originals[i]));
        assert(direct_previous==nullptr && originals[i]!=nullptr);
    }
#else
    assert(sr_mod_object_width_test_bind(runtime,"owner","game",0,
        reinterpret_cast<void*>(&sr_mod_object_width_test_replacement_0),&originals[0]));
    assert(sr_mod_object_width_test_bind(runtime,"owner","game",1,
        reinterpret_cast<void*>(&sr_mod_object_width_test_replacement_1),&originals[1]));
#endif
    using NativeCall=uint64_t (*)(void*,unsigned,unsigned,unsigned,unsigned long,int,int,unsigned*,uint64_t);
    auto call=reinterpret_cast<NativeCall>(sr_mod_object_width_test_resolve(runtime,"owner","game",0x1234));
    for(uint32_t usage : {0u,1u,UINT32_C(0x7fffffff),UINT32_C(0x80000003),UINT32_MAX}) {
        expected_usage=usage;
        const uint32_t saved[]={usage,19,23,32,static_cast<uint32_t>(expected_wide),static_cast<uint32_t>(expected_wide>>32)};
        std::memcpy(stack_words,saved,sizeof(saved));
        for(unsigned i=0;i<2;++i) {
            auto entry=reinterpret_cast<sr_hook_function>(entries[i]);
            assert(static_cast<uint32_t>(entry(16,128,256,3))==UINT32_C(0xffffffed));
            assert(std::memcmp(stack_words,saved,sizeof(saved))==0);
        }
        using Previous=int (*)(void*,unsigned,unsigned,unsigned,unsigned long,int,int,unsigned*,uint64_t);
        assert(reinterpret_cast<Previous>(originals[0])(memory+16,128,256,3,
            UINT64_C(0xdeadbeef00000000)|usage,19,23,reinterpret_cast<unsigned*>(memory+32),expected_wide)==-19);
        assert(std::memcmp(stack_words,saved,sizeof(saved))==0);
        // A native caller's upper bits must never widen the guest contract.
        assert(call(memory+16,128,256,3,UINT64_C(0xdeadbeef00000000)|usage,19,23,
            reinterpret_cast<unsigned*>(memory+32),expected_wide)==expected_wide);
    }
    std::puts("source_width_abi=PASS unsigned_zero_extension=PASS signed_sign_extension=PASS explicit64=PASS chain=PASS");
}
