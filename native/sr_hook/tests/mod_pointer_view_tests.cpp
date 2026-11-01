#include "sr_mod_guest_pointer.hpp"
#include "sr_mod_call.hpp"
#include "guest_call4_mock.hpp"
#include <cassert>
#include <cstdio>
#include <thread>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
#include <csignal>
#include <unordered_set>

alignas(8) static unsigned char storage[512];
extern "C" void* sr_rt_window_base() { return storage; }
extern "C" int sr_rt_window_readable(uint32_t a,uint32_t n) { return a>0 && a<=508 && n<=508-a; }
extern "C" int sr_rt_window_writable(uint32_t a,uint32_t n) { return sr_rt_window_readable(a,n) && a+n<=480; }
extern "C" int sr_rt_call_guest(sr_guest_call* call) {
    assert(call->arguments[0]==240 && call->stack_argument_count==0);
    call->result[0]=call->target ^ 0x5555;
    return SR_CALL_OK;
}
static void word(size_t offset,uint32_t value) { std::memcpy(storage+offset,&value,4); }
template<class F> static void rejects(F action) {
    auto child=fork(); assert(child>=0);
    if (!child) { rlimit limit{0,0}; setrlimit(RLIMIT_CORE,&limit); action(); _exit(0); }
    int status; assert(waitpid(child,&status,0)==child);
    assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGABRT);
}
int main() {
    using Slot=sr_mod::GuestPointer<void>;
    using Array=sr_mod::GuestPointer<Slot>;
    static_assert(sizeof(Slot)==4 && sizeof(Array)==4);
    // An independent ARM32 reference reads uint32 words, never the C++ views.
    for (unsigned count=1;count<=8;++count) {
        word(16,64); word(20,64+count*4);
        for (unsigned i=0;i<count;++i) word(64+i*4,i%3 ? 240+i : 0);
        auto first=*sr_mod::guest_view_cast<const Array>(storage+16);
        auto last=*sr_mod::guest_view_cast<const Array>(storage+20);
        unsigned index=0;
        for (auto entry=first;entry!=last;++entry,++index) {
            uint32_t expected; std::memcpy(&expected,storage+64+index*4,4);
            void* actual=*entry;
            assert(actual==(expected ? storage+expected : nullptr));
        }
        assert(index==count);
        assert(last-first==static_cast<std::ptrdiff_t>(count));
        assert(first-last==-static_cast<std::ptrdiff_t>(count));
        assert(std::distance(first,last)==static_cast<std::ptrdiff_t>(count));
        assert(last>=first && first<last);
        auto backwards=last;
        --backwards; assert(backwards==first+(count-1));
        std::unordered_set<const void*> objects;
        objects.insert(first,last);
        std::unordered_set<const void*> reference;
        for (unsigned i=0;i<count;++i) {
            uint32_t expected; std::memcpy(&expected,storage+64+i*4,4);
            reference.insert(expected ? storage+expected : nullptr);
        }
        assert(objects==reference);
    }
    // A source T& field helper must expose four-byte pointer storage while
    // preserving native scalar references and adjacent fields.
    word(16,64); word(20,72); word(64,240); word(68,244);
    auto begin=sr_mod::guest_field<void* const*>(storage+8,8);
    auto end=sr_mod::guest_field<void* const*>(storage+8,12);
    assert(end-begin==2 && *begin==storage+240 && begin[1]==storage+244);
    sr_mod::guest_field<void*>(storage+8,16)=storage+248;
    uint32_t stored; std::memcpy(&stored,storage+24,4); assert(stored==248);
    sr_mod::guest_field<uint32_t>(storage+8,20)=0xaabbccdd;
    std::memcpy(&stored,storage+28,4); assert(stored==0xaabbccdd);
    rejects([]{sr_mod::guest_field<void*>(storage+8,-1);});
    rejects([]{sr_mod::guest_field<void*>(storage+8,UINT64_MAX);});
    rejects([]{sr_mod::guest_field<void*>(storage+8,UINT32_MAX);});
    rejects([]{sr_mod::guest_field<void*>(storage+8,477);});
    rejects([]{Array a,b; a.address=64;b.address=65;(void)(a-b);});
    rejects([]{Array a,b; b.address=64;(void)(a-b);});
    word(40,0xdeadbeef);word(44,0);word(48,0xbeefdead);
    *sr_mod::guest_view_cast<Slot>(storage+44)=storage+240;
    uint32_t result; std::memcpy(&result,storage+44,4); assert(result==240);
    std::memcpy(&result,storage+40,4);assert(result==0xdeadbeef);
    std::memcpy(&result,storage+48,4);assert(result==0xbeefdead);
    word(484,240);
    auto read_only=sr_mod::guest_view_cast<const volatile Slot>(storage+484);
    void* object=*read_only; assert(object==storage+240);
    rejects([]{sr_mod::guest_view_cast<Slot>(storage+484);});
    rejects([]{sr_mod::guest_view_cast<Slot>(storage+505);});
    rejects([]{sr_mod::guest_view_cast<Slot>(storage+19);});
    rejects([]{Array a; ++a;});
    rejects([]{Array a; *a;});
    rejects([]{Array a; a.address=UINT32_MAX-2; ++a;});
    rejects([]{Array a; a.address=4; a+=-2;});
    rejects([]{Array a; a.address=65; (void)*a;});
    rejects([]{auto a=sr_mod::guest_view_cast<Slot>(storage+504); (void)a[1];});
    rejects([]{Slot a; int native=0;a=&native;});
    // Vtable field and entries are both ILP32; destination is per callable.
    word(240,484); word(484+3*4,0x1235);word(484+5*4,0x2469);
    auto table=*sr_mod::guest_view_cast<const sr_mod::GuestPointer<const Slot>>(storage+240);
    sr_mod::DynamicGuestCall<int (*)(void*)> first(table[3].address),second(table[5].address);
    std::thread a([&]{for(unsigned i=0;i<10000;++i)assert(first(storage+240)==(0x1235^0x5555));});
    std::thread b([&]{for(unsigned i=0;i<10000;++i)assert(second(storage+240)==(0x2469^0x5555));});
    a.join();b.join();
    // Pure source vtable getters read two independent uint32 words. The
    // generated callable cannot read an adjacent entry as an LP64 pointer.
    uint32_t table_word, code_word;
    std::memcpy(&table_word,storage+240,4);
    std::memcpy(&code_word,storage+table_word+12,4);
    auto code=sr_mod::guest_field<const uint32_t>(sr_mod::guest_field<void* const>(storage+240,0),12);
    assert(code==code_word);
    sr_mod::DynamicGuestCall<int (*)(void*)> getter(code);
    assert(getter(storage+240)==static_cast<int>(code_word^0x5555));
    rejects([]{sr_mod::DynamicGuestCall<int (*)(void*)> invalid(0);});
    std::puts("nested_pointer_views=PASS stride=4 destinations=isolated invalid_access=REJECTED");
}
