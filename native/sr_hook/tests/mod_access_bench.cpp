/* Same field and vector work compiled against baseline/candidate headers. */
#include "sr_mod_guest_pointer.hpp"
#include <cstdio>
#include <ctime>

namespace {
uint8_t storage[0x30000];
uint8_t* window = storage;
uint64_t readable[1024], writable[1024];
double now() {
    timespec ts{}; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec*1e9+ts.tv_nsec;
}
}
extern "C" const struct sr_mod_window_view sr_mod_window_view = {&window,readable,writable};
extern "C" void* sr_rt_window_base() { std::abort(); }
extern "C" int sr_rt_window_readable(uint32_t,uint32_t) { std::abort(); }
extern "C" int sr_rt_window_writable(uint32_t,uint32_t) { std::abort(); }

int main() {
    for (auto& bits : readable) bits = ~UINT64_C(0);
    for (auto& bits : writable) bits = ~UINT64_C(0);
    for (unsigned i=0;i<64;++i) std::memcpy(storage+0x10000+4*i,&i,4);
    constexpr unsigned n=1000000;
    for (unsigned kind=0;kind<3;++kind) {
        double best=1e30;
        uint64_t expected=0;
        for (unsigned rep=0;rep<5;++rep) {
            uint64_t sum=0;
            sr_mod::Vector32<uint32_t> vector{{0x10000},{0x10100},{0x10100}};
            double start=now();
            for (unsigned i=0;i<n;++i) {
                uint32_t value=0;
                if (kind==0) value=sr_mod::guest_field<uint32_t>(storage+0x10000,4*(i&63));
                else if (kind==1) {
                    auto* pointer=static_cast<uint32_t*>(sr_mod::decode_pointer(0x10000+4*(i&63),4,true));
                    if (!pointer) return 1;
                    std::memcpy(&value,pointer,4);
                } else if (!vector.read(i&63,&value)) return 1;
                sum+=value;
            }
            double ns=(now()-start)/n;
            if (ns<best) best=ns;
            if (sum!=UINT64_C(31500000)) return 2;
            expected=sum;
        }
        std::printf("pointer operation=%s ns=%.3f checksum=%llu\n",
            kind==0?"field_read":kind==1?"writable_decode":"vector_read",best,
            static_cast<unsigned long long>(expected));
    }
}
