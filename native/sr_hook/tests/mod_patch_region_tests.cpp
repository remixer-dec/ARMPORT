#include "sr_mod_patch.h"
#include "sr_runtime.h"
#include "modframework/runtime.h"
#include <cassert>
#include <cstdarg>
#include <cstring>
#include <sys/mman.h>

static unsigned char window[0x4000];
extern "C" {
uint32_t sr_rt_region_cache_enabled = 1;
void sr_hook_entry_common() {}
void* sr_rt_window_base() { return window; }
int sr_rt_window_readable(uint32_t at,uint32_t size) { return at<=sizeof(window) && size<=sizeof(window)-at; }
void* sr_rt_guest_entry(uint32_t at) { return at==0x1000 ? window : nullptr; }
uint32_t sr_rt_guest_vfp_layout(uint32_t) { return 0; }
sr_thread_context* sr_rt_thread_context_current() { return nullptr; }
int __android_log_print(int,const char*,const char*,...) { return 0; }
}
uintptr_t sr_mod_compat_import_host(uint32_t) { return 0; }

int main() {
    auto* host=static_cast<uint32_t*>(mmap(nullptr,4096,PROT_READ|PROT_WRITE|PROT_EXEC,
                                         MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    assert(host!=MAP_FAILED);
    for (unsigned i=0;i<1024;++i) host[i]=0xd503201f;
    struct Map {
        sr_mod_code_map_header header;
        uint32_t thumb_count,cold_count;
        sr_mod_code_run run;
        uint8_t lengths[4];
        uint32_t cold[6];
    } map{{0x4d435253,2,1,3,0,1},0,3,{0x1000,3,20,0,0},{32,32,32,0},
          {0x1000,84,0x1004,212,0x1008,340}};
    const uint32_t guest=0x1000;
    const uintptr_t entry=0;
    const auto bind=[&] { return sr_mod_patch_bind(&map,sizeof(map),reinterpret_cast<uintptr_t>(host),
                                                  0,&guest,&entry,1); };
    assert(bind());
    map.cold[3]=148; // A cold entry cannot name the ordinary entry.
    assert(!bind());
    map.cold[3]=212;
    map.cold[4]=0x1004; // Duplicate source PC.
    assert(!bind());
    map.cold[4]=0x1008;
    assert(bind());
    const uint32_t expected=0xe1a00000, replacement=0xe3a00007;
    std::memcpy(window+0x1004,&expected,4);
    std::memcpy(window+0x1008,&expected,4);
    modframework::GamePatchPlan plan{};
    assert(sr_mod_patch_resolve("game",0x1004,&expected,&replacement,4,&plan)==MF_OK);
    assert(plan.count==3);
    bool cold=false,disabled=false;
    for (size_t i=0;i<plan.count;++i) {
        const auto& edit=plan.edits[i];
        assert(!std::memcmp(edit.address,edit.expected_bytes,edit.byte_count));
        cold |= edit.address==reinterpret_cast<unsigned char*>(host)+212;
        disabled |= edit.address==&sr_rt_region_cache_enabled;
        std::memcpy(edit.address,edit.replacement_bytes,edit.byte_count);
    }
    assert(cold && disabled && sr_rt_region_cache_enabled==0);
    assert(host[148/4]==0xd503201f && host[212/4]!=0xd503201f);
    const uint32_t branch=0xeafffffd; // B 0x1004 from 0x1008.
    assert(sr_mod_patch_resolve("game",0x1008,&expected,&branch,4,&plan)==MF_OK);
    assert(plan.count==2); // Already disabled: no duplicate policy-word claim.

    // SRCM v3: patches affect one guarded region; unrelated regions remain
    // enabled. Repeated patches share the existing local deoptimization.
    for (unsigned i=0;i<1024;++i) host[i]=0xd503201f;
    sr_rt_region_cache_enabled=1;
    struct ScopedMap {
        sr_mod_code_map_header header;
        uint32_t thumb_count,cold_count;
        sr_mod_code_run run;
        uint8_t lengths[8];
        uint32_t cold[16];
    } scoped{{0x4d435253,3,1,7,0,1},0,4,{0x1000,7,20,0,0},{32,32,32,32,32,32,32,0},
        {0x1004,212,160,212, 0x1008,340,160,212,
         0x100c,468,416,468, 0x1010,596,416,468}};
    for (unsigned start: {148u,404u}) {
        host[start/4]=0x9000000b;
        host[start/4+1]=0xf940016b;
        host[start/4+2]=0xb940016b;
        host[start/4+3]=0x340001ab; // CBZ w11, first independent cold body.
    }
    auto scoped_bind=[&] { return sr_mod_patch_bind(&scoped,sizeof(scoped),
        reinterpret_cast<uintptr_t>(host),0,&guest,&entry,1); };
    assert(scoped_bind());
    scoped.cold[6]=416; // Cross-region guard attribution must reject.
    assert(!scoped_bind());
    scoped.cold[6]=160;
    host[160/4]=0x350001ab; // A CBNZ or changed policy is not the qualified guard.
    assert(!scoped_bind());
    host[160/4]=0x340001ab;
    assert(scoped_bind());
    for (unsigned at=0x1004;at<=0x1018;at+=4) std::memcpy(window+at,&expected,4);
    auto commit=[&](uint32_t at,size_t count) {
        assert(sr_mod_patch_resolve("game",at,&expected,&replacement,4,&plan)==MF_OK);
        assert(plan.count==count);
        for (size_t i=0;i<plan.count;++i) {
            const auto& edit=plan.edits[i];
            assert(edit.address!=&sr_rt_region_cache_enabled);
            assert(!std::memcmp(edit.address,edit.expected_bytes,edit.byte_count));
            std::memcpy(edit.address,edit.replacement_bytes,edit.byte_count);
        }
        assert(sr_rt_region_cache_enabled==1);
    };
    commit(0x1008,3);
    assert(host[160/4]==0x1400000d && host[416/4]==0x340001ab);
    assert(host[276/4]==0xd503201f && host[340/4]!=0xd503201f);
    commit(0x1004,2);
    assert(host[416/4]==0x340001ab);
    commit(0x1014,2); // Ordinary code needs no region invalidation.
    assert(host[416/4]==0x340001ab);
    host[416/4]=0x350001ab;
    assert(sr_mod_patch_resolve("game",0x1010,&expected,&replacement,4,&plan)!=MF_OK);
    assert(host[596/4]==0xd503201f && sr_rt_region_cache_enabled==1);
    host[416/4]=0x340001ab;
    commit(0x1010,3);
    assert(host[416/4]==0x1400000d && sr_rt_region_cache_enabled==1);

    // SRCM v4: explicitly bounded, outlined cold bodies and both branch
    // encodings. Patching a member redirects its owner only; the later B in
    // a relaxed guard remains intact, including after repeated patches.
    for (unsigned i=0;i<1024;++i) host[i]=0xd503201f;
    struct OutlinedMap {
        sr_mod_code_map_header header;
        uint32_t thumb_count,cold_count;
        sr_mod_code_run run;
        uint8_t lengths[8];
        uint32_t cold[20];
    } outlined{{0x4d435253,4,1,7,0,1},0,4,{0x1000,7,20,0,0},{32,32,32,32,32,32,32,0},
        {0x1004,1536,1568,160,1536, 0x1008,1568,1600,160,1536,
         0x100c,1600,1632,416,1600, 0x1010,1632,1664,416,1600}};
    auto jump=[](uint32_t at,uint32_t to) { return 0x14000000u|(((to-at)/4)&0x3ffffffu); };
    for (unsigned start: {148u,404u}) {
        host[start/4]=0x9000000b;
        host[start/4+1]=0xf940016b;
        host[start/4+2]=0xb940016b;
    }
    host[160/4]=0x3500004b; // CBNZ w11, .+8
    host[164/4]=jump(164,1536);
    host[416/4]=0x3400000bu|(((1600-416)/4)<<5); // direct CBZ
    auto outlined_bind=[&] { return sr_mod_patch_bind(&outlined,sizeof(outlined),
        reinterpret_cast<uintptr_t>(host),0,&guest,&entry,1); };
    assert(outlined_bind());
    outlined.cold[7]=1568; // Empty cold body.
    assert(!outlined_bind());
    outlined.cold[7]=1600;
    outlined.cold[1]=280; // Outlined body overlaps live hot instructions.
    assert(!outlined_bind());
    outlined.cold[1]=1536;
    outlined.cold[6]=1564; // Two cold PC bodies overlap.
    assert(!outlined_bind());
    outlined.cold[6]=1568;
    outlined.cold[8]=416; // Member cannot claim another region's guard.
    assert(!outlined_bind());
    outlined.cold[8]=160;
    host[164/4]=jump(164,1568); // Exact guard target required.
    assert(!outlined_bind());
    host[164/4]=jump(164,1536);
    host[160/4]=0x3500006b; // Unsupported skip length.
    assert(!outlined_bind());
    host[160/4]=0x3500004b;
    assert(outlined_bind());
    for (unsigned at=0x1004;at<=0x1018;at+=4) std::memcpy(window+at,&expected,4);
    host[164/4]=jump(164,1568); // Revalidate even after successful binding.
    assert(sr_mod_patch_resolve("game",0x1008,&expected,&replacement,4,&plan)!=MF_OK);
    assert(host[1568/4]==0xd503201f && host[160/4]==0x3500004b);
    host[164/4]=jump(164,1536);
    commit(0x1008,3);
    assert(host[160/4]==jump(160,1536) && host[164/4]==jump(164,1536));
    assert(host[1568/4]!=0xd503201f && host[276/4]==0xd503201f);
    assert(host[416/4]==(0x3400000bu|(((1600-416)/4)<<5)));
    commit(0x1004,2);
    commit(0x1010,3);
    assert(host[416/4]==jump(416,1600) && sr_rt_region_cache_enabled==1);

    // SRCM v5: the first host word is a patchable NOP. Allow both outlined
    // and interleaved cold bodies in the same map.
    constexpr uint32_t nop=0xd503201f;
    for (unsigned i=0;i<1024;++i) host[i]=nop;
    outlined.header.version=5;
    const uint32_t single_cold[] = {
        0x1004,1536,1568,148,1536, 0x1008,1568,1600,148,1536,
        0x100c,468,532,404,468, 0x1010,596,660,404,468,
    };
    std::memcpy(outlined.cold,single_cold,sizeof(single_cold));
    assert(outlined_bind());
    outlined.cold[3]=152; // An interior NOP cannot be a guard.
    assert(!outlined_bind());
    outlined.cold[3]=148;
    outlined.cold[9]=1568; // Every member must name the entry's cold PC.
    assert(!outlined_bind());
    outlined.cold[9]=1536;
    host[148/4]=jump(148,1536);
    assert(!outlined_bind()); // Require a pristine guard at bind time.
    host[148/4]=nop;
    assert(outlined_bind());
    for (unsigned at=0x1004;at<=0x1018;at+=4) std::memcpy(window+at,&expected,4);
    host[148/4]=jump(148,1568);
    assert(sr_mod_patch_resolve("game",0x1008,&expected,&replacement,4,&plan)!=MF_OK);
    assert(host[1568/4]==nop);
    host[148/4]=nop;
    // Feature-variant words (sr_variants.h) sit inside a PC's hot and cold
    // ranges, never on a first word or a guard: patching that PC neither
    // reads nor writes them.
    const uint32_t variant[] = {0xba0e05c3, 0xd53b420d, nop};  // rmif; mrs x13, nzcv; nop
    std::memcpy(host+88/4,variant,sizeof(variant));
    std::memcpy(host+1572/4,variant,sizeof(variant));
    commit(0x1008,3);
    assert(!std::memcmp(host+88/4,variant,sizeof(variant)));
    assert(!std::memcmp(host+1572/4,variant,sizeof(variant)));
    assert(host[148/4]==jump(148,1536) && host[152/4]==nop && host[404/4]==nop);
    assert(host[1568/4]!=nop && host[276/4]==nop);
    commit(0x1004,2);
    commit(0x1010,3);
    assert(host[404/4]==jump(404,468) && host[408/4]==nop && host[596/4]!=nop);
#ifdef __aarch64__
    // An elided definer in the hot path is present in the cold path. Patch
    // first the kill or first the definer, as two unrelated mods might.
    for (bool kill_first : {true, false}) {
        for (unsigned i=0;i<1024;++i) host[i]=nop;
        const uint32_t definer = 0xe3a01025;  // mov r1, #37
        const uint32_t kill = 0xe3a0100d;     // mov r1, #13
        const uint32_t read = 0xe1a00001;     // mov r0, r1
        const uint32_t redefine = 0xe3a0104b; // mov r1, #75
        std::memcpy(window+0x1004,&definer,4);
        std::memcpy(window+0x1008,&kill,4);
        host[276/4]=0x528001a1;  // mov w1, #13
        host[280/4]=jump(280,404);
        host[408/4]=host[468/4]=0xd65f03c0;  // ret
        host[1536/4]=0x528004a1; // mov w1, #37
        host[1540/4]=jump(1540,1568);
        host[1568/4]=0x528001a1; // mov w1, #13
        host[1572/4]=jump(1572,404);
        const auto flush = [&] {
            __builtin___clear_cache(reinterpret_cast<char*>(host), reinterpret_cast<char*>(host+1024));
        };
        flush();
        assert(outlined_bind());
        const auto window_entry = reinterpret_cast<uint32_t (*)(uint32_t)>(host+148/4);
        assert(window_entry(9)==9);
        const auto patch_word = [&](uint32_t pc, uint32_t before, uint32_t after, size_t count) {
            assert(sr_mod_patch_resolve("game",pc,&before,&after,4,&plan)==MF_OK);
            assert(plan.count==count);
            for (size_t i=0;i<plan.count;++i) {
                const auto& edit = plan.edits[i];
                assert(!std::memcmp(edit.address,edit.expected_bytes,edit.byte_count));
                std::memcpy(edit.address,edit.replacement_bytes,edit.byte_count);
            }
            flush();
        };
        if (kill_first) {
            patch_word(0x1008,kill,read,3);
            assert(window_entry(9)==37);
            patch_word(0x1004,definer,redefine,2);
        } else {
            patch_word(0x1004,definer,redefine,3);
            assert(window_entry(9)==9);
            patch_word(0x1008,kill,read,2);
        }
        assert(window_entry(9)==75);
        assert(host[148/4]==jump(148,1536) && host[276/4]==0x528001a1);
    }
#endif
    assert(!munmap(host,4096));
}
