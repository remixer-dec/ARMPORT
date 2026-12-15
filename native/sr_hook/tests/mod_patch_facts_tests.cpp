// Patches against source-fact rewrites (OPTIMIZATION_REPORT T3/T6): safe
// patches still apply; ones that would break a rewrite are rejected.
#include "sr_mod_patch.h"
#include "sr_runtime.h"
#include "modframework/runtime.h"
#include <cassert>
#include <cstring>
#include <sys/mman.h>

static unsigned char window[0x4000];
extern "C" {
uint32_t sr_rt_region_cache_enabled = 1;
void sr_hook_entry_common() {}
void* sr_rt_window_base() { return window; }
int sr_rt_window_readable(uint32_t at,uint32_t size) { return at<=sizeof(window) && size<=sizeof(window)-at; }
void* sr_rt_guest_entry(uint32_t) { return nullptr; }
uint32_t sr_rt_guest_vfp_layout(uint32_t) { return 0; }
sr_thread_context* sr_rt_thread_context_current() { return nullptr; }
int __android_log_print(int,const char*,const char*,...) { return 0; }
}
uintptr_t sr_mod_compat_import_host(uint32_t) { return 0; }

static uint64_t adapter(uint32_t a, uint32_t, uint32_t, uint32_t) { return a; }

static void grouped_facts(uint32_t* host) {
    struct Map {
        sr_mod_code_map_header header;
        sr_mod_code_run run;
        uint8_t lengths[16];
    } map{{0x4d435253,1,1,16,0,1},{0x1000,16,20,0,0},{}};
    struct Facts { uint32_t header[6]; uint8_t flags[16]; }
        facts{{0x46435253,1,16,0,0,0},{}};
    for (auto& length:map.lengths) length=4;
    const uint32_t guest=0x1000; const uintptr_t entry=0;
    const uint32_t nop=0xe320f000;
    auto bind=[&] {
        for (unsigned i=0;i<1024;++i) host[i]=0xd503201f;
        assert(sr_mod_patch_bind(&map,sizeof(map),reinterpret_cast<uintptr_t>(host),0,&guest,&entry,1));
        assert(sr_mod_patch_bind_facts(&facts,sizeof(facts)));
    };
    auto reset=[&] {
        for (unsigned i=0;i<16;++i) std::memcpy(window+0x1000+4*i,&nop,4);
        std::memset(facts.flags,0,sizeof(facts.flags));
        bind();
    };
    modframework::GamePatchPlan plan{};
    const uint32_t original[]={nop,nop,nop,nop,nop};
    // cmp / vmov.f32 s3,#1 / vmov.f32 s5,s3 / movne / mov.
    // Flags must pass unchanged across VFP moves and every sibling lane stays.
    const uint32_t replacement[]={0xe3500000,0xeef71a00,0xeef02a61,0x13a01007,0xe1a00001};
    reset();
    assert(sr_mod_patch_resolve("game",0x1004,original,replacement,sizeof(replacement),&plan)==MF_OK);
#if defined(__aarch64__)
    host[5+6*4]=0xd65f03c0; // resume after the span
    for (size_t i=0;i<plan.count;++i)
        std::memcpy(plan.edits[i].address,plan.edits[i].replacement_bytes,plan.edits[i].byte_count);
    __builtin___clear_cache(reinterpret_cast<char*>(host),reinterpret_cast<char*>(host+64));
    auto execute=reinterpret_cast<uint32_t (*)(uint32_t,uint32_t)>(host+5+4);
    assert(execute(0,9)==9 && execute(1,9)==7);
    uint32_t value;
    asm volatile("umov %w0, v1.s[1]" : "=r"(value));
    assert(value==0x3f800000); // s5 copied the immediate s3
#endif
    // Restoring the complete original span is admitted using the same facts.
    assert(sr_mod_patch_resolve("game",0x1004,replacement,original,sizeof(original),&plan)==MF_OK);
    reset();
    uint32_t missing[5]; std::memcpy(missing,replacement,sizeof(missing)); missing[0]=nop;
    assert(sr_mod_patch_resolve("game",0x1004,original,missing,sizeof(missing),&plan)!=MF_OK);
    // Conditional producers and bypasses cannot establish the consumer flags.
    missing[0]=0x13500000;
    assert(sr_mod_patch_resolve("game",0x1004,original,missing,sizeof(missing),&plan)!=MF_OK);
    missing[0]=0xea000001; // skip the only producer
    assert(sr_mod_patch_resolve("game",0x1004,original,missing,sizeof(missing),&plan)!=MF_OK);
    // A frozen outside edge into the reader forces source flag availability.
    const uint32_t enter_middle=0xeafffff8; // 0x1028 -> 0x1010
    std::memcpy(window+0x1028,&enter_middle,4); bind();
    assert(sr_mod_patch_resolve("game",0x1004,original,replacement,sizeof(replacement),&plan)!=MF_OK);
    reset();
    const uint32_t indirect=0xe12fff13; std::memcpy(window+0x1028,&indirect,4); bind();
    assert(sr_mod_patch_resolve("game",0x1004,original,replacement,sizeof(replacement),&plan)!=MF_OK);
    // Qualified bounded switch evidence supplies exact incoming edges. Its
    // source words stay immutable; missing, stale and unmapped proofs reject.
    reset();
    const uint32_t switch_word=0xe080f001;
    std::memcpy(window+0x1028,&switch_word,4); bind();
    struct ControlFacts {
        uint32_t header[6]; uint8_t flags[16]; uint32_t control[7];
    } control_facts{{0x46435253,2,16,0,0,1},{},
                    {0x1028,switch_word,1,1,0x1028,switch_word,0x1004}};
    assert(sr_mod_patch_resolve("game",0x1004,original,replacement,sizeof(replacement),&plan)!=MF_OK);
    assert(sr_mod_patch_bind_facts(&control_facts,sizeof(control_facts)));
    assert(sr_mod_patch_resolve("game",0x1004,original,replacement,sizeof(replacement),&plan)==MF_OK);
    assert(sr_mod_patch_folded(0x1029,1));
    assert(sr_mod_patch_resolve("game",0x1028,&switch_word,&nop,4,&plan)!=MF_OK);
    // A patch outside the proof cannot introduce a new entry that bypasses
    // its guard, even when its target is otherwise a mapped source PC.
    const uint32_t enter_switch=0xeafffffc; // 0x1030 -> 0x1028
    assert(sr_mod_patch_resolve("game",0x1030,&nop,&enter_switch,4,&plan)!=MF_OK);
    control_facts.control[5]^=1;
    assert(!sr_mod_patch_bind_facts(&control_facts,sizeof(control_facts)));
    assert(sr_mod_patch_resolve("game",0x1004,original,replacement,sizeof(replacement),&plan)!=MF_OK);
    control_facts.control[5]^=1; control_facts.control[6]=0x103c;
    assert(sr_mod_patch_bind_facts(&control_facts,sizeof(control_facts)));
    // A proved switch edge into a flag reader still blocks the patch.
    control_facts.control[6]=0x1010;
    assert(sr_mod_patch_bind_facts(&control_facts,sizeof(control_facts)));
    assert(sr_mod_patch_resolve("game",0x1004,original,replacement,sizeof(replacement),&plan)!=MF_OK);
    control_facts.control[6]=0x2000;
    assert(!sr_mod_patch_bind_facts(&control_facts,sizeof(control_facts)));
    // Validated callout data is not decoded as an instruction. No synthesized
    // flags survive an ABI call, and independent data entries must reject.
    reset();
    const uint32_t token=sr_mod_patch_callout(adapter); assert(token);
    uint32_t callout[]={0xe28fe004,0xe51ff004,token};
    assert(sr_mod_patch_resolve("game",0x1004,original,callout,sizeof(callout),&plan)==MF_OK);
    reset(); callout[2]=token+8;
    assert(sr_mod_patch_resolve("game",0x1004,original,callout,sizeof(callout),&plan)!=MF_OK);
    callout[2]=token; callout[0]=0xe28fe000; // return lands on the literal
    assert(sr_mod_patch_resolve("game",0x1004,original,callout,sizeof(callout),&plan)!=MF_OK);
    callout[0]=0x128fe004; // conditional LR cannot prove an unconditional return
    assert(sr_mod_patch_resolve("game",0x1004,original,callout,sizeof(callout),&plan)!=MF_OK);
    callout[0]=0xe28fe004;
    const uint32_t enter_data=0xeafffff7; // 0x1028 -> 0x100c
    std::memcpy(window+0x1028,&enter_data,4); bind();
    assert(sr_mod_patch_resolve("game",0x1004,original,callout,sizeof(callout),&plan)!=MF_OK);
    reset();
    const uint32_t clobbered[]={0xe3500000,0xe28fe004,0xe51ff004,token,0x13a01007};
    assert(sr_mod_patch_resolve("game",0x1004,original,clobbered,sizeof(clobbered),&plan)!=MF_OK);
    // A callback may retain a byte-identical continuation through a flag
    // producer. Keep its accepted optimized host code and its native guards;
    // re-lowering a folded definer would lose the proof it already carries.
    const uint32_t retained_before[]={nop,nop,nop,0xe3a01007,0xe3500000};
    uint32_t retained_after[]={0xe28fe004,0xe51ff004,token,0xe3a01007,0xe3500000};
    struct RetainedFacts {
        uint32_t header[6]; uint8_t flags[16]; uint32_t pair[2];
    } retained_facts{{0x46435253,1,16,1,0,0},{},{0x1010,2}};
    auto bind_retained=[&] {
        reset();
        std::memcpy(window+0x1004,retained_before,sizeof(retained_before));
        retained_facts.flags[6]=0xf0; // all flags observed after the CMP
        assert(sr_mod_patch_bind_facts(&retained_facts,sizeof(retained_facts)));
    };
    bind_retained();
    assert(sr_mod_patch_resolve("game",0x1004,retained_before,retained_after,sizeof(retained_after),&plan)==MF_OK);
    for (size_t i=0;i<plan.count;++i) {
        auto address=reinterpret_cast<uintptr_t>(plan.edits[i].address);
        assert(address!=reinterpret_cast<uintptr_t>(host+5+4*4)); // retained MOV
        assert(address!=reinterpret_cast<uintptr_t>(host+5+4*5)); // retained CMP
    }
    // An outstanding constant input or a changed suffix still rejects.
    retained_facts.pair[1]=2u|(2u<<16); bind_retained();
    assert(sr_mod_patch_resolve("game",0x1004,retained_before,retained_after,sizeof(retained_after),&plan)!=MF_OK);
    retained_facts.pair[1]=2u; retained_after[3]=0xe3a01008; bind_retained();
    assert(sr_mod_patch_resolve("game",0x1004,retained_before,retained_after,sizeof(retained_after),&plan)!=MF_OK);
    // A new branch must not skip a retained constant definer and enter a
    // later instruction whose accepted lowering requires that constant.
    retained_after[0]=0xea000002; retained_after[1]=retained_after[2]=nop;
    retained_after[3]=retained_before[3];
    retained_facts.pair[0]=0x1014; retained_facts.pair[1]=2u<<16;
    bind_retained();
    assert(sr_mod_patch_resolve("game",0x1004,retained_before,retained_after,sizeof(retained_after),&plan)!=MF_OK);
    // Later patches cannot add an edge that bypasses the group's producer.
    reset();
    assert(sr_mod_patch_resolve("game",0x1004,original,replacement,sizeof(replacement),&plan)==MF_OK);
    assert(sr_mod_patch_resolve("game",0x1028,&nop,&enter_middle,4,&plan)!=MF_OK);
    // A removed producer must still satisfy the retained exit's live flags.
    reset(); facts.flags[2]=0x40; bind();
    const uint32_t cmp=0xe3500000;
    assert(sr_mod_patch_resolve("game",0x1004,&cmp,&nop,4,&plan)!=MF_OK);
}

// A forwarded VFP compare (fpscr-compare-forwarding) leaves its flags only in
// host NZCV for the following VMRS APSR_nzcv. Neither PC may be re-lowered,
// and no new edge may enter the observer.
static void forwarded_compare_facts(uint32_t* host) {
    struct Map {
        sr_mod_code_map_header header;
        sr_mod_code_run run;
        uint8_t lengths[16];
    } map{{0x4d435253,1,1,16,0,1},{0x1000,16,20,0,0},{}};
    for (auto& length:map.lengths) length=4;
    struct Facts { uint32_t header[6]; uint8_t flags[16]; uint32_t pairs[4]; }
        facts{{0x46435253,1,16,2,0,0},{},{0x1008,0x8000u,0x100c,0x80008000u}};
    const uint32_t guest=0x1000; const uintptr_t entry=0;
    const uint32_t nop=0xe320f000, mov=0xe3a02001;
    for (unsigned i=0;i<16;++i) std::memcpy(window+0x1000+4*i,&nop,4);
    for (unsigned i=0;i<1024;++i) host[i]=0xd503201f;
    assert(sr_mod_patch_bind(&map,sizeof(map),reinterpret_cast<uintptr_t>(host),0,&guest,&entry,1));
    assert(sr_mod_patch_bind_facts(&facts,sizeof(facts)));
    modframework::GamePatchPlan plan{};
    assert(sr_mod_patch_resolve("game",0x1008,&nop,&mov,4,&plan)!=MF_OK);   // compare
    assert(sr_mod_patch_resolve("game",0x100c,&nop,&mov,4,&plan)!=MF_OK);   // observer
    const uint32_t enter=0xea000001, past=0xea000002; // 0x1000 -> 0x100c, 0x1010
    assert(sr_mod_patch_resolve("game",0x1000,&nop,&enter,4,&plan)!=MF_OK);
    // Near misses: a branch past the observer and a patch outside the pair.
    assert(sr_mod_patch_resolve("game",0x1000,&nop,&past,4,&plan)==MF_OK);
    assert(sr_mod_patch_resolve("game",0x1004,&nop,&mov,4,&plan)==MF_OK);
}

int main() {
    auto* host=static_cast<uint32_t*>(mmap(nullptr,4096,PROT_READ|PROT_WRITE|PROT_EXEC,
                                         MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    assert(host!=MAP_FAILED);
    for (unsigned i=0;i<1024;++i) host[i]=0xd503201f;
    struct Map {
        sr_mod_code_map_header header;
        sr_mod_code_run run;
        uint8_t lengths[4];
    } map{{0x4d435253,1,1,4,0,1},{0x1000,4,20,0,0},{4,4,4,4}};
    // cmp r0,#0 / bne 0x100c / ldr r1,[r1] / nop
    const uint32_t code[4]={0xe3500000,0x1a000000,0xe5911000,0xe320f000};
    std::memcpy(window+0x1000,code,sizeof(code));
    struct Facts {
        uint32_t header[6];
        uint8_t flags[4];
        uint32_t pairs[4];
        uint32_t folded[1];
    } facts{{0x46435253,1,4,2,1,0},
            // Z is live from the cmp into the bne; nothing else.
            {0x04,0x40,0x00,0x00},
            // r1 is relied on after the bne and into the folded ldr.
            {0x1004,0x0002, 0x1008,0x00020000},
            {0x2000}};
    const uint32_t guest=0x1000;
    const uintptr_t entry=0;
    assert(sr_mod_patch_bind(&map,sizeof(map),reinterpret_cast<uintptr_t>(host),0,&guest,&entry,1));
    assert(sr_mod_patch_bind_facts(&facts,sizeof(facts)));
    modframework::GamePatchPlan plan{};
    const uint32_t nop=0xe320f000, clear_r1=0xe3a01000, set_if_carry=0x23a02001;
    // NOP over the bne removes an edge and a reader: still exact.
    assert(sr_mod_patch_resolve("game",0x1004,&code[1],&nop,4,&plan)==MF_OK);
    // NOP over the cmp: the bne would read a flag nothing keeps exact.
    assert(sr_mod_patch_resolve("game",0x1000,&code[0],&nop,4,&plan)==MF_ERROR_HOOK_FAILED);
    // Writing r1 before the folded load changes a value it relies on.
    assert(sr_mod_patch_resolve("game",0x1004,&code[1],&clear_r1,4,&plan)==MF_ERROR_HOOK_FAILED);
    // Reading C where no flag is live.
    assert(sr_mod_patch_resolve("game",0x1008,&code[2],&set_if_carry,4,&plan)==MF_ERROR_HOOK_FAILED);
    // A folded image word is never patched as data.
    const uint32_t old_word=0, new_word=7;
    assert(sr_mod_patch_resolve("game",0x2000,&old_word,&new_word,4,&plan)==MF_ERROR_HOOK_FAILED);
    assert(sr_mod_patch_resolve("game",0x2004,&old_word,&new_word,4,&plan)==MF_OK);
    // The same words gate writable data views.
    assert(sr_mod_patch_folded(0x2000,4) && sr_mod_patch_folded(0x1ffe,4) && sr_mod_patch_folded(0x1000,0x1001));
    assert(!sr_mod_patch_folded(0x2004,4) && !sr_mod_patch_folded(0x1ffc,4) && !sr_mod_patch_folded(0x2000,0));
    // Facts must describe this map exactly.
    facts.header[2]=8;
    assert(!sr_mod_patch_bind_facts(&facts,sizeof(facts)));
    facts.header[2]=4;
    facts.pairs[2]=0x1000;
    assert(!sr_mod_patch_bind_facts(&facts,sizeof(facts)));
    // Without facts every patch above is planned as before.
    assert(sr_mod_patch_bind_facts(nullptr,0));
    assert(sr_mod_patch_resolve("game",0x1000,&code[0],&nop,4,&plan)==MF_OK);
    assert(!sr_mod_patch_folded(0x2000,4));
    grouped_facts(host);
    forwarded_compare_facts(host);
    return 0;
}
