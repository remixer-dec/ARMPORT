/* A standalone bridge with an empty guest-entry registry: default allocation
 * works, while either custom callback requires a validated runtime target. */
#include "contract_fixture.h"
#include <stdio.h>
#include <zlib.h>

CONTRACT_DECL(inflateInit2_);
CONTRACT_DECL(inflateEnd);
static const struct contract_call init=CONTRACT_CALL(INFLATE_INIT2,inflateInit2_);
static const struct contract_call end=CONTRACT_CALL(INFLATE_END,inflateEnd);

int sr_test_extra_contracts(uint8_t *memory,size_t size,struct sr_thread_context *context) {
    const uint32_t stream=0x50000,version=0x60000;
    assert(size>version+8 && !sr_rt_guest_entry(0x70810001));
    memcpy(memory+version,"1.2.8",6);
    unsigned cases=0;
    for(unsigned route=0;route<3;++route) {
        memset(memory+stream,0,56);
        struct sr_marshal_frame f={.window=memory,.context=context,.guest_sp=0x1230,
            .core={stream,15,version,56}};
        contract_invoke(init,route,&f);
        assert(!f.status && (int32_t)f.result[0]==Z_OK && contract_word(memory+stream+28));++cases;
        f=(struct sr_marshal_frame){.window=memory,.context=context,.guest_sp=0x1230,.core={stream}};
        contract_invoke(end,route,&f);
        assert(!f.status && (int32_t)f.result[0]==Z_OK && !contract_word(memory+stream+28));++cases;
        if(route==2) continue; /* C routes expose trap status without SIGTRAP. */
        for(unsigned field=32;field<=36;field+=4) {
            uint8_t before[56]={0};
            contract_put(before+field,0x70810001);
            memcpy(memory+stream,before,56);
            f=(struct sr_marshal_frame){.window=memory,.context=context,.guest_sp=0x1230,
                .core={stream,15,version,56}};
            contract_invoke(init,route,&f);
            assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED && !memcmp(memory+stream,before,56));++cases;
        }
    }
    printf("ZLIB_DEFAULT decision=PASS cases=%u empty_registry=REJECTED default_allocator=PASS\n",cases);
    return 0;
}
