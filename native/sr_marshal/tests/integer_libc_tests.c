#include "contract_fixture.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

CONTRACT_DECL(strtoimax); CONTRACT_DECL(strtoumax);
CONTRACT_DECL(lrand48); CONTRACT_DECL(srand48);
static const struct contract_call calls[] = {
    CONTRACT_CALL(STRTOIMAX, strtoimax), CONTRACT_CALL(STRTOUMAX, strtoumax),
    CONTRACT_CALL(LRAND48, lrand48), CONTRACT_CALL(SRAND48, srand48),
};
static unsigned provider_calls;
static intmax_t counted_parse(const char *s, char **e, int b) {
    ++provider_calls; return strtoimax(s, e, b);
}
static long bad_random(void) { return (long)INT32_MAX + 1; }

int sr_test_extra_contracts(uint8_t *memory, size_t capacity, struct sr_thread_context *context) {
    const char *strings[] = {"", " ", "not a number", "0", "+1x", "-1", "  -010tail", "0xff!",
        "9223372036854775807", "-9223372036854775808", "9223372036854775808",
        "-9223372036854775809", "18446744073709551615", "18446744073709551616",
        "-18446744073709551615", "-18446744073709551616", "zzzz", "101010", "09"};
    const int bases[] = {0, 2, 8, 10, 16, 36};
    const uint32_t input = 0x20000, output = 0x40003;
    unsigned cases = 0;
    for (unsigned u = 0; u < 2; ++u) for (unsigned b = 0; b < sizeof(bases)/sizeof(*bases); ++b)
    for (unsigned s = 0; s < sizeof(strings)/sizeof(*strings); ++s) {
        strcpy((char *)memory + input, strings[s]);
        char *end = NULL; errno = EDOM;
        uint64_t expected = u ? strtoumax(strings[s], &end, bases[b]) :
            (uint64_t)strtoimax(strings[s], &end, bases[b]);
        int expected_errno = errno;
        for (unsigned route = 0; route < 3; ++route) for (unsigned optional = 0; optional < 2; ++optional) {
            memset(memory + output - 1, 0xa5, 6);
            contract_put(memory + context->errno_slot_address, EDOM);
            struct sr_marshal_frame f = {.context=context, .window=memory,
                .core={input, optional ? output : 0, bases[b], 0}, .guest_sp=0x1230};
            errno = EBUSY;
            contract_invoke(calls[u], route, &f);
            assert(!f.status && ((uint64_t)f.result[0] | ((uint64_t)f.result[1] << 32)) == expected);
            assert(errno == EBUSY && contract_word(memory+context->errno_slot_address) == (uint32_t)expected_errno);
            assert(memory[output-1] == 0xa5 && memory[output+4] == 0xa5);
            assert(contract_word(memory+output) == (optional ? input+(uint32_t)(end-strings[s]) : 0xa5a5a5a5));
            ++cases;
        }
    }
    /* Output slots need no readable initial value; revoked write permission
     * rejects before even a modded provider can perform a side effect. */
    strcpy((char *)memory+input, "123");
    sr_test_read_low=output; sr_test_read_high=output+4;
    struct sr_marshal_frame f = {.context=context,.window=memory,.core={input,output,10,0}};
    sr_rt_marshal_dispatch_import(&f, SR_MARSHAL_OP_STRTOIMAX, (void *)counted_parse);
    assert(!f.status && f.result[0] == 123 && provider_calls == 1);
    sr_test_read_low=sr_test_read_high=0;
    const uint32_t invalid[] = {0, (uint32_t)capacity, UINT32_MAX};
    for (unsigned i=0;i<sizeof(invalid)/sizeof(*invalid);++i) {
        f=(struct sr_marshal_frame){.context=context,.window=memory,.core={invalid[i],output,10,0}};
        sr_rt_marshal_dispatch_import(&f, SR_MARSHAL_OP_STRTOIMAX, (void *)counted_parse);
        assert(f.status == SR_TRAP_WINDOW_RANGE && provider_calls == 1); ++cases;
    }
    sr_test_write_low=output; sr_test_write_high=output+4;
    f=(struct sr_marshal_frame){.context=context,.window=memory,.core={input,output,10,0}};
    sr_rt_marshal_dispatch_import(&f, SR_MARSHAL_OP_STRTOIMAX, (void *)counted_parse);
    assert(f.status == SR_TRAP_WINDOW_RANGE && provider_calls == 1);
    sr_test_write_low=sr_test_write_high=0;

    const uint32_t seeds[] = {0,1,0x7fffffff,0x80000000,0xffffffff,0x12345678};
    for (unsigned s=0;s<sizeof(seeds)/sizeof(*seeds);++s) for (unsigned route=0;route<3;++route) {
        contract_put(memory+context->errno_slot_address, EDOM); errno=EBUSY;
        f=(struct sr_marshal_frame){.context=context,.window=memory,.core={seeds[s],0,0,0}};
        contract_invoke(calls[3],route,&f);
        uint64_t state=((uint64_t)seeds[s]<<16)|0x330e;
        for (unsigned i=0;i<256;++i) {
            state=(state*UINT64_C(0x5deece66d)+11)&UINT64_C(0xffffffffffff);
            contract_invoke(calls[2],route,&f);
            assert(!f.status && f.result[0]==state>>17 && f.result[1]==0);
            assert(errno==EBUSY && contract_word(memory+context->errno_slot_address)==EDOM); ++cases;
        }
    }
    f=(struct sr_marshal_frame){.context=context,.window=memory};
    sr_rt_marshal_dispatch_import(&f, SR_MARSHAL_OP_LRAND48, (void *)bad_random);
    assert(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED);
    printf("INTEGER_LIBC decision=PASS cases=%u guest_pcs=PASS errno=PASS permissions=PASS\n",cases);
    return 0;
}
