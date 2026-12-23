/* A stream compressed, reset, compressed again and read back, all through the bridge. */
#include "contract_fixture.h"
#include <stdio.h>
#include <zlib.h>

#define SYMBOLS(X) X(DEFLATE_INIT2, deflateInit2_) X(DEFLATE, deflate) X(DEFLATE_RESET, deflateReset) \
    X(DEFLATE_END, deflateEnd) X(INFLATE_INIT2, inflateInit2_) X(INFLATE, inflate) \
    X(INFLATE_RESET, inflateReset) X(INFLATE_END, inflateEnd)
#define DECLARE(op, name) CONTRACT_DECL(name);
SYMBOLS(DECLARE)
#define ROW(op, name) static const struct contract_call call_##name = CONTRACT_CALL(op, name);
SYMBOLS(ROW)

enum { SP = 0x1230, INPUT = 0x20000, PACKED = 0x30000, OUTPUT = 0x40000, PACKER = 0x50000,
       READER = 0x50100, VERSION = 0x60000, LENGTH = 40000, CAPACITY = 0xffff };

int sr_test_extra_contracts(uint8_t *memory, size_t size, struct sr_thread_context *context) {
    assert(size > VERSION + 8);
    memcpy(memory + VERSION, "1.2.8", 6);
    for (unsigned i = 0; i < LENGTH; ++i) memory[INPUT + i] = (uint8_t)(i * i >> 7 ^ i);
    struct sr_marshal_frame f;
#define RUN(name, ...) do { \
        f = (struct sr_marshal_frame){.window=memory, .context=context, .guest_sp=SP, .core={__VA_ARGS__}}; \
        contract_invoke(call_##name, route, &f); assert(!f.status); } while (0)
#define FIELD(stream, offset) contract_word(memory + (stream) + (offset))
#define SPAN(stream, in, in_size, out, out_size) do { \
        contract_put(memory + (stream), in); contract_put(memory + (stream) + 4, in_size); \
        contract_put(memory + (stream) + 12, out); contract_put(memory + (stream) + 16, out_size); } while (0)
    for (unsigned route = 0; route < 3; ++route) {
        memset(memory + PACKER, 0, 56); memset(memory + READER, 0, 56);
        const uint32_t stacked[] = {8, Z_DEFAULT_STRATEGY, VERSION, 56};
        for (unsigned i = 0; i < 4; ++i) contract_put(memory + SP + 4 * i, stacked[i]);
        RUN(deflateInit2_, PACKER, 6, Z_DEFLATED, 15);
        assert(f.result[0] == Z_OK && FIELD(PACKER, 28));
        RUN(inflateInit2_, READER, 15, VERSION, 56);
        assert(f.result[0] == Z_OK);
        uint32_t first = 0;
        for (unsigned pass = 0; pass < 2; ++pass) {
            memset(memory + PACKED, 0, CAPACITY); memset(memory + OUTPUT, 0, LENGTH);
            uint32_t before = FIELD(PACKER, 20);
            assert(before == 0);
            for (unsigned at = 0; at < LENGTH; at += 10000) { /* Input arrives in pieces. */
                SPAN(PACKER, INPUT + at, 10000, PACKED + FIELD(PACKER, 20), CAPACITY - FIELD(PACKER, 20));
                RUN(deflate, PACKER, at + 10000 == LENGTH ? Z_FINISH : Z_NO_FLUSH);
                assert(f.result[0] == (at + 10000 == LENGTH ? Z_STREAM_END : Z_OK) && FIELD(PACKER, 4) == 0);
            }
            uint32_t packed = FIELD(PACKER, 20);
            assert(FIELD(PACKER, 8) == LENGTH && packed > 100 && packed < LENGTH);
            if (pass) assert(packed == first);
            first = packed;
            SPAN(READER, PACKED, packed, OUTPUT, LENGTH);
            RUN(inflate, READER, Z_FINISH);
            assert(f.result[0] == Z_STREAM_END && !memcmp(memory + OUTPUT, memory + INPUT, LENGTH));
            RUN(deflateReset, PACKER); assert(f.result[0] == Z_OK && FIELD(PACKER, 20) == 0);
            RUN(inflateReset, READER); assert(f.result[0] == Z_OK && FIELD(READER, 20) == 0);
        }
        if (route != 2) { /* A deflate stream is not an inflate stream. */
            f = (struct sr_marshal_frame){.window=memory, .context=context, .guest_sp=SP, .core={PACKER}};
            contract_invoke(call_inflateEnd, route, &f);
            assert(f.status == SR_TRAP_HANDLE_INVALID);
        }
        RUN(deflateEnd, PACKER); assert(f.result[0] == Z_OK && FIELD(PACKER, 28) == 0);
        RUN(inflateEnd, READER); assert(f.result[0] == Z_OK && FIELD(READER, 28) == 0);
        RUN(deflateReset, PACKER); assert((int32_t)f.result[0] == Z_STREAM_ERROR);
        contract_put(memory + SP + 12, 60);
        RUN(deflateInit2_, PACKER, 6, Z_DEFLATED, 15); assert((int32_t)f.result[0] == Z_VERSION_ERROR);
    }
    puts("ZLIB_DEFLATE decision=PASS");
    return 0;
}
