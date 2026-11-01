#ifndef SR_TEST_CONTRACT_FIXTURE_H
#define SR_TEST_CONTRACT_FIXTURE_H
#include "sr_marshal.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>

struct contract_capture { uint32_t result[2], lr, context; uint8_t vectors[64]; uint32_t sp, window; };
extern void invoke_window_bridge(void (*)(void), const uint32_t *, struct sr_thread_context *,
                                struct contract_capture *, void *);
extern uint32_t sr_test_read_low, sr_test_read_high, sr_test_write_low, sr_test_write_high;
struct contract_call { unsigned operation; void (*call)(struct sr_marshal_frame *); void (*thunk)(void); };
/* Keep independently linked fixture entry points type checked at definition. */
int sr_test_extra_contracts(uint8_t *, size_t, struct sr_thread_context *);
#define CONTRACT_DECL(name) \
    void sr_marshal_hostcall_##name(struct sr_marshal_frame *); void sr_thunk_##name(void)
#define CONTRACT_CALL(op, name) {SR_MARSHAL_OP_##op, sr_marshal_hostcall_##name, sr_thunk_##name}
static void contract_invoke(struct contract_call call, unsigned route, struct sr_marshal_frame *f) {
    if (route == 0) sr_rt_marshal_dispatch(f, call.operation);
    else if (route == 1) call.call(f);
    else {
        struct contract_capture out = {0};
        invoke_window_bridge(call.thunk, f->core, f->context, &out, f->window);
        memcpy(f->result, out.result, sizeof(f->result));
        assert(out.lr == 0xabcd && out.context && out.sp == 0x1230);
        assert(out.window == (uint32_t)(uintptr_t)f->window);
        for (unsigned i = 0; i < 64; ++i) assert(out.vectors[i] == (uint8_t)(0x14 + (i/16)*0x11));
    }
}
static uint32_t contract_word(const uint8_t *at) { uint32_t v; memcpy(&v, at, 4); return v; }
static void contract_put(uint8_t *at, uint32_t value) { memcpy(at, &value, 4); }
#endif
