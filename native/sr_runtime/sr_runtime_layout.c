/* Compile-time checks for the C/assembly SR runtime ABI. */

#include "sr_runtime.h"

#include <stddef.h>

#define SR_CHECK_CTX(field, macro) _Static_assert(offsetof(struct sr_thread_context, field) == macro, #field)
#define SR_CHECK_SPILL(field, macro) _Static_assert(offsetof(struct sr_guest_spill, field) == macro, #field)

SR_CHECK_CTX(fpscr_image, SR_CTX_FPSCR);
SR_CHECK_CTX(q_flag, SR_CTX_Q_FLAG);
SR_CHECK_CTX(ge_bits, SR_CTX_GE_BITS);
SR_CHECK_CTX(reserved0, SR_CTX_FP_STATE);
SR_CHECK_CTX(tpidruro, SR_CTX_TPIDRURO);
SR_CHECK_CTX(exclusive_address, SR_CTX_EXCLUSIVE_ADDRESS);
SR_CHECK_CTX(exclusive_value, SR_CTX_EXCLUSIVE_VALUE);
SR_CHECK_CTX(errno_slot_address, SR_CTX_ERRNO_SLOT);
SR_CHECK_CTX(shadow_stack_pointer, SR_CTX_SHADOW_STACK);
SR_CHECK_CTX(exclusive_width, SR_CTX_EXCLUSIVE_WIDTH);
SR_CHECK_CTX(exclusive_valid, SR_CTX_EXCLUSIVE_VALID);
SR_CHECK_CTX(magic, SR_CTX_MAGIC);
SR_CHECK_CTX(guest_sp, SR_CTX_GUEST_SP);
SR_CHECK_CTX(thread_ordinal, SR_CTX_THREAD_ORDINAL);
SR_CHECK_CTX(resume_host_sp, SR_CTX_RESUME_HOST_SP);
SR_CHECK_CTX(resume_host_fp, SR_CTX_RESUME_HOST_FP);
SR_CHECK_CTX(resume_core, SR_CTX_RESUME_CORE);
SR_CHECK_CTX(resume_nzcv, SR_CTX_RESUME_NZCV);
SR_CHECK_CTX(resume_target, SR_CTX_RESUME_TARGET);
SR_CHECK_CTX(resume_kind, SR_CTX_RESUME_KIND);
SR_CHECK_CTX(resume_vectors, SR_CTX_RESUME_VECTORS);
SR_CHECK_CTX(hook_stage, SR_CTX_HOOK_STAGE);

SR_CHECK_SPILL(x, SR_SPILL_X0);
SR_CHECK_SPILL(x9, SR_SPILL_X9);
SR_CHECK_SPILL(x10, SR_SPILL_X10);
SR_CHECK_SPILL(x15, SR_SPILL_X15);
SR_CHECK_SPILL(x16, SR_SPILL_X16);
SR_CHECK_SPILL(x19_x28, SR_SPILL_X19);
_Static_assert(offsetof(struct sr_guest_spill, x19_x28[9]) == SR_SPILL_X28, "x28");
SR_CHECK_SPILL(nzcv, SR_SPILL_NZCV);
SR_CHECK_SPILL(fpsr, SR_SPILL_FPSR);
SR_CHECK_SPILL(host_fp, SR_SPILL_HOST_FP);
SR_CHECK_SPILL(host_lr, SR_SPILL_HOST_LR);
SR_CHECK_SPILL(q, SR_SPILL_Q0);

_Static_assert(sizeof(struct sr_thread_context) == SR_CTX_BYTES, "thread context size");
_Static_assert(sizeof(struct sr_guest_spill) == SR_SPILL_BYTES, "guest spill size");
_Static_assert(sizeof(struct sr_dispatch_entry) == 12, "dispatch entry size");
_Static_assert(sizeof(struct sr_host_map_entry) == 16, "host map entry size");
_Static_assert(offsetof(struct sr_runtime_tables, host_map_format) == 132, "host map format ABI");
_Static_assert(sizeof(struct sr_runtime_tables) == 176, "runtime tables ABI");
