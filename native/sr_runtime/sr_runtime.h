#ifndef ARMPORT_SR_RUNTIME_H
#define ARMPORT_SR_RUNTIME_H

/*
 * SR-C3/C6 runtime core: the host side of the SR contract v1 (FASTPATH §5),
 * exposed through the per-library runtime ABI v2.
 *
 * This header is shared by C and assembly.  Offsets used by assembly are
 * macros checked against the C layouts in sr_runtime_layout.c.  Everything
 * below the "C only" guard is the stable C ABI; the §14 lookup exports are
 * part of it.
 *
 * The runtime never executes guest bytes and never stores a host pointer in
 * guest-visible memory.
 */

/* ---- Contract v1 window layout (guest addresses) ------------------------ */

#define SR_RUNTIME_ABI_VERSION 3
#define SR_RUNTIME_MAX_LIBRARIES 8
#define SR_WINDOW_GRANULE 0x10000
#define SR_WINDOW_HIGH_GUARD 0x10000
#define SR_GUEST_BOUNDARY_LO 0x00010000
#define SR_GUEST_BOUNDARY_HI 0x01000000
#define SR_GUEST_IMAGES_LO 0x10000000
#define SR_GUEST_IMAGES_HI 0x18000000
#define SR_GUEST_STACKS_LO 0x18000000
#define SR_GUEST_STACKS_HI 0x20000000
#define SR_GUEST_STAGING_LO 0x20000000
#define SR_GUEST_STAGING_HI 0x28000000
#define SR_GUEST_HEAP_LO 0x28000000
#define SR_GUEST_HEAP_HI 0xFFF00000
#define SR_THREAD_STACK_DEFAULT 0x00100000
#define SR_THREAD_STACK_GUARD 0x00010000
#define SR_GUEST_TLS_BYTES 256
#define SR_INITIAL_FPSCR 0x60000000
/* FPSCR image bits that are FPCR controls (AHP..IOE, bits 26:8; 14:13 are
   RES0 in both). The rest is status: in FPCR it lands in RES0 bits or, with
   FEAT_AFP, in FIZ/AH/NEP (bits 2:0), which ARM32 does not have. Bridges
   compare and write only these bits, so an unchanged FPCR is never rewritten. */
#define SR_FPSCR_FPCR_BITS 0x07ffff00
/* Guest lr for host-to-guest entries.  In the high guard, never code. */
#define SR_GUEST_RETURN_SENTINEL 0xFFFFFFF0

/* ---- Non-local control (SR-C4) ------------------------------------------- */
/* The guest unwinder must recognize the return sentinel as the end of guest
   code, not as an unknown PC.  The runtime writes one EHABI index entry for
   [SR_EH_BOUNDARY_RANGE_LO, SR_EH_BOUNDARY_RANGE_HI) at
   SR_GUEST_RUNTIME_EH_BASE; the SR-C2 prelinker lists that range in the
   support image's __gnu_Unwind_Find_exidx table.  The entry's personality is
   SR_EH_BOUNDARY_PERSONALITY, which is never code: dispatching to it during
   an exception search is SR_EH_ACROSS_HOST, and during a forced unwind
   (_Unwind_Backtrace) it ends the stack. */
#define SR_GUEST_RUNTIME_EH_BASE 0x00FF0000
#define SR_EH_BOUNDARY_RANGE_LO 0xFFFFFF00
#define SR_EH_BOUNDARY_RANGE_HI 0xFFFFFFFF
#define SR_EH_BOUNDARY_PERSONALITY 0xFFFFFFE0
#define SR_EH_US_FORCE_UNWIND 8
#define SR_EH_URC_END_OF_STACK 5

/* SR-private layout of a guest jmp_buf/sigjmp_buf written by sr_setjmp.
   Guest code treats the buffer as opaque; 128 bytes fit bionic's 256-byte
   ARM32 jmp_buf. */
#define SR_JMPBUF_MAGIC 0x314A5253 /* "SRJ1" */
#define SR_JMPBUF_FLAGS 4          /* bit 0: signal mask saved */
#define SR_JMPBUF_SIGMASK 8        /* 8-byte kernel sigset */
#define SR_JMPBUF_CORE 16          /* r4-r11 */
#define SR_JMPBUF_SP 48
#define SR_JMPBUF_LR 52            /* interworking return target */
#define SR_JMPBUF_FPSCR 56
#define SR_JMPBUF_THREAD 60        /* owning thread ordinal */
#define SR_JMPBUF_VECTORS 64       /* q4-q7 (guest d8-d15) */
#define SR_JMPBUF_BYTES 128

/* ---- Trap codes: SR contract registry index + 1 (the BRK immediate) ----- */

#define SR_TRAP_UNSUPPORTED_INSTANCE 1
#define SR_TRAP_UNOWNED 2
#define SR_TRAP_INDIRECT_MISS 3
#define SR_TRAP_ISA_MISMATCH 4
#define SR_TRAP_RET_MISMATCH 5
#define SR_TRAP_JT_RANGE 6
#define SR_TRAP_EH_ACROSS_HOST 7
#define SR_TRAP_IMPORT_UNIMPLEMENTED 8
#define SR_TRAP_HANDLE_INVALID 9
#define SR_TRAP_WINDOW_RANGE 10
#define SR_TRAP_SIGNAL_UNSUPPORTED 11
#define SR_TRAP_SYSCALL_UNSUPPORTED 12
#define SR_TRAP_CODE_COUNT 12
/* Fatal runtime conditions that are not contract traps. */
#define SR_FATAL_GUEST_FAULT 0x100
#define SR_MEMORY_ALIGNMENT_BRK 0x8020
#define SR_GUEST_UNDEFINED_BRK 0x8021
/* Alignment trap without the guest-PC word: the host map names the PC. */
#define SR_MAPPED_ALIGNMENT_BRK 0x8022
#define SR_FATAL_HEAP_CORRUPTION 0x101
#define SR_FATAL_RUNTIME 0x102

/* ---- Thread context (x15) ------------------------------------------------ */
/* 0..63 is the qualified prefix (sr_exec_context_v1); templates address it. */
#define SR_CTX_FPSCR 0
#define SR_CTX_Q_FLAG 4
#define SR_CTX_GE_BITS 8
#define SR_CTX_FP_STATE 12
#define SR_CTX_TPIDRURO 16
#define SR_CTX_EXCLUSIVE_ADDRESS 24
#define SR_CTX_EXCLUSIVE_VALUE 32
#define SR_CTX_ERRNO_SLOT 40
#define SR_CTX_SHADOW_STACK 48
#define SR_CTX_EXCLUSIVE_WIDTH 56
#define SR_CTX_EXCLUSIVE_VALID 60
/* Runtime-owned fields. */
#define SR_CTX_MAGIC 64
#define SR_CTX_GUEST_SP 68
#define SR_CTX_THREAD_ORDINAL 84
#define SR_CTX_RESUME_HOST_SP 112
#define SR_CTX_RESUME_HOST_FP 120
#define SR_CTX_RESUME_CORE 128
#define SR_CTX_RESUME_NZCV 192
#define SR_CTX_RESUME_TARGET 196
#define SR_CTX_RESUME_KIND 200
#define SR_CTX_RESUME_VECTORS 208
#define SR_CTX_HOOK_STAGE 464
#define SR_CTX_BYTES 480
#define SR_CTX_MAGIC_VALUE 0x58435253 /* "SRCX" */

/* ---- Guest register spill (host stack) used by runtime entry stubs ------- */
/* x0-x3, x9, x10, x15, x16, x19-x28 as 64-bit slots, NZCV, FPSR, Q0-Q15. */
#define SR_SPILL_X0 0
#define SR_SPILL_X9 32
#define SR_SPILL_X10 40
#define SR_SPILL_X15 48
#define SR_SPILL_X16 56
#define SR_SPILL_X19 64
#define SR_SPILL_X28 136
#define SR_SPILL_NZCV 144
#define SR_SPILL_FPSR 152
#define SR_SPILL_HOST_FP 160
#define SR_SPILL_HOST_LR 168
#define SR_SPILL_Q0 176
#define SR_SPILL_BYTES 432

/* ---- Host-to-guest entry register block ---------------------------------- */
#define SR_ENTER_IN 0
#define SR_ENTER_OUT 16
#define SR_ENTER_OUT_SP 24
#define SR_ENTER_BYTES 32

#define SR_DISPATCH_CACHE_ENTRIES 4096
#define SR_DISPATCH_CACHE_MASK 0xfff
#define SR_DISPATCH_CACHE_RECORD_GUEST 0
#define SR_DISPATCH_CACHE_RECORD_HOST 8
#define SR_DISPATCH_CACHE_RECORD_BYTES 16

#ifndef __ASSEMBLER__

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif

#define SR_API __attribute__((visibility("default")))

/* Source-level compatibility inside the runtime keeps subsystem names short;
   every externally visible ELF symbol is nevertheless namespaced. */
#define sr_window_commit sr_rt_window_commit
#define sr_window_base sr_rt_window_base
#define sr_guest_base sr_rt_guest_base
#define sr_guest_to_host sr_rt_guest_to_host
#define sr_host_to_guest sr_rt_host_to_guest
#define sr_window_release sr_rt_window_release
#define sr_window_readable sr_rt_window_readable
#define sr_window_writable sr_rt_window_writable
#define sr_heap_malloc sr_rt_heap_malloc
#define sr_heap_free sr_rt_heap_free
#define sr_heap_calloc sr_rt_heap_calloc
#define sr_heap_realloc sr_rt_heap_realloc
#define sr_heap_memalign sr_rt_heap_memalign
#define sr_heap_posix_memalign sr_rt_heap_posix_memalign
#define sr_heap_usable_size sr_rt_heap_usable_size
#define sr_heap_get_stats sr_rt_heap_get_stats
#define sr_heap_validate sr_rt_heap_validate
#define sr_heap_for_each sr_rt_heap_for_each
#define sr_thread_context_current sr_rt_thread_context_current
#define sr_thread_context_create sr_rt_thread_context_create
#define sr_thread_context_release sr_rt_thread_context_release
#define sr_thread_context_live_count sr_rt_thread_context_live_count
#define sr_thread_validate sr_rt_thread_validate
#define sr_call_guest sr_rt_call_guest
#define sr_shadow_push sr_rt_shadow_push
#define sr_shadow_pop sr_rt_shadow_pop
#define sr_runtime_set_svc_handler sr_rt_set_svc_handler
#define sr_log sr_rt_log
#define sr_log_set_level sr_rt_log_set_level
#define sr_live_start sr_rt_live_start
#define sr_live_swap sr_rt_live_swap
#define sr_live_sample sr_rt_live_sample

/* ---- Generated tables (SR-C5) --------------------------------------------- */

/* One byte run of a sparse image: bytes[offset..offset+size) of the guest
   image, stored back to back in the descriptor's bytes. */
struct sr_image_run {
    uint32_t offset;             /* from guest_base */
    uint32_t size;
};

/* One guest image at its fixed contract base, in initialization order. */
struct sr_image_descriptor {
    const char *name;
    const uint8_t *bytes;        /* prelinked .srimg bytes, or the runs' bytes */
    uint32_t byte_count;         /* <= span; the remainder is zero */
    uint32_t guest_base;         /* 64 KiB aligned, inside the images region */
    uint32_t span;               /* guest bytes owned from guest_base */
    uint32_t init_function;      /* DT_INIT guest address, or 0 */
    uint32_t init_array;         /* DT_INIT_ARRAY guest address, or 0 */
    uint32_t init_array_count;
    uint32_t exidx;              /* PT_ARM_EXIDX guest address, or 0 */
    uint32_t exidx_count;        /* 8-byte entries */
    uint32_t readonly_low;       /* optional read-only hardening range */
    uint32_t readonly_high;
    /* Optional sparse layout: run_count ascending, disjoint runs whose sizes
       sum to byte_count; every byte outside them is zero. With no runs,
       bytes is the image prefix [0, byte_count). */
    const struct sr_image_run *runs;
    uint32_t run_count;
    uint32_t vfp_layout;         /* SR_VFP_LAYOUT_* (sr_vfp_layout.h); 0 is packed */
};

#define SR_ISA_ARM 1u
#define SR_ISA_THUMB 2u

enum sr_dispatch_kind {
    SR_DISPATCH_FUNCTION = 1,    /* sr_f_* function or alternate entry */
    SR_DISPATCH_CODE_POINTER = 2,/* relocation target with an entry stub */
    SR_DISPATCH_TRAMPOLINE = 3,  /* import trampoline slot -> thunk */
    SR_DISPATCH_LANDING = 4,     /* EH landing pad: lookup only, never dispatched */
};

/* Sorted by guest, unique.  host_offset is relative to tables->host_anchor. */
struct sr_dispatch_entry {
    uint32_t guest;              /* bit 0 clear */
    uint16_t isa_mask;           /* SR_ISA_ARM | SR_ISA_THUMB */
    uint16_t kind;
    int32_t host_offset;
};

/* Host range of one guest instruction.  Sorted by host_offset, disjoint. */
struct sr_host_map_entry {
    int32_t host_offset;         /* relative to tables->host_anchor */
    uint32_t host_size;
    uint32_t guest_pc;
    uint8_t isa;                 /* 1 A32, 2 T16, 3 T32 */
    uint8_t guest_size;
    uint16_t reserved;
};

/* Shipped, function-granularity host attribution.  The full instruction map
   is a link-kit artifact (SR-C7), not a product-runtime requirement. */
struct sr_function_map_entry {
    int32_t host_offset;
    uint32_t host_size;
    uint32_t guest_entry;
    uint32_t reserved;
};

/* A library may own more than one disjoint guest range: its image and its
   boundary/trampoline allocation are the usual pair.  Ranges are sorted and
   non-overlapping within a table set and across all registered libraries. */
struct sr_guest_range {
    uint32_t low;
    uint32_t high;
};

struct sr_runtime_tables {
    uint32_t abi_version;        /* SR_RUNTIME_ABI_VERSION */
    const char *library_name;    /* unique member of expected_libraries */
    const char *build_id;        /* identical for the complete link kit */
    uint32_t expected_library_count;
    const char *const *expected_libraries; /* sorted, unique */
    uint32_t dependency_count;
    const char *const *dependencies;       /* direct dependencies by name */
    uint32_t guest_range_count;
    const struct sr_guest_range *guest_ranges;
    uint32_t image_count;
    const struct sr_image_descriptor *images;
    const uint8_t *boundary_bytes;
    uint32_t boundary_guest_base;    /* 64 KiB aligned, in boundary region */
    uint32_t boundary_size;
    uint32_t dispatch_count;
    const struct sr_dispatch_entry *dispatch;
    const struct sr_host_map_entry *host_map;
    uint32_t host_map_count;
    /* Uses former LP64 padding; zero retains the legacy flat map ABI.
       One is immutable SRHM with bounded prefix checkpoints. */
    uint32_t host_map_format;
    const struct sr_function_map_entry *function_map;
    uint32_t function_map_count;
    int32_t translated_text_offset;  /* complete generated text from host_anchor */
    uint32_t translated_text_size;   /* includes trailers and trap stubs */
    const void *host_anchor;
    const char *contract_id;
};

/* ---- Runtime lifecycle ---------------------------------------------------- */

/* Called by each product-library constructor.  Registration maps only that
   library's data and publishes it atomically after all cross-table checks. */
SR_API int sr_rt_register(const struct sr_runtime_tables *tables);
/* Fills the game's own start text buffer (char_bytes per character) before any
   game code runs. No text, or a buffer in another library's image, does nothing. */
SR_API int sr_rt_start_text(const struct sr_runtime_tables *tables, const char *text,
                            uint32_t address, uint32_t size, uint32_t char_bytes);
/* Puts the engine's getter where C# finds the setter of its frame limit, so the
   game's request does nothing. Only if ``wanted`` is "off". */
SR_API int sr_rt_lift_frame_limit(const struct sr_runtime_tables *tables, const char *wanted,
                                  uint32_t slot, uint32_t setter, uint32_t getter);
/* Every reverse thunk passes its own immutable table-set address.  Direct
   dependencies initialize first, independent of constructor/load order. */
SR_API int sr_rt_enter(const struct sr_runtime_tables *tables);
SR_API int sr_rt_run_guest_initializers(const struct sr_runtime_tables *tables);

/* ---- §14 lookup exports -------------------------------------------------- */

SR_API void *sr_rt_window_base(void);
SR_API uint32_t sr_rt_guest_base(const char *image_name);
SR_API void *sr_rt_guest_to_host(uint32_t guest_address);
/* The recompiled entry of a function or alternate entry (dispatch kind
   FUNCTION with a matching ISA), else NULL.  These are the hookable
   addresses (SR-M1). */
SR_API void *sr_rt_guest_entry(uint32_t guest_address);
/* The VFP layout of the registered image that owns guest_address, else
   UINT32_MAX. Code that lowers guest VFP accesses itself must use it. */
SR_API uint32_t sr_rt_guest_vfp_layout(uint32_t guest_address);
SR_API uint32_t sr_rt_host_to_guest(const void *host_pc);
/* Register an ABI adapter, never a raw host API pointer. The returned ARM
   callable token has immutable process lifetime and cannot alias source code. */
SR_API uint32_t sr_rt_register_hostcall(void (*adapter)(void));

/* ---- Window ---------------------------------------------------------------- */

#define SR_PROT_NONE 0
#define SR_PROT_READ 1
#define SR_PROT_READ_WRITE 3

SR_API int sr_window_commit(uint32_t guest_low, uint32_t guest_high, int protection);
SR_API int sr_window_release(uint32_t guest_low, uint32_t guest_high);
/* True when [address, address + size) is committed guest memory. */
SR_API int sr_window_readable(uint32_t address, uint32_t size);
SR_API int sr_window_writable(uint32_t address, uint32_t size);
/* Stable, read-only view of the runtime-owned atomic permission maps. Generated
   code uses acquire loads; callers must never write through these pointers. */
struct sr_window_permissions {
    const void *readable;
    const void *writable;
};
SR_API extern const struct sr_window_permissions sr_rt_window_permissions;
SR_API extern uint32_t sr_rt_region_cache_enabled;

/* ---- Guest heap (guest addresses; 0 is NULL, errno = ENOMEM on failure) ---- */

SR_API uint32_t sr_heap_malloc(uint64_t size);
SR_API void sr_heap_free(uint32_t guest);
SR_API uint32_t sr_heap_calloc(uint64_t count, uint64_t size);
SR_API uint32_t sr_heap_realloc(uint32_t guest, uint64_t size);
SR_API uint32_t sr_heap_memalign(uint64_t alignment, uint64_t size);
/* Returns 0, EINVAL, or ENOMEM; *result is written only on success. */
SR_API int sr_heap_posix_memalign(uint32_t *result, uint64_t alignment, uint64_t size);
SR_API uint32_t sr_heap_usable_size(uint32_t guest);

struct sr_heap_stats {
    uint64_t live_allocations;
    uint64_t usable_bytes;
    uint64_t committed_bytes;
    uint64_t runs;
    uint64_t large_extents;
    uint64_t free_extents;
    uint64_t free_pages;
    uint64_t top_pages;
    uint64_t failures;
};

struct sr_heap_validation {
    uint64_t checked_extents;
    uint64_t checked_allocations;
    uint32_t failure;            /* 0 when every invariant holds */
    uint32_t failure_page;
};

SR_API void sr_heap_get_stats(struct sr_heap_stats *stats);
/* Walks the complete registry under every heap lock; returns 0 when valid. */
SR_API int sr_heap_validate(struct sr_heap_validation *report);
/* Calls visit(address, usable_size) for every live allocation. */
SR_API void sr_heap_for_each(void (*visit)(uint32_t address, uint32_t usable_size, void *data),
                             void *data);

/* ---- Thread contexts --------------------------------------------------------- */

struct sr_shadow_record;

struct sr_thread_context {
    /* Qualified prefix (== sr_exec_context_v1). */
    uint32_t fpscr_image;
    uint32_t q_flag;
    uint32_t ge_bits;
    uint32_t reserved0;
    uint64_t tpidruro;               /* guest TLS block */
    uint64_t exclusive_address;
    uint64_t exclusive_value;
    uint64_t errno_slot_address;     /* guest address of this thread's errno */
    uint64_t shadow_stack_pointer;   /* host: newest struct sr_shadow_record */
    uint32_t exclusive_width;
    uint32_t exclusive_valid;
    /* Runtime-owned. */
    uint32_t magic;
    uint32_t guest_sp;               /* guest sp at the current host boundary */
    uint32_t stack_low;              /* lowest usable guest stack byte */
    uint32_t stack_high;             /* initial guest sp */
    uint32_t guard_low;
    uint32_t thread_ordinal;
    uint32_t entry_depth;
    uint32_t stack_granules;
    uint64_t host_thread;
    uint64_t signal_stack;           /* host sigaltstack base */
    uint64_t resume_host_sp;
    uint64_t resume_host_fp;
    uint32_t resume_core[16];        /* sr_resume guest register image */
    uint32_t resume_nzcv;
    uint32_t resume_target;
    uint32_t resume_kind;            /* enum sr_resume_kind */
    uint32_t reserved1;
    uint8_t resume_vectors[16][16];  /* 16-byte aligned for STP/LDP Q */
    uint64_t hook_stage;             /* sr_hook: stack words for the next original call */
    uint32_t guest_altstack;         /* sigaltstack as the guest set it; size 0: none */
    uint32_t guest_altstack_size;
} __attribute__((aligned(16)));

/* The calling host thread's context, created on first use. */
SR_API struct sr_thread_context *sr_thread_context_current(void);
/* Optional native TLS storage from the already validated API29 helper.
   NULL on API24, without the helper, or before runtime initialization. */
SR_API void **sr_rt_native_tls_slots(void);
/* Creates and binds a context with an explicit guest stack size. */
SR_API struct sr_thread_context *sr_thread_context_create(uint32_t stack_bytes);
SR_API void sr_thread_context_release(struct sr_thread_context *context);
SR_API uint32_t sr_thread_context_live_count(void);
/* 0 when every live context and guest stack slot is consistent. */
SR_API int sr_thread_validate(void);
/* Capture libc errno immediately after a generated host call without making
   every importing DSO acquire a guest-visible __errno GOT edge (SR-D2). */
SR_API int sr_rt_capture_host_errno(void);

/* SR-D3's single process-wide HLE owner.  Native import thunks pass the
   private 48-byte D2/D3 frame and a stable generated operation number. */
struct sr_hle_frame;
SR_API void sr_rt_hle_dispatch(struct sr_hle_frame *frame, uint32_t operation);
SR_API __attribute__((noreturn)) void sr_rt_signal_unsupported(uint32_t signal_number);

/* ---- Host-to-guest calls ------------------------------------------------------ */

struct sr_guest_call {
    uint32_t target;                 /* interworking guest address */
    uint32_t arguments[4];           /* r0-r3 */
    uint32_t stack_argument_count;
    const uint32_t *stack_arguments; /* AAPCS order, pushed below guest sp */
    uint32_t result[2];              /* r0, r1 */
};

#define SR_CALL_OK 0
#define SR_CALL_NO_CONTEXT 1
#define SR_CALL_INDIRECT_MISS 2
#define SR_CALL_ISA_MISMATCH 3
#define SR_CALL_STACK_OVERFLOW 4
#define SR_CALL_STACK_IMBALANCE 5

SR_API int sr_call_guest(struct sr_guest_call *call);
/* Native TLS destructor entry only: abandoned guest frames are no longer live.
 * Reclaim a temporary context even on the final native destructor round. */
SR_API int sr_rt_call_guest_thread_destructor(struct sr_guest_call *call);

/* ---- Non-local control primitives (SR-C4 builds on these) ---------------------- */

enum sr_shadow_kind {
    SR_SHADOW_CATCH = 1,             /* a translated activation's catch point */
    SR_SHADOW_BOUNDARY = 2,          /* a host-to-guest entry */
    SR_SHADOW_SIGNAL = 3,            /* host signal delivery below a BOUNDARY */
    SR_SHADOW_HOOK = 4,              /* an SR-M1 hook body (host code) */
};

enum sr_resume_kind {
    SR_RESUME_EXCEPTION = 0,         /* guest unwinder register restore */
    SR_RESUME_LONGJMP = 1,           /* siglongjmp/longjmp */
};

struct sr_eh_pad {
    uint32_t guest_pc;               /* interworking resume target */
    uint32_t reserved;
    uint64_t host_address;           /* host label of the pad */
};

struct sr_eh_function {
    uint32_t guest_low;
    uint32_t guest_high;
    uint32_t pad_count;
    uint32_t reserved;
    const struct sr_eh_pad *pads;    /* sorted by guest_pc */
};

/* Lives in the registering host frame.  48 bytes; link first. */
struct sr_shadow_record {
    struct sr_shadow_record *link;
    uint32_t kind;
    uint32_t guest_sp_high;          /* guest sp at registration */
    const struct sr_eh_function *function;
    uint64_t host_sp;                /* activation's host sp (== x29) */
    uint64_t host_fp;
    uint64_t reserved;
};

SR_API void sr_shadow_push(struct sr_thread_context *context, struct sr_shadow_record *record);
SR_API void sr_shadow_pop(struct sr_thread_context *context, struct sr_shadow_record *record);

/* longjmp to an sr_setjmp buffer at guest address env.  A value of 0
   resumes as 1.  Crossing a host-to-guest boundary traps SR_EH_ACROSS_HOST
   unless that boundary delivered a host signal (siglongjmp out of a guest
   signal handler).  Never returns. */
SR_API __attribute__((noreturn)) void sr_rt_longjmp(struct sr_thread_context *context,
                                                    uint32_t env, uint32_t value);

/* ---- Syscall hook (SR-D3 installs the ARM32-EABI table) ------------------------ */

struct sr_guest_spill;
/* Returns 0 when handled (guest registers updated in the spill), nonzero to
   report SR_SYSCALL_UNSUPPORTED. */
typedef int (*sr_svc_handler)(struct sr_thread_context *context, uint32_t immediate,
                              struct sr_guest_spill *spill);
SR_API void sr_runtime_set_svc_handler(sr_svc_handler handler);

/* The layout saved by runtime entry stubs (dispatch slow path, sr_svc). */
struct sr_guest_spill {
    uint64_t x[4];                   /* r0-r3 */
    uint64_t x9;                     /* r12 */
    uint64_t x10;                    /* lr */
    uint64_t x15;                    /* context */
    uint64_t x16;                    /* target or immediate */
    uint64_t x19_x28[10];            /* r4-r11, sp, window */
    uint64_t nzcv;
    uint64_t fpsr;
    uint64_t host_fp;
    uint64_t host_lr;
    uint8_t q[16][16];
};

/* ---- Logging ------------------------------------------------------------------- */

#define SR_LOG_ERROR 0
#define SR_LOG_WARN 1
#define SR_LOG_INFO 2
#define SR_LOG_DEBUG 3

SR_API void sr_log(int level, const char *format, ...) __attribute__((format(printf, 2, 3)));
SR_API void sr_log_set_level(int level);
#ifdef SR_DISPATCH_PROFILE
/* Diagnostic dispatch-profile builds only: log the aggregate counters. */
SR_API void sr_rt_dispatch_profile_dump(void);
#endif

/* Observations count successful native swaps; sample heartbeat also covers stalls. */
SR_API void sr_live_start(void);
SR_API void sr_live_swap(uint32_t display, uint32_t surface, int succeeded);
SR_API void sr_live_sample(void);

/* ---- Entry stubs (sr_entry.S): referenced by translated code ------------------- */

SR_API void sr_rt_dispatch_call(void);
SR_API void sr_rt_dispatch_jump(void);
SR_API void sr_rt_resume(void);
SR_API void sr_rt_svc(void);
SR_API void sr_rt_setjmp(void);

#if defined(__cplusplus)
}
#endif

#endif /* __ASSEMBLER__ */

#endif
