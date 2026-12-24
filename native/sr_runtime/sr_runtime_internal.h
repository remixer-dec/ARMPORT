#ifndef ARMPORT_SR_RUNTIME_INTERNAL_H
#define ARMPORT_SR_RUNTIME_INTERNAL_H

#include "sr_runtime.h"
#include "sr_fp_status.h"
#include "sr_pc_map.h"
#include "sr_vfp_layout.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SR_HIDDEN __attribute__((visibility("hidden")))
#define SR_WINDOW_BYTES (UINT64_C(1) << 32)
#define SR_WINDOW_RESERVATION (SR_WINDOW_BYTES + SR_WINDOW_HIGH_GUARD)
#define SR_GRANULES ((uint32_t)(SR_WINDOW_BYTES / SR_WINDOW_GRANULE))

/* ---- Kernel user helpers --------------------------------------------------- */
/* ARM Linux maps one page of helpers at a fixed address in every 32-bit
   process (Documentation/arch/arm/kernel_user_helpers.rst). libgcc's __sync_*
   functions for older ARM targets call them by address, so code in any image
   may. The interface is frozen at version 5; the version word is readable. */
#define SR_KUSER_PAGE UINT32_C(0xFFFF0000)
#define SR_KUSER_CMPXCHG64 UINT32_C(0xFFFF0F60)
#define SR_KUSER_MEMORY_BARRIER UINT32_C(0xFFFF0FA0)
#define SR_KUSER_CMPXCHG UINT32_C(0xFFFF0FC0)
#define SR_KUSER_GET_TLS UINT32_C(0xFFFF0FE0)
#define SR_KUSER_VERSION_WORD UINT32_C(0xFFFF0FFC)
#define SR_KUSER_VERSION 5

/* ---- Global state ---------------------------------------------------------- */

struct sr_dispatch_cache_record {
    uint32_t guest;
    uint32_t reserved;
    uintptr_t host;
};

struct sr_runtime_state {
    uint8_t *window;                     /* W, 64 KiB aligned */
    const struct sr_runtime_tables *registrations[SR_RUNTIME_MAX_LIBRARIES];
    const struct sr_dispatch_cache_record *dispatch_records[SR_RUNTIME_MAX_LIBRARIES];
    atomic_uint registration_count;
    uint32_t initial_fpscr;
    atomic_int initialized;
    /* One bit per 64 KiB guest granule: committed readable / writable.  Read
       lock-free (also from signal handlers); written under window_lock. */
    _Atomic uint64_t readable[SR_GRANULES / 64];
    _Atomic uint64_t writable[SR_GRANULES / 64];
    pthread_mutex_t window_lock;
    atomic_uint_least64_t committed_bytes;
};

SR_HIDDEN extern struct sr_runtime_state sr_state;

/* ---- Window ------------------------------------------------------------------ */

SR_HIDDEN int sr_window_reserve(void);
SR_HIDDEN void *sr_guest_pointer(uint32_t guest);
SR_HIDDEN int sr_window_map_image(const struct sr_image_descriptor *image);
/* Sparse run layout is ordered, disjoint, inside span and sums to byte_count. */
SR_HIDDEN bool sr_image_runs_valid(const struct sr_image_descriptor *image);
SR_HIDDEN int sr_window_map_boundary(uint32_t guest_base, const uint8_t *bytes, uint32_t size);
SR_HIDDEN int sr_window_install_eh_boundary(void);
SR_HIDDEN int sr_window_install_kuser_page(void);
/* Bounds-checked guest reads for diagnostics; safe in signal handlers. */
SR_HIDDEN bool sr_guest_read_u32(uint32_t address, uint32_t *value);
SR_HIDDEN bool sr_window_replace_word(uint32_t address, uint32_t expected, uint32_t value);
SR_HIDDEN bool sr_guest_address_in_window(uintptr_t host, uint32_t *guest);

/* ---- Subsystems ---------------------------------------------------------------- */

SR_HIDDEN int sr_heap_initialize(void);
SR_HIDDEN int sr_thread_initialize(void);
SR_HIDDEN struct sr_thread_context *sr_thread_context_peek(void);
SR_HIDDEN bool sr_thread_context_registered(const struct sr_thread_context *context);
SR_HIDDEN int sr_dispatch_initialize(void);
/* Optional feature-variant text edits (sr_variants.h); never fails. */
SR_HIDDEN void sr_variants_apply(const struct sr_runtime_tables *tables);
struct sr_fv_table;
SR_HIDDEN const char *sr_variants_apply_table(const struct sr_runtime_tables *tables,
                                              const struct sr_fv_table *table, uint32_t *applied,
                                              size_t *pages);
SR_HIDDEN int sr_dispatch_prepare_records(const struct sr_runtime_tables *tables,
                                          uint32_t registration_index);
SR_HIDDEN extern _Atomic uintptr_t sr_dispatch_cache[SR_DISPATCH_CACHE_ENTRIES];
SR_HIDDEN const struct sr_runtime_tables *sr_tables_for_guest(uint32_t guest);
/* The layout of the image in tables owning guest; UINT32_MAX outside images. */
static inline uint32_t sr_image_vfp_layout(const struct sr_runtime_tables *tables,
                                           uint32_t guest) {
    for (uint32_t index = 0; index < tables->image_count; ++index) {
        const struct sr_image_descriptor *image = &tables->images[index];
        if (guest >= image->guest_base && guest - image->guest_base < image->span)
            return image->vfp_layout;
    }
    return UINT32_MAX;
}
SR_HIDDEN const struct sr_runtime_tables *sr_tables_for_host(uintptr_t host_pc);
SR_HIDDEN const struct sr_dispatch_entry *sr_dispatch_find(
    uint32_t guest_without_isa, const struct sr_runtime_tables **owner);
SR_HIDDEN uintptr_t sr_dispatch_host(const struct sr_runtime_tables *tables,
                                     const struct sr_dispatch_entry *entry);
/* sr_call_guest's binding table: host entry of a bound target, or 0. */
SR_HIDDEN uintptr_t sr_call_cached(uint32_t target);
SR_HIDDEN void sr_call_bind(uint32_t target, const struct sr_runtime_tables *tables,
                            const struct sr_dispatch_entry *entry);
SR_HIDDEN bool sr_host_map_lookup(uintptr_t host_pc,
    const struct sr_runtime_tables **owner, struct sr_host_map_entry *entry);
SR_HIDDEN uintptr_t sr_host_map_start(const struct sr_runtime_tables *tables,
                                      const struct sr_host_map_entry *entry);
SR_HIDDEN const struct sr_image_descriptor *sr_image_containing(uint32_t guest);
SR_HIDDEN int sr_validate_tables(const struct sr_runtime_tables *tables);

/* Called from sr_entry.S. */
SR_HIDDEN uint64_t sr_dispatch_resolve(uint32_t target, uint64_t kind,
                                       struct sr_guest_spill *spill);
SR_HIDDEN uint64_t sr_resume_prepare(struct sr_thread_context *context);
SR_HIDDEN __attribute__((noreturn)) void sr_resume_from_context(struct sr_thread_context *context);
SR_HIDDEN void sr_svc_dispatch(struct sr_guest_spill *spill);
SR_HIDDEN void sr_enter_guest(struct sr_thread_context *context, uintptr_t host_entry,
                              uint32_t *registers, uint32_t guest_sp, void *window);

/* Entry-stub range (sr_entry.S), counted as runtime-owned code for traps. */
extern const uint8_t sr_entry_text_begin[];
extern const uint8_t sr_entry_text_end[];
extern const uint8_t sr_dispatch_slow[];
extern const uint8_t sr_eh_boundary_end[];
SR_HIDDEN void sr_kuser_cmpxchg64(void);
SR_HIDDEN void sr_kuser_memory_barrier(void);
SR_HIDDEN void sr_kuser_cmpxchg(void);
SR_HIDDEN void sr_kuser_get_tls(void);

/* ---- Traps --------------------------------------------------------------------- */

/* Guest-visible state at a trap, however it was captured. */
struct sr_guest_snapshot {
    uint32_t r[16];                  /* r15 = guest pc (0 when unknown) */
    uint32_t nzcv;
    uint32_t fpscr;
    uint32_t q_flag;
    uint32_t ge_bits;
    uint8_t q[16][16];
    uint64_t host_pc;
    uint64_t host_fp;
    uint64_t host_sp;
    uint32_t guest_pc_known;
    uint32_t vectors_known;
    uint32_t guest_pc_source;
    uint32_t fault_known;
    uint32_t fault_is_guest;
    uint32_t reserved;
    uint32_t vfp_layout;             /* view of q; UINT32_MAX: unconverted host image */
    uint64_t fault_address;
    const struct sr_thread_context *context;
    const struct sr_runtime_tables *tables;
};

#define SR_PC_UNKNOWN 0U
#define SR_PC_HOST_MAP 1U
#define SR_PC_BRK_WORD 2U
#define SR_PC_SPILL_MAP 3U

SR_HIDDEN void sr_trap_install(void);
/* Build the native executable-range index under the registration lock, before
   publication. Signal handlers only read this immutable index. */
SR_HIDDEN int sr_trap_register_native_image(const struct sr_runtime_tables *tables);
/* q holds host v0-v15: convert it to the guest view of the faulting image. */
SR_HIDDEN void sr_snapshot_guest_vectors(struct sr_guest_snapshot *snapshot);
SR_HIDDEN void sr_snapshot_from_spill(struct sr_guest_snapshot *snapshot,
                                      const struct sr_guest_spill *spill, uintptr_t host_pc,
                                      uintptr_t host_fp, uintptr_t host_sp);
/* Prints the §5.6 report and aborts. */
SR_HIDDEN __attribute__((noreturn)) void sr_trap_fatal(uint32_t code, const char *reason,
                                                      uint32_t detail,
                                                      const struct sr_guest_snapshot *snapshot);
SR_HIDDEN const char *sr_trap_name(uint32_t code);

/* Guest EHABI backtrace from .ARM.exidx; returns frames written. */
SR_HIDDEN int sr_ehabi_backtrace(const uint32_t registers[16], uint32_t *frames, int capacity);

/* ---- Async-signal-safe text ------------------------------------------------------ */

struct sr_text {
    char buffer[512];
    size_t length;
};

SR_HIDDEN void sr_text_reset(struct sr_text *text);
SR_HIDDEN void sr_text_string(struct sr_text *text, const char *value);
SR_HIDDEN void sr_text_hex(struct sr_text *text, uint64_t value, int digits);
SR_HIDDEN void sr_text_decimal(struct sr_text *text, uint64_t value);
/* Writes one line to stderr (and logcat on Android) without allocation. */
SR_HIDDEN void sr_emit_line(const struct sr_text *text, int fatal);

#endif
