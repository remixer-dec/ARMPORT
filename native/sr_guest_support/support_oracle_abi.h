#ifndef ARMPORT_SR_SUPPORT_ORACLE_ABI_H
#define ARMPORT_SR_SUPPORT_ORACLE_ABI_H

/*
 * a32_support_equivalence_v1: device equivalence of the SR-C1 guest support
 * image against the reference device's own libc.so.
 *
 * The fresh ARM32 child loads the uploaded support image at its contract
 * guest base, binds its imports to the device libraries, resolves every
 * exported shim and the same-named libc.so symbol (dlsym + dladdr binding),
 * and runs seeded trial families that execute both natively.  Trials are
 * generated on the device from (family, seed, trial index); comparison
 * happens on the device, and the output carries per-family counts, a SHA-256
 * over the reference observation stream, and the first mismatches in full.
 *
 * Pointer-free and fixed-width: shared by the ARM32 child and Python.
 */

#include <stdint.h>

#define SR_SUPPORT_ORACLE_ABI_VERSION UINT32_C(1)
/* Bump when trial generation or observation encoding changes. */
#define SR_SUPPORT_ORACLE_SEMANTICS_VERSION UINT32_C(1)
#define SR_SUPPORT_ORACLE_INPUT_MAGIC UINT32_C(0x31505353)  /* SSP1 */
#define SR_SUPPORT_ORACLE_OUTPUT_MAGIC UINT32_C(0x31535053) /* SPS1 */
#define SR_SUPPORT_ORACLE_MAX_ADDRESS_RESERVATION_ATTEMPTS UINT32_C(3)
#define SR_SUPPORT_ORACLE_MAX_EXPORTS 32U
#define SR_SUPPORT_ORACLE_MAX_FAMILIES 16U
#define SR_SUPPORT_ORACLE_MAX_MISMATCHES 64U
#define SR_SUPPORT_ORACLE_MAX_TRIALS UINT64_C(4000000)
#define SR_SUPPORT_ORACLE_SYMBOL_BYTES 48U
/* Contract v1 reservation of the support image: [base, reserved_end). */
#define SR_SUPPORT_ORACLE_GUEST_BASE UINT32_C(0x16000000)
#define SR_SUPPORT_ORACLE_RESERVED_END UINT32_C(0x18000000)

enum sr_support_status_v1 {
    SR_SUPPORT_OK = 0,
    SR_SUPPORT_INPUT_INVALID = 1,
    SR_SUPPORT_ADDRESS_BUSY = 2,
    SR_SUPPORT_LOAD_FAILED = 3,
    SR_SUPPORT_SYMBOL_UNRESOLVED = 4,
    SR_SUPPORT_TABLE_CAPACITY = 5,
    SR_SUPPORT_OUTPUT_LIMIT = 6,
    SR_SUPPORT_INTERNAL_ERROR = 7,
};

/* One family exercises one or more exported shims as a unit. */
enum sr_support_family_v1 {
    SR_SUPPORT_FAMILY_MEMCPY = 1,      /* __aeabi_memcpy */
    SR_SUPPORT_FAMILY_MEMMOVE = 2,     /* __aeabi_memmove */
    SR_SUPPORT_FAMILY_MEMSET = 3,      /* __aeabi_memset */
    SR_SUPPORT_FAMILY_ATEXIT = 4,      /* __cxa_atexit, __aeabi_atexit, __cxa_finalize */
    SR_SUPPORT_FAMILY_FIND_EXIDX = 5,  /* __gnu_Unwind_Find_exidx */
    SR_SUPPORT_FAMILY_STACK_CHK = 6,   /* __stack_chk_fail */
};

struct sr_support_input_header_v1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t total_size;
    uint32_t semantics_version;
    uint32_t guest_base;
    uint32_t image_offset;
    uint32_t image_size;
    uint32_t table_rva;          /* .sr_image_table section address */
    uint32_t table_size;
    uint32_t export_count;
    uint32_t exports_offset;
    uint32_t family_count;
    uint32_t families_offset;
    uint32_t max_output_bytes;
    uint32_t flags;              /* must be zero */
    uint8_t image_sha256[32];    /* binds the uploaded image bytes */
};

/* An exported shim, bound by .dynsym index, name, and value. */
struct sr_support_export_v1 {
    uint32_t family;
    uint32_t symbol_index;
    uint32_t value;              /* st_value (image-relative) */
    uint32_t reserved;
    char name[SR_SUPPORT_ORACLE_SYMBOL_BYTES]; /* NUL-padded */
};

struct sr_support_family_request_v1 {
    uint32_t family;
    uint32_t reserved;
    uint64_t seed;
    uint64_t first_trial;
    uint64_t trial_count;
};

struct sr_support_output_header_v1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t total_size;
    uint32_t status;
    uint32_t status_detail;      /* failing export / relocation / symbol index */
    uint32_t family_count;
    uint32_t families_offset;
    uint32_t mismatch_count;
    uint32_t mismatches_offset;
    uint32_t table_ranges;       /* load ranges installed from dl_iterate_phdr */
    uint32_t reserved0;
    uint8_t image_sha256[32];    /* recomputed from the received image bytes */
    uint64_t elapsed_nanoseconds;
    uint32_t reserved1[4];
};

struct sr_support_family_result_v1 {
    uint32_t family;
    uint32_t status;             /* SR_SUPPORT_OK when every trial ran */
    uint64_t first_trial;
    uint64_t trial_count;
    uint64_t trials_run;
    uint64_t mismatches;
    uint8_t reference_digest[32];
};

/* A mismatching trial: family-specific observation words for both sides. */
struct sr_support_mismatch_v1 {
    uint32_t family;
    uint32_t reserved;
    uint64_t trial;
    uint32_t reference[8];
    uint32_t candidate[8];
};

#if defined(__cplusplus)
static_assert(sizeof(sr_support_input_header_v1) == 96, "support input header ABI drift");
static_assert(sizeof(sr_support_export_v1) == 64, "support export ABI drift");
static_assert(sizeof(sr_support_family_request_v1) == 32, "support family request ABI drift");
static_assert(sizeof(sr_support_output_header_v1) == 104, "support output header ABI drift");
static_assert(sizeof(sr_support_family_result_v1) == 72, "support family result ABI drift");
static_assert(sizeof(sr_support_mismatch_v1) == 80, "support mismatch ABI drift");
#else
_Static_assert(sizeof(struct sr_support_input_header_v1) == 96, "support input header ABI drift");
_Static_assert(sizeof(struct sr_support_export_v1) == 64, "support export ABI drift");
_Static_assert(sizeof(struct sr_support_family_request_v1) == 32, "support family request ABI drift");
_Static_assert(sizeof(struct sr_support_output_header_v1) == 104, "support output header ABI drift");
_Static_assert(sizeof(struct sr_support_family_result_v1) == 72, "support family result ABI drift");
_Static_assert(sizeof(struct sr_support_mismatch_v1) == 80, "support mismatch ABI drift");
#endif

#endif
