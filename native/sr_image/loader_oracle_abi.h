#ifndef ARMPORT_SR_LOADER_ORACLE_ABI_H
#define ARMPORT_SR_LOADER_ORACLE_ABI_H

/*
 * a32_loader_dump_v1: independent SR-C2 evidence from Android's real linker.
 *
 * The ARM32 child validates the exact packaged product images, dlopen()s them
 * in dependency order, and records the post-constructor GNU_RELRO bytes plus
 * every dynamic relocation target.  For each relocation it also records the
 * loader result reconstructed from the original addend and the symbol that
 * Android resolved.  A changed non-RELRO target is therefore visible as a
 * constructor write; a changed RELRO target is a hard inconsistency.
 *
 * All records are pointer-free, fixed-width, and little-endian.
 */

#include <stdint.h>

#define SR_LOADER_ORACLE_ABI_VERSION UINT32_C(1)
#define SR_LOADER_ORACLE_SEMANTICS_VERSION UINT32_C(3)
#define SR_LOADER_ORACLE_INPUT_MAGIC UINT32_C(0x31444c53)  /* SLD1 */
#define SR_LOADER_ORACLE_OUTPUT_MAGIC UINT32_C(0x314f4c53) /* SLO1 */
#define SR_LOADER_ORACLE_MAX_IMAGES 2U
#define SR_LOADER_ORACLE_NAME_BYTES 48U
#define SR_LOADER_ORACLE_SYMBOL_BYTES 160U
#define SR_LOADER_ORACLE_PROVIDER_BYTES 48U
/* Hex-encoded JSON must remain below the worker's 8 MiB response ceiling. */
#define SR_LOADER_ORACLE_MAX_OUTPUT_BYTES \
    ((8U * 1024U * 1024U - 16U * 1024U) / 2U)

enum sr_loader_status_v1 {
    SR_LOADER_OK = 0,
    SR_LOADER_INPUT_INVALID = 1,
    SR_LOADER_IMAGE_MISMATCH = 2,
    SR_LOADER_ELF_UNSUPPORTED = 3,
    SR_LOADER_DLOPEN_FAILED = 4,
    SR_LOADER_IMAGE_NOT_FOUND = 5,
    SR_LOADER_SYMBOL_UNRESOLVED = 6,
    SR_LOADER_OUTPUT_LIMIT = 7,
    SR_LOADER_INTERNAL_ERROR = 8,
};

enum sr_loader_resolution_flags_v1 {
    SR_LOADER_IN_RELRO = 1U << 0,
    SR_LOADER_EXPECTED_MATCH = 1U << 1,
    SR_LOADER_DLSYM_FOUND = 1U << 2,
    /* Bit 3 was used by the legacy v2 DLSYM_MATCH flag. */
    SR_LOADER_DLADDR_FOUND = 1U << 4,
    SR_LOADER_DLADDR_SYMBOL_MATCH = 1U << 5,
    SR_LOADER_CONSTRUCTOR_WRITE = 1U << 6,
    SR_LOADER_WEAK_ABSENT = 1U << 7,
};

struct sr_loader_input_header_v1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t total_size;
    uint32_t semantics_version;
    uint32_t image_count;
    uint32_t images_offset;
    uint32_t max_output_bytes;
    uint32_t flags;
    uint32_t reserved[3];
};

struct sr_loader_image_request_v1 {
    char name[SR_LOADER_ORACLE_NAME_BYTES];
    uint8_t image_sha256[32];
    uint32_t file_size;
    uint32_t reserved;
};

struct sr_loader_output_header_v1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t total_size;
    uint32_t status;
    uint32_t status_detail;
    uint32_t image_count;
    uint32_t images_offset;
    uint32_t relocation_count;
    uint32_t relocations_offset;
    uint32_t relro_bytes;
    uint32_t relro_offset;
    uint64_t elapsed_nanoseconds;
    uint32_t reserved[4];
};

struct sr_loader_image_result_v1 {
    char name[SR_LOADER_ORACLE_NAME_BYTES];
    uint8_t image_sha256[32];
    uint32_t load_bias;
    uint32_t vaddr_low;
    uint32_t vaddr_high;
    uint32_t relro_rva;
    uint32_t relro_size;
    uint32_t relocation_first;
    uint32_t relocation_count;
    uint32_t relro_offset;
    uint32_t relro_bytes;
    uint32_t constructor_writes;
};

struct sr_loader_relocation_result_v1 {
    uint32_t image_index;
    uint32_t relocation_type;
    uint32_t target_rva;
    uint32_t source_addend;
    uint32_t loaded_word;
    uint32_t expected_word;
    uint32_t symbol_index;
    uint32_t symbol_value;
    uint32_t resolution_flags;
    uint32_t provider_image_index; /* UINT32_MAX for a non-product provider. */
    uint32_t provider_rva;
    uint32_t provider_symbol_rva;
    char symbol_name[SR_LOADER_ORACLE_SYMBOL_BYTES];
    char provider_name[SR_LOADER_ORACLE_PROVIDER_BYTES];
};

#if defined(__cplusplus)
static_assert(sizeof(sr_loader_input_header_v1) == 48, "loader input header ABI drift");
static_assert(sizeof(sr_loader_image_request_v1) == 88, "loader image request ABI drift");
static_assert(sizeof(sr_loader_output_header_v1) == 72, "loader output header ABI drift");
static_assert(sizeof(sr_loader_image_result_v1) == 120, "loader image result ABI drift");
static_assert(sizeof(sr_loader_relocation_result_v1) == 256, "loader relocation ABI drift");
#else
_Static_assert(sizeof(struct sr_loader_input_header_v1) == 48, "loader input header ABI drift");
_Static_assert(sizeof(struct sr_loader_image_request_v1) == 88, "loader image request ABI drift");
_Static_assert(sizeof(struct sr_loader_output_header_v1) == 72, "loader output header ABI drift");
_Static_assert(sizeof(struct sr_loader_image_result_v1) == 120, "loader image result ABI drift");
_Static_assert(sizeof(struct sr_loader_relocation_result_v1) == 256, "loader relocation ABI drift");
#endif

#endif
