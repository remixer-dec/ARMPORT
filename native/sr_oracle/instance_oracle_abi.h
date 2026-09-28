#ifndef ARMPORT_INSTANCE_ORACLE_ABI_H
#define ARMPORT_INSTANCE_ORACLE_ABI_H

#include <stdint.h>

#include "../sr_form_exec/sr_exec_abi.h"
#include "../sr_vectors/sr_vectors.h"

#define SR_ORACLE_ABI_VERSION UINT32_C(1)
#define SR_ORACLE_INPUT_MAGIC UINT32_C(0x314f5253)  /* SRO1 */
#define SR_ORACLE_OUTPUT_MAGIC UINT32_C(0x31524f53) /* SOR1 */

#define SR_ORACLE_FLAG_FULL_OBSERVATIONS UINT32_C(1)
#define SR_ORACLE_MAX_ADDRESS_RESERVATION_ATTEMPTS UINT32_C(3)

enum sr_oracle_status_v1 {
    SR_ORACLE_OK = 0,
    SR_ORACLE_INPUT_INVALID = 1,
    SR_ORACLE_ADDRESS_BUSY = 2,
    SR_ORACLE_MAPPING_FAILED = 3,
    SR_ORACLE_SIGNAL_SETUP_FAILED = 4,
    SR_ORACLE_OUTPUT_LIMIT = 5,
    SR_ORACLE_NONDETERMINISTIC = 6,
    SR_ORACLE_INTERNAL_ERROR = 7,
};

enum sr_oracle_page_permissions_v1 {
    SR_ORACLE_PAGE_READ = 1,
    SR_ORACLE_PAGE_WRITE = 2,
    SR_ORACLE_PAGE_EXECUTE = 4,
};

struct sr_oracle_input_header_v1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t total_size;
    uint32_t flags;
    uint32_t instance_count;
    uint32_t page_count;
    uint32_t landing_count;
    uint32_t instances_offset;
    uint32_t pages_offset;
    uint32_t landings_offset;
    uint32_t data_offset;
    uint32_t max_output_bytes;
    uint32_t trampolines_offset;
    uint32_t arm_trampoline_size;
    uint32_t thumb_trampoline_size;
};

struct sr_oracle_instance_v1 {
    uint32_t instance_id;
    uint32_t guest_pc;
    uint32_t isa;
    uint32_t encoding_size;
    uint8_t encoding[4];
    uint8_t it_condition;
    uint8_t it_mask;
    uint8_t reserved0[2];
    uint64_t vector_seed;
    uint32_t vector_count;
    uint32_t reserved1;
};

struct sr_oracle_page_v1 {
    uint32_t guest_address;
    uint32_t size;
    uint32_t permissions;
    uint32_t content_offset;
};

struct sr_oracle_landing_v1 {
    uint32_t guest_address;
    uint32_t isa;
    uint32_t outcome;
    uint32_t control_aux;
};

struct sr_oracle_output_header_v1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t total_size;
    uint32_t status;
    uint32_t instance_count;
    uint32_t observation_count;
    uint32_t memory_change_count;
    uint32_t vector_runs;
    uint32_t instance_results_offset;
    uint32_t observations_offset;
    uint32_t memory_changes_offset;
    uint64_t elapsed_nanoseconds;
    uint32_t failure_instance_id;
    uint32_t reserved;
};

struct sr_oracle_instance_result_v1 {
    uint32_t instance_id;
    uint32_t status;
    uint32_t observation_offset;
    uint32_t observation_count;
    uint32_t memory_change_offset;
    uint32_t memory_change_count;
    uint8_t observation_digest[32];
};

struct sr_oracle_observation_record_v1 {
    uint32_t instance_id;
    uint32_t vector_index;
    struct sr_exec_observation_v1 observation;
};

#if defined(__cplusplus)
static_assert(sizeof(sr_oracle_input_header_v1) == 64, "oracle input header ABI drift");
static_assert(sizeof(sr_oracle_instance_v1) == 40, "oracle instance ABI drift");
static_assert(sizeof(sr_oracle_page_v1) == 16, "oracle page ABI drift");
static_assert(sizeof(sr_oracle_landing_v1) == 16, "oracle landing ABI drift");
static_assert(sizeof(sr_oracle_output_header_v1) == 64, "oracle output header ABI drift");
static_assert(sizeof(sr_oracle_instance_result_v1) == 56, "oracle result ABI drift");
static_assert(sizeof(sr_oracle_observation_record_v1) == 384, "oracle observation ABI drift");
#else
_Static_assert(sizeof(struct sr_oracle_input_header_v1) == 64, "oracle input header ABI drift");
_Static_assert(sizeof(struct sr_oracle_instance_v1) == 40, "oracle instance ABI drift");
_Static_assert(sizeof(struct sr_oracle_page_v1) == 16, "oracle page ABI drift");
_Static_assert(sizeof(struct sr_oracle_landing_v1) == 16, "oracle landing ABI drift");
_Static_assert(sizeof(struct sr_oracle_output_header_v1) == 64, "oracle output header ABI drift");
_Static_assert(sizeof(struct sr_oracle_instance_result_v1) == 56, "oracle result ABI drift");
_Static_assert(sizeof(struct sr_oracle_observation_record_v1) == 384, "oracle observation ABI drift");
#endif

#endif
