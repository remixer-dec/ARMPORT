#pragma once

#include <stdint.h>

// Fixed little-endian ABI between the native readiness helper and the ARM32 fixture.
enum {
    ARMPORT_FIXTURE_ABI_VERSION = 1,
    ARMPORT_FIXTURE_MAX_STACK_BYTES = 4096,
    ARMPORT_FIXTURE_INPUT_MAGIC = 0x31464941U,
    ARMPORT_FIXTURE_OUTPUT_MAGIC = 0x31464f41U,
};

#define ARMPORT_ISOLATION_GLOBAL_INITIAL UINT32_C(0x13579bdf)
#define ARMPORT_ISOLATION_TLS_INITIAL UINT32_C(0x2468ace0)
#define ARMPORT_ISOLATION_MEMORY_0 UINT32_C(0x10203040)
#define ARMPORT_ISOLATION_MEMORY_1 UINT32_C(0x50607080)
#define ARMPORT_ISOLATION_MEMORY_2 UINT32_C(0x90a0b0c0)
#define ARMPORT_ISOLATION_MEMORY_3 UINT32_C(0xd0e0f001)

enum ArmportFixtureStatusV1 {
    ARMPORT_FIXTURE_OK = 0,
    ARMPORT_FIXTURE_INPUT_INVALID = -1,
    ARMPORT_FIXTURE_UNSUPPORTED = -2,
    ARMPORT_FIXTURE_BINDING_INVALID = -3,
    ARMPORT_FIXTURE_MAPPING_FAILED = -4,
    ARMPORT_FIXTURE_SIGNAL_FAILED = -5,
    ARMPORT_FIXTURE_CAPTURE_FAILED = -6,
};

typedef struct ArmportFixtureInputV1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t registers[13];
    uint32_t nzcv;
    uint32_t logical_stack_pointer;
    uint32_t stack_size;
    uint32_t instruction_limit;
    // Filled only by the independently executed manifest-verifying helper.
    uint32_t native_source_address;
    uint32_t native_return_address;
    uint8_t stack_bytes[ARMPORT_FIXTURE_MAX_STACK_BYTES];
} ArmportFixtureInputV1;

typedef struct ArmportFixtureOutputV1 {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t struct_size;
    int32_t status;
    uint32_t registers[13];
    uint32_t nzcv;
    uint32_t native_stack_pointer;
    uint32_t stack_size;
    uint32_t native_entry_address;
    uint32_t native_exit_address;
    uint32_t instruction_count;
    uint32_t memory_region_count;
    uint32_t completed_effect_count;
    uint32_t failure_detail;
    uint8_t stack_bytes[ARMPORT_FIXTURE_MAX_STACK_BYTES];
} ArmportFixtureOutputV1;

typedef int (*ArmportFixtureEntryV1)(const ArmportFixtureInputV1*, ArmportFixtureOutputV1*);

#ifdef __cplusplus
extern "C" {
#endif
__attribute__((visibility("default")))
int armport_fixture_entry_v1(const ArmportFixtureInputV1* input,
                             ArmportFixtureOutputV1* output);
#ifdef __cplusplus
}
#endif

#if defined(__cplusplus)
static_assert(sizeof(uint32_t) == 4, "fixture ABI needs 32-bit words");
static_assert(sizeof(ArmportFixtureInputV1) == 4184, "fixture input ABI drift");
static_assert(sizeof(ArmportFixtureOutputV1) == 4200, "fixture output ABI drift");
#else
_Static_assert(sizeof(uint32_t) == 4, "fixture ABI needs 32-bit words");
_Static_assert(sizeof(ArmportFixtureInputV1) == 4184, "fixture input ABI drift");
_Static_assert(sizeof(ArmportFixtureOutputV1) == 4200, "fixture output ABI drift");
#endif
