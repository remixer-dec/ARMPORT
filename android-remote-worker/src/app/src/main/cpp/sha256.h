#pragma once

#include <stddef.h>
#include <stdint.h>

struct ArmportSha256 {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t block[64];
    size_t block_size;
};

void armport_sha256_init(ArmportSha256* context);
void armport_sha256_update(ArmportSha256* context, const uint8_t* bytes, size_t size);
void armport_sha256_finish(ArmportSha256* context, uint8_t output[32]);
