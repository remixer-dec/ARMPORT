#ifndef ARMPORT_INSTANCE_ORACLE_TRAMPOLINE_BYTES_H
#define ARMPORT_INSTANCE_ORACLE_TRAMPOLINE_BYTES_H

#include <stdint.h>

/* Generated from instance_oracle_trampoline.S by the repository's pinned
 * arm-linux-gnueabihf-as.  ARM and Thumb guest entry use the same ARM-state
 * load-state trampoline; the loaded PC bit selects the guest instruction set.
 */
#define SR_ORACLE_TRAMPOLINE_SIZE UINT32_C(36)
static const uint8_t SR_ORACLE_TRAMPOLINE_BYTES[SR_ORACLE_TRAMPOLINE_SIZE] = {
    0x1f, 0xf0, 0x7f, 0xf5, 0x44, 0x10, 0x90, 0xe5,
    0x10, 0x1a, 0xe1, 0xee, 0x48, 0x10, 0x80, 0xe2,
    0x20, 0x0b, 0xb1, 0xec, 0x20, 0x0b, 0xf1, 0xec,
    0x40, 0x10, 0x90, 0xe5, 0x01, 0xf0, 0x2c, 0xe1,
    0xff, 0xff, 0x90, 0xe8,
};

#endif
