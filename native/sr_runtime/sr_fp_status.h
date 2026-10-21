#ifndef ARMPORT_SR_FP_STATUS_H
#define ARMPORT_SR_FP_STATUS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Opt-in lowering owns bits zero through three of the context word at 12.
 * Old emissions leave it zero. No prefix offsets or context sizes change. */
#define SR_FP_STATUS_LAZY UINT32_C(1)
#define SR_FP_LANES_CACHED UINT32_C(2)
#define SR_FP_SIMD_PENDING UINT32_C(4)
#define SR_FP_VECTOR_PENDING UINT32_C(8)
#define SR_FP_STATUS_MASK UINT32_C(0x0800009f)

/* Sixteen seven-bit lane codes in interrupted x14/x17 describe v16-v31.
 * Codes 0..63 are S homes, 64..95 are D homes, 127 means unused. This is
 * private region state, never an input to the ARM32 reference oracle. */
static inline int sr_fp_lanes_materialized(void *guest_vectors,
        const void *native_vectors, uint64_t map_low, uint64_t map_high, uint32_t mode) {
    if (mode == (SR_FP_STATUS_LAZY | SR_FP_VECTOR_PENDING)) {
        /* Sixteen physical 32-bit cells in four scratch vectors hold the final values of
         * a closed expression DAG. D values occupy an aligned pair; its
         * second descriptor is unused. Publish only after all cells exist. */
        const uint64_t maps[2] = {map_low,map_high};
        uint64_t occupied = 0;
        for (unsigned slot=0; slot<16U; ++slot) {
            unsigned code=(unsigned)((maps[slot/8U]>>(7U*(slot%8U)))&127U);
            if (code==127U) continue;
            if (code>=96U) return 0;
            unsigned cell=code<64U?code:(code-64U)*2U;
            if (code>=64U && ((slot&1U)!=0U ||
                    ((maps[(slot+1U)/8U]>>(7U*((slot+1U)%8U)))&127U)!=127U)) return 0;
            uint64_t cells=(code<64U?UINT64_C(1):UINT64_C(3))<<cell;
            if ((occupied&cells)!=0) return 0;
            occupied|=cells;
        }
        if (!occupied) return 0;
        for (unsigned slot=0;slot<16U;++slot) {
            unsigned code=(unsigned)((maps[slot/8U]>>(7U*(slot%8U)))&127U);
            if (code==127U) continue;
            unsigned offset=code<64U?code*4U:(code-64U)*8U;
            unsigned bank=slot/4U;
            unsigned reg=16U+(unsigned)((maps[bank/2U]>>(56U+4U*(bank%2U)))&15U);
            memcpy((uint8_t *)guest_vectors+offset,
                   (const uint8_t *)native_vectors+reg*16U+(slot%4U)*4U,code<64U?4U:8U);
        }
        return 1;
    }
    if (mode == (SR_FP_STATUS_LAZY | SR_FP_SIMD_PENDING)) {
        /* Four seven-bit destination codes, a five-bit result register and
         * one precision bit in interrupted x14. x17 must be zero. Before
         * publication the context owns the old flags; after publication the
         * result vector and FPSR form one architectural retirement point. */
        if (map_high != 0 || (map_low >> 34U) != 0) return 0;
        const unsigned reg = (unsigned)((map_low >> 28U) & 31U);
        const unsigned is_double = (unsigned)((map_low >> 33U) & 1U);
        const unsigned count = is_double ? 2U : 4U;
        const unsigned width = is_double ? 8U : 4U;
        if (reg < 16U) return 0;
        uint64_t occupied = 0;
        for (unsigned slot = 0; slot < 4U; ++slot) {
            const unsigned code = (unsigned)((map_low >> (7U*slot)) & 127U);
            if (slot >= count) {
                if (code != 127U) return 0;
                continue;
            }
            if (is_double ? (code < 64U || code >= 96U) : code >= 64U) return 0;
            const unsigned cell = is_double ? (code-64U)*2U : code;
            const uint64_t cells = (is_double ? UINT64_C(3) : UINT64_C(1)) << cell;
            if ((occupied & cells) != 0) return 0;
            occupied |= cells;
        }
        for (unsigned slot = 0; slot < count; ++slot) {
            const unsigned code = (unsigned)((map_low >> (7U*slot)) & 127U);
            const unsigned offset = is_double ? (code-64U)*8U : code*4U;
            memcpy((uint8_t *)guest_vectors+offset,
                   (const uint8_t *)native_vectors+reg*16U+slot*width, width);
        }
        return 1;
    }
    if (mode != 0U && mode != SR_FP_STATUS_LAZY && mode != SR_FP_LANES_CACHED &&
        mode != (SR_FP_STATUS_LAZY | SR_FP_LANES_CACHED)) return 0;
    if ((mode & SR_FP_LANES_CACHED) == 0) return 1;
    if ((map_low >> 56U) != 0 || (map_high >> 56U) != 0) return 0;
    uint64_t descriptors[2] = {map_low, map_high};
    uint64_t occupied = 0;
    for (unsigned slot = 0; slot < 16U; ++slot) {
        const unsigned code = (unsigned)((descriptors[slot/8U] >> (7U*(slot%8U))) & 127U);
        if (code == 127U) continue;
        if (code >= 96U) return 0;
        const unsigned cell = code < 64U ? code : (code-64U)*2U;
        const uint64_t cells = (code < 64U ? UINT64_C(1) : UINT64_C(3)) << cell;
        if ((occupied & cells) != 0) return 0;
        occupied |= cells;
    }
    if (occupied == 0) return 0;
    uint8_t *guest = (uint8_t *)guest_vectors;
    const uint8_t *native = (const uint8_t *)native_vectors;
    for (unsigned slot = 0; slot < 16U; ++slot) {
        const unsigned code = (unsigned)((descriptors[slot/8U] >> (7U*(slot%8U))) & 127U);
        if (code == 127U) continue;
        const unsigned width = code < 64U ? 4U : 8U;
        const unsigned offset = code < 64U ? code*4U : (code-64U)*8U;
        memcpy(guest+offset, native+(16U+slot)*16U, width);
    }
    return 1;
}

static inline uint32_t sr_fp_status_materialized(uint32_t image, uint32_t fpsr,
                                                uint32_t mode) {
    return (mode & SR_FP_STATUS_LAZY) != 0
        ? (image & ~SR_FP_STATUS_MASK) | (fpsr & SR_FP_STATUS_MASK) : image;
}

/* Read the interrupted hardware state, never the signal handler's own FPSR.
 * The layout is the existing AArch64 Linux/Android FPSIMD signal ABI. */
static inline uint32_t sr_fp_status_signal(uint32_t image, uint32_t mode,
                                           const void *reserved, size_t bytes) {
    if ((mode & SR_FP_STATUS_LAZY) == 0) return image;
    const uint8_t *cursor = (const uint8_t *)reserved;
    while (bytes >= 8U) {
        uint32_t header[2];
        memcpy(header, cursor, sizeof(header));
        if (header[0] == 0U && header[1] == 0U) break;
        if (header[1] < 8U || header[1] > bytes) break;
        if (header[0] == UINT32_C(0x46508001) && header[1] >= 16U+32U*16U) {
            uint32_t fpsr;
            memcpy(&fpsr, cursor+8U, sizeof(fpsr));
            return sr_fp_status_materialized(image, fpsr, mode);
        }
        cursor += header[1];
        bytes -= header[1];
    }
    /* Absence of an FP record cannot manufacture new exception bits. The
     * ordinary runtime retains its existing unknown-vector/fatal handling. */
    return image;
}
#endif
