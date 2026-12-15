#ifndef ARMPORT_SR_VFP_LAYOUT_H
#define ARMPORT_SR_VFP_LAYOUT_H

#include <stdint.h>
#include <string.h>

/* Guest VFP layouts of an emitted library (src/armport/sr_vfp_layout.py).
 * Packed: guest s(n) is lane n%4 of host v(n/4), so the 256-byte guest
 * q0-q15 image equals host v0-v15. Scalar lanes: s9-s11 and s13-s15 live in
 * lane 0 of v8-v13; every other guest lane keeps its packed position and
 * guest q8-q15 (d16-d31) have no storage. */
#define SR_VFP_LAYOUT_PACKED UINT32_C(0)
#define SR_VFP_LAYOUT_SCALAR_LANES UINT32_C(1)

/* Packed byte offset of each moved home, then its host vector. */
static const uint8_t sr_vfp_moved_homes[6][2] = {
    {36U, 8U}, {40U, 9U}, {44U, 10U}, {52U, 11U}, {56U, 12U}, {60U, 13U},
};

/* Host v0-v15 image -> guest q0-q15 view, 256 bytes in place. Unrepresented
 * q8-q15 read as zero. Lane descriptors name guest homes: materialize after this. */
static inline void sr_vfp_guest_view(void *vectors, uint32_t layout) {
    if (layout != SR_VFP_LAYOUT_SCALAR_LANES) return;
    uint8_t *view = (uint8_t *)vectors;
    for (unsigned index = 0; index < 6U; ++index)
        memcpy(view + sr_vfp_moved_homes[index][0],
               view + 16U * sr_vfp_moved_homes[index][1], 4U);
    memset(view + 128, 0, 128U);
}

/* Guest q0-q15 view -> host v0-v15 image, 256 bytes in place. */
static inline void sr_vfp_host_image(void *vectors, uint32_t layout) {
    if (layout != SR_VFP_LAYOUT_SCALAR_LANES) return;
    uint8_t *image = (uint8_t *)vectors;
    for (unsigned index = 0; index < 6U; ++index)
        memcpy(image + 16U * sr_vfp_moved_homes[index][1],
               image + sr_vfp_moved_homes[index][0], 4U);
}

#endif
