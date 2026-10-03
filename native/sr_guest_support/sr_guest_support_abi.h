#ifndef ARMPORT_SR_GUEST_SUPPORT_ABI_H
#define ARMPORT_SR_GUEST_SUPPORT_ABI_H

/*
 * SR-C1 guest image table.
 *
 * __gnu_Unwind_Find_exidx() must answer for guest program counters, so the
 * support image carries a fixed-capacity table of guest load ranges in its own
 * writable section.  The table is written before any guest code runs:
 *
 *   - by the SR-C2 prelinker (armport.sr_support.fill_image_table) with every
 *     guest image at its contract base, in image order;
 *   - by the device equivalence child from dl_iterate_phdr(), so the shim can
 *     be compared with the device libc on the modules that libc itself sees.
 *
 * The support image locates nothing by name at run time: the table is a
 * hidden object in SR_SUPPORT_IMAGE_TABLE_SECTION.  Writers find it through
 * the ELF section header and must validate magic, version, capacity, and a
 * zero initial count before writing.
 *
 * Layout: little-endian 32-bit words only (the same bytes are valid in the
 * ARM32 guest, the AArch64 host, and Python).
 */

#include <stdint.h>

#define SR_SUPPORT_IMAGE_TABLE_SECTION ".sr_image_table"
#define SR_SUPPORT_IMAGE_TABLE_MAGIC UINT32_C(0x54495253)   /* "SRIT" */
#define SR_SUPPORT_IMAGE_TABLE_VERSION UINT32_C(1)
#define SR_SUPPORT_IMAGE_TABLE_CAPACITY 64U

/* One PT_LOAD segment of one module.  Lookup semantics mirror bionic's
   find_containing_library(): a PC belongs to a module when it lies in one of
   the module's PT_LOAD ranges [start, end), where end = start + p_memsz.  The
   answer is the module's first PT_ARM_EXIDX (address and p_memsz / 8), or
   0/0 when the module has none. */
struct sr_support_load_range {
    uint32_t start;
    uint32_t end;
    uint32_t exidx;
    uint32_t exidx_count;
};

struct sr_support_image_table {
    uint32_t magic;
    uint32_t version;
    uint32_t capacity;
    uint32_t count;
    struct sr_support_load_range ranges[SR_SUPPORT_IMAGE_TABLE_CAPACITY];
};

#define SR_SUPPORT_IMAGE_TABLE_BYTES (16U + 16U * SR_SUPPORT_IMAGE_TABLE_CAPACITY)

#if defined(__cplusplus)
static_assert(sizeof(sr_support_load_range) == 16, "support load range ABI drift");
static_assert(sizeof(sr_support_image_table) == SR_SUPPORT_IMAGE_TABLE_BYTES,
              "support image table ABI drift");
#else
_Static_assert(sizeof(struct sr_support_load_range) == 16, "support load range ABI drift");
_Static_assert(sizeof(struct sr_support_image_table) == SR_SUPPORT_IMAGE_TABLE_BYTES,
               "support image table ABI drift");
#endif

#endif
