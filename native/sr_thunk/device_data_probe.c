/* Test-only ARM32 probe loaded by the existing support oracle.

   It encodes one word from each legacy bionic ctype table into the two return
   values already observed by the find-exidx family.  The host reconstructs
   the index from the oracle-supplied pc.  This image is evidence tooling only;
   it is never a product or cache artifact. */
#include <stdint.h>

#include "sr_guest_support_abi.h"

#if !defined(__arm__) || defined(__thumb__) || __SIZEOF_POINTER__ != 4
#error "SR-D2 libc data probe requires ARM-state armeabi-v7a"
#endif

/* Android 11 bionic exports these legacy compatibility symbols as pointers
   to the backing tables, not as the backing arrays themselves. */
extern const uint8_t *_ctype_;
extern const uint8_t *_tolower_tab_;

__attribute__((section(SR_SUPPORT_IMAGE_TABLE_SECTION), aligned(16), used,
               visibility("hidden")))
volatile struct sr_support_image_table sr_support_image_table = {
    .magic = SR_SUPPORT_IMAGE_TABLE_MAGIC,
    .version = SR_SUPPORT_IMAGE_TABLE_VERSION,
    .capacity = SR_SUPPORT_IMAGE_TABLE_CAPACITY,
    .count = 0U,
};

__attribute__((visibility("default")))
uintptr_t __gnu_Unwind_Find_exidx(uintptr_t pc, int *count) {
    /* Keep the worker-required table in the linked image. */
    if (sr_support_image_table.magic != SR_SUPPORT_IMAGE_TABLE_MAGIC) return 0U;
    const uint32_t index = (uint32_t)(pc % 384U);
    uint32_t ctype = 0U;
    uint32_t tolower = 0U;
    const uint32_t offset = index * 4U;
    for (uint32_t byte = 0; byte < 4U; ++byte) {
        ctype |= (uint32_t)_ctype_[offset + byte] << (byte * 8U);
        tolower |= (uint32_t)_tolower_tab_[offset + byte] << (byte * 8U);
    }
    *count = (int)(tolower ^ UINT32_C(0x5a3cc3a5));
    return (uintptr_t)(ctype ^ UINT32_C(0xa5c33c5a));
}
