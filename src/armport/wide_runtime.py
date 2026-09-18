"""Build and audit the ARMport-owned AArch64 wide-allocation runtime.

The target source is intentionally self-contained.  It uses Android/Bionic ABI
declarations and target constants instead of including build-host headers.
"""

from __future__ import annotations

import os
import platform
import shlex
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .errors import ToolchainError
from .io import sha256_file, stable_digest


WIDE_RUNTIME_SCHEMA_VERSION = 1
WIDE_RUNTIME_CONTRACT_VERSION = "armport-wide-runtime-v1"
WIDE_RUNTIME_SYMBOLS = (
    "__armport_wide_malloc",
    "__armport_wide_calloc",
    "__armport_wide_realloc",
    "__armport_wide_free",
    "__armport_wide_runtime_contract",
)
WIDE_RUNTIME_IMPORTS = ("getpagesize", "mmap", "munmap")
WIDE_RUNTIME_ZERO_RETURNS_NULL = 1
WIDE_EXTENSION_EXECUTOR_VERSION = "native-aarch64-wide-extension-v1"
WIDE_EXTENSION_LOGICAL_EFFECTS = tuple(sorted((
    "aggregate_logical_extent_exceeds_u32",
    "array_order_preserved",
    "begin_samples_match",
    "bounded_samples_are_valid",
    "bounds_are_enforced",
    "dereference_above_u32_succeeds",
    "end_samples_match",
    "equal_low_bits_do_not_alias",
    "field_reload_preserves_identity",
    "high_object_is_freed",
    "high_pointer_survives_call_argument",
    "high_pointer_survives_array_storage",
    "high_pointer_survives_field_storage",
    "high_pointer_survives_return",
    "object_ids_remain_distinct",
    "requested_reserved_touched_resident_are_separate",
    "resize_preserves_prefix",
    "target_artifact_executed",
    "target_artifact_preserves_high_pointer",
)))
_WIDE_EXTENSION_EFFECT_MASK = (1 << len(WIDE_EXTENSION_LOGICAL_EFFECTS)) - 1


def _wide_extension_effect_mask(names: tuple[str, ...]) -> int:
    positions = {
        name: index for index, name in enumerate(WIDE_EXTENSION_LOGICAL_EFFECTS)
    }
    return sum(1 << positions[name] for name in names)


_WIDE_TARGET_FLOW_EFFECT_MASK = _wide_extension_effect_mask((
    "array_order_preserved",
    "dereference_above_u32_succeeds",
    "field_reload_preserves_identity",
    "high_pointer_survives_call_argument",
    "high_pointer_survives_array_storage",
    "high_pointer_survives_field_storage",
    "high_pointer_survives_return",
    "target_artifact_executed",
    "target_artifact_preserves_high_pointer",
))
_WIDE_RESIZE_EFFECT_MASK = _wide_extension_effect_mask((
    "high_object_is_freed", "resize_preserves_prefix",
))
_WIDE_LARGE_EFFECT_MASK = _wide_extension_effect_mask((
    "aggregate_logical_extent_exceeds_u32",
    "begin_samples_match",
    "bounded_samples_are_valid",
    "end_samples_match",
    "requested_reserved_touched_resident_are_separate",
))
_WIDE_BOUNDS_EFFECT_MASK = _wide_extension_effect_mask((
    "bounds_are_enforced",
))
_WIDE_FIXED_EFFECT_MASK = _wide_extension_effect_mask((
    "equal_low_bits_do_not_alias", "object_ids_remain_distinct",
))
assert (
    _WIDE_TARGET_FLOW_EFFECT_MASK
    | _WIDE_RESIZE_EFFECT_MASK
    | _WIDE_LARGE_EFFECT_MASK
    | _WIDE_BOUNDS_EFFECT_MASK
    | _WIDE_FIXED_EFFECT_MASK
) == _WIDE_EXTENSION_EFFECT_MASK


# Keep this source reviewable and independent of the build host's libc headers.
# The mmap flag values below are the Linux/Android target ABI values, not values
# imported from the machine running the translator.
_TARGET_SOURCE = r'''/* ARMport wide allocator runtime; generated verbatim. */
typedef unsigned long armport_u64;
typedef unsigned long armport_uptr;
typedef long armport_off_t;

extern void *mmap(void *, armport_u64, int, int, int, armport_off_t);
extern int munmap(void *, armport_u64);
extern int getpagesize(void);

enum {
    ARMPORT_PROT_READ = 1,
    ARMPORT_PROT_WRITE = 2,
    ARMPORT_MAP_PRIVATE = 2,
    ARMPORT_MAP_ANONYMOUS = 0x20,
    ARMPORT_ZERO_RETURNS_NULL = 1,
    ARMPORT_FAILURE_NONE = 0,
    ARMPORT_FAILURE_ARGUMENT = 1,
    ARMPORT_FAILURE_OVERFLOW = 2,
    ARMPORT_FAILURE_PAGE_SIZE = 3,
    ARMPORT_FAILURE_MAPPING = 4,
    ARMPORT_FAILURE_LOW_ADDRESS = 5,
    ARMPORT_FAILURE_POINTER = 6,
    ARMPORT_FAILURE_FAMILY = 7
};

#define ARMPORT_TAG ((armport_u64)0x4152505752543031UL)
#define ARMPORT_HIGH_MIN ((armport_uptr)0x100000000UL)
#define ARMPORT_NATIVE_MAX (~(armport_uptr)0)
#define ARMPORT_ALIGN 16UL
#define ARMPORT_HIDDEN __attribute__((visibility("hidden")))

struct armport_header {
    armport_u64 tag;
    armport_uptr mapping_base;
    armport_u64 mapped_length;
    armport_u64 logical_length;
    armport_u64 family;
    armport_uptr logical_base;
    struct armport_header *registry_previous;
    struct armport_header *registry_next;
};

struct armport_runtime_contract {
    armport_u64 schema_version;
    armport_u64 record_size;
    armport_u64 live_allocations;
    armport_u64 logical_bytes;
    armport_u64 mapped_bytes;
    armport_u64 last_failure;
};

static struct armport_runtime_contract armport_contract = {
    1UL, sizeof(struct armport_runtime_contract), 0UL, 0UL, 0UL, 0UL
};
static struct armport_header *armport_registry = (void *)0;

static int armport_add(armport_u64 left, armport_u64 right, armport_u64 *out) {
    if (left > ARMPORT_NATIVE_MAX - right) return 0;
    *out = left + right;
    return 1;
}

static int armport_mul(armport_u64 left, armport_u64 right, armport_u64 *out) {
    if (left != 0UL && right > ARMPORT_NATIVE_MAX / left) return 0;
    *out = left * right;
    return 1;
}

static int armport_geometry(armport_u64 logical, armport_u64 *mapped) {
    int raw_page = getpagesize();
    armport_u64 page;
    armport_u64 needed;
    armport_u64 rounded;
    if (raw_page <= 0) {
        armport_contract.last_failure = ARMPORT_FAILURE_PAGE_SIZE;
        return 0;
    }
    page = (armport_u64)raw_page;
    if ((page & (page - 1UL)) != 0UL || page < ARMPORT_ALIGN) {
        armport_contract.last_failure = ARMPORT_FAILURE_PAGE_SIZE;
        return 0;
    }
    if (!armport_add((armport_u64)sizeof(struct armport_header), logical, &needed)
            || !armport_add(needed, page - 1UL, &rounded)) {
        armport_contract.last_failure = ARMPORT_FAILURE_OVERFLOW;
        return 0;
    }
    *mapped = rounded & ~(page - 1UL);
    return *mapped >= needed;
}

static void *armport_map_high(armport_u64 mapped) {
    static const armport_uptr hints[] = {
        0x100000000UL, 0x1000000000UL, 0x10000000000UL,
        0x100000000000UL
    };
    armport_u64 index;
    int saw_low = 0;
    for (index = 0UL; index < sizeof(hints) / sizeof(hints[0]); ++index) {
        void *mapping = mmap((void *)hints[index], mapped,
            ARMPORT_PROT_READ | ARMPORT_PROT_WRITE,
            ARMPORT_MAP_PRIVATE | ARMPORT_MAP_ANONYMOUS, -1, 0);
        armport_uptr address = (armport_uptr)mapping;
        if (mapping == (void *)-1) continue;
        if (address > ARMPORT_NATIVE_MAX - mapped
                || address + sizeof(struct armport_header) < ARMPORT_HIGH_MIN) {
            (void)munmap(mapping, mapped);
            saw_low = 1;
            continue;
        }
        return mapping;
    }
    armport_contract.last_failure = saw_low
        ? ARMPORT_FAILURE_LOW_ADDRESS : ARMPORT_FAILURE_MAPPING;
    return (void *)0;
}

static struct armport_header *armport_header(void *logical) {
    armport_uptr address = (armport_uptr)logical;
    struct armport_header *header = armport_registry;
    while (header != (void *)0 && header->logical_base != address)
        header = header->registry_next;
    if (header == (void *)0) return (void *)0;
    if (header->tag != ARMPORT_TAG || header->logical_base != address
            || header->mapping_base > address
            || header->mapped_length < sizeof(struct armport_header)
            || header->logical_length > header->mapped_length
            || header->mapping_base > ARMPORT_NATIVE_MAX - header->mapped_length
            || address != header->mapping_base + sizeof(struct armport_header)) {
        return (void *)0;
    }
    return header;
}

static void *armport_allocate(armport_u64 logical, armport_u64 family,
                              armport_u64 flags) {
    armport_u64 mapped;
    void *mapping;
    struct armport_header *header;
    armport_uptr logical_base;
    if ((flags & ~((armport_u64)ARMPORT_ZERO_RETURNS_NULL)) != 0UL
            || family == 0UL) {
        armport_contract.last_failure = ARMPORT_FAILURE_ARGUMENT;
        return (void *)0;
    }
    if (logical == 0UL) {
        if ((flags & ARMPORT_ZERO_RETURNS_NULL) != 0UL) {
            armport_contract.last_failure = ARMPORT_FAILURE_NONE;
            return (void *)0;
        }
        logical = 1UL;
    }
    if (!armport_geometry(logical, &mapped)) return (void *)0;
    mapping = armport_map_high(mapped);
    if (mapping == (void *)0) return (void *)0;
    logical_base = (armport_uptr)mapping + sizeof(struct armport_header);
    if ((logical_base & (ARMPORT_ALIGN - 1UL)) != 0UL
            || armport_contract.live_allocations == ARMPORT_NATIVE_MAX
            || armport_contract.logical_bytes > ARMPORT_NATIVE_MAX - logical
            || armport_contract.mapped_bytes > ARMPORT_NATIVE_MAX - mapped) {
        (void)munmap(mapping, mapped);
        armport_contract.last_failure = ARMPORT_FAILURE_OVERFLOW;
        return (void *)0;
    }
    header = (struct armport_header *)mapping;
    header->tag = ARMPORT_TAG;
    header->mapping_base = (armport_uptr)mapping;
    header->mapped_length = mapped;
    header->logical_length = logical;
    header->family = family;
    header->logical_base = logical_base;
    header->registry_previous = (void *)0;
    header->registry_next = armport_registry;
    if (armport_registry != (void *)0)
        armport_registry->registry_previous = header;
    armport_registry = header;
    armport_contract.live_allocations += 1UL;
    armport_contract.logical_bytes += logical;
    armport_contract.mapped_bytes += mapped;
    armport_contract.last_failure = ARMPORT_FAILURE_NONE;
    return (void *)logical_base;
}

ARMPORT_HIDDEN void *__armport_wide_malloc(
        armport_u64 target_size, armport_u64 family, armport_u64 flags) {
    return armport_allocate(target_size, family, flags);
}

ARMPORT_HIDDEN void *__armport_wide_calloc(
        armport_u64 count, armport_u64 target_element_size,
        armport_u64 family, armport_u64 flags) {
    armport_u64 logical;
    if (!armport_mul(count, target_element_size, &logical)) {
        armport_contract.last_failure = ARMPORT_FAILURE_OVERFLOW;
        return (void *)0;
    }
    return armport_allocate(logical, family, flags);
}

ARMPORT_HIDDEN void __armport_wide_free(void *logical, armport_u64 family) {
    struct armport_header *header;
    armport_uptr mapping;
    armport_u64 mapped;
    armport_u64 length;
    struct armport_header *previous;
    struct armport_header *next;
    if (logical == (void *)0) {
        armport_contract.last_failure = ARMPORT_FAILURE_NONE;
        return;
    }
    header = armport_header(logical);
    if (header == (void *)0) {
        armport_contract.last_failure = ARMPORT_FAILURE_POINTER;
        return;
    }
    if (family == 0UL || header->family != family) {
        armport_contract.last_failure = ARMPORT_FAILURE_FAMILY;
        return;
    }
    mapping = header->mapping_base;
    mapped = header->mapped_length;
    length = header->logical_length;
    previous = header->registry_previous;
    next = header->registry_next;
    if (previous != (void *)0) previous->registry_next = next;
    else armport_registry = next;
    if (next != (void *)0) next->registry_previous = previous;
    header->tag = 0UL;
    if (munmap((void *)mapping, mapped) != 0) {
        /* The mapping remains owned, so restore a complete valid record. */
        header->tag = ARMPORT_TAG;
        header->registry_previous = previous;
        header->registry_next = next;
        if (previous != (void *)0) previous->registry_next = header;
        else armport_registry = header;
        if (next != (void *)0) next->registry_previous = header;
        armport_contract.last_failure = ARMPORT_FAILURE_MAPPING;
        return;
    }
    armport_contract.live_allocations -= 1UL;
    armport_contract.logical_bytes -= length;
    armport_contract.mapped_bytes -= mapped;
    armport_contract.last_failure = ARMPORT_FAILURE_NONE;
}

ARMPORT_HIDDEN void *__armport_wide_realloc(
        void *logical, armport_u64 target_size,
        armport_u64 family, armport_u64 flags) {
    struct armport_header *old_header;
    armport_u64 old_length;
    armport_u64 copy_length;
    armport_u64 index;
    unsigned char *old_bytes;
    unsigned char *new_bytes;
    void *replacement;
    if (logical == (void *)0)
        return armport_allocate(target_size, family, flags);
    old_header = armport_header(logical);
    if (old_header == (void *)0) {
        armport_contract.last_failure = ARMPORT_FAILURE_POINTER;
        return (void *)0;
    }
    if (family == 0UL || old_header->family != family) {
        armport_contract.last_failure = ARMPORT_FAILURE_FAMILY;
        return (void *)0;
    }
    if (target_size == 0UL && (flags & ARMPORT_ZERO_RETURNS_NULL) != 0UL) {
        __armport_wide_free(logical, family);
        return (void *)0;
    }
    old_length = old_header->logical_length;
    replacement = armport_allocate(target_size, family, flags);
    if (replacement == (void *)0) return (void *)0;
    copy_length = old_length < target_size ? old_length : target_size;
    old_bytes = (unsigned char *)logical;
    new_bytes = (unsigned char *)replacement;
    for (index = 0UL; index < copy_length; ++index)
        new_bytes[index] = old_bytes[index];
    __armport_wide_free(logical, family);
    if (armport_contract.last_failure != ARMPORT_FAILURE_NONE) {
        __armport_wide_free(replacement, family);
        armport_contract.last_failure = ARMPORT_FAILURE_MAPPING;
        return (void *)0;
    }
    return replacement;
}

ARMPORT_HIDDEN const struct armport_runtime_contract *
__armport_wide_runtime_contract(void) {
    return &armport_contract;
}
'''


_EXTENSION_PROBE_SOURCE = r'''#define _GNU_SOURCE 1
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#ifndef ARMPORT_W41_TARGET_ENTRY
#error ARMPORT_W41_TARGET_ENTRY must name the frozen target harness entry
#endif
#ifndef ARMPORT_W41_TARGET_FLOW_EFFECTS
#error ARMPORT_W41_TARGET_FLOW_EFFECTS must name the target-flow effect mask
#endif
#ifndef ARMPORT_W41_RESIZE_EFFECTS
#error ARMPORT_W41_RESIZE_EFFECTS must name the resize effect mask
#endif
#ifndef ARMPORT_W41_LARGE_EFFECTS
#error ARMPORT_W41_LARGE_EFFECTS must name the sparse-allocation effect mask
#endif
#ifndef ARMPORT_W41_BOUNDS_EFFECTS
#error ARMPORT_W41_BOUNDS_EFFECTS must name the bounds effect mask
#endif
#ifndef ARMPORT_W41_FIXED_EFFECTS
#error ARMPORT_W41_FIXED_EFFECTS must name the fixed-placement effect mask
#endif

struct armport_runtime_contract {
    uint64_t schema_version, record_size, live_allocations;
    uint64_t logical_bytes, mapped_bytes, last_failure;
};
struct mixed_record {
    uint32_t scalar, padding;
    uint64_t pointer;
};

void *__armport_wide_malloc(uint64_t, uint64_t, uint64_t);
void *__armport_wide_realloc(void *, uint64_t, uint64_t, uint64_t);
void __armport_wide_free(void *, uint64_t);
const struct armport_runtime_contract *__armport_wide_runtime_contract(void);
extern uintptr_t ARMPORT_W41_TARGET_ENTRY(uintptr_t);

static void release_large(void **values, int count) {
    int index;
    for (index = 0; index < count; ++index) {
        if (values[index]) __armport_wide_free(values[index], 2);
    }
}

static int report_failure(const char *reason) {
    printf("status=FAILED reason=%s\n", reason);
    return 1;
}

static int report_unavailable(const char *reason) {
    printf("status=UNAVAILABLE reason=%s\n", reason);
    return 77;
}

static int resident_bytes(void *logical, uint64_t length, uint64_t *result) {
    const uint64_t header_size = 48;
    const uint64_t page = (uint64_t)getpagesize();
    const uint64_t mapped = (header_size + length + page - 1) & ~(page - 1);
    const size_t pages = (size_t)(mapped / page);
    unsigned char *vector = calloc(pages, 1);
    uint64_t resident = 0;
    size_t index;
    if (!vector) return 0;
    if (mincore((unsigned char *)logical - header_size, mapped, vector) != 0) {
        free(vector);
        return 0;
    }
    for (index = 0; index < pages; ++index) {
        if (vector[index] & 1) resident += page;
    }
    free(vector);
    *result = resident;
    return 1;
}

static int map_equal_low_bits(void **first, void **second, uint64_t page) {
    static const uintptr_t candidates[] = {
        0x20010000000ULL, 0x40010000000ULL, 0x60010000000ULL
    };
    size_t index;
    for (index = 0; index < sizeof(candidates) / sizeof(candidates[0]); ++index) {
        void *left = mmap((void *)candidates[index], page,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (left == MAP_FAILED) continue;
        void *right = mmap((void *)(candidates[index] + 0x100000000ULL), page,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (right == MAP_FAILED) {
            (void)munmap(left, page);
            continue;
        }
        *first = left;
        *second = right;
        return 1;
    }
    return 0;
}

int main(void) {
    const uint64_t flags = 1;
    const uint64_t large_size = 0x70000000ULL;
    const uint64_t page = (uint64_t)getpagesize();
    const struct armport_runtime_contract *state =
        __armport_wide_runtime_contract();
    unsigned char *small;
    unsigned char *resized;
    void *pointer_table[3] = {0, 0, 0};
    struct mixed_record record = {7, 0, 0};
    void *large[3] = {0, 0, 0};
    void *fixed_first = MAP_FAILED;
    void *fixed_second = MAP_FAILED;
    uintptr_t large_addresses[3] = {0, 0, 0};
    uintptr_t fixed_first_address = 0;
    uintptr_t fixed_second_address = 0;
    uintptr_t small_address = 0;
    uintptr_t resized_address = 0;
    uint64_t requested, reserved, resident = 0, sample = 0;
    uint64_t target_live, target_logical, target_mapped;
    uint64_t observed_effects = 0;
    int index;

    if (page == 0 || (page & (page - 1)) != 0)
        return report_unavailable("WIDE_PAGE_SIZE_UNAVAILABLE");
    if (state->live_allocations != 0 || state->logical_bytes != 0
            || state->mapped_bytes != 0)
        return report_failure("WIDE_TARGET_ARTIFACT_CLEANUP_FAILED");
    small = __armport_wide_malloc(64, 1, flags);
    if (!small) return report_unavailable("WIDE_HIGH_MAPPING_UNAVAILABLE");
    if ((uintptr_t)small <= UINT32_MAX) {
        __armport_wide_free(small, 1);
        return report_failure("WIDE_HIGH_ADDRESS_MISSING");
    }
    small_address = (uintptr_t)small;
    small[0] = 0x35;
    small[63] = 0xa7;
    pointer_table[1] = small;
    record.pointer = (uint64_t)(uintptr_t)pointer_table[1];
    target_live = state->live_allocations;
    target_logical = state->logical_bytes;
    target_mapped = state->mapped_bytes;
    if (ARMPORT_W41_TARGET_ENTRY((uintptr_t)&record)
                != (uintptr_t)small
            || (void *)(uintptr_t)record.pointer != small
            || pointer_table[1] != small
            || *(unsigned char *)pointer_table[1] != 0x35
            || state->live_allocations != target_live
            || state->logical_bytes != target_logical
            || state->mapped_bytes != target_mapped) {
        __armport_wide_free(small, 1);
        return report_failure("WIDE_TARGET_POINTER_FLOW_FAILED");
    }
    observed_effects |= ARMPORT_W41_TARGET_FLOW_EFFECTS;
    resized = __armport_wide_realloc(small, 128, 1, flags);
    if (!resized || (uintptr_t)resized <= UINT32_MAX
            || resized[0] != 0x35 || resized[63] != 0xa7) {
        if (resized) __armport_wide_free(resized, 1);
        else __armport_wide_free(small, 1);
        return report_failure("WIDE_RESIZE_FAILED");
    }
    resized_address = (uintptr_t)resized;
    __armport_wide_free(resized, 1);
    if (state->live_allocations != 0 || state->logical_bytes != 0
            || state->mapped_bytes != 0)
        return report_failure("WIDE_RUNTIME_CLEANUP_FAILED");
    observed_effects |= ARMPORT_W41_RESIZE_EFFECTS;

    for (index = 0; index < 3; ++index) {
        large[index] = __armport_wide_malloc(large_size, 2, flags);
        if (!large[index]) {
            while (--index >= 0) __armport_wide_free(large[index], 2);
            return report_unavailable("WIDE_SPARSE_MAPPING_UNAVAILABLE");
        }
        if ((uintptr_t)large[index] <= UINT32_MAX)
        {
            release_large(large, index + 1);
            return report_failure("WIDE_HIGH_ADDRESS_MISSING");
        }
        large_addresses[index] = (uintptr_t)large[index];
        ((volatile unsigned char *)large[index])[0] =
            (unsigned char)(0x20 + index);
        ((volatile unsigned char *)large[index])[large_size - 1] =
            (unsigned char)(0x40 + index);
        if (((volatile unsigned char *)large[index])[0]
                != (unsigned char)(0x20 + index)
                || ((volatile unsigned char *)large[index])[large_size - 1]
                != (unsigned char)(0x40 + index))
        {
            release_large(large, index + 1);
            return report_failure("WIDE_BOUNDED_TOUCH_FAILED");
        }
        if (!resident_bytes(large[index], large_size, &sample))
        {
            release_large(large, index + 1);
            return report_unavailable("WIDE_RESIDENT_MEASUREMENT_UNAVAILABLE");
        }
        resident += sample;
    }
    requested = state->logical_bytes;
    reserved = state->mapped_bytes;
    if (state->live_allocations != 3
            || requested != 3ULL * large_size
            || requested <= UINT32_MAX
            || reserved < requested)
    {
        release_large(large, 3);
        return report_failure("WIDE_RESOURCE_ACCOUNTING_FAILED");
    }
    observed_effects |= ARMPORT_W41_LARGE_EFFECTS;
    {
        uint64_t before_live = state->live_allocations;
        uint64_t before_logical = state->logical_bytes;
        uint64_t before_mapped = state->mapped_bytes;
        __armport_wide_free((unsigned char *)large[0] + 1, 2);
        if (state->live_allocations != before_live
                || state->logical_bytes != before_logical
                || state->mapped_bytes != before_mapped
                || ((volatile unsigned char *)large[0])[0] != 0x20
                || ((volatile unsigned char *)large[0])[large_size - 1] != 0x40)
        {
            release_large(large, 3);
            return report_failure("WIDE_BOUNDS_ENFORCEMENT_FAILED");
        }
    }
    observed_effects |= ARMPORT_W41_BOUNDS_EFFECTS;

    if (!map_equal_low_bits(&fixed_first, &fixed_second, page)) {
        release_large(large, 3);
        return report_unavailable("WIDE_FIXED_PLACEMENT_UNAVAILABLE");
    }
    fixed_first_address = (uintptr_t)fixed_first;
    fixed_second_address = (uintptr_t)fixed_second;
    ((volatile unsigned char *)fixed_first)[0] = 0x59;
    ((volatile unsigned char *)fixed_second)[0] = 0xa6;
    if ((uintptr_t)fixed_first == (uintptr_t)fixed_second
            || ((uintptr_t)fixed_first & UINT32_MAX)
               != ((uintptr_t)fixed_second & UINT32_MAX)
            || ((uintptr_t)fixed_second - (uintptr_t)fixed_first)
               % 0x100000000ULL
            || ((volatile unsigned char *)fixed_first)[0] != 0x59
            || ((volatile unsigned char *)fixed_second)[0] != 0xa6)
    {
        (void)munmap(fixed_first, page);
        (void)munmap(fixed_second, page);
        release_large(large, 3);
        return report_failure("WIDE_EQUAL_LOW_BITS_FAILED");
    }
    observed_effects |= ARMPORT_W41_FIXED_EFFECTS;

    if (munmap(fixed_first, page) != 0 || munmap(fixed_second, page) != 0) {
        release_large(large, 3);
        return report_failure("WIDE_FIXED_CLEANUP_FAILED");
    }
    release_large(large, 3);
    if (state->live_allocations != 0 || state->logical_bytes != 0
            || state->mapped_bytes != 0)
        return report_failure("WIDE_RUNTIME_CLEANUP_FAILED");

    printf("status=VERIFIED effects=0x%llx page=%llu "
           "requested=%llu reserved=%llu touched=6 resident=%llu "
           "large0=0x%llx large1=0x%llx large2=0x%llx "
           "fixed0=0x%llx fixed1=0x%llx small=0x%llx resized=0x%llx "
           "pointer_table=0x%llx mixed_record=0x%llx\n",
           (unsigned long long)observed_effects,
           (unsigned long long)page,
           (unsigned long long)requested,
           (unsigned long long)reserved,
           (unsigned long long)resident,
           (unsigned long long)large_addresses[0],
           (unsigned long long)large_addresses[1],
           (unsigned long long)large_addresses[2],
           (unsigned long long)fixed_first_address,
           (unsigned long long)fixed_second_address,
           (unsigned long long)small_address,
           (unsigned long long)resized_address,
           (unsigned long long)(uintptr_t)pointer_table,
           (unsigned long long)(uintptr_t)&record);
    return 0;
}
'''


def wide_runtime_call_contracts(families: list[str]) -> dict[str, Any]:
    """Return the frozen symbol/signature/family contract used by lowering."""

    ordered = sorted(set(families))
    if not ordered or len(ordered) != len(families) or any(not item for item in ordered):
        raise ToolchainError("wide runtime families must be unique nonempty names")
    body = {
        "schema_version": WIDE_RUNTIME_SCHEMA_VERSION,
        "contract_version": WIDE_RUNTIME_CONTRACT_VERSION,
        "symbols": list(WIDE_RUNTIME_SYMBOLS),
        "imports": list(WIDE_RUNTIME_IMPORTS),
        "alignment": 16,
        "minimum_address": 0x1_0000_0000,
        "single_threaded": True,
        "zero_size_policy": "return_null; realloc_frees_valid_input",
        "flags": {"zero_returns_null": WIDE_RUNTIME_ZERO_RETURNS_NULL},
        "families": [
            {"name": name, "tag": ordinal}
            for ordinal, name in enumerate(ordered, 1)
        ],
        "calls": {
            "malloc": {
                "runtime_symbol": "__armport_wide_malloc",
                "arguments": ["target_size64", "family_tag64", "flags64"],
                "return": "data_pointer64_or_null",
            },
            "calloc": {
                "runtime_symbol": "__armport_wide_calloc",
                "arguments": [
                    "element_count64", "target_element_size64",
                    "family_tag64", "flags64",
                ],
                "return": "zeroed_data_pointer64_or_null",
            },
            "realloc": {
                "runtime_symbol": "__armport_wide_realloc",
                "arguments": [
                    "data_pointer64_or_null", "target_size64",
                    "family_tag64", "flags64",
                ],
                "return": "data_pointer64_or_null_old_preserved_on_failure",
            },
            "free": {
                "runtime_symbol": "__armport_wide_free",
                "arguments": ["exact_data_pointer64_or_null", "family_tag64"],
                "return": "void",
            },
        },
    }
    return {**body, "contract_id": f"wide-runtime-{stable_digest(body)}"}


def render_wide_runtime_source() -> str:
    return _TARGET_SOURCE


def render_wide_extension_probe_source() -> str:
    """Return the isolated native W41 diagnostic harness source."""

    return _EXTENSION_PROBE_SOURCE


def run_wide_runtime_extension_probe(
    *,
    runtime_object: Path,
    target_objects: tuple[Path, ...],
    target_entry_symbol: str,
    compiler_command: str | None = None,
    resident_budget_bytes: int,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Run the native sparse-mapping probe without publishing raw addresses.

    Raw placements are returned to the in-process observation validator. The
    caller must not use this report directly as accepted wide evidence.
    """

    if (
        type(resident_budget_bytes) is not int
        or resident_budget_bytes <= 0
        or type(timeout_seconds) is not int
        or timeout_seconds <= 0
    ):
        raise ToolchainError("wide extension probe limits must be positive integers")
    if (
        not isinstance(target_objects, tuple)
        or not target_objects
        or any(not isinstance(item, Path) or not item.is_file()
               for item in target_objects)
        or not isinstance(target_entry_symbol, str)
        or not target_entry_symbol
        or not all(
            character.isalnum() or character == "_"
            for character in target_entry_symbol
        )
        or target_entry_symbol[0].isdigit()
    ):
        raise ToolchainError(
            "wide extension probe requires target objects and a C identifier entry"
        )
    if platform.machine().lower() not in {"aarch64", "arm64"}:
        return _extension_probe_outcome(
            "UNAVAILABLE",
            "WIDE_NATIVE_AARCH64_UNAVAILABLE",
            "native AArch64 execution is unavailable",
        )
    if not runtime_object.is_file():
        return _extension_probe_outcome(
            "FAILED",
            "WIDE_RUNTIME_OBJECT_MISSING",
            "wide runtime object is missing",
        )
    compiler = shlex.split(compiler_command) if compiler_command else []
    if not compiler:
        discovered = shutil.which("cc") or shutil.which("gcc")
        if not discovered:
            return _extension_probe_outcome(
                "UNAVAILABLE",
                "WIDE_NATIVE_COMPILER_UNAVAILABLE",
                "native AArch64 compiler is unavailable",
            )
        compiler = [discovered]
    with tempfile.TemporaryDirectory(prefix="armport-wide-extension-") as temporary:
        root = Path(temporary)
        source = root / "wide-extension-probe.c"
        executable = root / "wide-extension-probe"
        source.write_text(_EXTENSION_PROBE_SOURCE, encoding="utf-8")
        try:
            built = subprocess.run(
                [
                    *compiler,
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    f"-DARMPORT_W41_TARGET_ENTRY={target_entry_symbol}",
                    f"-DARMPORT_W41_TARGET_FLOW_EFFECTS={_WIDE_TARGET_FLOW_EFFECT_MASK}ULL",
                    f"-DARMPORT_W41_RESIZE_EFFECTS={_WIDE_RESIZE_EFFECT_MASK}ULL",
                    f"-DARMPORT_W41_LARGE_EFFECTS={_WIDE_LARGE_EFFECT_MASK}ULL",
                    f"-DARMPORT_W41_BOUNDS_EFFECTS={_WIDE_BOUNDS_EFFECT_MASK}ULL",
                    f"-DARMPORT_W41_FIXED_EFFECTS={_WIDE_FIXED_EFFECT_MASK}ULL",
                    str(source),
                    *(str(item) for item in target_objects),
                    str(runtime_object),
                    "-o",
                    str(executable),
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=180,
            )
        except (OSError, subprocess.TimeoutExpired):
            return _extension_probe_outcome(
                "UNAVAILABLE",
                "WIDE_NATIVE_COMPILER_UNAVAILABLE",
                "native AArch64 probe could not be built",
            )
        if built.returncode:
            return _extension_probe_outcome(
                "FAILED",
                "WIDE_EXTENSION_HARNESS_BUILD_FAILED",
                "native AArch64 probe build failed",
            )
        try:
            completed = subprocess.run(
                [str(executable)],
                text=True,
                capture_output=True,
                check=False,
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return _extension_probe_outcome(
                "FAILED",
                "WIDE_EXTENSION_HARNESS_TIMEOUT",
                "native AArch64 probe timed out",
            )
        except OSError:
            return _extension_probe_outcome(
                "UNAVAILABLE",
                "WIDE_NATIVE_AARCH64_UNAVAILABLE",
                "native AArch64 probe could not execute",
            )
    output = completed.stdout.strip()
    if len(output.encode("utf-8")) > 4096 or "\n" in output:
        return _extension_probe_outcome(
            "FAILED",
            "WIDE_EXTENSION_PROTOCOL_INVALID",
            "native extension response is not bounded",
        )
    try:
        fields = dict(item.split("=", 1) for item in output.split())
    except ValueError:
        fields = {}
    status = fields.get("status")
    if status in {"UNAVAILABLE", "FAILED"}:
        reason = fields.get("reason")
        if (
            len(fields) != 2
            or not isinstance(reason, str)
            or not reason.startswith("WIDE_")
        ):
            return _extension_probe_outcome(
                "FAILED",
                "WIDE_EXTENSION_PROTOCOL_INVALID",
                "native extension failure response is malformed",
            )
        expected_code = 77 if status == "UNAVAILABLE" else 1
        if completed.returncode != expected_code:
            return _extension_probe_outcome(
                "FAILED",
                "WIDE_EXTENSION_PROTOCOL_INVALID",
                "native extension status disagrees with its exit code",
            )
        return _extension_probe_outcome(
            status,
            reason,
            _extension_reason_label(reason),
            cleanup_complete=reason not in {
                "WIDE_TARGET_POINTER_FLOW_FAILED",
                "WIDE_TARGET_ARTIFACT_CLEANUP_FAILED",
                "WIDE_RUNTIME_CLEANUP_FAILED",
                "WIDE_FIXED_CLEANUP_FAILED",
            },
        )
    expected = {
        "status", "effects", "page", "requested", "reserved", "touched",
        "resident", "large0", "large1", "large2", "fixed0", "fixed1",
        "small", "resized", "pointer_table", "mixed_record",
    }
    if status != "VERIFIED" or set(fields) != expected or completed.returncode:
        return _extension_probe_outcome(
            "FAILED",
            "WIDE_EXTENSION_PROTOCOL_INVALID",
            "native extension success response is malformed",
        )
    try:
        effects = int(fields["effects"], 0)
        page = int(fields["page"], 10)
        requested = int(fields["requested"], 10)
        reserved = int(fields["reserved"], 10)
        touched = int(fields["touched"], 10)
        resident = int(fields["resident"], 10)
        large = tuple(int(fields[f"large{index}"], 0) for index in range(3))
        fixed = tuple(int(fields[f"fixed{index}"], 0) for index in range(2))
        small = int(fields["small"], 0)
        resized = int(fields["resized"], 0)
        pointer_table = int(fields["pointer_table"], 0)
        mixed_record = int(fields["mixed_record"], 0)
    except (KeyError, ValueError):
        return _extension_probe_outcome(
            "FAILED",
            "WIDE_EXTENSION_PROTOCOL_INVALID",
            "native extension counters are malformed",
        )
    large_size = 0x7000_0000
    addresses = (*large, *fixed, small, resized, pointer_table, mixed_record)
    if (
        effects != _WIDE_EXTENSION_EFFECT_MASK
        or page <= 0
        or page & (page - 1)
        or requested != 3 * large_size
        or reserved < requested
        or touched != 6
        or resident < 0
        or any(value <= 0xFFFF_FFFF for value in addresses)
        or len(set(large)) != len(large)
        or fixed[0] == fixed[1]
        or (fixed[0] & 0xFFFF_FFFF) != (fixed[1] & 0xFFFF_FFFF)
        or abs(fixed[0] - fixed[1]) % 0x1_0000_0000
    ):
        return _extension_probe_outcome(
            "FAILED",
            "WIDE_EXTENSION_PROTOCOL_INVALID",
            "native extension observations violate the probe contract",
        )
    if resident > resident_budget_bytes:
        return _extension_probe_outcome(
            "FAILED",
            "WIDE_RESIDENT_BUDGET_EXCEEDED",
            "native extension resident budget was exceeded",
        )
    return {
        "status": "VERIFIED",
        "reason_code": None,
        "short_label": None,
        "executor_identity": WIDE_EXTENSION_EXECUTOR_VERSION,
        "resources": {
            "requested_bytes": requested,
            "reserved_bytes": reserved,
            "touched_bytes": touched,
            "resident_bytes": resident,
        },
        "placements": {
            "large": large,
            "fixed": fixed,
            "small": (small,),
            "resized": (resized,),
            "pointer_table": (pointer_table,),
            "mixed_record": (mixed_record, small),
        },
        "placement_sizes": {
            "large": (large_size, large_size, large_size),
            "fixed": (page, page),
            "small": (64,),
            "resized": (128,),
            "pointer_table": (3 * 8,),
            "mixed_record": (16, 64),
        },
        "logical_effects": WIDE_EXTENSION_LOGICAL_EFFECTS,
        "effect_producers": {
            effect: (
                "translated_artifact"
                if effect in {
                    "high_pointer_survives_field_storage",
                    "field_reload_preserves_identity",
                }
                else "runtime_probe"
            )
            for effect in WIDE_EXTENSION_LOGICAL_EFFECTS
        },
        "target_artifact_executed": True,
        "cleanup_complete": True,
    }


def build_wide_runtime(
    *,
    source_path: Path,
    object_path: Path,
    compiler_command: str | None,
    target: str,
    sysroot: Path | None,
    families: list[str],
    allow_non_android_toolchain: bool = False,
) -> dict[str, Any]:
    """Compile twice, compare bytes, audit the object, and publish atomically."""

    compiler, kind = _resolve_compiler(
        compiler_command, allow_non_android_toolchain=allow_non_android_toolchain
    )
    source_path.parent.mkdir(parents=True, exist_ok=True)
    object_path.parent.mkdir(parents=True, exist_ok=True)
    source_path.write_text(_TARGET_SOURCE, encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="armport-wide-runtime-") as temporary:
        temporary_root = Path(temporary)
        first = temporary_root / "wide-runtime-first.o"
        second = temporary_root / "wide-runtime-second.o"
        for output in (first, second):
            _compile_runtime(
                compiler, kind=kind, source=source_path, output=output,
                target=target, sysroot=sysroot,
            )
        first_bytes = first.read_bytes()
        if first_bytes != second.read_bytes():
            raise ToolchainError("wide runtime compilation is not deterministic")
        audit = inspect_wide_runtime_object(first)
        if audit["status"] != "passed":
            codes = ", ".join(item["code"] for item in audit["diagnostics"][:3])
            raise ToolchainError(f"wide runtime object audit failed: {codes}")
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{object_path.name}.", suffix=".publishing",
            dir=object_path.parent,
        )
        os.close(descriptor)
        published = Path(temporary_name)
        try:
            published.write_bytes(first_bytes)
            os.replace(published, object_path)
        finally:
            published.unlink(missing_ok=True)
    call_contract = wide_runtime_call_contracts(families)
    return {
        **call_contract,
        "status": "passed",
        "source": str(source_path),
        "object": str(object_path),
        "source_sha256": sha256_file(source_path),
        "object_sha256": sha256_file(object_path),
        "compiler_kind": kind,
        "compiler_identity": stable_digest({
            "command": compiler,
            "kind": kind,
            "target": target,
            "sysroot": str(sysroot.resolve()) if sysroot else None,
        }),
        "object_audit": audit,
    }


def inspect_wide_runtime_object(path: Path) -> dict[str, Any]:
    """Audit the runtime ET_REL trust boundary without dumping machine data."""

    diagnostics: list[dict[str, str]] = []
    report: dict[str, Any] = {
        "schema_version": WIDE_RUNTIME_SCHEMA_VERSION,
        "status": "failed",
        "defined_runtime_symbols": [],
        "imports": [],
        "writable_executable_sections": 0,
        "executable_stack": False,
    }
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection

        with path.open("rb") as handle:
            elf = ELFFile(handle)
            if (
                elf.elfclass != 64
                or not elf.little_endian
                or str(elf.header["e_machine"]) != "EM_AARCH64"
                or str(elf.header["e_type"]) != "ET_REL"
            ):
                diagnostics.append(_runtime_diagnostic(
                    "WIDE_RUNTIME_OBJECT_IDENTITY",
                    "runtime output must be little-endian AArch64 ET_REL",
                ))
            imports: set[str] = set()
            defined: dict[str, Any] = {}
            for section in elf.iter_sections():
                flags = int(section["sh_flags"])
                if flags & 0x1 and flags & 0x4:
                    report["writable_executable_sections"] += 1
                if section.name == ".note.GNU-stack" and flags & 0x4:
                    report["executable_stack"] = True
                if not isinstance(section, SymbolTableSection):
                    continue
                for symbol in section.iter_symbols():
                    binding = str(symbol["st_info"]["bind"])
                    if symbol["st_shndx"] == "SHN_UNDEF" and symbol.name:
                        imports.add(symbol.name)
                    elif binding in {"STB_GLOBAL", "STB_WEAK"} and symbol.name:
                        defined[symbol.name] = symbol
            report["imports"] = sorted(imports)
            report["defined_runtime_symbols"] = sorted(
                name for name in defined if name in WIDE_RUNTIME_SYMBOLS
            )
            if imports != set(WIDE_RUNTIME_IMPORTS):
                diagnostics.append(_runtime_diagnostic(
                    "WIDE_RUNTIME_IMPORT_SET", "runtime imports differ from its contract"
                ))
            if set(defined) != set(WIDE_RUNTIME_SYMBOLS):
                diagnostics.append(_runtime_diagnostic(
                    "WIDE_RUNTIME_SYMBOL_SET", "runtime global definitions differ from its contract"
                ))
            for name in WIDE_RUNTIME_SYMBOLS:
                symbol = defined.get(name)
                if symbol is None:
                    continue
                if (
                    str(symbol["st_info"]["type"]) != "STT_FUNC"
                    or str(symbol["st_other"]["visibility"]) != "STV_HIDDEN"
                ):
                    diagnostics.append(_runtime_diagnostic(
                        "WIDE_RUNTIME_SYMBOL_POLICY",
                        "runtime entry points must be hidden functions",
                    ))
                    break
            if report["writable_executable_sections"]:
                diagnostics.append(_runtime_diagnostic(
                    "WIDE_RUNTIME_WRITABLE_EXECUTABLE",
                    "runtime object has a writable executable section",
                ))
            if report["executable_stack"]:
                diagnostics.append(_runtime_diagnostic(
                    "WIDE_RUNTIME_EXECUTABLE_STACK",
                    "runtime object requests an executable stack",
                ))
    except (OSError, KeyError, TypeError, ValueError) as error:
        diagnostics.append(_runtime_diagnostic(
            "WIDE_RUNTIME_OBJECT_AUDIT", f"cannot inspect runtime object: {error}"
        ))
    report["diagnostics"] = diagnostics
    report["status"] = "passed" if not diagnostics else "failed"
    return report


def _resolve_compiler(
    command: str | None, *, allow_non_android_toolchain: bool
) -> tuple[list[str], str]:
    if command:
        arguments = shlex.split(command)
        if not arguments:
            raise ToolchainError("wide runtime compiler command is empty")
        executable = Path(arguments[0]).name
        if "clang" in executable:
            return arguments, "clang"
        if allow_non_android_toolchain:
            if "gcc" in executable:
                return arguments, "gnu-test"
        raise ToolchainError("wide runtime production builds require Android Clang")
    configured = os.environ.get("ARMPORT_CLANG")
    discovered = configured or shutil.which("clang")
    if discovered:
        return [discovered], "clang"
    if allow_non_android_toolchain:
        gcc = shutil.which("aarch64-linux-gnu-gcc")
        if gcc:
            return [gcc], "gnu-test"
    raise ToolchainError(
        "Android Clang was not found for the wide runtime; set ARMPORT_CLANG"
    )


def _compile_runtime(
    compiler: list[str], *, kind: str, source: Path, output: Path,
    target: str, sysroot: Path | None,
) -> None:
    command = [*compiler]
    if kind == "clang":
        command.append(f"--target={target}")
        if sysroot is not None:
            command.append(f"--sysroot={sysroot}")
    command.extend([
        "-std=c11", "-O2", "-fPIC", "-fvisibility=hidden",
        "-fno-stack-protector", "-fno-builtin", "-fno-ident",
        "-fno-record-gcc-switches", "-Wall", "-Wextra", "-Werror",
        "-c", str(source), "-o", str(output),
    ])
    try:
        completed = subprocess.run(
            command, text=True, capture_output=True, check=False, timeout=180
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ToolchainError(f"wide runtime compiler invocation failed: {error}") from error
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise ToolchainError(
            f"wide runtime compiler exited with {completed.returncode}: {detail[-4000:]}"
        )


def _runtime_diagnostic(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": message}


def _extension_probe_outcome(
    status: str, reason_code: str, short_label: str, *,
    cleanup_complete: bool = True,
) -> dict[str, Any]:
    return {
        "status": status,
        "reason_code": reason_code,
        "short_label": short_label,
        "executor_identity": WIDE_EXTENSION_EXECUTOR_VERSION,
        "resources": None,
        "placements": {},
        "logical_effects": (),
        "cleanup_complete": cleanup_complete,
    }


def _extension_reason_label(reason_code: str) -> str:
    labels = {
        "WIDE_PAGE_SIZE_UNAVAILABLE": "host page size is unavailable",
        "WIDE_HIGH_MAPPING_UNAVAILABLE": "high mapping is unavailable",
        "WIDE_SPARSE_MAPPING_UNAVAILABLE": "sparse mapping is unavailable",
        "WIDE_RESIDENT_MEASUREMENT_UNAVAILABLE": (
            "resident-memory measurement is unavailable"
        ),
        "WIDE_FIXED_PLACEMENT_UNAVAILABLE": (
            "non-replacing fixed placement is unavailable"
        ),
        "WIDE_HIGH_ADDRESS_MISSING": "allocator returned a low address",
        "WIDE_POINTER_FLOW_FAILED": "high pointer flow failed",
        "WIDE_TARGET_POINTER_FLOW_FAILED": (
            "target artifact did not preserve the high pointer"
        ),
        "WIDE_TARGET_ARTIFACT_CLEANUP_FAILED": (
            "target artifact entered with dirty runtime state"
        ),
        "WIDE_RESIZE_FAILED": "high pointer resize failed",
        "WIDE_RUNTIME_CLEANUP_FAILED": "wide runtime cleanup failed",
        "WIDE_BOUNDED_TOUCH_FAILED": "bounded sparse touch failed",
        "WIDE_BOUNDS_ENFORCEMENT_FAILED": "logical bounds enforcement failed",
        "WIDE_RESOURCE_ACCOUNTING_FAILED": "resource accounting failed",
        "WIDE_EQUAL_LOW_BITS_FAILED": "equal-low-bit object check failed",
        "WIDE_FIXED_CLEANUP_FAILED": "fixed-placement cleanup failed",
    }
    return labels.get(reason_code, "native extension probe failed")
