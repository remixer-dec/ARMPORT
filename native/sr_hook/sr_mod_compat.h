#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
namespace modframework { struct GameCompatibility; }
struct sr_mod_entry { uint32_t guest; uintptr_t host_offset; };
// Call-only source import veneers. These never confer hook eligibility.
struct sr_mod_import_call { uint32_t source_guest, target_guest; uintptr_t host_offset; };
// Original image-relative load ranges, frozen by the APK admission. Runtime
// page commitment alone cannot distinguish a library from another guest image.
struct sr_mod_region { uint32_t offset, size; bool writable; };
struct sr_guest_call;
struct sr_mod_memory_backend;
// Bind memory before Runtime::configure/prepare. The stable descriptor may
// exist before the game image loads; its image lookups reject until binding.
const modframework::GameCompatibility* sr_mod_compat_contract();
bool sr_mod_compat_bind_memory(const sr_mod_memory_backend* backend,
    void* (*context)(), int (*call_guest)(sr_guest_call*));
// The APK admission binds these generated coordinates to both exact DSOs.
const modframework::GameCompatibility* sr_mod_compat_bind(
    const char* library, uint32_t guest_base, uintptr_t host_base,
    const sr_mod_entry* entries, size_t count,
    void* (*lookup)(uint32_t), void* (*window)(),
    void* (*context)(), int (*readable)(uint32_t, uint32_t),
    int (*writable)(uint32_t, uint32_t) = nullptr,
    const sr_mod_region* regions = nullptr, size_t region_count = 0,
    int (*call_guest)(sr_guest_call*) = nullptr,
    uint32_t (*heap_malloc)(uint64_t) = nullptr,
    void (*heap_free)(uint32_t) = nullptr,
    const sr_mod_import_call* imports = nullptr, size_t import_count = 0);
#endif
