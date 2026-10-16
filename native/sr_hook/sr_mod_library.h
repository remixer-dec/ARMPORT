#pragma once
#include "sr_mod_memory.h"
#include <elf.h>
#include <stddef.h>
#include <stdint.h>

// Native mod libraries use the platform linker. This bounded layout contract
// separates permissions at the runtime granule, independently of symbol names.
constexpr size_t SR_MOD_LIBRARY_MAX_HEADERS = 128;
constexpr size_t SR_MOD_LIBRARY_MAX_PAGES = 1024;
struct sr_mod_library_plan {
    uint32_t size = 0;
    uint16_t header_count = 0;
    Elf64_Phdr headers[SR_MOD_LIBRARY_MAX_HEADERS]{};
    unsigned char protection[SR_MOD_LIBRARY_MAX_PAGES]{};
};
// The descriptor must remain open through loading; no path is reopened.
int sr_mod_library_plan_fd(int fd, sr_mod_library_plan* plan);
struct sr_mod_library {
    void* handle = nullptr;
    void* address = nullptr;
    uint32_t size = 0;
};
#ifdef __ANDROID__
// Success has process lifetime. A failure after platform constructors ran also
// pins the library: TLS/executor references must never outlive its mapping.
int sr_mod_library_load(const char* path, const sr_mod_memory_backend* backend,
                        sr_mod_library* library);
#endif
