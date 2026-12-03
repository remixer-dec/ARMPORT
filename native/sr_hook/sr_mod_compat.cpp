/* Address/ABI adaptation only. ModFramework owns policy and chain ordering. */
#include "sr_mod_compat.h"
#include "sr_hook.h"
#include "sr_runtime.h"
#include "modframework/runtime.h"
#include "modframework/elf_loader.h"
#include <shadowhook.h>
#include <android/log.h>
#include <cstring>
#include <limits>
#include <cstdlib>
#include "sr_mod_data.hpp"
#include "sr_mod_memory.h"
#include "sr_mod_patch.h"
#include "sr_mod_game_call.h"
#include <elf.h>
extern "C" void* sr_mod_malloc(size_t);
extern "C" void* sr_mod_calloc(size_t,size_t);
extern "C" void* sr_mod_realloc(void*,size_t);
extern "C" void sr_mod_free(void*);

namespace {
const char* bound_library;
uint32_t bound_guest_base;
uintptr_t bound_host_base;
const sr_mod_entry* bound_entries;
size_t bound_count;
const sr_mod_import_call* bound_imports;
size_t bound_import_count;
void* (*lookup_entry)(uint32_t);
void* (*window_base)();
void* (*thread_context)();
int (*window_readable)(uint32_t, uint32_t);
int (*window_writable)(uint32_t, uint32_t);
int (*bound_call_guest)(sr_guest_call*);
uint32_t (*bound_heap_malloc)(uint64_t);
void (*bound_heap_free)(uint32_t);
const sr_mod_region* bound_regions;
size_t bound_region_count;
void* bound_memory_window;
void* memory_window() { return bound_memory_window; }

void* resolve_data(const char* library, uint64_t offset, size_t size, bool writable) {
    if (!bound_library || !library || std::strcmp(library, bound_library) || size == 0 ||
        size > UINT32_MAX || offset > UINT32_MAX - bound_guest_base) return nullptr;
    uint32_t guest = bound_guest_base + static_cast<uint32_t>(offset);
    bool in_image = false;
    for (size_t i = 0; i < bound_region_count; ++i) {
        const auto& region = bound_regions[i];
        if (offset >= region.offset && offset - region.offset < region.size &&
            size <= region.size - (offset - region.offset) && (!writable || region.writable)) {
            in_image = true;
            break;
        }
    }
    if (!in_image) return nullptr;
    if (writable && sr_mod_patch_folded(guest, size)) {
        __android_log_print(ANDROID_LOG_ERROR, "SR-M1P",
                            "writable data 0x%llx+%zu rejected: folded-image-constant",
                            static_cast<unsigned long long>(offset), size);
        return nullptr;
    }
    // The guest address space is half-open [0, 2^32). Never wrap a range.
    if (size > UINT64_C(0x100000000) - guest ||
        !window_readable(guest, static_cast<uint32_t>(size)) ||
        (writable && (!window_writable || !window_writable(guest, static_cast<uint32_t>(size)))))
        return nullptr;
    uintptr_t base = reinterpret_cast<uintptr_t>(window_base());
    if (!base || guest > std::numeric_limits<uintptr_t>::max() - base ||
        size - 1 > std::numeric_limits<uintptr_t>::max() - base - guest) return nullptr;
    return reinterpret_cast<void*>(base + guest);
}

// The translated image keeps the original ARM32 ELF header, SysV hash and
// dynamic symbols (first load segment): exported names resolve there.
template<class T> const T* image_items(const char* library, uint64_t offset, uint64_t count) {
    return count ? static_cast<const T*>(resolve_data(library, offset, sizeof(T) * count, false)) : nullptr;
}
bool resolve_symbol(const char* library, const char* symbol, uint64_t* offset, uint64_t* size, bool* function) {
    const auto* header = image_items<Elf32_Ehdr>(library, 0, 1);
    if (!symbol || !offset || !size || !function || !header || std::memcmp(header->e_ident, ELFMAG, SELFMAG) ||
        header->e_ident[EI_CLASS] != ELFCLASS32 || header->e_phentsize != sizeof(Elf32_Phdr)) return false;
    const auto* programs = image_items<Elf32_Phdr>(library, header->e_phoff, header->e_phnum);
    uint32_t hash = 0, table = 0, names = 0, names_size = 0;
    for (size_t i = 0; programs && i < header->e_phnum; ++i) {
        if (programs[i].p_type != PT_DYNAMIC) continue;
        const uint32_t count = programs[i].p_memsz / sizeof(Elf32_Dyn);
        const auto* dynamic = image_items<Elf32_Dyn>(library, programs[i].p_vaddr, count);
        for (uint32_t j = 0; dynamic && j < count && dynamic[j].d_tag != DT_NULL; ++j) {
            const uint32_t value = dynamic[j].d_un.d_val;
            switch (dynamic[j].d_tag) {
                case DT_HASH: hash = value; break;
                case DT_SYMTAB: table = value; break;
                case DT_STRTAB: names = value; break;
                case DT_STRSZ: names_size = value; break;
                default: break;
            }
        }
    }
    const auto* counts = image_items<uint32_t>(library, hash, 2);  // nbucket, nchain = symbol count
    if (!hash || !counts || !counts[0]) return false;
    const auto* buckets = image_items<uint32_t>(library, hash + 8, uint64_t{counts[0]} + counts[1]);
    const auto* symbols = image_items<Elf32_Sym>(library, table, counts[1]);
    const char* text = image_items<char>(library, names, names_size);
    if (!buckets || !symbols || !text) return false;
    uint32_t key = 0;
    for (const unsigned char* c = reinterpret_cast<const unsigned char*>(symbol); *c; ++c) {
        key = (key << 4) + *c;
        key = (key ^ ((key >> 24) & 0xF0)) & 0x0FFFFFFF;
    }
    const size_t length = std::strlen(symbol);
    const uint32_t* chains = buckets + counts[0];
    uint32_t index = buckets[key % counts[0]];
    for (uint32_t steps = 0; index != STN_UNDEF && index < counts[1] && steps < counts[1]; ++steps, index = chains[index]) {
        const Elf32_Sym& entry = symbols[index];
        const unsigned type = ELF32_ST_TYPE(entry.st_info);
        if (entry.st_shndx == SHN_UNDEF || (type != STT_FUNC && type != STT_OBJECT) ||
            entry.st_name >= names_size || names_size - entry.st_name <= length ||
            std::memcmp(text + entry.st_name, symbol, length + 1)) continue;
        *function = type == STT_FUNC;
        *offset = *function ? entry.st_value & ~1u : entry.st_value;
        *size = entry.st_size;
        return true;
    }
    return false;
}
#ifdef SR_MOD_EMBEDDED_RUNTIME
// libfmodex (Alternative Audio replaces its FMOD entries): by offset through the
// runtime's own entry table, not the bound game image. The entries handed out
// are the ones is_entry() accepts there.
constexpr char kAudioLibrary[] = "libfmodex.so";
void* audio_entries[64];
size_t audio_entry_count;
void* resolve_audio(uint64_t offset) {
    const uint32_t base = sr_rt_guest_base(kAudioLibrary);
    if (!base || offset > UINT32_MAX - base) return nullptr;
    void* entry = sr_rt_guest_entry(base + static_cast<uint32_t>(offset));
    if (!entry) return nullptr;
    for (size_t i = 0; i < audio_entry_count; ++i)
        if (audio_entries[i] == entry) return entry;
    if (audio_entry_count == sizeof(audio_entries) / sizeof(audio_entries[0])) return nullptr;
    audio_entries[audio_entry_count++] = entry;
    return entry;
}
bool is_audio_entry(const void* address) {
    for (size_t i = 0; i < audio_entry_count; ++i)
        if (audio_entries[i] == address) return true;
    return false;
}
#endif
void* resolve(const char* library, const char* symbol, uint64_t offset) {
    uint64_t size = 0;
    bool function = false;
#ifdef SR_MOD_EMBEDDED_RUNTIME
    if (!symbol && library && !std::strcmp(library, kAudioLibrary)) return resolve_audio(offset);
#endif
    if (symbol && (!resolve_symbol(library, symbol, &offset, &size, &function) || !function)) return nullptr;
    if (!bound_library || !library || std::strcmp(library, bound_library) ||
        offset > UINT32_MAX - bound_guest_base) return nullptr;
    uint32_t guest = bound_guest_base + static_cast<uint32_t>(offset);
    size_t low = 0, high = bound_count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (bound_entries[middle].guest < guest) low = middle + 1;
        else high = middle;
    }
    if (low == bound_count || bound_entries[low].guest != guest) return nullptr;
    void* expected = reinterpret_cast<void*>(bound_host_base + bound_entries[low].host_offset);
    return lookup_entry(guest) == expected ? expected : nullptr;
}
bool is_entry(const void* address) {
#ifdef SR_MOD_EMBEDDED_RUNTIME
    if (is_audio_entry(address)) return true;
#endif
    for (size_t i = 0; i < bound_count; ++i)
        if (bound_host_base + bound_entries[i].host_offset == reinterpret_cast<uintptr_t>(address))
            return lookup_entry(bound_entries[i].guest) == address;
    return false;
}
void* backend_install(void* entry, void* bridge, void** original) {
    void* handle = shadowhook_hook_func_addr(entry, bridge, original);
    if (!handle) {
        int error = shadowhook_get_errno();
        __android_log_print(ANDROID_LOG_ERROR, "SR-M1P", "backend=ShadowHook error=%d reason=%s",
                            error, shadowhook_to_errmsg(error));
    }
    return handle;
}
int backend_uninstall(void* handle) { return shadowhook_unhook(handle); }
void* install(void* target, void* replacement, void** original) {
    if (!is_entry(target)) return nullptr;
    sr_hook_function callable = nullptr;
    sr_hook* handle = nullptr;
    int error = sr_hook_install_backend(target, reinterpret_cast<sr_hook_function>(replacement),
                                       &callable, &handle, backend_install, backend_uninstall);
    if (error) {
        __android_log_print(ANDROID_LOG_ERROR, "SR-M1P", "backend=SR-bridge error=%d", error);
        return nullptr;
    }
    *original = reinterpret_cast<void*>(callable);
    return handle;
}
int uninstall(void* handle) { return sr_hook_uninstall(static_cast<sr_hook*>(handle)); }
}
// Direct hook code: the launcher build compiles it to the recompiled calling
// contract and audits every instruction (sr_m1p_refresh); absent otherwise.
extern "C" const unsigned char __start_sr_direct_text[] __attribute__((weak, visibility("hidden")));
extern "C" const unsigned char __stop_sr_direct_text[] __attribute__((weak, visibility("hidden")));
namespace {
void* install_direct(void* target, void* code, void** original) {
    const auto begin = reinterpret_cast<uintptr_t>(__start_sr_direct_text);
    const auto end = reinterpret_cast<uintptr_t>(__stop_sr_direct_text);
    const auto address = reinterpret_cast<uintptr_t>(code);
    if (!original || !is_entry(target) || !begin || address < begin || address >= end) return nullptr;
    sr_hook* handle = nullptr;
    const int error = sr_hook_install_direct(target, code, original, &handle);
    if (error) {
        __android_log_print(ANDROID_LOG_ERROR, "SR-M1P", "backend=SR-direct error=%d", error);
        return nullptr;
    }
    return handle;
}
// Leaf hook kernels are ordinary native code that never runs game code; the
// stub keeps the recompiled caller's state (sr_hook_install_leaf).
void* install_leaf(void* target, void* code, void** original) {
    if (!original || !code || !is_entry(target)) return nullptr;
    sr_hook* handle = nullptr;
    const int error = sr_hook_install_leaf(target, code, &handle);
    if (error) {
        __android_log_print(ANDROID_LOG_ERROR, "SR-M1P", "backend=SR-leaf error=%d", error);
        return nullptr;
    }
    *original = nullptr;
    return handle;
}
void* game_window() { return window_base ? window_base() : nullptr; }
uint32_t resolve_guest_call(const char* library, uint64_t offset) {
    if (!bound_call_guest || !bound_library || !library || std::strcmp(library, bound_library) ||
        offset > UINT32_MAX - bound_guest_base) return 0;
    if (resolve(library, nullptr, offset)) return bound_guest_base+static_cast<uint32_t>(offset);
    const uint32_t source = bound_guest_base+static_cast<uint32_t>(offset);
    size_t low=0, high=bound_import_count;
    while (low<high) {
        const size_t middle=low+(high-low)/2;
        if (bound_imports[middle].source_guest<source) low=middle+1;
        else high=middle;
    }
    if (low==bound_import_count || bound_imports[low].source_guest!=source) return 0;
    const auto& item=bound_imports[low];
    return lookup_entry(item.target_guest)==reinterpret_cast<void*>(bound_host_base+item.host_offset)
        ? item.target_guest : 0;
}
void* resolve_allocator(const char* name) {
    if (!sr_mod_memory_ready() || !name) return nullptr;
    if (!std::strcmp(name,"malloc")) return reinterpret_cast<void*>(sr_mod_malloc);
    if (!std::strcmp(name,"calloc")) return reinterpret_cast<void*>(sr_mod_calloc);
    if (!std::strcmp(name,"realloc")) return reinterpret_cast<void*>(sr_mod_realloc);
    if (!std::strcmp(name,"free")) return reinterpret_cast<void*>(sr_mod_free);
    return nullptr;
}
const modframework::ImageMemoryServices image_memory = {65536,sr_mod_image_allocate,sr_mod_image_protect,sr_mod_image_release};
void* decode_pointer(uint32_t address, size_t size, bool writable) {
    return sr_mod::decode_pointer(address, size, writable);
}
// Any pointer into the game's memory converts, as a C cast would (end pointers,
// read-only data, sentinels); native memory does not.
bool encode_pointer(const void* pointer, uint32_t* address) { return sr_mod::encode_address(pointer, address); }
mf_result_v1 call_function(const char* library, uint64_t offset, const uint32_t* words,
                           size_t count, uint64_t* result) {
    const uint32_t target = resolve_guest_call(library, offset);
    if (!target || !words || count < 4 || count > 64 || !result) return MF_ERROR_DENIED;
    sr_guest_call call{};
    call.target = target;
    for (size_t index = 0; index < 4; ++index) call.arguments[index] = words[index];
    call.stack_argument_count = static_cast<uint32_t>(count - 4);
    call.stack_arguments = count > 4 ? words + 4 : nullptr;
    if (bound_call_guest(&call) != SR_CALL_OK) return MF_ERROR_HOOK_FAILED;
    *result = uint64_t(call.result[0]) | uint64_t(call.result[1]) << 32;
    return MF_OK;
}
void* bind_call(const char* library, uint64_t offset, const char* signature) {
    const uint32_t target = resolve_guest_call(library, offset);
    return target ? sr_mod_game_call_bind(target, signature) : nullptr;
}
// Unchecked like the ARMv7 cast it replaces: a bad address faults where it is used.
void* game_pointer(uint64_t address) { return sr_mod::decode_address(static_cast<uint32_t>(address)); }
// Only bytes inside the bound image; the patch layer decides code vs data.
mf_result_v1 resolve_patch(const char* library, uint64_t offset, const void* expected,
                           const void* replacement, size_t size, modframework::GamePatchPlan* plan) {
    if (!resolve_data(library, offset, size, false)) return MF_ERROR_NOT_FOUND;
    return sr_mod_patch_resolve(library, offset, expected, replacement, size, plan);
}
const modframework::GameCompatibility compatibility = {resolve, is_entry, install, uninstall, resolve_data, resolve_guest_call,
    &image_memory, resolve_allocator, resolve_patch, MF_GAME_ABI_ARM32_BASE,
    sr_hook_stack_read, sr_hook_stack_write, decode_pointer, encode_pointer, call_function,
    resolve_symbol, bind_call, game_pointer, install_direct, game_window, install_leaf,
    sr_hook_stack_read_words, sr_hook_stack_write_words};
}

extern "C" uint32_t sr_mod_game_code_address(uint32_t offset) {
    for (size_t i = 0; i < bound_region_count; ++i)
        if (offset >= bound_regions[i].offset && offset - bound_regions[i].offset < bound_regions[i].size)
            return bound_guest_base + offset;
    return 0;
}
extern "C" void* sr_mod_game_code_pointer(uint32_t offset) {
    return reinterpret_cast<void*>(static_cast<uintptr_t>(sr_mod_game_code_address(offset)));
}
// Host dispatch entry of a source PLT stub (call-only import route), or 0.
uintptr_t sr_mod_compat_import_host(uint32_t source) {
    size_t low=0, high=bound_import_count;
    while (low<high) {
        const size_t middle=low+(high-low)/2;
        if (bound_imports[middle].source_guest<source) low=middle+1;
        else high=middle;
    }
    if (low==bound_import_count || bound_imports[low].source_guest!=source) return 0;
    return bound_host_base+bound_imports[low].host_offset;
}
#ifndef SR_MOD_EMBEDDED_RUNTIME
extern "C" void* sr_rt_window_base() { return window_base ? window_base() : nullptr; }
extern "C" sr_thread_context* sr_rt_thread_context_current() {
    return thread_context ? static_cast<sr_thread_context*>(thread_context()) : nullptr;
}
extern "C" int sr_rt_window_readable(uint32_t address, uint32_t size) {
    return window_readable ? window_readable(address, size) : 0;
}
extern "C" int sr_rt_window_writable(uint32_t address, uint32_t size) {
    return window_writable ? window_writable(address, size) : 0;
}
extern "C" void* sr_rt_guest_entry(uint32_t guest) {
    if (guest < bound_guest_base) return nullptr;
    return resolve(bound_library, nullptr, guest - bound_guest_base);
}
extern "C" int sr_rt_call_guest(sr_guest_call* call) {
    const int status = bound_call_guest ? bound_call_guest(call) : SR_CALL_INDIRECT_MISS;
    if (status != SR_CALL_OK) {
        // Typed mod calls abort on failure; say why first (crash reports read this tag).
        static const char* const names[] = {"ok", "no thread context", "indirect miss", "ISA mismatch",
                                            "stack overflow", "stack imbalance"};
        __android_log_print(ANDROID_LOG_ERROR, "SR-M1P", "mod call to guest 0x%08x failed: %s",
                            call ? call->target : 0u, status > 0 && status < 6 ? names[status] : "unknown");
    }
    return status;
}
#endif
extern "C" uint32_t sr_mod_scratch_alloc(uint32_t size) {
    if (!size || !bound_heap_malloc || !bound_heap_free) return 0;
    uint32_t guest=bound_heap_malloc(size);
    if (!guest) return 0;
    if (!window_readable(guest,size) || !window_writable || !window_writable(guest,size)) {
        bound_heap_free(guest); return 0;
    }
    return guest;
}
extern "C" void sr_mod_scratch_free(uint32_t guest) {
    if (guest && bound_heap_free) bound_heap_free(guest);
}
extern "C" void* sr_mod_malloc(size_t size) {
    if (sr_mod_memory_ready()) return sr_mod_memory_allocate(size,16);
    if (!size || size>UINT32_MAX) return nullptr;
    uint32_t guest=sr_mod_scratch_alloc(static_cast<uint32_t>(size));
    return sr_mod::decode_pointer(guest,size,true);
}
extern "C" void* sr_mod_calloc(size_t count,size_t width) {
    if (width && count>UINT32_MAX/width) return nullptr;
    size_t size=count*width;
    void* pointer=sr_mod_malloc(size);
    if (pointer) std::memset(pointer,0,size);
    return pointer;
}
extern "C" void sr_mod_free(void* pointer) {
    if (!pointer) return;
    if (sr_mod_memory_free(pointer)) return;
    uint32_t guest;
    if (sr_mod::encode_pointer(pointer,&guest)) sr_mod_scratch_free(guest);
    else std::free(pointer);
}
extern "C" void* sr_mod_realloc(void* pointer, size_t size) {
    if (!pointer) return sr_mod_malloc(size);
    uint32_t guest;
    if (sr_mod::encode_pointer(pointer,&guest)) return sr_mod_memory_reallocate(pointer,size);
    return std::realloc(pointer,size);
}
const modframework::GameCompatibility* sr_mod_compat_contract() { return &compatibility; }
bool sr_mod_compat_bind_memory(const sr_mod_memory_backend* backend,
                             void* (*context)(), int (*call_guest)(sr_guest_call*)) {
    if (!context || !call_guest || bound_library || window_base || sr_mod_memory_bind(backend)) return false;
    bound_memory_window=backend->window;
    window_base=memory_window; thread_context=context;
    window_readable=backend->readable; window_writable=backend->writable;
    bound_heap_malloc=backend->allocate; bound_heap_free=backend->release_allocation;
    bound_call_guest=call_guest;
    return true;
}
const modframework::GameCompatibility* sr_mod_compat_bind(
    const char* library, uint32_t guest_base, uintptr_t host_base,
    const sr_mod_entry* entries, size_t count, void* (*lookup)(uint32_t),
    void* (*window)(), void* (*context)(), int (*readable)(uint32_t, uint32_t),
    int (*writable)(uint32_t, uint32_t), const sr_mod_region* regions, size_t region_count,
    int (*call_guest)(sr_guest_call*), uint32_t (*heap_malloc)(uint64_t), void (*heap_free)(uint32_t),
    const sr_mod_import_call* imports, size_t import_count) {
    if (bound_library || !library || !host_base || !entries || !count ||
        !lookup || !window || !context || !readable ||
        ((regions == nullptr) != (region_count == 0)) || ((heap_malloc==nullptr)!=(heap_free==nullptr)) ||
        ((imports==nullptr)!=(import_count==0))) return nullptr;
    if (bound_memory_window && (window()!=bound_memory_window || thread_context!=context ||
        window_readable!=readable || window_writable!=writable || bound_call_guest!=call_guest ||
        bound_heap_malloc!=heap_malloc || bound_heap_free!=heap_free)) return nullptr;
    for (size_t i = 0; i < region_count; ++i)
        if (!regions[i].size ||
            static_cast<uint64_t>(guest_base) + regions[i].offset + regions[i].size > UINT64_C(0x100000000) ||
            (i && static_cast<uint64_t>(regions[i-1].offset) + regions[i-1].size > regions[i].offset))
            return nullptr;
    for (size_t i = 0; i < count; ++i)
        if (entries[i].guest < guest_base ||
            entries[i].host_offset > std::numeric_limits<uintptr_t>::max() - host_base ||
            (i && entries[i - 1].guest >= entries[i].guest)) return nullptr;
    for (size_t i=0; i<import_count; ++i) {
        const auto& item=imports[i];
        if (item.source_guest<guest_base || (item.source_guest&3) || !item.target_guest ||
            (item.target_guest&3) || item.host_offset>UINTPTR_MAX-host_base ||
            (i && imports[i-1].source_guest>=item.source_guest) ||
            lookup(item.target_guest)!=reinterpret_cast<void*>(host_base+item.host_offset)) return nullptr;
        size_t low=0, high=count;
        while (low<high) {
            const size_t middle=low+(high-low)/2;
            if ((entries[middle].guest&~1U)<item.source_guest) low=middle+1;
            else high=middle;
        }
        if (low<count && (entries[low].guest&~1U)==item.source_guest) return nullptr;
    }
    bound_library = library; bound_guest_base = guest_base; bound_host_base = host_base;
    bound_entries = entries; bound_count = count; lookup_entry = lookup;
    bound_imports=imports; bound_import_count=import_count;
    window_base = window; thread_context = context; window_readable = readable;
    window_writable = writable;
    bound_regions = regions; bound_region_count = region_count;
    bound_call_guest = call_guest;
    bound_heap_malloc=heap_malloc; bound_heap_free=heap_free;
    return &compatibility;
}
