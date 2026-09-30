// a32_support_equivalence_v1 child: SR-C1 device equivalence of the guest
// support image against the reference device's own libc.so.
//
// The uploaded ELF is loaded at its contract guest base inside a child-owned
// reservation with the SR-C2 relocation semantics (RELATIVE, ABS32, GLOB_DAT,
// JUMP_SLOT); only imports differ: they bind to the device libraries named by
// DT_NEEDED instead of SR trampolines.  Each exported shim and the same-named
// libc.so symbol then run natively on identical seeded trials, and the child
// reports counts, a reference-stream SHA-256, and the first mismatches.
//
// Trials that must not share process state with other trials run in forked
// subprocesses: libc's atexit list is process-global, and __stack_chk_fail
// terminates its caller.

#include "sha256.h"
#include "sr_guest_support_abi.h"
#include "support_oracle_abi.h"

#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#if !defined(__arm__) || __SIZEOF_POINTER__ != 4 || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the SR support oracle must be built for little-endian 32-bit ARM"
#endif

namespace {

constexpr size_t kMaximumInputBytes = 4U * 1024U * 1024U;
constexpr uint32_t kMaximumOutputBytes = 1U * 1024U * 1024U;
constexpr uint32_t kPageSize = 4096U;
constexpr uint32_t kSpanLimit =
    SR_SUPPORT_ORACLE_RESERVED_END - SR_SUPPORT_ORACLE_GUEST_BASE;
constexpr uint32_t kMaximumLoads = 8U;
constexpr uint32_t kMaximumNeeded = 8U;
constexpr uint32_t kRArmNone = 0U;
constexpr uint32_t kRArmAbs32 = 2U;
constexpr uint32_t kRArmGlobDat = 21U;
constexpr uint32_t kRArmJumpSlot = 22U;
constexpr uint32_t kRArmRelative = 23U;
constexpr uint32_t kPtArmExidx = UINT32_C(0x70000001);
constexpr uint32_t kPtGnuRelro = UINT32_C(0x6474e552);
constexpr uint32_t kDtRelr = 36U;
constexpr uint32_t kDtAndroidRel = UINT32_C(0x6000000f);
constexpr uint32_t kDtAndroidRelSize = UINT32_C(0x60000010);
constexpr uint32_t kDtAndroidRela = UINT32_C(0x60000011);
constexpr uint32_t kDtAndroidRelaSize = UINT32_C(0x60000012);
constexpr uint32_t kDtAndroidRelr = UINT32_C(0x6fffe000);
constexpr uint8_t kElfSymbolVisibilityMask = UINT8_C(0x03);
constexpr uint64_t kStackCheckMaximumTrials = 256U;
constexpr uint32_t kFindExidxCountSentinel = UINT32_C(0xa5a5a5a5);

// Load-failure details (status_detail high byte names the stage).
constexpr uint32_t kDetailHeader = UINT32_C(0x01000000);
constexpr uint32_t kDetailSegment = UINT32_C(0x02000000);
constexpr uint32_t kDetailMapping = UINT32_C(0x03000000);
constexpr uint32_t kDetailDynamic = UINT32_C(0x04000000);
constexpr uint32_t kDetailNeeded = UINT32_C(0x05000000);
constexpr uint32_t kDetailRelocation = UINT32_C(0x06000000);
constexpr uint32_t kDetailProtection = UINT32_C(0x07000000);
constexpr uint32_t kDetailExport = UINT32_C(0x08000000);
constexpr uint32_t kDetailTable = UINT32_C(0x09000000);
constexpr uint32_t kDetailRequest = UINT32_C(0x0a000000);
constexpr uint32_t kDetailFamily = UINT32_C(0x0b000000);

// ---------------------------------------------------------------------------
// Byte I/O

bool read_exact(int descriptor, void* destination, size_t size) {
    auto* output = static_cast<uint8_t*>(destination);
    while (size != 0U) {
        const ssize_t count = read(descriptor, output, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        output += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

bool write_all(int descriptor, const void* source, size_t size) {
    const auto* input = static_cast<const uint8_t*>(source);
    while (size != 0U) {
        const ssize_t count = write(descriptor, input, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        input += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

uint64_t elapsed_nanoseconds(const timespec& begin, const timespec& end) {
    int64_t seconds = static_cast<int64_t>(end.tv_sec) - begin.tv_sec;
    int64_t nanos = static_cast<int64_t>(end.tv_nsec) - begin.tv_nsec;
    if (nanos < 0) {
        --seconds;
        nanos += INT64_C(1000000000);
    }
    if (seconds < 0) return 0U;
    return static_cast<uint64_t>(seconds) * UINT64_C(1000000000) +
        static_cast<uint64_t>(nanos);
}

// ---------------------------------------------------------------------------
// Deterministic trial generation (semantics version 1): splitmix64 keyed by
// (seed, family, trial).  Nothing else feeds a trial.

struct Rng {
    uint64_t state;

    uint64_t next() {
        uint64_t value = (state += UINT64_C(0x9e3779b97f4a7c15));
        value = (value ^ (value >> 30U)) * UINT64_C(0xbf58476d1ce4e5b9);
        value = (value ^ (value >> 27U)) * UINT64_C(0x94d049bb133111eb);
        return value ^ (value >> 31U);
    }
    uint32_t word() { return static_cast<uint32_t>(next() >> 32U); }
    // Uniform in [0, bound) for bound > 0 (multiply-shift reduction).
    uint32_t below(uint32_t bound) {
        return static_cast<uint32_t>((static_cast<uint64_t>(word()) * bound) >> 32U);
    }
    bool percent(uint32_t value) { return below(100U) < value; }
};

Rng trial_rng(uint64_t seed, uint32_t family, uint64_t trial) {
    Rng rng{seed ^ (UINT64_C(0xd1b54a32d192ed03) * (static_cast<uint64_t>(family) + 1U))};
    rng.state ^= rng.next() + trial * UINT64_C(0x8cb92ba72f3d8dd7);
    rng.next();
    return rng;
}

uint32_t fnv1a(const void* data, size_t size) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    uint32_t hash = UINT32_C(0x811c9dc5);
    for (size_t index = 0; index < size; ++index) {
        hash ^= bytes[index];
        hash *= UINT32_C(0x01000193);
    }
    return hash;
}

// Index + 1 of the first differing byte, or 0 when equal.
uint32_t difference_marker(const uint8_t* left, const uint8_t* right, uint32_t size) {
    for (uint32_t index = 0; index < size; ++index) {
        if (left[index] != right[index]) return index + 1U;
    }
    return 0U;
}

// ---------------------------------------------------------------------------
// Result accounting

struct MismatchStore {
    sr_support_mismatch_v1 records[SR_SUPPORT_ORACLE_MAX_MISMATCHES];
    uint32_t count;
};

struct FamilyRun {
    sr_support_family_result_v1 result;
    ArmportSha256 digest;
};

void begin_family(FamilyRun* run, const sr_support_family_request_v1& request) {
    memset(run, 0, sizeof(*run));
    run->result.family = request.family;
    run->result.status = SR_SUPPORT_OK;
    run->result.first_trial = request.first_trial;
    run->result.trial_count = request.trial_count;
    armport_sha256_init(&run->digest);
}

// The digest covers the reference observation only; a mismatch is any
// difference between the complete observation words of the two sides.
void record_trial(FamilyRun* run, MismatchStore* store, uint64_t trial,
                  const uint32_t reference[8], const uint32_t candidate[8]) {
    uint8_t record[40];
    memcpy(record, &trial, sizeof(trial));
    memcpy(record + 8, reference, 32U);
    armport_sha256_update(&run->digest, record, sizeof(record));
    ++run->result.trials_run;
    if (memcmp(reference, candidate, 32U) == 0) return;
    ++run->result.mismatches;
    if (store->count < SR_SUPPORT_ORACLE_MAX_MISMATCHES) {
        sr_support_mismatch_v1& mismatch = store->records[store->count++];
        memset(&mismatch, 0, sizeof(mismatch));
        mismatch.family = run->result.family;
        mismatch.trial = trial;
        memcpy(mismatch.reference, reference, 32U);
        memcpy(mismatch.candidate, candidate, 32U);
    }
}

void finish_family(FamilyRun* run) {
    armport_sha256_finish(&run->digest, run->result.reference_digest);
}

// ---------------------------------------------------------------------------
// Fixed-address reservation.  Contract rule: MAP_FIXED_NOREPLACE when the
// kernel proves support, otherwise a non-destructive hint that must return
// the exact start; never MAP_FIXED over an address this process does not own.

bool supports_map_fixed_noreplace() {
    void* occupied = mmap(nullptr, 0x10000U, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (occupied == MAP_FAILED) return false;
    errno = 0;
    void* duplicate = mmap(occupied, 0x10000U, PROT_NONE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    const bool supported = duplicate == MAP_FAILED && errno == EEXIST;
    if (duplicate != MAP_FAILED) munmap(duplicate, 0x10000U);
    munmap(occupied, 0x10000U);
    return supported;
}

bool reserve_support_range() {
    const uintptr_t address = SR_SUPPORT_ORACLE_GUEST_BASE;
    const int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE |
        (supports_map_fixed_noreplace() ? MAP_FIXED_NOREPLACE : 0);
    void* result = mmap(reinterpret_cast<void*>(address), kSpanLimit, PROT_NONE, flags, -1, 0);
    if (result != MAP_FAILED && reinterpret_cast<uintptr_t>(result) == address) return true;
    if (result != MAP_FAILED) munmap(result, kSpanLimit);
    return false;
}

// ---------------------------------------------------------------------------
// Loader

struct Failure {
    uint32_t status = SR_SUPPORT_OK;
    uint32_t detail = 0U;
};

bool fail(Failure* failure, uint32_t status, uint32_t detail) {
    failure->status = status;
    failure->detail = detail;
    return false;
}

struct LoadSegment {
    uint32_t vaddr;
    uint32_t memsz;
    uint32_t flags;
};

struct LoadedImage {
    uintptr_t base = SR_SUPPORT_ORACLE_GUEST_BASE;
    uint32_t span = 0U;
    LoadSegment loads[kMaximumLoads]{};
    uint32_t load_count = 0U;
    uint32_t relro_start = 0U;
    uint32_t relro_end = 0U;
    const Elf32_Sym* symbols = nullptr;
    uint32_t symbol_count = 0U;
    const char* strings = nullptr;
    uint32_t string_size = 0U;
    void* needed[kMaximumNeeded]{};
    uint32_t needed_count = 0U;
};

uint32_t page_down(uint32_t value) { return value & ~(kPageSize - 1U); }

uint32_t page_up(uint32_t value) {
    return (value + kPageSize - 1U) & ~(kPageSize - 1U);  // callers bound value < kSpanLimit
}

uint8_t* image_address(const LoadedImage& image, uint32_t offset) {
    return reinterpret_cast<uint8_t*>(image.base + offset);
}

// [offset, offset + size) lies inside one PT_LOAD whose flags include `flags`.
bool in_load(const LoadedImage& image, uint32_t offset, uint32_t size, uint32_t flags) {
    if (offset > UINT32_MAX - size) return false;
    for (uint32_t index = 0; index < image.load_count; ++index) {
        const LoadSegment& load = image.loads[index];
        if ((load.flags & flags) == flags && offset >= load.vaddr &&
            offset + size <= load.vaddr + load.memsz) {
            return true;
        }
    }
    return false;
}

// Bionic protects [PAGE_START(relro), PAGE_END(relro end)).
bool touches_relro(const LoadedImage& image, uint32_t offset, uint32_t size) {
    if (image.relro_end <= image.relro_start) return false;
    return offset < page_up(image.relro_end) && offset + size > page_down(image.relro_start);
}

bool c_string_at(const LoadedImage& image, uint32_t offset, const char** result) {
    if (offset >= image.string_size) return false;
    const char* text = image.strings + offset;
    if (memchr(text, 0, image.string_size - offset) == nullptr) return false;
    *result = text;
    return true;
}

bool parse_segments(const uint8_t* bytes, uint32_t size, LoadedImage* image,
                    std::vector<Elf32_Phdr>* phdrs, uint32_t* dynamic_vaddr,
                    uint32_t* dynamic_size, Failure* failure) {
    Elf32_Ehdr header;
    if (size < sizeof(header)) return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailHeader);
    memcpy(&header, bytes, sizeof(header));
    if (memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 ||
        header.e_ident[EI_CLASS] != ELFCLASS32 || header.e_ident[EI_DATA] != ELFDATA2LSB ||
        header.e_ident[EI_VERSION] != EV_CURRENT || header.e_type != ET_DYN ||
        header.e_machine != EM_ARM || header.e_phentsize != sizeof(Elf32_Phdr) ||
        header.e_phnum == 0U || header.e_phnum > 32U || header.e_phoff > size ||
        static_cast<uint32_t>(header.e_phnum) * sizeof(Elf32_Phdr) > size - header.e_phoff) {
        return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailHeader | 1U);
    }
    phdrs->resize(header.e_phnum);
    memcpy(phdrs->data(), bytes + header.e_phoff, phdrs->size() * sizeof(Elf32_Phdr));
    bool have_dynamic = false;
    uint32_t previous_end = 0U;
    for (uint32_t index = 0; index < phdrs->size(); ++index) {
        const Elf32_Phdr& phdr = (*phdrs)[index];
        if (phdr.p_type == PT_LOAD) {
            if (image->load_count == kMaximumLoads || phdr.p_memsz == 0U ||
                phdr.p_filesz > phdr.p_memsz || phdr.p_offset > size ||
                phdr.p_filesz > size - phdr.p_offset || phdr.p_vaddr >= kSpanLimit ||
                phdr.p_memsz > kSpanLimit - phdr.p_vaddr ||
                phdr.p_offset % kPageSize != phdr.p_vaddr % kPageSize ||
                (image->load_count == 0U && phdr.p_vaddr != 0U) ||
                (image->load_count != 0U && page_down(phdr.p_vaddr) < previous_end) ||
                (phdr.p_flags & ~static_cast<uint32_t>(PF_R | PF_W | PF_X)) != 0U) {
                return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailSegment | index);
            }
            image->loads[image->load_count++] = {phdr.p_vaddr, phdr.p_memsz, phdr.p_flags};
            previous_end = page_up(phdr.p_vaddr + phdr.p_memsz);
        } else if (phdr.p_type == PT_DYNAMIC) {
            if (have_dynamic) return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailSegment | index);
            *dynamic_vaddr = phdr.p_vaddr;
            *dynamic_size = phdr.p_memsz;
            have_dynamic = true;
        } else if (phdr.p_type == kPtGnuRelro) {
            if (phdr.p_vaddr >= kSpanLimit || phdr.p_memsz > kSpanLimit - phdr.p_vaddr) {
                return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailSegment | index);
            }
            image->relro_start = phdr.p_vaddr;
            image->relro_end = phdr.p_vaddr + phdr.p_memsz;
        } else if (phdr.p_type == PT_TLS || phdr.p_type == PT_INTERP) {
            return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailSegment | index);
        }
    }
    if (image->load_count == 0U || !have_dynamic) {
        return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailSegment | 0xffffU);
    }
    image->span = previous_end;
    return true;
}

bool map_segments(const uint8_t* bytes, const std::vector<Elf32_Phdr>& phdrs,
                  const LoadedImage& image, Failure* failure) {
    for (uint32_t index = 0; index < image.load_count; ++index) {
        const LoadSegment& load = image.loads[index];
        const uint32_t start = page_down(load.vaddr);
        const uint32_t end = page_up(load.vaddr + load.memsz);
        // The whole range is already owned by this process's reservation.
        void* mapped = mmap(image_address(image, start), end - start, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (mapped != image_address(image, start)) {
            return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailMapping | index);
        }
    }
    for (const Elf32_Phdr& phdr : phdrs) {
        if (phdr.p_type == PT_LOAD && phdr.p_filesz != 0U) {
            memcpy(image_address(image, phdr.p_vaddr), bytes + phdr.p_offset, phdr.p_filesz);
        }
    }
    return true;
}

struct DynamicInfo {
    uint32_t strtab = 0U, strsz = 0U, symtab = 0U, syment = 0U, hash = 0U;
    uint32_t rel = 0U, relsz = 0U, relent = 0U;
    uint32_t jmprel = 0U, pltrelsz = 0U, pltrel = 0U;
    uint32_t needed[kMaximumNeeded]{};
    uint32_t needed_count = 0U;
};

bool parse_dynamic(LoadedImage* image, uint32_t dynamic_vaddr, uint32_t dynamic_size,
                   DynamicInfo* info, Failure* failure) {
    if (dynamic_size == 0U || dynamic_size % sizeof(Elf32_Dyn) != 0U ||
        !in_load(*image, dynamic_vaddr, dynamic_size, PF_R)) {
        return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailDynamic);
    }
    const auto* entries = reinterpret_cast<const Elf32_Dyn*>(image_address(*image, dynamic_vaddr));
    const uint32_t count = dynamic_size / sizeof(Elf32_Dyn);
    bool terminated = false;
    for (uint32_t index = 0; index < count && !terminated; ++index) {
        const uint32_t tag = static_cast<uint32_t>(entries[index].d_tag);
        const uint32_t value = entries[index].d_un.d_val;
        switch (tag) {
            case DT_NULL: terminated = true; break;
            case DT_NEEDED:
                if (info->needed_count == kMaximumNeeded) {
                    return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailDynamic | tag);
                }
                info->needed[info->needed_count++] = value;
                break;
            case DT_STRTAB: info->strtab = value; break;
            case DT_STRSZ: info->strsz = value; break;
            case DT_SYMTAB: info->symtab = value; break;
            case DT_SYMENT: info->syment = value; break;
            case DT_HASH: info->hash = value; break;
            case DT_REL: info->rel = value; break;
            case DT_RELSZ: info->relsz = value; break;
            case DT_RELENT: info->relent = value; break;
            case DT_JMPREL: info->jmprel = value; break;
            case DT_PLTRELSZ: info->pltrelsz = value; break;
            case DT_PLTREL: info->pltrel = value; break;
            case DT_FLAGS:
                if ((value & DF_TEXTREL) != 0U) {
                    return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailDynamic | tag);
                }
                break;
            // The support image contributes no initializers or finalizers and
            // only the four relocation types SR-C2 prelinks.
            case DT_TEXTREL: case DT_RELA: case DT_RELASZ: case DT_INIT: case DT_FINI:
            case DT_INIT_ARRAY: case DT_FINI_ARRAY: case DT_PREINIT_ARRAY: case kDtRelr:
            case kDtAndroidRel: case kDtAndroidRelSize: case kDtAndroidRela:
            case kDtAndroidRelaSize: case kDtAndroidRelr:
                return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailDynamic | (tag & 0xffffffU));
            default: break;
        }
    }
    if (!terminated || info->strtab == 0U || info->symtab == 0U || info->hash == 0U ||
        info->syment != sizeof(Elf32_Sym) || info->strsz == 0U ||
        !in_load(*image, info->strtab, info->strsz, PF_R) ||
        !in_load(*image, info->hash, 8U, PF_R) ||
        (info->relsz != 0U && (info->relent != sizeof(Elf32_Rel) ||
                               info->relsz % sizeof(Elf32_Rel) != 0U ||
                               !in_load(*image, info->rel, info->relsz, PF_R))) ||
        (info->pltrelsz != 0U && (info->pltrel != DT_REL ||
                                  info->pltrelsz % sizeof(Elf32_Rel) != 0U ||
                                  !in_load(*image, info->jmprel, info->pltrelsz, PF_R)))) {
        return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailDynamic | 0xffffffU);
    }
    uint32_t chains = 0U;
    memcpy(&chains, image_address(*image, info->hash + 4U), sizeof(chains));
    if (chains == 0U || chains > kSpanLimit / sizeof(Elf32_Sym) ||
        !in_load(*image, info->symtab, chains * sizeof(Elf32_Sym), PF_R)) {
        return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailDynamic | 0xfffffeU);
    }
    image->symbols = reinterpret_cast<const Elf32_Sym*>(image_address(*image, info->symtab));
    image->symbol_count = chains;
    image->strings = reinterpret_cast<const char*>(image_address(*image, info->strtab));
    image->string_size = info->strsz;
    return true;
}

bool open_needed(LoadedImage* image, const DynamicInfo& info, Failure* failure) {
    for (uint32_t index = 0; index < info.needed_count; ++index) {
        const char* name = nullptr;
        if (!c_string_at(*image, info.needed[index], &name) || strchr(name, '/') != nullptr) {
            return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailNeeded | index);
        }
        void* handle = dlopen(name, RTLD_NOW);
        if (handle == nullptr) return fail(failure, SR_SUPPORT_SYMBOL_UNRESOLVED, kDetailNeeded | index);
        image->needed[image->needed_count++] = handle;
    }
    return true;
}

// Defined symbols bind inside the image; undefined ones bind in DT_NEEDED
// order to the device libraries (the SR prelinker binds them to trampolines).
bool symbol_value(const LoadedImage& image, uint32_t index, uint32_t* value, Failure* failure) {
    if (index == 0U || index >= image.symbol_count) {
        return fail(failure, SR_SUPPORT_SYMBOL_UNRESOLVED, index);
    }
    const Elf32_Sym& symbol = image.symbols[index];
    if (symbol.st_shndx == SHN_ABS) {
        *value = symbol.st_value;
        return true;
    }
    if (symbol.st_shndx != SHN_UNDEF) {
        *value = static_cast<uint32_t>(image.base) + symbol.st_value;
        return true;
    }
    const char* name = nullptr;
    if (!c_string_at(image, symbol.st_name, &name) || name[0] == '\0') {
        return fail(failure, SR_SUPPORT_SYMBOL_UNRESOLVED, index);
    }
    for (uint32_t handle = 0; handle < image.needed_count; ++handle) {
        void* address = dlsym(image.needed[handle], name);
        if (address != nullptr) {
            *value = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(address));
            return true;
        }
    }
    if (ELF32_ST_BIND(symbol.st_info) == STB_WEAK) {
        *value = 0U;
        return true;
    }
    return fail(failure, SR_SUPPORT_SYMBOL_UNRESOLVED, index);
}

bool apply_relocations(const LoadedImage& image, uint32_t table, uint32_t size,
                       uint32_t ordinal_base, Failure* failure) {
    const auto* entries = reinterpret_cast<const Elf32_Rel*>(image_address(image, table));
    const uint32_t count = size / sizeof(Elf32_Rel);
    for (uint32_t index = 0; index < count; ++index) {
        const uint32_t type = ELF32_R_TYPE(entries[index].r_info);
        const uint32_t symbol = ELF32_R_SYM(entries[index].r_info);
        const uint32_t offset = entries[index].r_offset;
        const uint32_t ordinal = ordinal_base + index;
        if (type == kRArmNone) continue;
        if (!in_load(image, offset, 4U, PF_W)) {
            return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailRelocation | (ordinal & 0xffffffU));
        }
        uint8_t* where = image_address(image, offset);
        uint32_t addend = 0U;
        memcpy(&addend, where, sizeof(addend));
        uint32_t result = 0U;
        uint32_t resolved = 0U;
        if (type == kRArmRelative) {
            if (symbol != 0U) {
                return fail(failure, SR_SUPPORT_LOAD_FAILED,
                            kDetailRelocation | (ordinal & 0xffffffU));
            }
            result = static_cast<uint32_t>(image.base) + addend;
        } else if (type == kRArmAbs32 || type == kRArmGlobDat || type == kRArmJumpSlot) {
            if (!symbol_value(image, symbol, &resolved, failure)) return false;
            result = type == kRArmAbs32 ? resolved + addend : resolved;
        } else {
            return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailRelocation | (ordinal & 0xffffffU));
        }
        memcpy(where, &result, sizeof(result));
    }
    return true;
}

bool protect_segments(const LoadedImage& image, Failure* failure) {
    for (uint32_t index = 0; index < image.load_count; ++index) {
        const LoadSegment& load = image.loads[index];
        const uint32_t start = page_down(load.vaddr);
        const uint32_t end = page_up(load.vaddr + load.memsz);
        int protection = 0;
        if ((load.flags & PF_R) != 0U) protection |= PROT_READ;
        if ((load.flags & PF_W) != 0U) protection |= PROT_WRITE;
        if ((load.flags & PF_X) != 0U) protection |= PROT_EXEC;
        if ((protection & PROT_WRITE) != 0 && (protection & PROT_EXEC) != 0) {
            return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailProtection | index);
        }
        if ((protection & PROT_EXEC) != 0) {
            __builtin___clear_cache(reinterpret_cast<char*>(image_address(image, start)),
                                    reinterpret_cast<char*>(image_address(image, end)));
        }
        if (mprotect(image_address(image, start), end - start, protection) != 0) {
            return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailProtection | index);
        }
    }
    if (image.relro_end > image.relro_start) {
        const uint32_t start = page_down(image.relro_start);
        const uint32_t end = page_up(image.relro_end);
        if (mprotect(image_address(image, start), end - start, PROT_READ) != 0) {
            return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailProtection | 0xffffU);
        }
    }
    return true;
}

bool load_image(const uint8_t* bytes, uint32_t size, LoadedImage* image, Failure* failure) {
    std::vector<Elf32_Phdr> phdrs;
    uint32_t dynamic_vaddr = 0U;
    uint32_t dynamic_size = 0U;
    DynamicInfo info;
    return parse_segments(bytes, size, image, &phdrs, &dynamic_vaddr, &dynamic_size, failure) &&
        map_segments(bytes, phdrs, *image, failure) &&
        parse_dynamic(image, dynamic_vaddr, dynamic_size, &info, failure) &&
        open_needed(image, info, failure) &&
        apply_relocations(*image, info.rel, info.relsz, 0U, failure) &&
        apply_relocations(*image, info.jmprel, info.pltrelsz, info.relsz / 8U, failure) &&
        protect_segments(*image, failure);
}

// ---------------------------------------------------------------------------
// Export binding: each exported shim and the same-named libc.so symbol.

struct FamilySymbols {
    uint32_t family;
    uint32_t count;
    const char* names[3];
};

constexpr FamilySymbols kFamilySymbols[] = {
    {SR_SUPPORT_FAMILY_MEMCPY, 1U, {"__aeabi_memcpy", nullptr, nullptr}},
    {SR_SUPPORT_FAMILY_MEMMOVE, 1U, {"__aeabi_memmove", nullptr, nullptr}},
    {SR_SUPPORT_FAMILY_MEMSET, 1U, {"__aeabi_memset", nullptr, nullptr}},
    {SR_SUPPORT_FAMILY_ATEXIT, 3U, {"__cxa_atexit", "__aeabi_atexit", "__cxa_finalize"}},
    {SR_SUPPORT_FAMILY_FIND_EXIDX, 1U, {"__gnu_Unwind_Find_exidx", nullptr, nullptr}},
    {SR_SUPPORT_FAMILY_STACK_CHK, 1U, {"__stack_chk_fail", nullptr, nullptr}},
};

const FamilySymbols* family_symbols(uint32_t family) {
    for (const FamilySymbols& item : kFamilySymbols) {
        if (item.family == family) return &item;
    }
    return nullptr;
}

struct BoundSymbol {
    const char* name;
    uint32_t family;
    void* candidate;
    void* reference;
};

bool is_libc_path(const char* path) {
    if (path == nullptr) return false;
    const char* slash = strrchr(path, '/');
    return strcmp(slash == nullptr ? path : slash + 1, "libc.so") == 0;
}

bool bind_export(const LoadedImage& image, const sr_support_export_v1& record,
                 uint32_t ordinal, void* libc, BoundSymbol* bound, Failure* failure) {
    const uint32_t detail = kDetailExport | ordinal;
    if (memchr(record.name, 0, sizeof(record.name)) == nullptr || record.reserved != 0U) {
        return fail(failure, SR_SUPPORT_INPUT_INVALID, detail);
    }
    const FamilySymbols* symbols = family_symbols(record.family);
    bool named = false;
    for (uint32_t index = 0; symbols != nullptr && index < symbols->count; ++index) {
        named = named || strcmp(symbols->names[index], record.name) == 0;
    }
    if (!named || record.symbol_index == 0U || record.symbol_index >= image.symbol_count) {
        return fail(failure, SR_SUPPORT_INPUT_INVALID, detail);
    }
    const Elf32_Sym& symbol = image.symbols[record.symbol_index];
    const char* name = nullptr;
    if (!c_string_at(image, symbol.st_name, &name) || strcmp(name, record.name) != 0 ||
        symbol.st_shndx == SHN_UNDEF || symbol.st_shndx == SHN_ABS ||
        ELF32_ST_TYPE(symbol.st_info) != STT_FUNC ||
        ELF32_ST_BIND(symbol.st_info) != STB_GLOBAL ||
        (symbol.st_other & kElfSymbolVisibilityMask) != STV_DEFAULT ||
        symbol.st_value != record.value ||
        !in_load(image, symbol.st_value & ~1U, 4U, PF_X)) {
        return fail(failure, SR_SUPPORT_SYMBOL_UNRESOLVED, detail);
    }
    void* reference = dlsym(libc, name);
    Dl_info info;
    memset(&info, 0, sizeof(info));
    const uintptr_t address = reinterpret_cast<uintptr_t>(reference);
    if (reference == nullptr || dladdr(reference, &info) == 0 || !is_libc_path(info.dli_fname) ||
        (address >= image.base && address - image.base < kSpanLimit)) {
        return fail(failure, SR_SUPPORT_SYMBOL_UNRESOLVED, detail | 0x800000U);
    }
    bound->name = name;
    bound->family = record.family;
    bound->candidate = reinterpret_cast<void*>(image.base + symbol.st_value);
    bound->reference = reference;
    return true;
}

const BoundSymbol* find_bound(const BoundSymbol* bound, uint32_t count, const char* name) {
    for (uint32_t index = 0; index < count; ++index) {
        if (strcmp(bound[index].name, name) == 0) return &bound[index];
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// Guest image table for __gnu_Unwind_Find_exidx: every module libc knows.

struct ModuleRanges {
    sr_support_load_range ranges[SR_SUPPORT_IMAGE_TABLE_CAPACITY];
    uint32_t count;
    bool overflow;
};

bool is_dynamic_linker_path(const char* path) {
    if (path == nullptr) return false;
    const char* slash = strrchr(path, '/');
    const char* name = slash == nullptr ? path : slash + 1;
    return strcmp(name, "linker") == 0 || strcmp(name, "linker32") == 0;
}

int collect_module(dl_phdr_info* info, size_t size, void* data) {
    auto* collected = static_cast<ModuleRanges*>(data);
    if (size < offsetof(dl_phdr_info, dlpi_phnum) + sizeof(info->dlpi_phnum)) {
        collected->overflow = true;
        return 1;
    }
    // dl_iterate_phdr reports the dynamic linker itself, but bionic's
    // find_containing_library() deliberately searches the application solist
    // and does not return the linker.  Keeping it would create false-positive
    // exidx answers for linker PCs in the device-equivalence oracle.
    if (is_dynamic_linker_path(info->dlpi_name)) return 0;
    uint32_t exidx = 0U;
    uint32_t exidx_count = 0U;
    for (uint32_t index = 0; index < info->dlpi_phnum; ++index) {
        const ElfW(Phdr)& phdr = info->dlpi_phdr[index];
        if (phdr.p_type == kPtArmExidx) {
            exidx = static_cast<uint32_t>(info->dlpi_addr + phdr.p_vaddr);
            exidx_count = static_cast<uint32_t>(phdr.p_memsz / 8U);
            break;
        }
    }
    for (uint32_t index = 0; index < info->dlpi_phnum; ++index) {
        const ElfW(Phdr)& phdr = info->dlpi_phdr[index];
        if (phdr.p_type != PT_LOAD) continue;
        if (collected->count == SR_SUPPORT_IMAGE_TABLE_CAPACITY) {
            collected->overflow = true;
            return 1;
        }
        const uint32_t start = static_cast<uint32_t>(info->dlpi_addr + phdr.p_vaddr);
        collected->ranges[collected->count++] = {
            start, start + static_cast<uint32_t>(phdr.p_memsz), exidx, exidx_count,
        };
    }
    return 0;
}

bool install_table(const LoadedImage& image, uint32_t table_rva, uint32_t table_size,
                   ModuleRanges* modules, Failure* failure) {
    if (table_size != SR_SUPPORT_IMAGE_TABLE_BYTES || table_rva % 4U != 0U ||
        !in_load(image, table_rva, table_size, PF_R | PF_W) ||
        touches_relro(image, table_rva, table_size)) {
        return fail(failure, SR_SUPPORT_INPUT_INVALID, kDetailTable | 1U);
    }
    auto* table = reinterpret_cast<volatile sr_support_image_table*>(
        image_address(image, table_rva));
    if (table->magic != SR_SUPPORT_IMAGE_TABLE_MAGIC ||
        table->version != SR_SUPPORT_IMAGE_TABLE_VERSION ||
        table->capacity != SR_SUPPORT_IMAGE_TABLE_CAPACITY || table->count != 0U) {
        return fail(failure, SR_SUPPORT_LOAD_FAILED, kDetailTable | 2U);
    }
    memset(modules, 0, sizeof(*modules));
    dl_iterate_phdr(collect_module, modules);
    if (modules->overflow) return fail(failure, SR_SUPPORT_TABLE_CAPACITY, kDetailTable | 3U);
    for (uint32_t index = 0; index < modules->count; ++index) {
        table->ranges[index].start = modules->ranges[index].start;
        table->ranges[index].end = modules->ranges[index].end;
        table->ranges[index].exidx = modules->ranges[index].exidx;
        table->ranges[index].exidx_count = modules->ranges[index].exidx_count;
    }
    table->count = modules->count;
    return true;
}

// ---------------------------------------------------------------------------
// Memory families: __aeabi_memcpy, __aeabi_memmove, __aeabi_memset.

using MemoryCopyFunction = void (*)(void*, const void*, size_t);
using MemorySetFunction = void (*)(void*, size_t, int);

constexpr uint32_t kArenaGuard = 256U;
constexpr uint32_t kArenaSpan = 4096U;
constexpr uint32_t kArenaBytes = kArenaSpan + 2U * kArenaGuard;

struct MemoryArenas {
    uint8_t reference[kArenaBytes];
    uint8_t candidate[kArenaBytes];
    uint8_t source_reference[kArenaBytes];
    uint8_t source_candidate[kArenaBytes];
};

void fill_pattern(Rng* rng, uint8_t* bytes, uint32_t size) {
    for (uint32_t offset = 0; offset < size; offset += 8U) {
        const uint64_t value = rng->next();
        memcpy(bytes + offset, &value, size - offset < 8U ? size - offset : 8U);
    }
}

uint32_t pick_length(Rng* rng) {
    static constexpr uint32_t kEdges[] = {
        0U, 1U, 2U, 3U, 4U, 5U, 7U, 8U, 9U, 15U, 16U, 17U, 31U, 32U, 33U, 63U, 64U,
        65U, 127U, 128U, 129U, 255U, 256U, 257U, 511U, 512U, 1023U, 1024U, 2047U,
        2048U, 4095U, 4096U,
    };
    const uint32_t kind = rng->below(10U);
    if (kind < 2U) return kEdges[rng->below(sizeof(kEdges) / sizeof(kEdges[0]))];
    if (kind < 5U) return rng->below(33U);
    if (kind < 8U) return 33U + rng->below(480U);
    return 513U + rng->below(kArenaSpan - 512U);
}

// An offset in [kArenaGuard, kArenaGuard + kArenaSpan - length], biased
// towards 8-byte alignment.
uint32_t pick_offset(Rng* rng, uint32_t length) {
    uint32_t offset = rng->below(kArenaSpan - length + 1U);
    if (rng->percent(40U)) offset &= ~UINT32_C(7);
    return kArenaGuard + offset;
}

void memory_trial(uint32_t family, Rng* rng, const BoundSymbol& symbol,
                  MemoryArenas* arenas, uint32_t reference[8], uint32_t candidate[8]) {
    fill_pattern(rng, arenas->reference, kArenaBytes);
    memcpy(arenas->candidate, arenas->reference, kArenaBytes);
    const uint32_t length = pick_length(rng);
    const uint32_t destination = pick_offset(rng, length);
    uint32_t source = 0U;
    uint32_t value = 0U;
    bool separate_source = false;
    if (family == SR_SUPPORT_FAMILY_MEMCPY) {
        separate_source = true;
        fill_pattern(rng, arenas->source_reference, kArenaBytes);
        memcpy(arenas->source_candidate, arenas->source_reference, kArenaBytes);
        source = pick_offset(rng, length);
        reinterpret_cast<MemoryCopyFunction>(symbol.reference)(
            arenas->reference + destination, arenas->source_reference + source, length);
        reinterpret_cast<MemoryCopyFunction>(symbol.candidate)(
            arenas->candidate + destination, arenas->source_candidate + source, length);
    } else if (family == SR_SUPPORT_FAMILY_MEMMOVE) {
        source = pick_offset(rng, length);
        if (length > 1U && rng->percent(50U)) {
            // Force an overlap in either direction, clamped into the arena.
            const int64_t delta = static_cast<int64_t>(rng->below(2U * length - 1U)) -
                static_cast<int64_t>(length - 1U);
            int64_t overlapped = static_cast<int64_t>(destination) + delta;
            const int64_t low = kArenaGuard;
            const int64_t high = static_cast<int64_t>(kArenaGuard + kArenaSpan - length);
            overlapped = overlapped < low ? low : (overlapped > high ? high : overlapped);
            source = static_cast<uint32_t>(overlapped);
        }
        reinterpret_cast<MemoryCopyFunction>(symbol.reference)(
            arenas->reference + destination, arenas->reference + source, length);
        reinterpret_cast<MemoryCopyFunction>(symbol.candidate)(
            arenas->candidate + destination, arenas->candidate + source, length);
    } else {
        static constexpr uint32_t kValues[] = {
            0U, 1U, 0x7fU, 0x80U, 0xffU, 0x100U, 0x1ffU, UINT32_C(0xffffff00),
            UINT32_C(0xffffffff), UINT32_C(0x80000000), UINT32_C(0x12345678),
        };
        value = rng->percent(50U) ? kValues[rng->below(sizeof(kValues) / sizeof(kValues[0]))]
                                  : rng->word();
        reinterpret_cast<MemorySetFunction>(symbol.reference)(
            arenas->reference + destination, length, static_cast<int>(value));
        reinterpret_cast<MemorySetFunction>(symbol.candidate)(
            arenas->candidate + destination, length, static_cast<int>(value));
    }
    const uint32_t arena_difference =
        difference_marker(arenas->reference, arenas->candidate, kArenaBytes);
    const uint32_t source_difference = separate_source
        ? difference_marker(arenas->source_reference, arenas->source_candidate, kArenaBytes)
        : 0U;
    const uint32_t inputs[4] = {destination, source, length, value};
    memcpy(reference, inputs, sizeof(inputs));
    memcpy(candidate, inputs, sizeof(inputs));
    reference[4] = fnv1a(arenas->reference, kArenaBytes);
    candidate[4] = arena_difference == 0U ? reference[4] : fnv1a(arenas->candidate, kArenaBytes);
    reference[5] = separate_source ? fnv1a(arenas->source_reference, kArenaBytes) : 0U;
    candidate[5] = !separate_source ? 0U
        : (source_difference == 0U ? reference[5] : fnv1a(arenas->source_candidate, kArenaBytes));
    reference[6] = 0U;
    candidate[6] = arena_difference;
    reference[7] = 0U;
    candidate[7] = source_difference;
}

// ---------------------------------------------------------------------------
// __gnu_Unwind_Find_exidx

using FindExidxFunction = uintptr_t (*)(uintptr_t, int*);

void find_exidx_trial(Rng* rng, const ModuleRanges& modules, const LoadedImage& image,
                      const BoundSymbol& symbol, uint32_t reference[8],
                      uint32_t candidate[8]) {
    uint32_t kind = rng->below(100U);
    if (modules.count == 0U) kind = 99U;
    uint32_t pc = 0U;
    if (kind < 80U && kind >= 70U) {
        pc = static_cast<uint32_t>(image.base) + rng->below(image.span);
    } else if (kind < 70U) {
        const sr_support_load_range& range = modules.ranges[rng->below(modules.count)];
        const uint32_t length = range.end - range.start;
        if (kind < 35U) {
            pc = range.start + (length == 0U ? 0U : rng->below(length));
        } else if (kind < 55U) {
            const uint32_t edges[7] = {
                range.start, range.end - 1U, range.end, range.start - 1U,
                range.start + 1U, range.end - 2U, range.end + 1U,
            };
            pc = edges[rng->below(7U)];
        } else {
            pc = rng->percent(50U) ? range.end + rng->below(0x10000U)
                                   : range.start - 1U - rng->below(0x10000U);
        }
    } else {
        pc = rng->word();
    }
    int reference_count = static_cast<int>(kFindExidxCountSentinel);
    int candidate_count = static_cast<int>(kFindExidxCountSentinel);
    const uintptr_t reference_result =
        reinterpret_cast<FindExidxFunction>(symbol.reference)(pc, &reference_count);
    const uintptr_t candidate_result =
        reinterpret_cast<FindExidxFunction>(symbol.candidate)(pc, &candidate_count);
    const uint32_t kind_class = kind < 35U ? 0U : kind < 55U ? 1U : kind < 70U ? 2U
        : kind < 80U ? 3U : 4U;
    const uint32_t reference_words[8] = {
        pc, static_cast<uint32_t>(reference_result), static_cast<uint32_t>(reference_count),
        kind_class, 0U, 0U, 0U, 0U,
    };
    const uint32_t candidate_words[8] = {
        pc, static_cast<uint32_t>(candidate_result), static_cast<uint32_t>(candidate_count),
        kind_class, 0U, 0U, 0U, 0U,
    };
    memcpy(reference, reference_words, sizeof(reference_words));
    memcpy(candidate, candidate_words, sizeof(candidate_words));
}

// ---------------------------------------------------------------------------
// __cxa_atexit / __aeabi_atexit / __cxa_finalize scenarios.
//
// A scenario is a short list of top-level registrations and finalizations
// plus an acyclic table of actions that registered handlers perform when
// called (register more handlers, or finalize a dso).  Each side logs every
// registration result, handler call, and finalize completion; the logs must
// be identical.  Scenarios that finalize NULL run alone in a fresh fork
// (libc runs every handler in the process); all others run in batches with
// per-scenario dso tokens that never match another scenario.

using CxaAtexitFunction = int (*)(void (*)(void*), void*, void*);
using AeabiAtexitFunction = int (*)(void*, void (*)(void*), void*);
using CxaFinalizeFunction = void (*)(void*);
using AtexitHandler = void (*)(void*);

struct AtexitImplementation {
    CxaAtexitFunction cxa_atexit;
    AeabiAtexitFunction aeabi_atexit;
    CxaFinalizeFunction cxa_finalize;
};

constexpr uint32_t kAtexitBatchTrials = 256U;
constexpr uint32_t kAtexitMaximumEvents = 2048U;
constexpr uint32_t kAtexitMaximumOps = 12U;
constexpr uint32_t kAtexitMaximumActions = 16U;
constexpr uint32_t kAtexitMaximumDepth = 8U;
constexpr uint16_t kAtexitNoAction = 0xffffU;
constexpr uint8_t kAtexitTokens = 4U;
constexpr uint8_t kAtexitNullToken = 4U;
constexpr uint8_t kAtexitNullHandler = 8U;
constexpr uint8_t kAtexitRegister = 1U;
constexpr uint8_t kAtexitFinalize = 2U;
constexpr uint32_t kEventRegistration = UINT32_C(0x10000000);
constexpr uint32_t kEventHandler = UINT32_C(0x20000000);
constexpr uint32_t kEventFinalized = UINT32_C(0x30000000);

struct AtexitAction {
    uint8_t kind;
    uint8_t via;       // 0: __cxa_atexit, 1: __aeabi_atexit
    uint8_t handler;   // 0..7, or kAtexitNullHandler
    uint8_t token;     // 0..3, or kAtexitNullToken
    uint16_t argument; // action run by the registered handler, or kAtexitNoAction
};

struct AtexitScenario {
    bool null_scenario;
    uint32_t op_count;
    uint32_t action_count;
    AtexitAction ops[kAtexitMaximumOps];
    AtexitAction actions[kAtexitMaximumActions];
};

struct AtexitLog {
    uint32_t count;
    uint32_t overflow;
    uint32_t events[kAtexitMaximumEvents];
};

// Handler state is plain data: forked children and handlers share it without
// constructors or destructors.
AtexitScenario g_atexit_scenario;
const AtexitImplementation* g_atexit_implementation;
AtexitLog* g_atexit_log;
uint32_t g_atexit_depth;
uint32_t g_atexit_token_base;
char g_atexit_tokens[kAtexitBatchTrials * kAtexitTokens];

bool atexit_null_scenario(uint64_t seed, uint64_t trial) {
    Rng rng = trial_rng(seed, SR_SUPPORT_FAMILY_ATEXIT, trial);
    return rng.below(64U) == 0U;
}

AtexitAction random_atexit_action(Rng* rng, bool null_scenario, uint32_t first_action,
                                  uint32_t action_count, bool nested) {
    AtexitAction action{};
    if (rng->below(100U) < (nested ? 30U : 35U)) {
        action.kind = kAtexitFinalize;
        action.token = (null_scenario && rng->below(8U) == 0U)
            ? kAtexitNullToken : static_cast<uint8_t>(rng->below(kAtexitTokens));
        action.argument = kAtexitNoAction;
        return action;
    }
    action.kind = kAtexitRegister;
    action.via = static_cast<uint8_t>(rng->below(2U));
    action.handler = rng->below(32U) == 0U
        ? kAtexitNullHandler : static_cast<uint8_t>(rng->below(8U));
    action.token = rng->below(10U) == 0U
        ? kAtexitNullToken : static_cast<uint8_t>(rng->below(kAtexitTokens));
    action.argument = (first_action < action_count && rng->below(3U) != 0U)
        ? static_cast<uint16_t>(first_action + rng->below(action_count - first_action))
        : kAtexitNoAction;
    return action;
}

void generate_atexit_scenario(uint64_t seed, uint64_t trial, AtexitScenario* scenario) {
    Rng rng = trial_rng(seed, SR_SUPPORT_FAMILY_ATEXIT, trial);
    memset(scenario, 0, sizeof(*scenario));
    scenario->null_scenario = rng.below(64U) == 0U;  // first draw: see atexit_null_scenario
    scenario->action_count = rng.below(kAtexitMaximumActions + 1U);
    for (uint32_t index = 0; index < scenario->action_count; ++index) {
        // A nested action only names later actions, so nesting terminates.
        scenario->actions[index] = random_atexit_action(
            &rng, scenario->null_scenario, index + 1U, scenario->action_count, true);
    }
    scenario->op_count = 2U + rng.below(kAtexitMaximumOps - 1U);
    for (uint32_t index = 0; index < scenario->op_count; ++index) {
        scenario->ops[index] = random_atexit_action(
            &rng, scenario->null_scenario, 0U, scenario->action_count, false);
    }
    if (scenario->null_scenario) {
        AtexitAction& last = scenario->ops[scenario->op_count - 1U];
        last = AtexitAction{};
        last.kind = kAtexitFinalize;
        last.token = kAtexitNullToken;
        last.argument = kAtexitNoAction;
    }
}

void* atexit_token(uint8_t token) {
    return token == kAtexitNullToken ? nullptr : &g_atexit_tokens[g_atexit_token_base + token];
}

void log_atexit_event(uint32_t event) {
    if (g_atexit_log->count < kAtexitMaximumEvents) {
        g_atexit_log->events[g_atexit_log->count++] = event;
    } else {
        g_atexit_log->overflow = 1U;
    }
}

void execute_atexit_action(const AtexitAction& action);

void on_atexit_handler(uint32_t handler, void* argument) {
    const uint32_t action = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(argument));
    log_atexit_event(kEventHandler | (handler << 20U) | (action & 0xfffffU));
    if (action < g_atexit_scenario.action_count && g_atexit_depth < kAtexitMaximumDepth) {
        ++g_atexit_depth;
        execute_atexit_action(g_atexit_scenario.actions[action]);
        --g_atexit_depth;
    }
}

template <uint32_t Handler>
void atexit_handler(void* argument) {
    on_atexit_handler(Handler, argument);
}

constexpr AtexitHandler kAtexitHandlers[8] = {
    atexit_handler<0>, atexit_handler<1>, atexit_handler<2>, atexit_handler<3>,
    atexit_handler<4>, atexit_handler<5>, atexit_handler<6>, atexit_handler<7>,
};

void execute_atexit_action(const AtexitAction& action) {
    if (action.kind == kAtexitRegister) {
        AtexitHandler handler =
            action.handler == kAtexitNullHandler ? nullptr : kAtexitHandlers[action.handler];
        void* argument = reinterpret_cast<void*>(static_cast<uintptr_t>(action.argument));
        void* dso = atexit_token(action.token);
        const bool aeabi = g_atexit_implementation->cxa_atexit == nullptr ||
            (action.via != 0U && g_atexit_implementation->aeabi_atexit != nullptr);
        const int result = aeabi
            ? g_atexit_implementation->aeabi_atexit(argument, handler, dso)
            : g_atexit_implementation->cxa_atexit(handler, argument, dso);
        log_atexit_event(kEventRegistration | ((aeabi ? 1U : 0U) << 20U) |
                         (static_cast<uint32_t>(result) & 0xfffffU));
    } else {
        g_atexit_implementation->cxa_finalize(atexit_token(action.token));
        log_atexit_event(kEventFinalized | (static_cast<uint32_t>(action.token) << 20U));
    }
}

void run_atexit_side(const AtexitImplementation& implementation, AtexitLog* log) {
    g_atexit_implementation = &implementation;
    g_atexit_log = log;
    log->count = 0U;
    log->overflow = 0U;
    g_atexit_depth = 0U;
    for (uint32_t index = 0; index < g_atexit_scenario.op_count; ++index) {
        execute_atexit_action(g_atexit_scenario.ops[index]);
    }
}

struct AtexitRecord {
    uint64_t trial;
    uint32_t reference[8];
    uint32_t candidate[8];
};

void atexit_words(const AtexitLog& log, const AtexitScenario& scenario, uint32_t marker,
                  uint32_t event_at_difference, uint32_t words[8]) {
    words[0] = log.count;
    words[1] = fnv1a(log.events, log.count * sizeof(uint32_t));
    words[2] = log.overflow;
    words[3] = scenario.null_scenario ? 1U : 0U;
    words[4] = scenario.op_count;
    words[5] = scenario.action_count;
    words[6] = marker;
    words[7] = event_at_difference;
}

void run_atexit_trial(uint64_t seed, uint64_t trial, uint32_t token_base,
                      const AtexitImplementation& reference,
                      const AtexitImplementation& candidate,
                      AtexitLog* reference_log, AtexitLog* candidate_log,
                      AtexitRecord* record) {
    generate_atexit_scenario(seed, trial, &g_atexit_scenario);
    g_atexit_token_base = token_base;
    run_atexit_side(reference, reference_log);
    run_atexit_side(candidate, candidate_log);
    uint32_t difference = 0U;
    const uint32_t shared = reference_log->count < candidate_log->count
        ? reference_log->count : candidate_log->count;
    for (uint32_t index = 0; index < shared && difference == 0U; ++index) {
        if (reference_log->events[index] != candidate_log->events[index]) difference = index + 1U;
    }
    if (difference == 0U && reference_log->count != candidate_log->count) difference = shared + 1U;
    const uint32_t reference_event = difference == 0U || difference > reference_log->count
        ? 0U : reference_log->events[difference - 1U];
    const uint32_t candidate_event = difference == 0U || difference > candidate_log->count
        ? 0U : candidate_log->events[difference - 1U];
    record->trial = trial;
    atexit_words(*reference_log, g_atexit_scenario, 0U,
                 difference == 0U ? 0U : reference_event, record->reference);
    atexit_words(*candidate_log, g_atexit_scenario, difference,
                 difference == 0U ? 0U : candidate_event, record->candidate);
}

// Runs [first, first + count) in one fresh fork and streams one record per
// trial through a pipe.  True only when every record arrived in order and the
// fork exited cleanly.
bool run_atexit_fork(uint64_t seed, uint64_t first, uint64_t count,
                     const AtexitImplementation& reference,
                     const AtexitImplementation& candidate,
                     FamilyRun* run, MismatchStore* store) {
    int descriptors[2] = {-1, -1};
    if (pipe(descriptors) != 0) return false;
    const pid_t child = fork();
    if (child < 0) {
        close(descriptors[0]);
        close(descriptors[1]);
        return false;
    }
    if (child == 0) {
        close(descriptors[0]);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) _exit(125);
        close(STDIN_FILENO);
        close(STDOUT_FILENO);
        static AtexitLog reference_log;
        static AtexitLog candidate_log;
        for (uint64_t offset = 0; offset < count; ++offset) {
            AtexitRecord record{};
            run_atexit_trial(seed, first + offset,
                             static_cast<uint32_t>(offset) * kAtexitTokens,
                             reference, candidate, &reference_log, &candidate_log, &record);
            if (!write_all(descriptors[1], &record, sizeof(record))) _exit(124);
        }
        _exit(0);
    }
    close(descriptors[1]);
    uint64_t received = 0U;
    AtexitRecord record{};
    while (received < count && read_exact(descriptors[0], &record, sizeof(record))) {
        if (record.trial != first + received) break;
        record_trial(run, store, record.trial, record.reference, record.candidate);
        ++received;
    }
    close(descriptors[0]);
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    return received == count && waited == child && WIFEXITED(status) &&
        WEXITSTATUS(status) == 0;
}

// ---------------------------------------------------------------------------
// __stack_chk_fail: must terminate its caller with SIGABRT.

using StackCheckFunction = void (*)();

uint32_t stack_check_outcome(void* function) {
    const pid_t child = fork();
    if (child < 0) return UINT32_C(0xffffffff);
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        close(STDIN_FILENO);
        close(STDOUT_FILENO);
        // Keep the device crash handler out of an expected abort.
        struct sigaction action {};
        action.sa_handler = SIG_DFL;
        sigemptyset(&action.sa_mask);
        sigaction(SIGABRT, &action, nullptr);
        sigset_t mask;
        sigemptyset(&mask);
        sigprocmask(SIG_SETMASK, &mask, nullptr);
        reinterpret_cast<StackCheckFunction>(function)();
        _exit(99);
    }
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited != child) return UINT32_C(0xfffffffe);
    if (WIFSIGNALED(status)) return UINT32_C(0x100) | static_cast<uint32_t>(WTERMSIG(status));
    if (WIFEXITED(status)) return UINT32_C(0x200) | static_cast<uint32_t>(WEXITSTATUS(status));
    return UINT32_C(0xfffffffd);
}

// ---------------------------------------------------------------------------
// Family dispatch

struct Session {
    const LoadedImage* image;
    const ModuleRanges* modules;
    const BoundSymbol* bound;
    uint32_t bound_count;
    MemoryArenas* arenas;
};

bool run_family(const Session& session, const sr_support_family_request_v1& request,
                FamilyRun* run, MismatchStore* store, Failure* failure) {
    begin_family(run, request);
    const FamilySymbols* names = family_symbols(request.family);
    const BoundSymbol* symbols[3] = {nullptr, nullptr, nullptr};
    for (uint32_t index = 0; names != nullptr && index < names->count; ++index) {
        symbols[index] = find_bound(session.bound, session.bound_count, names->names[index]);
    }
    // Only imported symbols are exported, so a title may need a subset of the
    // atexit family: __cxa_finalize plus at least one registration entry.
    const bool observable = request.family == SR_SUPPORT_FAMILY_ATEXIT
        ? symbols[2] != nullptr && (symbols[0] != nullptr || symbols[1] != nullptr)
        : symbols[0] != nullptr;
    if (names == nullptr || !observable) {
        return fail(failure, SR_SUPPORT_INPUT_INVALID, kDetailFamily | request.family);
    }
    const uint64_t last = request.first_trial + request.trial_count;
    if (request.family == SR_SUPPORT_FAMILY_MEMCPY || request.family == SR_SUPPORT_FAMILY_MEMMOVE ||
        request.family == SR_SUPPORT_FAMILY_MEMSET) {
        for (uint64_t trial = request.first_trial; trial < last; ++trial) {
            Rng rng = trial_rng(request.seed, request.family, trial);
            uint32_t reference[8];
            uint32_t candidate[8];
            memory_trial(request.family, &rng, *symbols[0], session.arenas, reference, candidate);
            record_trial(run, store, trial, reference, candidate);
        }
    } else if (request.family == SR_SUPPORT_FAMILY_FIND_EXIDX) {
        for (uint64_t trial = request.first_trial; trial < last; ++trial) {
            Rng rng = trial_rng(request.seed, request.family, trial);
            uint32_t reference[8];
            uint32_t candidate[8];
            find_exidx_trial(&rng, *session.modules, *session.image, *symbols[0],
                             reference, candidate);
            record_trial(run, store, trial, reference, candidate);
        }
    } else if (request.family == SR_SUPPORT_FAMILY_ATEXIT) {
        // Both sides expose exactly the entry points the image exports.
        const AtexitImplementation reference{
            symbols[0] == nullptr ? nullptr
                : reinterpret_cast<CxaAtexitFunction>(symbols[0]->reference),
            symbols[1] == nullptr ? nullptr
                : reinterpret_cast<AeabiAtexitFunction>(symbols[1]->reference),
            reinterpret_cast<CxaFinalizeFunction>(symbols[2]->reference),
        };
        const AtexitImplementation candidate{
            symbols[0] == nullptr ? nullptr
                : reinterpret_cast<CxaAtexitFunction>(symbols[0]->candidate),
            symbols[1] == nullptr ? nullptr
                : reinterpret_cast<AeabiAtexitFunction>(symbols[1]->candidate),
            reinterpret_cast<CxaFinalizeFunction>(symbols[2]->candidate),
        };
        uint64_t trial = request.first_trial;
        while (trial < last) {
            // A NULL-finalizing scenario runs alone; otherwise batch up to the
            // next NULL scenario.
            uint64_t batch = 1U;
            if (!atexit_null_scenario(request.seed, trial)) {
                while (trial + batch < last && batch < kAtexitBatchTrials &&
                       !atexit_null_scenario(request.seed, trial + batch)) {
                    ++batch;
                }
            }
            if (!run_atexit_fork(request.seed, trial, batch, reference, candidate, run, store)) {
                run->result.status = SR_SUPPORT_INTERNAL_ERROR;
                break;
            }
            trial += batch;
        }
    } else if (request.family == SR_SUPPORT_FAMILY_STACK_CHK) {
        for (uint64_t trial = request.first_trial; trial < last; ++trial) {
            const uint32_t reference_outcome = stack_check_outcome(symbols[0]->reference);
            const uint32_t candidate_outcome = stack_check_outcome(symbols[0]->candidate);
            const uint32_t reference[8] = {reference_outcome, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
            const uint32_t candidate[8] = {candidate_outcome, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
            record_trial(run, store, trial, reference, candidate);
        }
    } else {
        return fail(failure, SR_SUPPORT_INPUT_INVALID, kDetailFamily | request.family);
    }
    finish_family(run);
    return true;
}

// ---------------------------------------------------------------------------
// Request validation and output

struct Request {
    sr_support_input_header_v1 header;
    const uint8_t* image;
    const sr_support_export_v1* exports;
    const sr_support_family_request_v1* families;
};

bool range_in(uint32_t offset, uint64_t size, uint32_t total) {
    return offset <= total && size <= total - offset;
}

bool parse_request(const std::vector<uint8_t>& input, Request* request, Failure* failure) {
    const sr_support_input_header_v1& header = request->header;
    const uint32_t total = static_cast<uint32_t>(input.size());
    uint8_t digest[32];
    if (header.header_size != sizeof(header) || header.total_size != total ||
        header.semantics_version != SR_SUPPORT_ORACLE_SEMANTICS_VERSION ||
        header.guest_base != SR_SUPPORT_ORACLE_GUEST_BASE || header.flags != 0U ||
        header.image_size == 0U || !range_in(header.image_offset, header.image_size, total) ||
        header.export_count == 0U || header.export_count > SR_SUPPORT_ORACLE_MAX_EXPORTS ||
        header.exports_offset % 8U != 0U ||
        !range_in(header.exports_offset,
                  static_cast<uint64_t>(header.export_count) * sizeof(sr_support_export_v1), total) ||
        header.family_count == 0U || header.family_count > SR_SUPPORT_ORACLE_MAX_FAMILIES ||
        header.families_offset % 8U != 0U ||
        !range_in(header.families_offset,
                  static_cast<uint64_t>(header.family_count) *
                      sizeof(sr_support_family_request_v1), total) ||
        header.max_output_bytes < sizeof(sr_support_output_header_v1) ||
        header.max_output_bytes > kMaximumOutputBytes) {
        return fail(failure, SR_SUPPORT_INPUT_INVALID, kDetailRequest | 1U);
    }
    request->image = input.data() + header.image_offset;
    ArmportSha256 context;
    armport_sha256_init(&context);
    armport_sha256_update(&context, request->image, header.image_size);
    armport_sha256_finish(&context, digest);
    if (memcmp(digest, header.image_sha256, sizeof(digest)) != 0) {
        return fail(failure, SR_SUPPORT_INPUT_INVALID, kDetailRequest | 2U);
    }
    request->exports = reinterpret_cast<const sr_support_export_v1*>(
        input.data() + header.exports_offset);
    request->families = reinterpret_cast<const sr_support_family_request_v1*>(
        input.data() + header.families_offset);
    for (uint32_t index = 0; index < header.family_count; ++index) {
        const sr_support_family_request_v1& family = request->families[index];
        const uint64_t limit = family.family == SR_SUPPORT_FAMILY_STACK_CHK
            ? kStackCheckMaximumTrials : SR_SUPPORT_ORACLE_MAX_TRIALS;
        if (family_symbols(family.family) == nullptr || family.reserved != 0U ||
            family.trial_count == 0U || family.trial_count > limit ||
            family.first_trial > UINT64_MAX - family.trial_count) {
            return fail(failure, SR_SUPPORT_INPUT_INVALID, kDetailRequest | (0x100U + index));
        }
        for (uint32_t other = 0; other < index; ++other) {
            if (request->families[other].family == family.family) {
                return fail(failure, SR_SUPPORT_INPUT_INVALID, kDetailRequest | (0x200U + index));
            }
        }
    }
    return true;
}

void append(std::vector<uint8_t>* output, const void* data, size_t size) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    output->insert(output->end(), bytes, bytes + size);
}

int emit(const Failure& failure, const std::vector<FamilyRun>& runs, const MismatchStore& store,
         uint32_t table_ranges, const uint8_t image_sha256[32], uint32_t max_output,
         const timespec& begin) {
    sr_support_output_header_v1 header{};
    header.magic = SR_SUPPORT_ORACLE_OUTPUT_MAGIC;
    header.abi_version = SR_SUPPORT_ORACLE_ABI_VERSION;
    header.header_size = sizeof(header);
    header.status = failure.status;
    header.status_detail = failure.detail;
    header.table_ranges = table_ranges;
    if (image_sha256 != nullptr) memcpy(header.image_sha256, image_sha256, 32U);
    const bool complete = failure.status == SR_SUPPORT_OK;
    header.family_count = complete ? static_cast<uint32_t>(runs.size()) : 0U;
    header.families_offset = sizeof(header);
    header.mismatch_count = complete ? store.count : 0U;
    header.mismatches_offset = header.families_offset +
        header.family_count * static_cast<uint32_t>(sizeof(sr_support_family_result_v1));
    header.total_size = header.mismatches_offset +
        header.mismatch_count * static_cast<uint32_t>(sizeof(sr_support_mismatch_v1));
    if (header.total_size > max_output) {
        header.status = SR_SUPPORT_OUTPUT_LIMIT;
        header.status_detail = header.total_size;
        header.family_count = 0U;
        header.mismatch_count = 0U;
        header.mismatches_offset = sizeof(header);
        header.total_size = sizeof(header);
    }
    timespec end;
    clock_gettime(CLOCK_MONOTONIC, &end);
    header.elapsed_nanoseconds = elapsed_nanoseconds(begin, end);
    std::vector<uint8_t> output;
    append(&output, &header, sizeof(header));
    for (uint32_t index = 0; index < header.family_count; ++index) {
        append(&output, &runs[index].result, sizeof(runs[index].result));
    }
    for (uint32_t index = 0; index < header.mismatch_count; ++index) {
        append(&output, &store.records[index], sizeof(store.records[index]));
    }
    return write_all(STDOUT_FILENO, output.data(), output.size()) ? 0 : 1;
}

}  // namespace

int main() {
    timespec begin;
    clock_gettime(CLOCK_MONOTONIC, &begin);
    signal(SIGPIPE, SIG_IGN);
    static MismatchStore store;
    static MemoryArenas arenas;
    static ModuleRanges modules;
    std::vector<FamilyRun> runs;
    Failure failure;
    // Reserve before reading input: an address-busy child emits its
    // evidence-free status header and the launcher retries in a fresh child.
    if (!reserve_support_range()) {
        failure.status = SR_SUPPORT_ADDRESS_BUSY;
        return emit(failure, runs, store, 0U, nullptr, kMaximumOutputBytes, begin);
    }
    Request request{};
    std::vector<uint8_t> input;
    if (!read_exact(STDIN_FILENO, &request.header, sizeof(request.header)) ||
        request.header.magic != SR_SUPPORT_ORACLE_INPUT_MAGIC ||
        request.header.abi_version != SR_SUPPORT_ORACLE_ABI_VERSION ||
        request.header.total_size < sizeof(request.header) ||
        request.header.total_size > kMaximumInputBytes) {
        failure.status = SR_SUPPORT_INPUT_INVALID;
        return emit(failure, runs, store, 0U, nullptr, kMaximumOutputBytes, begin);
    }
    input.resize(request.header.total_size);
    memcpy(input.data(), &request.header, sizeof(request.header));
    uint8_t probe = 0U;
    if (!read_exact(STDIN_FILENO, input.data() + sizeof(request.header),
                    input.size() - sizeof(request.header)) ||
        read(STDIN_FILENO, &probe, 1U) != 0) {
        failure.status = SR_SUPPORT_INPUT_INVALID;
        return emit(failure, runs, store, 0U, nullptr, kMaximumOutputBytes, begin);
    }
    if (!parse_request(input, &request, &failure)) {
        return emit(failure, runs, store, 0U, nullptr, kMaximumOutputBytes, begin);
    }
    const uint32_t max_output = request.header.max_output_bytes;
    const uint8_t* image_digest = request.header.image_sha256;
    LoadedImage image;
    if (!load_image(request.image, request.header.image_size, &image, &failure)) {
        return emit(failure, runs, store, 0U, image_digest, max_output, begin);
    }
    void* libc = dlopen("libc.so", RTLD_NOW | RTLD_NOLOAD);
    if (libc == nullptr) {
        failure.status = SR_SUPPORT_SYMBOL_UNRESOLVED;
        failure.detail = kDetailExport | 0xffffU;
        return emit(failure, runs, store, 0U, image_digest, max_output, begin);
    }
    BoundSymbol bound[SR_SUPPORT_ORACLE_MAX_EXPORTS]{};
    for (uint32_t index = 0; index < request.header.export_count; ++index) {
        for (uint32_t other = 0; other < index; ++other) {
            if (strncmp(request.exports[other].name, request.exports[index].name,
                        SR_SUPPORT_ORACLE_SYMBOL_BYTES) == 0) {
                failure.status = SR_SUPPORT_INPUT_INVALID;
                failure.detail = kDetailExport | index;
                return emit(failure, runs, store, 0U, image_digest, max_output, begin);
            }
        }
        if (!bind_export(image, request.exports[index], index, libc, &bound[index], &failure)) {
            return emit(failure, runs, store, 0U, image_digest, max_output, begin);
        }
    }
    // Install the table last: every module the device libc can report is
    // loaded, and nothing is loaded after this point.
    if (!install_table(image, request.header.table_rva, request.header.table_size,
                       &modules, &failure)) {
        return emit(failure, runs, store, 0U, image_digest, max_output, begin);
    }
    const Session session{&image, &modules, bound, request.header.export_count, &arenas};
    runs.resize(request.header.family_count);
    for (uint32_t index = 0; index < request.header.family_count; ++index) {
        if (!run_family(session, request.families[index], &runs[index], &store, &failure)) {
            return emit(failure, runs, store, modules.count, image_digest, max_output, begin);
        }
    }
    return emit(failure, runs, store, modules.count, image_digest, max_output, begin);
}
