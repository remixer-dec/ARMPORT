// a32_loader_dump_v1 child: independent SR-C2 evidence from Android's linker.

#include "loader_oracle_abi.h"
#include "sha256.h"

#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

#if !defined(__arm__) || __SIZEOF_POINTER__ != 4 || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the SR loader oracle must be built for little-endian 32-bit ARM"
#endif

#ifndef DT_RELR
#define DT_RELR 36
#endif

namespace {

constexpr size_t kMaximumInputBytes = 4096U;
constexpr size_t kMaximumImageBytes = 16U * 1024U * 1024U;
constexpr uint32_t kRArmNone = 0U;
constexpr uint32_t kRArmAbs32 = 2U;
constexpr uint32_t kRArmGlobDat = 21U;
constexpr uint32_t kRArmJumpSlot = 22U;
constexpr uint32_t kRArmRelative = 23U;
constexpr int64_t kDtAndroidRel = INT64_C(0x6000000f);
constexpr int64_t kDtAndroidRelSize = INT64_C(0x60000010);
constexpr int64_t kDtAndroidRela = INT64_C(0x60000011);
constexpr int64_t kDtAndroidRelaSize = INT64_C(0x60000012);
constexpr int64_t kDtAndroidRelr = INT64_C(0x6fffe000);
constexpr uint32_t kDetailInput = UINT32_C(0x01000000);
constexpr uint32_t kDetailFile = UINT32_C(0x02000000);
constexpr uint32_t kDetailElf = UINT32_C(0x03000000);
constexpr uint32_t kDetailDynamic = UINT32_C(0x04000000);
constexpr uint32_t kDetailRelocation = UINT32_C(0x05000000);
constexpr uint32_t kDetailLoad = UINT32_C(0x06000000);
constexpr uint32_t kDetailSymbol = UINT32_C(0x07000000);

// Kept signal-safe so an asynchronous loader/constructor failure can identify
// the last completed boundary without allocating memory or consulting dlerror.
volatile sig_atomic_t g_loader_stage = 0;
int g_protocol_fd = STDOUT_FILENO;

struct Failure {
    uint32_t status = SR_LOADER_OK;
    uint32_t detail = 0U;
};

struct Relocation {
    uint32_t type = 0U;
    uint32_t target = 0U;
    uint32_t addend = 0U;
    uint32_t symbol_index = 0U;
    Elf32_Sym symbol{};
    std::string symbol_name;
};

struct ParsedImage {
    sr_loader_image_request_v1 request{};
    std::string name;
    std::string path;
    std::vector<uint8_t> bytes;
    std::vector<Elf32_Phdr> phdrs;
    std::vector<Relocation> relocations;
    uint8_t digest[32]{};
    uint32_t vaddr_low = UINT32_MAX;
    uint32_t vaddr_high = 0U;
    uint32_t relro_rva = 0U;
    uint32_t relro_size = 0U;
    uint32_t load_bias = 0U;
    void* handle = nullptr;
};

bool fail(Failure* failure, uint32_t status, uint32_t detail) {
    failure->status = status;
    failure->detail = detail;
    return false;
}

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

bool isolate_protocol_output() {
    // Product constructors are untrusted with respect to the oracle transport:
    // legacy libraries may write diagnostics to stdout/stderr.  Retain a
    // private copy of the parent pipe and give the loaded images only a sink.
    // This must happen before dlopen(), while stdin remains the request pipe.
    const int protocol = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (protocol < 0) return false;
    g_protocol_fd = protocol;
    const int sink = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (sink < 0) return false;
    const bool ok = dup2(sink, STDOUT_FILENO) >= 0 &&
        dup2(sink, STDERR_FILENO) >= 0;
    if (sink != STDOUT_FILENO && sink != STDERR_FILENO) close(sink);
    return ok;
}

uint64_t elapsed_nanoseconds(const timespec& begin, const timespec& end) {
    int64_t seconds = static_cast<int64_t>(end.tv_sec) - begin.tv_sec;
    int64_t nanos = static_cast<int64_t>(end.tv_nsec) - begin.tv_nsec;
    if (nanos < 0) { --seconds; nanos += INT64_C(1000000000); }
    if (seconds < 0) return 0U;
    return static_cast<uint64_t>(seconds) * UINT64_C(1000000000) +
        static_cast<uint64_t>(nanos);
}

bool bounded_range(uint64_t offset, uint64_t size, uint64_t total) {
    return offset <= total && size <= total - offset;
}

std::string fixed_string(const char* text, size_t size) {
    const void* end = memchr(text, '\0', size);
    if (end == nullptr) return {};
    return std::string(text, static_cast<const char*>(end));
}

void copy_string(char* destination, size_t size, const std::string& value) {
    memset(destination, 0, size);
    if (size != 0U) memcpy(destination, value.data(), std::min(value.size(), size - 1U));
}

void loader_signal_handler(int signal_number, siginfo_t* info, void*) {
    sr_loader_output_header_v1 header{};
    header.magic = SR_LOADER_ORACLE_OUTPUT_MAGIC;
    header.abi_version = SR_LOADER_ORACLE_ABI_VERSION;
    header.header_size = sizeof(header);
    header.total_size = sizeof(header);
    header.status = SR_LOADER_INTERNAL_ERROR;
    const uint32_t signal_code = info == nullptr ? 0U :
        static_cast<uint32_t>(info->si_code) & UINT32_C(0xff);
    header.status_detail = UINT32_C(0x08000000) |
        ((static_cast<uint32_t>(g_loader_stage) & UINT32_C(0xff)) << 16U) |
        (signal_code << 8U) |
        (static_cast<uint32_t>(signal_number) & UINT32_C(0xff));
    header.images_offset = sizeof(header);
    header.relocations_offset = sizeof(header);
    header.relro_offset = sizeof(header);
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&header);
    size_t remaining = sizeof(header);
    while (remaining != 0U) {
        const ssize_t count = write(g_protocol_fd, bytes, remaining);
        if (count <= 0) _exit(128 + signal_number);
        bytes += count;
        remaining -= static_cast<size_t>(count);
    }
    _exit(0);
}

std::string basename_of(const char* path) {
    if (path == nullptr) return {};
    const char* slash = strrchr(path, '/');
    return slash == nullptr ? std::string(path) : std::string(slash + 1);
}

bool sibling_directory(std::string* directory) {
    char path[1024];
    const ssize_t count = readlink("/proc/self/exe", path, sizeof(path) - 1U);
    if (count <= 0 || static_cast<size_t>(count) >= sizeof(path)) return false;
    path[count] = '\0';
    char* slash = strrchr(path, '/');
    if (slash == nullptr) return false;
    *slash = '\0';
    *directory = path;
    return true;
}

bool read_image(ParsedImage* image, Failure* failure, uint32_t index) {
    const int descriptor = open(image->path.c_str(), O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) return fail(failure, SR_LOADER_IMAGE_MISMATCH, kDetailFile | index);
    struct stat state{};
    bool ok = fstat(descriptor, &state) == 0 && state.st_size > 0 &&
        static_cast<uint64_t>(state.st_size) <= kMaximumImageBytes &&
        static_cast<uint64_t>(state.st_size) == image->request.file_size;
    if (ok) {
        image->bytes.resize(static_cast<size_t>(state.st_size));
        ok = read_exact(descriptor, image->bytes.data(), image->bytes.size());
        uint8_t trailing = 0U;
        ok = ok && read(descriptor, &trailing, 1U) == 0;
    }
    close(descriptor);
    if (!ok) return fail(failure, SR_LOADER_IMAGE_MISMATCH, kDetailFile | index);
    ArmportSha256 digest;
    armport_sha256_init(&digest);
    armport_sha256_update(&digest, image->bytes.data(), image->bytes.size());
    armport_sha256_finish(&digest, image->digest);
    if (memcmp(image->digest, image->request.image_sha256, sizeof(image->digest)) != 0) {
        return fail(failure, SR_LOADER_IMAGE_MISMATCH, kDetailFile | (0x100U + index));
    }
    return true;
}

bool vaddr_to_offset(const ParsedImage& image, uint32_t address, size_t size,
                     size_t* offset) {
    for (const Elf32_Phdr& phdr : image.phdrs) {
        if (phdr.p_type != PT_LOAD || address < phdr.p_vaddr) continue;
        const uint64_t delta = static_cast<uint64_t>(address) - phdr.p_vaddr;
        if (delta <= phdr.p_filesz && size <= phdr.p_filesz - delta &&
            bounded_range(static_cast<uint64_t>(phdr.p_offset) + delta, size,
                          image.bytes.size())) {
            *offset = static_cast<size_t>(phdr.p_offset + delta);
            return true;
        }
    }
    return false;
}

bool source_word(const ParsedImage& image, uint32_t address, uint32_t* word) {
    size_t offset = 0U;
    if (vaddr_to_offset(image, address, sizeof(*word), &offset)) {
        memcpy(word, image.bytes.data() + offset, sizeof(*word));
        return true;
    }
    for (const Elf32_Phdr& phdr : image.phdrs) {
        if (phdr.p_type != PT_LOAD || address < phdr.p_vaddr) continue;
        const uint64_t delta = static_cast<uint64_t>(address) - phdr.p_vaddr;
        if (delta <= phdr.p_memsz && sizeof(*word) <= phdr.p_memsz - delta &&
            delta >= phdr.p_filesz) {
            *word = 0U;
            return true;
        }
    }
    return false;
}

bool parse_relocation_table(ParsedImage* image, uint32_t table_vaddr,
                            uint32_t table_size, uint32_t symbol_vaddr,
                            uint32_t string_vaddr, uint32_t string_size,
                            std::unordered_set<uint32_t>* targets,
                            Failure* failure, uint32_t image_index) {
    if (table_size == 0U) return true;
    if (table_size % sizeof(Elf32_Rel) != 0U) {
        return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                    kDetailDynamic | (0x100U + image_index));
    }
    size_t table_offset = 0U;
    if (!vaddr_to_offset(*image, table_vaddr, table_size, &table_offset)) {
        return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                    kDetailDynamic | (0x200U + image_index));
    }
    for (uint32_t offset = 0U; offset < table_size; offset += sizeof(Elf32_Rel)) {
        Elf32_Rel rel{};
        memcpy(&rel, image->bytes.data() + table_offset + offset, sizeof(rel));
        const uint32_t type = ELF32_R_TYPE(rel.r_info);
        if (type == kRArmNone) continue;
        if (type != kRArmAbs32 && type != kRArmGlobDat &&
            type != kRArmJumpSlot && type != kRArmRelative) {
            return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                        kDetailRelocation | (type & 0xffffU));
        }
        if ((rel.r_offset & 3U) != 0U || !targets->insert(rel.r_offset).second) {
            return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                        kDetailRelocation | (0x10000U + image_index));
        }
        Relocation parsed{};
        parsed.type = type;
        parsed.target = rel.r_offset;
        parsed.symbol_index = ELF32_R_SYM(rel.r_info);
        if (!source_word(*image, rel.r_offset, &parsed.addend)) {
            return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                        kDetailRelocation | (0x20000U + image_index));
        }
        if (type == kRArmRelative) {
            if (parsed.symbol_index != 0U) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailRelocation | (0x30000U + image_index));
            }
        } else {
            const uint64_t sym_vaddr = static_cast<uint64_t>(symbol_vaddr) +
                static_cast<uint64_t>(parsed.symbol_index) * sizeof(Elf32_Sym);
            if (sym_vaddr > UINT32_MAX) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailSymbol | image_index);
            }
            size_t symbol_offset = 0U;
            if (!vaddr_to_offset(*image, static_cast<uint32_t>(sym_vaddr),
                                 sizeof(parsed.symbol), &symbol_offset)) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailSymbol | (0x100U + image_index));
            }
            memcpy(&parsed.symbol, image->bytes.data() + symbol_offset,
                   sizeof(parsed.symbol));
            if (parsed.symbol.st_name >= string_size) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailSymbol | (0x200U + image_index));
            }
            size_t name_offset = 0U;
            if (!vaddr_to_offset(*image, string_vaddr + parsed.symbol.st_name,
                                 1U, &name_offset)) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailSymbol | (0x300U + image_index));
            }
            const size_t maximum = string_size - parsed.symbol.st_name;
            const void* end = memchr(image->bytes.data() + name_offset, '\0', maximum);
            if (end == nullptr) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailSymbol | (0x400U + image_index));
            }
            parsed.symbol_name.assign(
                reinterpret_cast<const char*>(image->bytes.data() + name_offset),
                static_cast<const uint8_t*>(end) - (image->bytes.data() + name_offset));
            if (parsed.symbol_name.empty() ||
                parsed.symbol_name.size() >= SR_LOADER_ORACLE_SYMBOL_BYTES) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailSymbol | (0x500U + image_index));
            }
        }
        image->relocations.push_back(std::move(parsed));
    }
    return true;
}

bool parse_elf(ParsedImage* image, Failure* failure, uint32_t image_index) {
    if (image->bytes.size() < sizeof(Elf32_Ehdr)) {
        return fail(failure, SR_LOADER_ELF_UNSUPPORTED, kDetailElf | image_index);
    }
    Elf32_Ehdr ehdr{};
    memcpy(&ehdr, image->bytes.data(), sizeof(ehdr));
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS32 || ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_machine != EM_ARM || ehdr.e_type != ET_DYN ||
        ehdr.e_phentsize != sizeof(Elf32_Phdr) || ehdr.e_phnum == 0U ||
        !bounded_range(ehdr.e_phoff,
                       static_cast<uint64_t>(ehdr.e_phnum) * sizeof(Elf32_Phdr),
                       image->bytes.size())) {
        return fail(failure, SR_LOADER_ELF_UNSUPPORTED, kDetailElf | (0x100U + image_index));
    }
    image->phdrs.resize(ehdr.e_phnum);
    memcpy(image->phdrs.data(), image->bytes.data() + ehdr.e_phoff,
           image->phdrs.size() * sizeof(Elf32_Phdr));
    const Elf32_Phdr* dynamic = nullptr;
    for (const Elf32_Phdr& phdr : image->phdrs) {
        if (phdr.p_type == PT_LOAD) {
            const uint64_t high = static_cast<uint64_t>(phdr.p_vaddr) + phdr.p_memsz;
            if (phdr.p_filesz > phdr.p_memsz || high > UINT32_MAX) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailElf | (0x200U + image_index));
            }
            image->vaddr_low = std::min(image->vaddr_low, phdr.p_vaddr);
            image->vaddr_high = std::max(image->vaddr_high, static_cast<uint32_t>(high));
        } else if (phdr.p_type == PT_DYNAMIC) {
            if (dynamic != nullptr) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailElf | (0x300U + image_index));
            }
            dynamic = &phdr;
        } else if (phdr.p_type == PT_GNU_RELRO) {
            if (image->relro_size != 0U ||
                static_cast<uint64_t>(phdr.p_vaddr) + phdr.p_memsz > UINT32_MAX) {
                return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                            kDetailElf | (0x400U + image_index));
            }
            image->relro_rva = phdr.p_vaddr;
            image->relro_size = phdr.p_memsz;
        }
    }
    if (image->vaddr_low == UINT32_MAX || image->vaddr_high <= image->vaddr_low ||
        dynamic == nullptr || image->relro_size == 0U) {
        return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                    kDetailElf | (0x500U + image_index));
    }
    if (!bounded_range(dynamic->p_offset, dynamic->p_filesz, image->bytes.size()) ||
        dynamic->p_filesz % sizeof(Elf32_Dyn) != 0U) {
        return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                    kDetailDynamic | image_index);
    }
    uint32_t rel = 0U, rel_size = 0U, rel_ent = 0U;
    uint32_t jmprel = 0U, plt_size = 0U, plt_rel = 0U;
    uint32_t symtab = 0U, strtab = 0U, str_size = 0U;
    bool unsupported_packed = false;
    for (uint32_t offset = 0U; offset < dynamic->p_filesz; offset += sizeof(Elf32_Dyn)) {
        Elf32_Dyn entry{};
        memcpy(&entry, image->bytes.data() + dynamic->p_offset + offset, sizeof(entry));
        if (entry.d_tag == DT_NULL) break;
        switch (entry.d_tag) {
            case DT_REL: rel = entry.d_un.d_ptr; break;
            case DT_RELSZ: rel_size = entry.d_un.d_val; break;
            case DT_RELENT: rel_ent = entry.d_un.d_val; break;
            case DT_JMPREL: jmprel = entry.d_un.d_ptr; break;
            case DT_PLTRELSZ: plt_size = entry.d_un.d_val; break;
            case DT_PLTREL: plt_rel = entry.d_un.d_val; break;
            case DT_SYMTAB: symtab = entry.d_un.d_ptr; break;
            case DT_STRTAB: strtab = entry.d_un.d_ptr; break;
            case DT_STRSZ: str_size = entry.d_un.d_val; break;
            case DT_RELA: case DT_RELASZ: case DT_RELR:
                unsupported_packed = entry.d_un.d_val != 0U; break;
            default:
                if (entry.d_tag == kDtAndroidRel || entry.d_tag == kDtAndroidRelSize ||
                    entry.d_tag == kDtAndroidRela || entry.d_tag == kDtAndroidRelaSize ||
                    entry.d_tag == kDtAndroidRelr) unsupported_packed = entry.d_un.d_val != 0U;
                break;
        }
    }
    if (unsupported_packed || rel_ent != sizeof(Elf32_Rel) ||
        (plt_size != 0U && plt_rel != DT_REL) || symtab == 0U ||
        strtab == 0U || str_size == 0U) {
        return fail(failure, SR_LOADER_ELF_UNSUPPORTED,
                    kDetailDynamic | (0x300U + image_index));
    }
    std::unordered_set<uint32_t> targets;
    return parse_relocation_table(image, rel, rel_size, symtab, strtab, str_size,
                                  &targets, failure, image_index) &&
        parse_relocation_table(image, jmprel, plt_size, symtab, strtab, str_size,
                               &targets, failure, image_index);
}

struct FindLoadedContext {
    const char* name;
    uint32_t base = 0U;
    uint32_t relro_rva = 0U;
    uint32_t relro_size = 0U;
    bool found = false;
};

int find_loaded_callback(dl_phdr_info* info, size_t, void* opaque) {
    auto* context = static_cast<FindLoadedContext*>(opaque);
    if (basename_of(info->dlpi_name) != context->name) return 0;
    context->base = static_cast<uint32_t>(info->dlpi_addr);
    for (Elf32_Half index = 0; index < info->dlpi_phnum; ++index) {
        const Elf32_Phdr& phdr = info->dlpi_phdr[index];
        if (phdr.p_type == PT_GNU_RELRO) {
            context->relro_rva = phdr.p_vaddr;
            context->relro_size = phdr.p_memsz;
        }
    }
    context->found = true;
    return 1;
}

bool find_loaded(ParsedImage* image, Failure* failure, uint32_t index) {
    FindLoadedContext context{image->name.c_str()};
    dl_iterate_phdr(find_loaded_callback, &context);
    if (!context.found || context.relro_rva != image->relro_rva ||
        context.relro_size != image->relro_size) {
        return fail(failure, SR_LOADER_IMAGE_NOT_FOUND, kDetailLoad | index);
    }
    image->load_bias = context.base;
    return true;
}

uint32_t provider_image(const std::vector<ParsedImage>& images, uint32_t address,
                        uint32_t* rva) {
    const uint32_t canonical = address & ~UINT32_C(1);
    for (uint32_t index = 0U; index < images.size(); ++index) {
        const uint64_t low = static_cast<uint64_t>(images[index].load_bias) +
            images[index].vaddr_low;
        const uint64_t high = static_cast<uint64_t>(images[index].load_bias) +
            images[index].vaddr_high;
        if (canonical >= low && canonical < high) {
            *rva = address - images[index].load_bias;
            return index;
        }
    }
    *rva = 0U;
    return UINT32_MAX;
}

bool resolve_symbol(const ParsedImage& image, const Relocation& relocation,
                    uint32_t* address, bool* weak_absent) {
    *weak_absent = false;
    const uint8_t binding = ELF32_ST_BIND(relocation.symbol.st_info);
    const uint8_t visibility = relocation.symbol.st_other & UINT8_C(0x03);
    if (relocation.symbol.st_shndx != SHN_UNDEF &&
        (binding == STB_LOCAL || visibility == STV_HIDDEN || visibility == STV_INTERNAL)) {
        *address = image.load_bias + relocation.symbol.st_value;
        return true;
    }
    dlerror();
    void* resolved = dlsym(image.handle, relocation.symbol_name.c_str());
    const char* error = dlerror();
    if (error == nullptr && resolved != nullptr) {
        *address = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(resolved));
        return true;
    }
    if (relocation.symbol.st_shndx == SHN_UNDEF && binding == STB_WEAK) {
        *address = 0U;
        *weak_absent = true;
        return true;
    }
    return false;
}

bool collect_results(std::vector<ParsedImage>* images,
                     std::vector<sr_loader_image_result_v1>* image_results,
                     std::vector<sr_loader_relocation_result_v1>* relocation_results,
                     std::vector<uint8_t>* relro, Failure* failure) {
    for (uint32_t image_index = 0U; image_index < images->size(); ++image_index) {
        ParsedImage& image = (*images)[image_index];
        sr_loader_image_result_v1 image_result{};
        copy_string(image_result.name, sizeof(image_result.name), image.name);
        memcpy(image_result.image_sha256, image.digest, sizeof(image_result.image_sha256));
        image_result.load_bias = image.load_bias;
        image_result.vaddr_low = image.vaddr_low;
        image_result.vaddr_high = image.vaddr_high;
        image_result.relro_rva = image.relro_rva;
        image_result.relro_size = image.relro_size;
        image_result.relocation_first = relocation_results->size();
        image_result.relro_offset = relro->size();
        image_result.relro_bytes = image.relro_size;
        const auto* relro_start = reinterpret_cast<const uint8_t*>(
            static_cast<uintptr_t>(image.load_bias) + image.relro_rva);
        relro->insert(relro->end(), relro_start, relro_start + image.relro_size);
        for (const Relocation& relocation : image.relocations) {
            sr_loader_relocation_result_v1 result{};
            result.image_index = image_index;
            result.relocation_type = relocation.type;
            result.target_rva = relocation.target;
            result.source_addend = relocation.addend;
            result.symbol_index = relocation.symbol_index;
            result.symbol_value = relocation.symbol.st_value;
            copy_string(result.symbol_name, sizeof(result.symbol_name), relocation.symbol_name);
            const uintptr_t target = static_cast<uintptr_t>(image.load_bias) + relocation.target;
            memcpy(&result.loaded_word, reinterpret_cast<const void*>(target), sizeof(uint32_t));
            if (relocation.type == kRArmRelative) {
                result.expected_word = image.load_bias + relocation.addend;
            } else {
                uint32_t resolved = 0U;
                bool weak_absent = false;
                if (!resolve_symbol(image, relocation, &resolved, &weak_absent)) {
                    return fail(failure, SR_LOADER_SYMBOL_UNRESOLVED,
                                kDetailSymbol | (relocation.symbol_index & 0xffffU));
                }
                result.resolution_flags |= weak_absent ? SR_LOADER_WEAK_ABSENT :
                    SR_LOADER_DLSYM_FOUND;
                result.expected_word = relocation.type == kRArmAbs32
                    ? resolved + relocation.addend : resolved;
                if (!weak_absent &&
                    (result.loaded_word == resolved || result.expected_word == resolved)) {
                    result.resolution_flags |= SR_LOADER_DLSYM_MATCH;
                }
            }
            const uint64_t relro_end = static_cast<uint64_t>(image.relro_rva) +
                image.relro_size;
            const bool in_relro = relocation.target >= image.relro_rva &&
                static_cast<uint64_t>(relocation.target) + sizeof(uint32_t) <= relro_end;
            if (in_relro) result.resolution_flags |= SR_LOADER_IN_RELRO;
            if (result.loaded_word == result.expected_word) {
                result.resolution_flags |= SR_LOADER_EXPECTED_MATCH;
            } else if (!in_relro) {
                result.resolution_flags |= SR_LOADER_CONSTRUCTOR_WRITE;
                ++image_result.constructor_writes;
            } else {
                return fail(failure, SR_LOADER_INTERNAL_ERROR,
                            kDetailRelocation | (relocation.type & 0xffffU));
            }
            result.provider_image_index = provider_image(
                *images, result.expected_word, &result.provider_rva);
            Dl_info info{};
            const uintptr_t lookup = static_cast<uintptr_t>(result.expected_word & ~UINT32_C(1));
            if (result.expected_word != 0U && dladdr(reinterpret_cast<const void*>(lookup), &info)) {
                result.resolution_flags |= SR_LOADER_DLADDR_FOUND;
                copy_string(result.provider_name, sizeof(result.provider_name),
                            basename_of(info.dli_fname));
                if (info.dli_sname != nullptr &&
                    relocation.symbol_name == info.dli_sname) {
                    result.resolution_flags |= SR_LOADER_DLADDR_SYMBOL_MATCH;
                }
                uint32_t ignored = 0U;
                const uint32_t symbol_address = static_cast<uint32_t>(
                    reinterpret_cast<uintptr_t>(info.dli_saddr));
                const uint32_t owner = provider_image(*images, symbol_address, &ignored);
                if (owner != UINT32_MAX) {
                    result.provider_symbol_rva = symbol_address - (*images)[owner].load_bias;
                } else if (info.dli_fbase != nullptr && info.dli_saddr != nullptr) {
                    result.provider_symbol_rva = symbol_address - static_cast<uint32_t>(
                        reinterpret_cast<uintptr_t>(info.dli_fbase));
                }
            }
            relocation_results->push_back(result);
        }
        image_result.relocation_count = relocation_results->size() -
            image_result.relocation_first;
        image_results->push_back(image_result);
    }
    return true;
}

void append(std::vector<uint8_t>* output, const void* data, size_t size) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    output->insert(output->end(), bytes, bytes + size);
}

int emit(const Failure& failure,
         const std::vector<sr_loader_image_result_v1>& images,
         const std::vector<sr_loader_relocation_result_v1>& relocations,
         const std::vector<uint8_t>& relro, uint32_t maximum_output,
         const timespec& begin) {
    sr_loader_output_header_v1 header{};
    header.magic = SR_LOADER_ORACLE_OUTPUT_MAGIC;
    header.abi_version = SR_LOADER_ORACLE_ABI_VERSION;
    header.header_size = sizeof(header);
    header.status = failure.status;
    header.status_detail = failure.detail;
    if (failure.status == SR_LOADER_OK) {
        header.image_count = images.size();
        header.images_offset = sizeof(header);
        header.relocation_count = relocations.size();
        header.relocations_offset = header.images_offset +
            header.image_count * sizeof(sr_loader_image_result_v1);
        header.relro_bytes = relro.size();
        header.relro_offset = header.relocations_offset +
            header.relocation_count * sizeof(sr_loader_relocation_result_v1);
        header.total_size = header.relro_offset + header.relro_bytes;
        if (header.total_size > maximum_output) {
            header.status = SR_LOADER_OUTPUT_LIMIT;
            header.status_detail = header.total_size;
            header.image_count = 0U;
            header.relocation_count = 0U;
            header.relro_bytes = 0U;
            header.images_offset = sizeof(header);
            header.relocations_offset = sizeof(header);
            header.relro_offset = sizeof(header);
            header.total_size = sizeof(header);
        }
    } else {
        header.images_offset = sizeof(header);
        header.relocations_offset = sizeof(header);
        header.relro_offset = sizeof(header);
        header.total_size = sizeof(header);
    }
    timespec end{};
    clock_gettime(CLOCK_MONOTONIC, &end);
    header.elapsed_nanoseconds = elapsed_nanoseconds(begin, end);
    std::vector<uint8_t> output;
    append(&output, &header, sizeof(header));
    if (header.status == SR_LOADER_OK) {
        append(&output, images.data(), images.size() * sizeof(images[0]));
        append(&output, relocations.data(), relocations.size() * sizeof(relocations[0]));
        append(&output, relro.data(), relro.size());
    }
    return write_all(g_protocol_fd, output.data(), output.size()) ? 0 : 1;
}

[[noreturn]] void emit_and_exit(
    const Failure& failure,
    const std::vector<sr_loader_image_result_v1>& images,
    const std::vector<sr_loader_relocation_result_v1>& relocations,
    const std::vector<uint8_t>& relro, uint32_t maximum_output,
    const timespec& begin) {
    const int status = emit(
        failure, images, relocations, relro, maximum_output, begin);
    // Product images register process-exit handlers while their constructors
    // run.  This disposable oracle has already captured the post-constructor
    // loader state; executing guest destructors would mutate that state and can
    // terminate the child after its valid frame was written.  _exit preserves
    // the single-record protocol and deliberately skips all guest teardown.
    _exit(status);
}

bool parse_request(const std::vector<uint8_t>& input,
                   std::vector<ParsedImage>* images, uint32_t* maximum_output,
                   Failure* failure) {
    sr_loader_input_header_v1 header{};
    memcpy(&header, input.data(), sizeof(header));
    if (header.header_size != sizeof(header) || header.total_size != input.size() ||
        header.semantics_version != SR_LOADER_ORACLE_SEMANTICS_VERSION ||
        header.image_count != SR_LOADER_ORACLE_MAX_IMAGES ||
        header.images_offset != sizeof(header) || header.flags != 0U ||
        header.max_output_bytes < sizeof(sr_loader_output_header_v1) ||
        header.max_output_bytes > SR_LOADER_ORACLE_MAX_OUTPUT_BYTES ||
        !bounded_range(header.images_offset,
                       static_cast<uint64_t>(header.image_count) *
                           sizeof(sr_loader_image_request_v1), input.size())) {
        return fail(failure, SR_LOADER_INPUT_INVALID, kDetailInput | 1U);
    }
    const auto* requests = reinterpret_cast<const sr_loader_image_request_v1*>(
        input.data() + header.images_offset);
    static const char* const expected[] = {"libfmodex.so", "libMBExpMobile.so"};
    std::string directory;
    if (!sibling_directory(&directory)) {
        return fail(failure, SR_LOADER_INTERNAL_ERROR, kDetailFile | 0xffffU);
    }
    for (uint32_t index = 0U; index < header.image_count; ++index) {
        ParsedImage image{};
        image.request = requests[index];
        image.name = fixed_string(requests[index].name, sizeof(requests[index].name));
        if (image.name != expected[index] || requests[index].reserved != 0U ||
            requests[index].file_size == 0U) {
            return fail(failure, SR_LOADER_INPUT_INVALID, kDetailInput | (0x100U + index));
        }
        image.path = directory + "/" + image.name;
        images->push_back(std::move(image));
    }
    *maximum_output = header.max_output_bytes;
    return true;
}

}  // namespace

int main() {
    g_loader_stage = 1;
    timespec begin{};
    clock_gettime(CLOCK_MONOTONIC, &begin);
    signal(SIGPIPE, SIG_IGN);
    if (!isolate_protocol_output()) return 126;
    struct sigaction action{};
    sigemptyset(&action.sa_mask);
    action.sa_sigaction = loader_signal_handler;
    action.sa_flags = SA_RESETHAND | SA_SIGINFO;
    sigaction(SIGHUP, &action, nullptr);
    sigaction(SIGABRT, &action, nullptr);
    sigaction(SIGBUS, &action, nullptr);
    sigaction(SIGFPE, &action, nullptr);
    sigaction(SIGILL, &action, nullptr);
    sigaction(SIGSEGV, &action, nullptr);
    sigaction(SIGSYS, &action, nullptr);
    Failure failure;
    std::vector<ParsedImage> images;
    std::vector<sr_loader_image_result_v1> image_results;
    std::vector<sr_loader_relocation_result_v1> relocation_results;
    std::vector<uint8_t> relro;
    sr_loader_input_header_v1 header{};
    if (!read_exact(STDIN_FILENO, &header, sizeof(header)) ||
        header.magic != SR_LOADER_ORACLE_INPUT_MAGIC ||
        header.abi_version != SR_LOADER_ORACLE_ABI_VERSION ||
        header.total_size < sizeof(header) || header.total_size > kMaximumInputBytes) {
        failure.status = SR_LOADER_INPUT_INVALID;
        emit_and_exit(failure, image_results, relocation_results, relro,
                      SR_LOADER_ORACLE_MAX_OUTPUT_BYTES, begin);
    }
    std::vector<uint8_t> input(header.total_size);
    memcpy(input.data(), &header, sizeof(header));
    uint8_t trailing = 0U;
    if (!read_exact(STDIN_FILENO, input.data() + sizeof(header),
                    input.size() - sizeof(header)) || read(STDIN_FILENO, &trailing, 1U) != 0) {
        failure.status = SR_LOADER_INPUT_INVALID;
        emit_and_exit(failure, image_results, relocation_results, relro,
                      SR_LOADER_ORACLE_MAX_OUTPUT_BYTES, begin);
    }
    uint32_t maximum_output = SR_LOADER_ORACLE_MAX_OUTPUT_BYTES;
    g_loader_stage = 2;
    if (!parse_request(input, &images, &maximum_output, &failure)) {
        emit_and_exit(failure, image_results, relocation_results, relro,
                      maximum_output, begin);
    }
    for (uint32_t index = 0U; index < images.size(); ++index) {
        g_loader_stage = static_cast<sig_atomic_t>(0x10U + index);
        if (!read_image(&images[index], &failure, index)) {
            emit_and_exit(failure, image_results, relocation_results, relro,
                          maximum_output, begin);
        }
        g_loader_stage = static_cast<sig_atomic_t>(0x14U + index);
        if (!parse_elf(&images[index], &failure, index)) {
            emit_and_exit(failure, image_results, relocation_results, relro,
                          maximum_output, begin);
        }
    }
    for (uint32_t index = 0U; index < images.size(); ++index) {
        g_loader_stage = static_cast<sig_atomic_t>(0x20U + index);
        images[index].handle = dlopen(images[index].path.c_str(), RTLD_NOW | RTLD_GLOBAL);
        if (images[index].handle == nullptr) {
            if (failure.status == SR_LOADER_OK) {
                failure.status = SR_LOADER_DLOPEN_FAILED;
                failure.detail = kDetailLoad | index;
            }
            emit_and_exit(failure, image_results, relocation_results, relro,
                          maximum_output, begin);
        }
        g_loader_stage = static_cast<sig_atomic_t>(0x24U + index);
        if (!find_loaded(&images[index], &failure, index)) {
            emit_and_exit(failure, image_results, relocation_results, relro,
                          maximum_output, begin);
        }
    }
    g_loader_stage = 0x30;
    if (!collect_results(&images, &image_results, &relocation_results, &relro, &failure)) {
        emit_and_exit(failure, image_results, relocation_results, relro,
                      maximum_output, begin);
    }
    g_loader_stage = 0x40;
    emit_and_exit(failure, image_results, relocation_results, relro,
                  maximum_output, begin);
}
