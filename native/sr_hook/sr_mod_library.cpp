#include "sr_mod_library.h"
#include <cerrno>
#include <cstring>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
constexpr uint64_t granule = 65536;
constexpr uint64_t maximum = SR_MOD_LIBRARY_MAX_PAGES * granule;
bool in_file(uint64_t offset, uint64_t size, uint64_t file_size) {
    return offset <= file_size && size <= file_size - offset;
}
int read_exact(int fd, void* destination, size_t size, uint64_t offset) {
    auto* bytes = static_cast<unsigned char*>(destination);
    while (size) {
        ssize_t count = pread(fd, bytes, size, static_cast<off_t>(offset));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return count < 0 ? errno : ENOEXEC;
        bytes += count; size -= count; offset += count;
    }
    return 0;
}
}

int sr_mod_library_plan_fd(int fd, sr_mod_library_plan* output) {
    if (!output) return EINVAL;
    *output = {};
    struct stat file{};
    if (fstat(fd, &file)) return errno;
    if (!S_ISREG(file.st_mode) || file.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr))) return ENOEXEC;
    Elf64_Ehdr header{};
    int error = read_exact(fd, &header, sizeof(header), 0);
    if (error) return error;
    if (std::memcmp(header.e_ident, ELFMAG, SELFMAG) ||
        header.e_ident[EI_CLASS] != ELFCLASS64 || header.e_ident[EI_DATA] != ELFDATA2LSB ||
        header.e_ident[EI_VERSION] != EV_CURRENT || header.e_version != EV_CURRENT ||
        header.e_type != ET_DYN || header.e_machine != EM_AARCH64 ||
        header.e_ehsize != sizeof(header) || header.e_phentsize != sizeof(Elf64_Phdr) ||
        !header.e_phnum || header.e_phnum > SR_MOD_LIBRARY_MAX_HEADERS ||
        !in_file(header.e_phoff, uint64_t(header.e_phnum) * sizeof(Elf64_Phdr), file.st_size)) return ENOEXEC;
    sr_mod_library_plan plan{};
    plan.header_count = header.e_phnum;
    error = read_exact(fd, plan.headers, header.e_phnum * sizeof(Elf64_Phdr), header.e_phoff);
    if (error) return error;
    uint64_t low = maximum, high = 0;
    size_t loads = 0, relros = 0;
    for (size_t i = 0; i < plan.header_count; ++i) {
        const auto& segment = plan.headers[i];
        if (segment.p_type == PT_GNU_STACK && (segment.p_flags & PF_X)) return ENOEXEC;
        if (segment.p_type != PT_LOAD) continue;
        if (!segment.p_memsz || segment.p_filesz > segment.p_memsz ||
            !in_file(segment.p_offset, segment.p_filesz, file.st_size) ||
            segment.p_vaddr >= maximum || segment.p_memsz > maximum - segment.p_vaddr ||
            segment.p_align < granule || (segment.p_align & (segment.p_align - 1)) ||
            segment.p_vaddr % segment.p_align != segment.p_offset % segment.p_align ||
            (segment.p_flags != PF_R && segment.p_flags != (PF_R | PF_X) &&
             segment.p_flags != (PF_R | PF_W))) return ENOEXEC;
        uint64_t start = segment.p_vaddr / granule;
        uint64_t end = (segment.p_vaddr + segment.p_memsz + granule - 1) / granule;
        unsigned char protection = PROT_READ;
        if (segment.p_flags & PF_X) protection |= PROT_EXEC;
        if (segment.p_flags & PF_W) protection |= PROT_WRITE;
        for (uint64_t page = start; page < end; ++page) {
            if (plan.protection[page]) return ENOEXEC; // Even equal flags must have distinct granules.
            plan.protection[page] = protection;
        }
        if (start * granule < low) low = start * granule;
        if (end * granule > high) high = end * granule;
        ++loads;
    }
    if (!loads || low || !high) return ENOEXEC;
    for (size_t i = 0; i < plan.header_count; ++i) {
        const auto& segment = plan.headers[i];
        if (segment.p_type != PT_GNU_RELRO) continue;
        if (++relros > 1 || !segment.p_memsz || segment.p_vaddr % granule ||
            segment.p_memsz % granule || segment.p_vaddr >= high ||
            segment.p_memsz > high - segment.p_vaddr) return ENOEXEC;
        for (uint64_t page = segment.p_vaddr / granule;
             page < (segment.p_vaddr + segment.p_memsz) / granule; ++page) {
            if (plan.protection[page] != (PROT_READ | PROT_WRITE)) return ENOEXEC;
            plan.protection[page] = PROT_READ;
        }
    }
    plan.size = static_cast<uint32_t>(high);
    *output = plan;
    return 0;
}

#ifdef __ANDROID__
#include <android/dlext.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>

namespace {
struct LoadedImageCheck {
    uintptr_t address;
    const sr_mod_library_plan* plan;
    unsigned matches = 0;
    bool valid = false;
};
int verify_image(dl_phdr_info* info, size_t, void* argument) {
    auto& check = *static_cast<LoadedImageCheck*>(argument);
    if (info->dlpi_addr != check.address) return 0;
    ++check.matches;
    if (info->dlpi_phnum != check.plan->header_count) return 0;
    for (size_t i = 0; i < info->dlpi_phnum; ++i)
        if (std::memcmp(info->dlpi_phdr + i, check.plan->headers + i, sizeof(Elf64_Phdr))) return 0;
    check.valid = true;
    return 0;
}
int reclaim(const sr_mod_memory_backend& backend, uint32_t low, uint32_t size) {
    // The platform may have unmapped failed-load pages. Replace only this
    // owned extent before returning it to the guest heap cache.
    int error = backend.release_pages(low, low + size);
    if (!error) error = backend.commit(low, low + size, PROT_READ | PROT_WRITE);
    if (!error) backend.release_allocation(low);
    return error;
}
}

int sr_mod_library_load(const char* path, const sr_mod_memory_backend* backend,
                        sr_mod_library* library) {
    if (!path || !backend || !library || library->handle || library->address || library->size ||
        backend->struct_size != sizeof(*backend) || backend->granule != granule ||
        !backend->window || reinterpret_cast<uintptr_t>(backend->window) % granule ||
        reinterpret_cast<uintptr_t>(backend->window) > UINTPTR_MAX - (uint64_t{1} << 32) ||
        !backend->aligned_allocate || !backend->release_allocation || !backend->commit ||
        !backend->release_pages || !backend->readable || !backend->writable) return EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno;
    sr_mod_library_plan plan{};
    int error = sr_mod_library_plan_fd(fd, &plan);
    if (error) { close(fd); return error; }
    uint32_t guest = backend->aligned_allocate(granule, plan.size);
    if (!guest) { close(fd); return ENOMEM; }
    if (guest % granule || uint64_t(guest) + plan.size > UINT32_MAX ||
        !backend->readable(guest, plan.size) || !backend->writable(guest, plan.size)) {
        close(fd); backend->release_allocation(guest); return EFAULT;
    }
    void* address = static_cast<unsigned char*>(backend->window) + guest;
    android_dlextinfo extension{};
    extension.flags = ANDROID_DLEXT_RESERVED_ADDRESS | ANDROID_DLEXT_USE_LIBRARY_FD;
    extension.reserved_addr = address;
    extension.reserved_size = plan.size;
    extension.library_fd = fd;
    void* handle = android_dlopen_ext(path, RTLD_NOW | RTLD_LOCAL, &extension);
    close(fd);
    if (!handle) {
        int cleanup = reclaim(*backend, guest, plan.size);
        return cleanup ? cleanup : ELIBBAD;
    }
    LoadedImageCheck check{reinterpret_cast<uintptr_t>(address), &plan};
    dl_iterate_phdr(verify_image, &check);
    if (!check.matches) {
        // An already-loaded library may be returned without using the reserved
        // address. Never accept that native-storage fallback.
        dlclose(handle);
        int cleanup = reclaim(*backend, guest, plan.size);
        return cleanup ? cleanup : EEXIST;
    }
    *library = {handle, address, plan.size}; // Pin from this point, including rejected loads.
    if (check.matches != 1 || !check.valid) return ENOEXEC;
    for (uint32_t page = 0; page < plan.size / granule;) {
        const int protection = plan.protection[page];
        uint32_t next = page + 1;
        while (next < plan.size / granule && plan.protection[next] == protection) ++next;
        error = backend->commit(guest + page * granule, guest + next * granule,
                                protection & (PROT_READ | PROT_WRITE));
        if (error) return error;
        if ((protection & PROT_EXEC) &&
            mprotect(static_cast<unsigned char*>(address) + page * granule,
                     (next - page) * granule, protection)) return errno;
        page = next;
    }
    return 0;
}
#endif
