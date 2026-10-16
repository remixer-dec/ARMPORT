#include "sr_mod_library.h"
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <unistd.h>

int main(int argc, char** argv) {
    rlimit limit{0, 0}; assert(!setrlimit(RLIMIT_CORE, &limit));
    assert(argc == 2);
    const int fd = open(argv[1], O_RDWR | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0 && !ftruncate(fd, 8 * 65536));
    Elf64_Ehdr header{};
    std::memcpy(header.e_ident, ELFMAG, SELFMAG);
    header.e_ident[EI_CLASS] = ELFCLASS64; header.e_ident[EI_DATA] = ELFDATA2LSB;
    header.e_ident[EI_VERSION] = EV_CURRENT;
    header.e_type = ET_DYN; header.e_machine = EM_AARCH64; header.e_version = EV_CURRENT;
    header.e_ehsize = sizeof(header); header.e_phentsize = sizeof(Elf64_Phdr);
    header.e_phoff = sizeof(header); header.e_phnum = 5;
    Elf64_Phdr segments[5]{};
    for (unsigned i = 0; i < 3; ++i) {
        segments[i].p_type = PT_LOAD; segments[i].p_flags = PF_R;
        if (i == 1) segments[i].p_flags |= PF_X;
        if (i == 2) segments[i].p_flags |= PF_W;
        segments[i].p_offset = i * 65536; segments[i].p_vaddr = i * 65536;
        segments[i].p_filesz = 1024; segments[i].p_memsz = i == 2 ? 2 * 65536 : 1024;
        segments[i].p_align = 65536;
    }
    segments[3].p_type = PT_GNU_RELRO; segments[3].p_vaddr = 2 * 65536;
    segments[3].p_memsz = 65536;
    segments[4].p_type = PT_GNU_STACK; segments[4].p_flags = PF_R | PF_W;
    auto original_header = header;
    Elf64_Phdr original_segments[5]; std::memcpy(original_segments, segments, sizeof(segments));
    unsigned rejected = 0;
    auto check = [&](bool accepted) {
        assert(pwrite(fd, &header, sizeof(header), 0) == sizeof(header));
        assert(pwrite(fd, segments, sizeof(segments), sizeof(header)) == sizeof(segments));
        sr_mod_library_plan plan{};
        int error = sr_mod_library_plan_fd(fd, &plan);
        assert(accepted ? error == 0 : error == ENOEXEC);
        if (accepted) {
            assert(plan.size == 4 * 65536 && plan.header_count == 5);
            assert(plan.protection[0] == 1 && plan.protection[1] == 5 &&
                   plan.protection[2] == 1 && plan.protection[3] == 3);
        } else { assert(!plan.size && !plan.header_count); ++rejected; }
        header = original_header; std::memcpy(segments, original_segments, sizeof(segments));
    };
    check(true);
    header.e_ident[EI_CLASS] = ELFCLASS32; check(false);
    header.e_machine = EM_ARM; check(false);
    header.e_type = ET_EXEC; check(false);
    header.e_phnum = SR_MOD_LIBRARY_MAX_HEADERS + 1; check(false);
    header.e_phoff = UINT64_MAX; check(false);
    segments[0].p_filesz = 2048; check(false);
    segments[1].p_offset = UINT64_MAX; check(false);
    segments[1].p_flags |= PF_W; check(false);
    segments[1].p_align = 4096; check(false);
    segments[1].p_align = 65537; check(false);
    segments[1].p_offset += 1; check(false);
    segments[1].p_vaddr = 65535; segments[1].p_offset = 65535; check(false);
    segments[2].p_memsz = UINT64_MAX; check(false);
    segments[3].p_memsz = 4096; check(false);
    segments[3].p_vaddr = 65536; check(false);
    segments[4].p_flags |= PF_X; check(false);
    // A second shape with shifted file offsets and 128-KiB load alignment.
    segments[0].p_align = 131072;
    segments[0].p_offset = 131072;
    check(true);
    assert(sr_mod_library_plan_fd(-1, nullptr) == EINVAL);
    sr_mod_library_plan plan{}; assert(sr_mod_library_plan_fd(-1, &plan) == EBADF);
    close(fd);
    std::printf("native_library_plan=PASS accepted_shapes=2 rejected_shapes=%u\n", rejected);
}
