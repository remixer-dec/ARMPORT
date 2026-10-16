#include "sr_mod_library.h"
#include <cstdio>
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    int fd = open(argv[1], O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 2;
    sr_mod_library_plan plan{};
    int error = sr_mod_library_plan_fd(fd, &plan);
    close(fd);
    if (error) { std::fprintf(stderr, "native_library_admission=STOP error=%d\n", error); return 1; }
    unsigned r = 0, rx = 0, rw = 0, guards = 0;
    for (uint32_t page = 0; page < plan.size / 65536; ++page) {
        if (plan.protection[page] == 1) ++r;
        else if (plan.protection[page] == 5) ++rx;
        else if (plan.protection[page] == 3) ++rw;
        else ++guards;
    }
    std::printf("native_library_admission=PASS bytes=%u read_pages=%u exec_pages=%u write_pages=%u guard_pages=%u\n",
                plan.size, r, rx, rw, guards);
}
