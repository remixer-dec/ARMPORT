#include "function_memory_guards.h"
#include <cassert>
#include <csignal>
#include <iostream>
#include <sstream>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using armport_function::enforce_kernel_guard;

int main() {
    const std::string ordinary = "10000000-10001000 r-xp 00000000 00:00 0 /runtime\n";
    const std::string vectors = "ffff0000-ffff1000 r-xp 00000000 00:00 0 [vectors]\n";
    size_t checks = 0;
    for (const auto& text : {ordinary,
            ordinary + "ffff0000-ffff1000 ---p 00000000 00:00 0\n"}) {
        std::istringstream maps(text);
        assert(enforce_kernel_guard(0xffff0000, 0x100000000, maps,
            [](uint64_t, uint64_t) { assert(false); return false; }));
        ++checks;
    }
    for (const auto& permissions : {"r--p", "--xp", "rw-p", "r-xp", "r--s"}) {
        std::istringstream maps(ordinary + "ffff0000-ffff4000 " + permissions +
                                " 00000000 00:00 0 [vectors]\n");
        size_t calls = 0;
        assert(enforce_kernel_guard(0xffff1000, 0xffff2000, maps,
            [&](uint64_t low, uint64_t high) {
                ++calls; return low == 0xffff1000 && high == 0xffff2000;
            }));
        assert(calls == 1);
        ++checks;
    }
    for (const auto& text : {ordinary + vectors, std::string(), std::string("broken\n"),
            std::string("ffff1000-ffff0000 r--p 0 00:00 0 [vectors]\n"),
            std::string("ffff0000-100001000 r--p 0 00:00 0 [vectors]\n"),
            std::string("ffff0000-ffff1000 rwqp 0 00:00 0 [vectors]\n"),
            vectors + ordinary,
            ordinary + "ffff0000-ffff1000 r-xp 0 00:00 0 [sigpage]\n",
            ordinary + "ffff0000-ffff1000 r--p 0 00:00 0 [anon:[vectors]]\n",
            ordinary + "ffff0000-ffff1000 r--p 0 00:00 0\n",
            ordinary + "ffff0000-ffff1000 r--p 0 00:00 0 /host-library\n"}) {
        std::istringstream maps(text);
        assert(!enforce_kernel_guard(0xffff0000, 0xffff1000, maps,
            [](uint64_t, uint64_t) { return false; }));
        ++checks;
    }
    // Verification detects any readable/executable remainder, even after the
    // protection callback reported success during the preceding pass.
    for (const auto& text : {
            "ffff0000-ffff0800 ---p 0 00:00 0 [vectors]\nffff0800-ffff1000 r-xp 0 00:00 0 [vectors]\n",
            "ffff0000-ffff1000 --xp 0 00:00 0 [vectors]\n"}) {
        std::istringstream maps(text);
        assert(!enforce_kernel_guard(0xffff0000, 0xffff1000, maps,
            [](uint64_t, uint64_t) { return false; }));
        ++checks;
    }
    for (auto [start, end] : std::vector<std::pair<uint64_t,uint64_t>>{
            {0xfffef000,0xffff1000}, {0xffff1000,0xffff0000},
            {0xffff0000,0xffff0000}, {0xffff0000,0x100001000}}) {
        std::istringstream maps(vectors);
        assert(!enforce_kernel_guard(start, end, maps,
            [](uint64_t, uint64_t) { assert(false); return false; }));
        ++checks;
    }
    std::istringstream unavailable(vectors);
    unavailable.setstate(std::ios::badbit);
    assert(!enforce_kernel_guard(0xffff0000, 0xffff1000, unavailable,
        [](uint64_t, uint64_t) { assert(false); return false; }));
    ++checks;

    // Exercise real page permissions: protect the selected page through the
    // production callback boundary and independently observe SIGSEGV in a
    // disposable child; the adjacent page stays writable.
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto* memory = static_cast<volatile unsigned char*>(mmap(nullptr, page*2,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    assert(memory != MAP_FAILED);
    memory[0] = 3;
    memory[page] = 7;
    std::istringstream maps(ordinary + vectors);
    assert(enforce_kernel_guard(0xffff0000,0xffff1000,maps,
        [&](uint64_t low, uint64_t high) {
            assert(low == 0xffff0000 && high == 0xffff1000);
            return mprotect(const_cast<unsigned char*>(memory),page,PROT_NONE) == 0;
        }));
    memory[page] = 9;
    assert(memory[page] == 9);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) { (void)memory[0]; _exit(1); }
    int status = 0;
    assert(waitpid(child,&status,0) == child);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
    munmap(const_cast<unsigned char*>(memory),page*2);
    ++checks;
    std::cout << "kernel_guard_checks=PASS cases=" << checks << '\n';
}
