#include "function_cpu_affinity.h"
#include <cassert>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>

using armport_function::SourceCpu;

int main(int argc, char** argv) {
    if (argc == 2) {
        const int cpu = std::atoi(argv[1]);
        cpu_set_t actual;
        assert(sched_getaffinity(0, sizeof(actual), &actual) == 0);
        return CPU_COUNT(&actual) == 1 && CPU_ISSET(cpu, &actual) ? 0 : 1;
    }
    std::istringstream text(
        "processor : 0\nCPU implementer : 0x51\nCPU architecture : 8\n"
        "CPU variant : 0xd\nCPU part : 0x805\nCPU revision : 14\n\n"
        "processor : 4\nCPU implementer : 0x51\nCPU architecture : 8\n"
        "CPU variant : 0xd\nCPU part : 0x804\nCPU revision : 14\n");
    auto parsed = armport_function::source_cpu_models(text);
    assert(parsed.size() == 2 && parsed[0].model[3] == 0x805 && parsed[1].index == 4);
    std::vector<SourceCpu> cpus;
    for (int i = 0; i != 8; ++i) {
        SourceCpu cpu = parsed[i < 4 ? 0 : 1];
        cpu.index = i;
        cpu.capacity = i < 4 ? 400 : i == 7 ? 1024 : 837;
        cpus.push_back(cpu);
    }
    cpu_set_t allowed, selected;
    CPU_ZERO(&allowed);
    for (int i = 0; i != 8; ++i) CPU_SET(i, &allowed);
    assert(armport_function::select_source_cpu_class(cpus, allowed, &selected));
    assert(CPU_COUNT(&selected) == 4);
    for (int i = 0; i != 8; ++i) assert(bool(CPU_ISSET(i, &selected)) == (i >= 4));
    // Cpuset restrictions keep the class; all preferred cores unavailable fails.
    CPU_CLR(7, &allowed);
    assert(armport_function::select_source_cpu_class(cpus, allowed, &selected));
    assert(CPU_COUNT(&selected) == 3 && !CPU_ISSET(0, &selected));
    for (int i = 4; i != 7; ++i) CPU_CLR(i, &allowed);
    assert(!armport_function::select_source_cpu_class(cpus, allowed, &selected));
    // Equal capacity still distinguishes incompatible models deterministically.
    for (auto& cpu : cpus) cpu.capacity = 1024;
    for (int i = 0; i != 8; ++i) CPU_SET(i, &allowed);
    assert(armport_function::select_source_cpu_class(cpus, allowed, &selected));
    assert(CPU_COUNT(&selected) == 4 && CPU_ISSET(0, &selected) && !CPU_ISSET(4, &selected));
    // Incomplete/duplicate topology cannot silently select a fallback.
    cpus[2].model[4] = -1;
    assert(!armport_function::select_source_cpu_class(cpus, allowed, &selected));
    cpus[2] = cpus[1];
    assert(!armport_function::select_source_cpu_class(cpus, allowed, &selected));
    // Affinity applied before exec is inherited without changing the parent.
    assert(sched_getaffinity(0, sizeof(allowed), &allowed) == 0);
    int first = 0;
    while (!CPU_ISSET(first, &allowed)) ++first;
    CPU_ZERO(&selected);
    CPU_SET(first, &selected);
    const pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        assert(sched_setaffinity(0, sizeof(selected), &selected) == 0);
        const std::string argument = std::to_string(first);
        execl(argv[0], argv[0], argument.c_str(), nullptr);
        _exit(2);
    }
    int status = 0;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    cpu_set_t after;
    assert(sched_getaffinity(0, sizeof(after), &after) == 0 && CPU_EQUAL(&allowed, &after));
    puts("source_cpu_affinity=PASS multi_tier=1 cpuset=1 unavailable=1 incomplete=1 inherited=1");
}
