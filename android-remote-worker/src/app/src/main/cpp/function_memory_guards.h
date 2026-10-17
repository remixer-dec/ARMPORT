#ifndef ARMPORT_FUNCTION_MEMORY_GUARDS_H
#define ARMPORT_FUNCTION_MEMORY_GUARDS_H

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <istream>
#include <string>

namespace armport_function {

// Normal mmap cannot reserve this range on Linux AArch32. It is not
// necessarily inaccessible: CONFIG_KUSER_HELPERS installs [vectors] here.
constexpr uint64_t kKernelRangeStart = UINT64_C(0xffff0000);
constexpr uint64_t kAddressSpaceEnd = UINT64_C(0x100000000);

// Read the actual child mappings, not an assumed TASK_SIZE layout. Only the
// kernel helper mapping may have its permissions reduced. Unknown live host
// mappings fail closed; unmapped holes and existing PROT_NONE spans are safe.
// The caller rereads /proc/self/maps with a rejecting callback to verify the
// postcondition before any guest instruction is allowed to execute.
template <typename Protect>
bool enforce_kernel_guard(uint64_t start, uint64_t end, std::istream& maps, Protect protect) {
    if (start < kKernelRangeStart || start >= end || end > kAddressSpaceEnd || !maps.good()) {
        return false;
    }
    uint64_t previous_end = 0U;
    bool saw_mapping = false;
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long long low = 0U, high = 0U;
        char permissions[5]{};
        int pathname = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %4s %*s %*s %*s %n",
                        &low, &high, permissions, &pathname) != 3 || pathname <= 0 ||
            low >= high || high > kAddressSpaceEnd || low < previous_end ||
            (permissions[0] != 'r' && permissions[0] != '-') ||
            (permissions[1] != 'w' && permissions[1] != '-') ||
            (permissions[2] != 'x' && permissions[2] != '-') ||
            (permissions[3] != 'p' && permissions[3] != 's')) {
            return false;
        }
        saw_mapping = true;
        previous_end = high;
        if (high <= start || low >= end ||
            (permissions[0] == '-' && permissions[1] == '-' && permissions[2] == '-')) {
            continue;
        }
        const size_t name = line.find_first_not_of(" \t", static_cast<size_t>(pathname));
        if (name == std::string::npos || line.substr(name) != "[vectors]" ||
            !protect(std::max(start, uint64_t(low)), std::min(end, uint64_t(high)))) {
            return false;
        }
    }
    // A running child necessarily has mappings. Empty/truncated proc data is
    // not evidence that the requested guard is inaccessible.
    return saw_mapping && maps.eof() && !maps.bad();
}

}  // namespace armport_function

#endif
