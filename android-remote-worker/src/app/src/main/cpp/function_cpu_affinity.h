#ifndef ARMPORT_FUNCTION_CPU_AFFINITY_H
#define ARMPORT_FUNCTION_CPU_AFFINITY_H

#include <array>
#include <cstdlib>
#include <fstream>
#include <istream>
#include <sched.h>
#include <string>
#include <vector>

namespace armport_function {

// Native fault priority can differ between CPU models in one SoC. Keep fresh
// children on one model, including its different frequency tiers. Never change
// a captured signal or silently fall back to a different model under load.
struct SourceCpu {
    int index = -1;
    std::array<long, 5> model{{-1, -1, -1, -1, -1}};
    long capacity = 0;

    bool complete() const {
        if (index < 0 || index >= CPU_SETSIZE || capacity <= 0) return false;
        for (long field : model) if (field < 0) return false;
        return true;
    }
};

inline std::string cpu_field(const std::string& value) {
    const size_t first = value.find_first_not_of(" \t\r");
    if (first == std::string::npos) return {};
    return value.substr(first, value.find_last_not_of(" \t\r") - first + 1U);
}

inline long cpu_number(const std::string& value) {
    char* end = nullptr;
    const long result = std::strtol(value.c_str(), &end, 0);
    return end != value.c_str() && *end == '\0' && result >= 0 ? result : -1;
}

inline std::vector<SourceCpu> source_cpu_models(std::istream& stream) {
    std::vector<SourceCpu> result;
    SourceCpu current;
    const std::array<const char*, 5> fields{{"CPU implementer", "CPU architecture",
        "CPU variant", "CPU part", "CPU revision"}};
    std::string line;
    while (std::getline(stream, line)) {
        const size_t separator = line.find(':');
        if (separator == std::string::npos) continue;
        const std::string key = cpu_field(line.substr(0, separator));
        const std::string value = cpu_field(line.substr(separator + 1U));
        if (key == "processor") {
            if (current.index >= 0) result.push_back(current);
            current = SourceCpu{};
            const long index = cpu_number(value);
            if (index >= CPU_SETSIZE || index < 0) return {};
            current.index = static_cast<int>(index);
        } else if (current.index >= 0) {
            for (size_t i = 0U; i < fields.size(); ++i)
                if (key == fields[i]) current.model[i] = cpu_number(value);
        }
    }
    if (current.index >= 0) result.push_back(current);
    if (!stream.eof() || stream.bad()) return {};
    return result;
}

inline bool select_source_cpu_class(const std::vector<SourceCpu>& cpus,
                                    const cpu_set_t& allowed, cpu_set_t* selected) {
    CPU_ZERO(selected);
    if (cpus.empty()) return false;
    const SourceCpu* preferred = nullptr;
    cpu_set_t seen;
    CPU_ZERO(&seen);
    for (const SourceCpu& cpu : cpus) {
        if (!cpu.complete() || CPU_ISSET(cpu.index, &seen)) return false;
        CPU_SET(cpu.index, &seen);
        if (preferred == nullptr || cpu.capacity > preferred->capacity ||
            (cpu.capacity == preferred->capacity && cpu.index < preferred->index))
            preferred = &cpu;
    }
    // Choose from the machine topology before intersecting current cpusets.
    // Losing the preferred cores must not change the oracle's CPU model.
    for (const SourceCpu& cpu : cpus)
        if (cpu.model == preferred->model && CPU_ISSET(cpu.index, &allowed))
            CPU_SET(cpu.index, selected);
    return CPU_COUNT(selected) != 0;
}

inline bool source_cpu_affinity(cpu_set_t* selected) {
    // Topology is immutable for this worker lifetime. Capacity is a scheduler
    // scale, not the changing current CPU frequency; read it once per process.
    static const std::vector<SourceCpu> topology = [] {
        std::ifstream info("/proc/cpuinfo");
        auto cpus = source_cpu_models(info);
        for (SourceCpu& cpu : cpus) {
            std::ifstream capacity("/sys/devices/system/cpu/cpu" +
                std::to_string(cpu.index) + "/cpu_capacity");
            if (!(capacity >> cpu.capacity)) return std::vector<SourceCpu>{};
        }
        return cpus;
    }();
    cpu_set_t allowed;
    return sched_getaffinity(0, sizeof(allowed), &allowed) == 0 &&
        select_source_cpu_class(topology, allowed, selected);
}

}  // namespace armport_function
#endif
