#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <set>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace {
constexpr size_t kGranule = UINT32_C(0x00010000);
constexpr size_t kMaxFailureSamples = 8U;

struct RangeSegment {
    uintptr_t start;
    uintptr_t end;
};

constexpr std::array<RangeSegment, 2> kRangeSegments{{
    {UINT32_C(0x00010000), UINT32_C(0x01000000)},
    {UINT32_C(0x10000000), UINT32_C(0x2c000000)},
}};

bool read_cpuinfo(std::string* cpu_part, std::vector<std::string>* features) {
    FILE* input = fopen("/proc/cpuinfo", "re");
    if (input == nullptr) return false;
    char* line = nullptr;
    size_t capacity = 0U;
    std::set<std::string> unique_features;
    while (getline(&line, &capacity, input) >= 0) {
        char* separator = strchr(line, ':');
        if (separator == nullptr) continue;
        *separator = '\0';
        char* value = separator + 1;
        while (*value == ' ' || *value == '\t') ++value;
        value[strcspn(value, "\r\n")] = '\0';
        std::string key(line);
        while (!key.empty() && (key.back() == ' ' || key.back() == '\t')) key.pop_back();
        if (key == "CPU part" && cpu_part->empty()) *cpu_part = value;
        if (key == "Features" && unique_features.empty()) {
            char* save = nullptr;
            for (char* token = strtok_r(value, " \t", &save); token != nullptr;
                 token = strtok_r(nullptr, " \t", &save)) unique_features.insert(token);
        }
    }
    free(line);
    fclose(input);
    features->assign(unique_features.begin(), unique_features.end());
    return !cpu_part->empty() && !features->empty();
}

uint32_t initial_fpscr() {
    uint32_t value = 0U;
    asm volatile("vmrs %0, fpscr" : "=r"(value));
    return value;
}

struct RangeResult {
    uint32_t checked = 0U;
    uint32_t unmappable = 0U;
    bool reservation_succeeded = false;
    bool fixed_noreplace_supported = false;
    int reservation_errno = 0;
    std::array<uint32_t, kMaxFailureSamples> sample_starts{};
    std::array<int, kMaxFailureSamples> sample_errnos{};
    size_t sample_count = 0U;
};

uint32_t expected_regions() {
    uint32_t result = 0U;
    for (const RangeSegment& segment : kRangeSegments) {
        result += static_cast<uint32_t>((segment.end - segment.start) / kGranule);
    }
    return result;
}

bool supports_map_fixed_noreplace() {
    void* occupied = mmap(nullptr, kGranule, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (occupied == MAP_FAILED) return false;
    errno = 0;
    void* duplicate = mmap(occupied, kGranule, PROT_NONE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    const bool supported = duplicate == MAP_FAILED && errno == EEXIST;
    if (duplicate != MAP_FAILED) munmap(duplicate, kGranule);
    munmap(occupied, kGranule);
    return supported;
}

void* reserve_exact(uintptr_t address, size_t size, bool fixed_noreplace, int* failure_errno) {
    errno = 0;
    const int flags = MAP_PRIVATE | MAP_ANONYMOUS |
                      (fixed_noreplace ? MAP_FIXED_NOREPLACE : 0);
    void* mapped = mmap(reinterpret_cast<void*>(address), size, PROT_NONE, flags, -1, 0);
    if (mapped != MAP_FAILED && reinterpret_cast<uintptr_t>(mapped) == address) return mapped;
    *failure_errno = mapped == MAP_FAILED ? errno : 0;
    if (mapped != MAP_FAILED) munmap(mapped, size);
    return MAP_FAILED;
}

RangeResult probe_range() {
    RangeResult result;
    result.fixed_noreplace_supported = supports_map_fixed_noreplace();
    std::array<void*, kRangeSegments.size()> reservations{};
    reservations.fill(MAP_FAILED);

    // This must run before any heap-allocating probe work.  Reserving a vector
    // of successful mappings here can place the vector's own heap pages inside
    // the range and then misreport those probe-created pages as device
    // collisions.  Older Android kernels ignore MAP_FIXED_NOREPLACE; on those
    // kernels an ordinary non-destructive hint is safe in this fresh,
    // single-threaded child only when mmap returns the exact requested start.
    bool all_reserved = true;
    for (size_t index = 0; index < kRangeSegments.size(); ++index) {
        const RangeSegment& segment = kRangeSegments[index];
        reservations[index] = reserve_exact(
            segment.start, segment.end - segment.start,
            result.fixed_noreplace_supported, &result.reservation_errno);
        if (reservations[index] == MAP_FAILED) {
            all_reserved = false;
            break;
        }
    }
    for (size_t index = 0; index < kRangeSegments.size(); ++index) {
        if (reservations[index] != MAP_FAILED) {
            munmap(reservations[index], kRangeSegments[index].end - kRangeSegments[index].start);
        }
    }
    if (all_reserved) {
        result.checked = expected_regions();
        result.reservation_succeeded = true;
        return result;
    }

    // Keep failure evidence compact while distinguishing a real occupied
    // region from a whole-segment reservation failure.
    // Successful diagnostic mappings are released immediately, so the probe
    // cannot collide with itself as it advances through the range.
    for (const RangeSegment& segment : kRangeSegments) {
        for (uintptr_t address = segment.start; address < segment.end; address += kGranule) {
            ++result.checked;
            int failure_errno = 0;
            void* mapped = reserve_exact(address, kGranule, result.fixed_noreplace_supported,
                                         &failure_errno);
            if (mapped == MAP_FAILED) {
                if (result.sample_count < kMaxFailureSamples) {
                    result.sample_starts[result.sample_count] = static_cast<uint32_t>(address);
                    result.sample_errnos[result.sample_count] = failure_errno;
                    ++result.sample_count;
                }
                ++result.unmappable;
            } else {
                munmap(mapped, kGranule);
            }
        }
    }
    return result;
}

void print_json_string(const std::string& value) {
    putchar('"');
    for (unsigned char character : value) {
        if (character == '"' || character == '\\') putchar('\\');
        if (character >= 0x20U && character < 0x7fU) putchar(character);
    }
    putchar('"');
}
}  // namespace

int main() {
#if !defined(__arm__) || __SIZEOF_POINTER__ != 4
    return 64;
#endif
    const uint32_t fpscr = initial_fpscr();
    const RangeResult range = probe_range();
    std::string cpu_part;
    std::vector<std::string> features;
    const bool cpuinfo_ok = read_cpuinfo(&cpu_part, &features);
    const uint32_t expected = expected_regions();
    const bool range_ok = range.reservation_succeeded && range.checked == expected &&
                          range.unmappable == 0U;
    const bool ready = cpuinfo_ok && range_ok;

    printf("{\"cpu_features\":[");
    for (size_t index = 0; index < features.size(); ++index) {
        if (index != 0U) putchar(',');
        print_json_string(features[index]);
    }
    printf("],\"cpu_part\":");
    if (cpu_part.empty()) printf("null"); else print_json_string(cpu_part);
    printf(",\"device_reproducible_range\":{\"granule\":%zu,\"mapping_mode\":\"%s\","
           "\"regions_checked\":%u,\"reservation_errno\":%d,\"segments\":[",
           kGranule, range.fixed_noreplace_supported ? "fixed_noreplace" : "verified_hint",
           range.checked, range.reservation_errno);
    for (size_t index = 0; index < kRangeSegments.size(); ++index) {
        if (index != 0U) putchar(',');
        printf("{\"end\":%lu,\"start\":%lu}",
               static_cast<unsigned long>(kRangeSegments[index].end),
               static_cast<unsigned long>(kRangeSegments[index].start));
    }
    printf("],\"status\":\"%s\",\"unmappable_region_count\":%u,"
           "\"unmappable_region_samples\":[",
           range_ok ? "fully_mappable" : "not_mappable", range.unmappable);
    for (size_t index = 0; index < range.sample_count; ++index) {
        if (index != 0U) putchar(',');
        printf("{\"errno\":%d,\"start\":%u}", range.sample_errnos[index],
               range.sample_starts[index]);
    }
    printf("]},\"fresh_process\":true,\"initial_fpscr\":%u,"
           "\"obb_present\":null,\"reason_codes\":[",
           fpscr);
    bool emitted_reason = false;
    if (!cpuinfo_ok) {
        printf("\"CPUINFO_UNAVAILABLE\"");
        emitted_reason = true;
    }
    if (!range_ok) {
        if (emitted_reason) putchar(',');
        printf("\"%s\"", range.unmappable == 0U
               ? "DEVICE_RANGE_RESERVATION_FAILED" : "DEVICE_RANGE_COLLISION");
    }
    printf("],\"schema\":\"armport_sr_arm32_probe_v1\",\"status\":\"%s\"}",
           ready ? "ready" : "failed");
    return fflush(stdout) == 0 ? 0 : 74;
}
