// Host measurement of the production record accessor across callback helpers.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "modframework/thread_state.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <initializer_list>
#include <link.h>
#include <sched.h>
#include <thread>
#include <time.h>

namespace {
struct alignas(64) Value { unsigned long initial = 0x2468ace0UL; void* pointer = nullptr; };
struct Record {
    Value values[8];
    Record() noexcept {
        for (unsigned i = 0; i < 8; ++i) values[i].pointer = reinterpret_cast<void*>(i + 1UL);
    }
};
using Read = void* (*)(unsigned);
Read emulated_read, native_read;
Record plain_record;

__attribute__((noinline)) void* read_record(const Record& record, unsigned index) {
    // Keep the same observable helper calls as the separately compiled probes.
    // This emits no instruction, but prevents interprocedural hoisting/CSE.
    asm volatile("" ::: "memory");
    return record.values[index].pointer;
}
std::uintptr_t emulated(unsigned count) {
    std::uintptr_t sum = 0;
    for (unsigned i = 0; i < count; ++i) sum += reinterpret_cast<std::uintptr_t>(emulated_read(i & 7));
    return sum;
}
std::uintptr_t native(unsigned count) {
    std::uintptr_t sum = 0;
    for (unsigned i = 0; i < count; ++i) sum += reinterpret_cast<std::uintptr_t>(native_read(i & 7));
    return sum;
}
std::uintptr_t records(unsigned count) {
    auto& state = modframework::thread_state<Record>();
    std::uintptr_t sum = 0;
    for (unsigned i = 0; i < count; ++i) sum += reinterpret_cast<std::uintptr_t>(read_record(state, i & 7));
    return sum;
}
std::uintptr_t control(unsigned count) {
    std::uintptr_t sum = 0;
    for (unsigned i = 0; i < count; ++i) sum += reinterpret_cast<std::uintptr_t>(read_record(plain_record, i & 7));
    return sum;
}
std::uint64_t now() {
    timespec time{};
    assert(clock_gettime(CLOCK_MONOTONIC_RAW, &time) == 0);
    return static_cast<std::uint64_t>(time.tv_sec) * 1000000000UL + time.tv_nsec;
}

void measure(unsigned long rounds, unsigned passes) {
    cpu_set_t available;
    assert(sched_getaffinity(0, sizeof(available), &available) == 0);
    unsigned cpu = 0;
    while (!CPU_ISSET(cpu, &available)) ++cpu;
    cpu_set_t selected;
    CPU_ZERO(&selected);
    CPU_SET(cpu, &selected);
    assert(sched_setaffinity(0, sizeof(selected), &selected) == 0);
    void* libraries[2];
    Read* readers[] = {&emulated_read, &native_read};
    const char* names[] = {"./emulated.so", "./native.so"};
    for (unsigned i = 0; i < 2; ++i) {
        libraries[i] = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
        assert(libraries[i]);
        if (i == 1) {
            void* allocated = reinterpret_cast<void*>(1);
            assert(dlinfo(libraries[i], RTLD_DI_TLS_DATA, &allocated) == 0 && !allocated);
        }
        auto address = reinterpret_cast<void* (*)(unsigned)>(dlsym(libraries[i], "probe_address"));
        *readers[i] = reinterpret_cast<Read>(dlsym(libraries[i], "probe_read"));
        assert(address && *readers[i]);
        for (unsigned field = 0; field < 8; ++field) {
            auto* value = static_cast<Value*>(address(field));
            assert(value->initial == 0x2468ace0UL && !value->pointer);
            value->pointer = reinterpret_cast<void*>(field + 1UL);
        }
    }
    struct Method { const char* name; std::uintptr_t (*call)(unsigned); };
    const Method methods[] = {{"control", control}, {"emutls", emulated},
                              {"native_tls", native}, {"record", records}};
    std::printf("host_record_bench cpu=%u api_fixture=%d rounds=%lu passes=%u units=ns/callback\n",
                cpu, std::atoi(std::getenv("TEST_DEVICE_API")), rounds, passes);
    for (unsigned fields : {1U, 4U, 8U, 16U}) {
        const auto expected = control(fields);
        for (unsigned pass = 0; pass < passes; ++pass) {
            for (unsigned step = 0; step < 4; ++step) {
                const auto& method = methods[(step + pass) % 4];
                std::uintptr_t warm = 0;
                for (unsigned i = 0; i < 10000; ++i) warm += method.call(fields);
                assert(warm == expected * 10000);
                std::uintptr_t sum = 0;
                const auto start = now();
                for (unsigned long i = 0; i < rounds; ++i) sum += method.call(fields);
                const auto elapsed = now() - start;
                assert(sum == expected * rounds);
                std::printf("sample fields=%u pass=%u method=%s ns=%.3f\n", fields, pass,
                            method.name, static_cast<double>(elapsed) / rounds);
            }
        }
    }
    void* helper = dlopen("libthreadbooster.so", RTLD_NOW | RTLD_NOLOAD);
    assert((helper != nullptr) == (std::atoi(std::getenv("TEST_DEVICE_API")) >= 29));
    std::puts("record_bench=PASS checksums=PASS dynamic_native_tls=PASS");
}
}  // namespace

extern "C" int android_get_device_api_level() { return std::atoi(std::getenv("TEST_DEVICE_API")); }
int main(int argc, char** argv) {
    assert(argc == 3);
    const unsigned long rounds = std::strtoul(argv[1], nullptr, 10);
    const unsigned passes = static_cast<unsigned>(std::strtoul(argv[2], nullptr, 10));
    assert(rounds >= 1000 && passes >= 3);
    std::thread([=] { measure(rounds, passes); }).join();
}
