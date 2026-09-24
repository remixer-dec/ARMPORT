#include "armport_fixture.h"
#include "fixture_build_manifest.h"
#include "sha256.h"

#include <android/dlext.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
constexpr uint32_t kProbeOk = 0x31425041U;
constexpr uint8_t kSourceBytes[8] = {0x01,0x00,0x80,0xe2,0x1e,0xff,0x2f,0xe1};
constexpr uint8_t kSentinelBytes[4] = {0xf0,0x00,0xf0,0xe7};
constexpr char kFixtureEntrySymbol[] = "armport_fixture_entry_v1";
constexpr char kMismatchedFixtureEntrySymbol[] = "armport_fixture_entry_v0";

volatile uint32_t g_constructor_count = 0U;
uint32_t g_global_state = ARMPORT_ISOLATION_GLOBAL_INITIAL;
thread_local uint32_t g_tls_state = ARMPORT_ISOLATION_TLS_INITIAL;
uint32_t g_memory_state[4] = {
    ARMPORT_ISOLATION_MEMORY_0,
    ARMPORT_ISOLATION_MEMORY_1,
    ARMPORT_ISOLATION_MEMORY_2,
    ARMPORT_ISOLATION_MEMORY_3,
};
int g_intentionally_leaked_descriptor = -1;

__attribute__((constructor)) void record_helper_constructor() {
    ++g_constructor_count;
}

struct LoadedFixture {
    void* handle = nullptr;
    ArmportFixtureEntryV1 entry = nullptr;
    uint32_t source_address = 0;
    uint32_t return_address = 0;
};

enum LoadStatus {
    kLoadOk,
    kLoadBindingInvalid,
    kLoadLoaderFailed,
};

bool helper_isolation_state_is_initial() {
    const uint32_t expected_memory[4] = {
        ARMPORT_ISOLATION_MEMORY_0,
        ARMPORT_ISOLATION_MEMORY_1,
        ARMPORT_ISOLATION_MEMORY_2,
        ARMPORT_ISOLATION_MEMORY_3,
    };
    return g_constructor_count == 1U &&
        g_global_state == ARMPORT_ISOLATION_GLOBAL_INITIAL &&
        g_tls_state == ARMPORT_ISOLATION_TLS_INITIAL &&
        memcmp(g_memory_state, expected_memory, sizeof(expected_memory)) == 0 &&
        g_intentionally_leaked_descriptor < 0;
}

bool open_descriptor_mask(uint64_t* result) {
    if (result == nullptr) return false;
    DIR* directory = opendir("/proc/self/fd");
    if (directory == nullptr) return false;
    const int own_descriptor = dirfd(directory);
    uint64_t mask = 0U;
    bool valid = own_descriptor >= 0;
    while (valid) {
        errno = 0;
        dirent* entry = readdir(directory);
        if (entry == nullptr) {
            valid = errno == 0;
            break;
        }
        char* end = nullptr;
        errno = 0;
        const long descriptor = strtol(entry->d_name, &end, 10);
        if (errno != 0 || end == entry->d_name || *end != '\0' || descriptor < 0) continue;
        if (static_cast<int>(descriptor) == own_descriptor) continue;
        if (descriptor > 63) {
            valid = false;
            break;
        }
        mask |= UINT64_C(1) << static_cast<unsigned>(descriptor);
    }
    if (closedir(directory) != 0) valid = false;
    if (!valid || (mask & UINT64_C(3)) != UINT64_C(3)) return false;
    *result = mask;
    return true;
}

bool fill_isolation_audit(uint64_t descriptors_before_load,
                          uint64_t descriptors_after_load,
                          ArmportChildIsolationAuditV1* audit) {
    if (audit == nullptr || !helper_isolation_state_is_initial() ||
        descriptors_before_load != descriptors_after_load) return false;
    memset(audit, 0, sizeof(*audit));
    audit->magic = ARMPORT_CHILD_ISOLATION_MAGIC;
    audit->version = ARMPORT_CHILD_ISOLATION_VERSION;
    audit->struct_size = sizeof(*audit);
    audit->constructor_count = g_constructor_count;
    audit->global_state = g_global_state;
    audit->tls_state = g_tls_state;
    memcpy(audit->memory_words, g_memory_state, sizeof(audit->memory_words));
    audit->descriptor_mask_before_load[0] = static_cast<uint32_t>(descriptors_before_load);
    audit->descriptor_mask_before_load[1] = static_cast<uint32_t>(descriptors_before_load >> 32U);
    audit->descriptor_mask_after_load[0] = static_cast<uint32_t>(descriptors_after_load);
    audit->descriptor_mask_after_load[1] = static_cast<uint32_t>(descriptors_after_load >> 32U);
    return true;
}

bool contaminate_helper_isolation_state() {
    g_global_state = UINT32_C(0xfedcba98);
    g_tls_state = UINT32_C(0x89abcdef);
    for (uint32_t& word : g_memory_state) word ^= UINT32_C(0xffffffff);
    g_intentionally_leaked_descriptor = open("/dev/null", O_RDONLY | O_CLOEXEC);
    return g_intentionally_leaked_descriptor >= 0 &&
        g_global_state != ARMPORT_ISOLATION_GLOBAL_INITIAL &&
        g_tls_state != ARMPORT_ISOLATION_TLS_INITIAL &&
        g_memory_state[0] != ARMPORT_ISOLATION_MEMORY_0;
}

bool read_all(int fd, void* destination, size_t size) {
    auto* bytes = static_cast<uint8_t*>(destination);
    while (size != 0U) {
        const ssize_t count = read(fd, bytes, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        bytes += count;
        size -= static_cast<size_t>(count);
    }
    uint8_t extra = 0;
    for (;;) {
        const ssize_t count = read(fd, &extra, 1U);
        if (count < 0 && errno == EINTR) continue;
        return count == 0;
    }
}

bool write_all(int fd, const void* source, size_t size) {
    const auto* bytes = static_cast<const uint8_t*>(source);
    while (size != 0U) {
        const ssize_t count = write(fd, bytes, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        bytes += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

int open_verified_file(const char* path) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat status {};
    bool valid = fstat(fd, &status) == 0 && S_ISREG(status.st_mode) &&
        static_cast<uint64_t>(status.st_size) == ARMPORT_FIXTURE_FILE_SIZE;
    ArmportSha256 hash;
    armport_sha256_init(&hash);
    uint8_t buffer[8192];
    while (valid) {
        const ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { valid = false; break; }
        if (count == 0) break;
        armport_sha256_update(&hash, buffer, static_cast<size_t>(count));
    }
    uint8_t digest[32];
    armport_sha256_finish(&hash, digest);
    if (!valid || memcmp(digest, ARMPORT_FIXTURE_SHA256, sizeof(digest)) != 0 ||
        lseek(fd, 0, SEEK_SET) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

struct ExecutableRangeQuery {
    uintptr_t image_base;
    uintptr_t address;
    size_t size;
    bool accepted;
};

int find_executable_range(dl_phdr_info* info, size_t, void* raw_query) {
    auto* query = static_cast<ExecutableRangeQuery*>(raw_query);
    if (static_cast<uintptr_t>(info->dlpi_addr) != query->image_base) return 0;
    if (query->address > UINTPTR_MAX - query->size) return 1;
    const uintptr_t requested_end = query->address + query->size;
    for (ElfW(Half) index = 0; index < info->dlpi_phnum; ++index) {
        const ElfW(Phdr)& header = info->dlpi_phdr[index];
        if (header.p_type != PT_LOAD || header.p_vaddr > UINTPTR_MAX - query->image_base) continue;
        const uintptr_t start = query->image_base + header.p_vaddr;
        if (header.p_memsz > UINTPTR_MAX - start) continue;
        const uintptr_t end = start + header.p_memsz;
        if (query->address >= start && requested_end <= end &&
            (header.p_flags & (PF_R | PF_X)) == (PF_R | PF_X) && (header.p_flags & PF_W) == 0) {
            query->accepted = true;
            return 1;
        }
    }
    return 1;
}

bool checked_image_address(uintptr_t base, uintptr_t offset, uint32_t* result) {
    if (offset > UINTPTR_MAX - base) return false;
    const uintptr_t address = base + offset;
    if (address > UINT32_MAX) return false;
    *result = static_cast<uint32_t>(address);
    return true;
}

LoadStatus load_verified_fixture(const char* path, const char* expected_entry_symbol,
                                 uint32_t expected_abi_version, LoadedFixture* result) {
    const int fixture_fd = open_verified_file(path);
    if (fixture_fd < 0) return kLoadBindingInvalid;
    if (expected_abi_version != ARMPORT_FIXTURE_ABI_VERSION) {
        close(fixture_fd);
        return kLoadBindingInvalid;
    }
    android_dlextinfo loader_info {};
    loader_info.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
    loader_info.library_fd = fixture_fd;
    void* handle = android_dlopen_ext(path, RTLD_NOW | RTLD_LOCAL, &loader_info);
    close(fixture_fd);
    if (handle == nullptr) return kLoadLoaderFailed;
    void* raw_entry = dlsym(handle, expected_entry_symbol);
    Dl_info info {};
    uint32_t source = 0;
    uint32_t sentinel = 0;
    const bool addresses = raw_entry != nullptr && dladdr(raw_entry, &info) != 0 && info.dli_fbase != nullptr &&
        static_cast<uintptr_t>(reinterpret_cast<uintptr_t>(raw_entry) - reinterpret_cast<uintptr_t>(info.dli_fbase)) ==
            ARMPORT_FIXTURE_ENTRY_VADDR &&
        checked_image_address(reinterpret_cast<uintptr_t>(info.dli_fbase), ARMPORT_FIXTURE_SOURCE_VADDR, &source) &&
        checked_image_address(reinterpret_cast<uintptr_t>(info.dli_fbase), ARMPORT_FIXTURE_SENTINEL_VADDR, &sentinel);
    ExecutableRangeQuery source_query {reinterpret_cast<uintptr_t>(info.dli_fbase), source, sizeof(kSourceBytes), false};
    ExecutableRangeQuery sentinel_query {reinterpret_cast<uintptr_t>(info.dli_fbase), sentinel, sizeof(kSentinelBytes), false};
    const bool valid = addresses &&
        memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(source)), kSourceBytes, sizeof(kSourceBytes)) == 0 &&
        memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(sentinel)), kSentinelBytes, sizeof(kSentinelBytes)) == 0 &&
        dl_iterate_phdr(find_executable_range, &source_query) >= 0 && source_query.accepted &&
        dl_iterate_phdr(find_executable_range, &sentinel_query) >= 0 && sentinel_query.accepted;
    if (!valid) {
        dlclose(handle);
        return kLoadBindingInvalid;
    }
    result->handle = handle;
    result->entry = reinterpret_cast<ArmportFixtureEntryV1>(raw_entry);
    result->source_address = source;
    result->return_address = sentinel;
    return kLoadOk;
}

ArmportChildResultV1 initial_result(int32_t status) {
    ArmportChildResultV1 result {};
    result.magic = ARMPORT_CHILD_RESULT_MAGIC;
    result.version = ARMPORT_CHILD_RESULT_VERSION;
    result.struct_size = sizeof(result);
    result.status = status;
    return result;
}

bool valid_fixture_output(const ArmportFixtureInputV1& input,
                          const ArmportFixtureOutputV1& output,
                          const LoadedFixture& fixture) {
    if (output.magic != ARMPORT_FIXTURE_OUTPUT_MAGIC ||
        output.abi_version != ARMPORT_FIXTURE_ABI_VERSION ||
        output.struct_size != sizeof(output) || output.status != ARMPORT_FIXTURE_OK ||
        output.native_entry_address != fixture.source_address ||
        output.native_exit_address != fixture.return_address ||
        output.native_stack_pointer == 0U || output.stack_size != input.stack_size ||
        output.instruction_count != 2U || output.instruction_count > input.instruction_limit ||
        output.memory_region_count != 0U || output.completed_effect_count != 0U ||
        output.failure_detail != 0U || output.nzcv != input.nzcv ||
        output.registers[0] != input.registers[0] + 1U ||
        memcmp(output.registers + 1, input.registers + 1, sizeof(uint32_t) * 12U) != 0 ||
        memcmp(output.stack_bytes, input.stack_bytes, input.stack_size) != 0) return false;
    return true;
}

bool probe_capture(const LoadedFixture& fixture) {
    ArmportFixtureInputV1 input {};
    input.magic = ARMPORT_FIXTURE_INPUT_MAGIC;
    input.abi_version = ARMPORT_FIXTURE_ABI_VERSION;
    input.struct_size = sizeof(input);
    for (size_t index = 0; index < 13U; ++index) {
        input.registers[index] = 0x10203040U + static_cast<uint32_t>(index) * 0x01010101U;
    }
    input.registers[0] = UINT32_MAX;
    input.nzcv = 0xAU;
    input.logical_stack_pointer = 0x401000U;
    input.stack_size = ARMPORT_FIXTURE_MAX_STACK_BYTES;
    input.instruction_limit = 2U;
    input.native_source_address = fixture.source_address;
    input.native_return_address = fixture.return_address;
    for (size_t index = 0; index < sizeof(input.stack_bytes); ++index) {
        input.stack_bytes[index] = static_cast<uint8_t>(index * 17U + 3U);
    }
    ArmportFixtureOutputV1 output {};
    if (fixture.entry(&input, &output) != ARMPORT_FIXTURE_OK ||
        !valid_fixture_output(input, output, fixture)) return false;
    ArmportFixtureOutputV1 repeated {};
    return fixture.entry(&input, &repeated) == ARMPORT_FIXTURE_CAPTURE_FAILED &&
        repeated.status == ARMPORT_FIXTURE_CAPTURE_FAILED && repeated.failure_detail == 8U;
}
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const bool selftest_fail = strcmp(argv[1], "--selftest-fail") == 0;
    const bool selftest_crash = strcmp(argv[1], "--selftest-crash") == 0;
    const bool selftest_hang = strcmp(argv[1], "--selftest-hang") == 0;
    const bool probe = strcmp(argv[1], "--probe") == 0;
    const bool entry_mismatch_probe = strcmp(argv[1], "--probe-entry-mismatch") == 0;
    const bool abi_mismatch_probe = strcmp(argv[1], "--probe-abi-mismatch") == 0;
    const bool execute = strcmp(argv[1], "--execute") == 0;
    const bool execute_isolation_success =
        strcmp(argv[1], "--execute-isolation-success") == 0;
    const bool abnormal = selftest_fail || selftest_crash || selftest_hang;
    if (!probe && !entry_mismatch_probe && !abi_mismatch_probe && !execute &&
        !execute_isolation_success && !abnormal) return 2;

    uint64_t descriptor_mask_before_load = 0U;
    if (!open_descriptor_mask(&descriptor_mask_before_load) ||
        !helper_isolation_state_is_initial()) return 7;
    const char* expected_entry_symbol = entry_mismatch_probe
        ? kMismatchedFixtureEntrySymbol : kFixtureEntrySymbol;
    const uint32_t expected_abi_version = abi_mismatch_probe
        ? ARMPORT_FIXTURE_ABI_VERSION + 1U : ARMPORT_FIXTURE_ABI_VERSION;
    LoadedFixture fixture;
    const LoadStatus load_status = load_verified_fixture(
        argv[2], expected_entry_symbol, expected_abi_version, &fixture);
    if (load_status != kLoadOk) {
        if (execute || execute_isolation_success) {
            const ArmportChildResultV1 result = initial_result(
                load_status == kLoadLoaderFailed ? ARMPORT_CHILD_LOADER_FAILED : ARMPORT_CHILD_BINDING_INVALID);
            return write_all(STDOUT_FILENO, &result, sizeof(result)) ? 0 : 4;
        }
        return load_status == kLoadLoaderFailed ? 4 : 3;
    }
    uint64_t descriptor_mask_after_load = 0U;
    ArmportChildIsolationAuditV1 isolation {};
    if (!open_descriptor_mask(&descriptor_mask_after_load) || !fill_isolation_audit(
            descriptor_mask_before_load, descriptor_mask_after_load, &isolation)) {
        dlclose(fixture.handle);
        if (execute || execute_isolation_success) {
            const ArmportChildResultV1 result = initial_result(ARMPORT_CHILD_ISOLATION_INVALID);
            return write_all(STDOUT_FILENO, &result, sizeof(result)) ? 0 : 4;
        }
        return 7;
    }

    if (abnormal) {
        if (!probe_capture(fixture)) {
            dlclose(fixture.handle);
            return 5;
        }
        if (!contaminate_helper_isolation_state()) {
            dlclose(fixture.handle);
            return 7;
        }
        if (selftest_fail) return 70;
        if (selftest_crash) {
            kill(getpid(), SIGKILL);
            return 71;
        }
        for (;;) pause();
    }
    if (probe || entry_mismatch_probe || abi_mismatch_probe) {
        const bool captured = probe_capture(fixture);
        if (!captured) {
            dlclose(fixture.handle);
            return 5;
        }
        const bool written = write_all(STDOUT_FILENO, &kProbeOk, sizeof(kProbeOk));
        dlclose(fixture.handle);
        return written ? 0 : 6;
    }

    ArmportFixtureInputV1 input {};
    ArmportChildResultV1 result = initial_result(ARMPORT_CHILD_INPUT_INVALID);
    result.isolation = isolation;
    if (!read_all(STDIN_FILENO, &input, sizeof(input)) ||
        input.native_source_address != 0U || input.native_return_address != 0U) {
        write_all(STDOUT_FILENO, &result, sizeof(result));
        dlclose(fixture.handle);
        return 0;
    }
    input.native_source_address = fixture.source_address;
    input.native_return_address = fixture.return_address;
    const int status = fixture.entry(&input, &result.output);
    result.status = status == ARMPORT_FIXTURE_OK ? ARMPORT_CHILD_OK : ARMPORT_CHILD_ENTRY_FAILED;
    if (status == ARMPORT_FIXTURE_OK && !valid_fixture_output(input, result.output, fixture)) {
        result.status = ARMPORT_CHILD_OUTPUT_INVALID;
    }
    if (result.status == ARMPORT_CHILD_OK) {
        ArmportFixtureOutputV1 repeated {};
        if (fixture.entry(&input, &repeated) != ARMPORT_FIXTURE_CAPTURE_FAILED ||
            repeated.status != ARMPORT_FIXTURE_CAPTURE_FAILED || repeated.failure_detail != 8U) {
            result.status = ARMPORT_CHILD_ISOLATION_INVALID;
        }
    }
    if (execute_isolation_success && result.status == ARMPORT_CHILD_OK) {
        // Leave every mutable helper category dirty, including one descriptor,
        // before returning a valid A result. The next B must still start from
        // the exact audit baseline in a separately execed helper.
        if (!contaminate_helper_isolation_state()) {
            result.status = ARMPORT_CHILD_ISOLATION_INVALID;
        }
    }
    const bool written = write_all(STDOUT_FILENO, &result, sizeof(result));
    dlclose(fixture.handle);
    return written ? 0 : 5;
}
