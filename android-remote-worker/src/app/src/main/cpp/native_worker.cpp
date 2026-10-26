#include <jni.h>
#include "armport_fixture.h"
#include "child_descriptors.h"
#include "fixture_build_manifest.h"
#include "function_batch_abi.h"
#include "function_cpu_affinity.h"
#include "instance_oracle_abi.h"
#include "loader_oracle_abi.h"
#include "support_oracle_abi.h"
#include "sha256.h"

#include <array>
#include <chrono>
#include <cstdio>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <new>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {
constexpr uint32_t kMaxStackBytes = ARMPORT_FIXTURE_MAX_STACK_BYTES;
constexpr uint32_t kProbeOk = 0x31425041U;
constexpr int kTimeout = -10;
constexpr int kCancelled = -11;
constexpr int kIncomplete = -12;
constexpr int kCrash = -14;
constexpr int kControlledFailure = -15;
constexpr int kRestartQualificationTimeoutMs = 5 * 60 * 1000;

struct NativeInput { ArmportFixtureInputV1 state{}; };

struct ChildLifecycleAudit {
    std::mutex lock;
    uint64_t started = 0U;
    uint64_t active = 0U;
    uint64_t reaped = 0U;
    uint64_t cancelled_reaped = 0U;
    uint64_t timed_out_reaped = 0U;
    uint64_t crashed_reaped = 0U;
    uint64_t controlled_failed_reaped = 0U;
    uint64_t isolation_audited = 0U;
    uint64_t isolation_rejected = 0U;
};

ChildLifecycleAudit g_child_lifecycle;

void record_child_started() {
    const std::lock_guard<std::mutex> guard(g_child_lifecycle.lock);
    ++g_child_lifecycle.started;
    ++g_child_lifecycle.active;
}

void record_child_reaped(int status) {
    const std::lock_guard<std::mutex> guard(g_child_lifecycle.lock);
    if (g_child_lifecycle.active == 0U) return;
    --g_child_lifecycle.active;
    ++g_child_lifecycle.reaped;
    if (status == kCancelled) ++g_child_lifecycle.cancelled_reaped;
    if (status == kTimeout) ++g_child_lifecycle.timed_out_reaped;
    if (status == kCrash) ++g_child_lifecycle.crashed_reaped;
    if (status == kControlledFailure) ++g_child_lifecycle.controlled_failed_reaped;
}

void record_isolation_audit(bool accepted) {
    const std::lock_guard<std::mutex> guard(g_child_lifecycle.lock);
    if (accepted) ++g_child_lifecycle.isolation_audited;
    else ++g_child_lifecycle.isolation_rejected;
}

bool valid_isolation_audit(const ArmportChildIsolationAuditV1& audit) {
    const uint32_t expected_memory[4] = {
        ARMPORT_ISOLATION_MEMORY_0,
        ARMPORT_ISOLATION_MEMORY_1,
        ARMPORT_ISOLATION_MEMORY_2,
        ARMPORT_ISOLATION_MEMORY_3,
    };
    const uint64_t descriptors_before =
        static_cast<uint64_t>(audit.descriptor_mask_before_load[0]) |
        static_cast<uint64_t>(audit.descriptor_mask_before_load[1]) << 32U;
    const uint64_t descriptors_after =
        static_cast<uint64_t>(audit.descriptor_mask_after_load[0]) |
        static_cast<uint64_t>(audit.descriptor_mask_after_load[1]) << 32U;
    return audit.magic == ARMPORT_CHILD_ISOLATION_MAGIC &&
        audit.version == ARMPORT_CHILD_ISOLATION_VERSION &&
        audit.struct_size == sizeof(audit) && audit.constructor_count == 1U &&
        audit.global_state == ARMPORT_ISOLATION_GLOBAL_INITIAL &&
        audit.tls_state == ARMPORT_ISOLATION_TLS_INITIAL &&
        memcmp(audit.memory_words, expected_memory, sizeof(expected_memory)) == 0 &&
        (descriptors_before & UINT64_C(3)) == UINT64_C(3) &&
        descriptors_before == descriptors_after;
}

bool decode_input(const uint8_t* bytes, size_t length, NativeInput* result) {
    constexpr size_t kHeader = 4U + 4U + 13U * 4U + 4U + 4U + 4U + 4U;
    if (bytes == nullptr || result == nullptr || length < kHeader ||
        memcmp(bytes, "AR32", 4U) != 0) return false;
    auto read_u32 = [&bytes](size_t* offset, uint32_t* value) {
        memcpy(value, bytes + *offset, sizeof(*value));
        *offset += sizeof(*value);
    };
    size_t offset = 4U;
    uint32_t version = 0U;
    read_u32(&offset, &version);
    if (version != ARMPORT_FIXTURE_ABI_VERSION) return false;
    ArmportFixtureInputV1& state = result->state;
    state.magic = ARMPORT_FIXTURE_INPUT_MAGIC;
    state.abi_version = ARMPORT_FIXTURE_ABI_VERSION;
    state.struct_size = sizeof(state);
    for (uint32_t& value : state.registers) read_u32(&offset, &value);
    read_u32(&offset, &state.nzcv);
    read_u32(&offset, &state.logical_stack_pointer);
    read_u32(&offset, &state.stack_size);
    read_u32(&offset, &state.instruction_limit);
    if (state.stack_size != kMaxStackBytes || length != kHeader + state.stack_size ||
        state.nzcv > 0xFU || state.logical_stack_pointer < state.stack_size ||
        (state.logical_stack_pointer & 0xfffU) != 0U || state.instruction_limit < 2U) return false;
    memcpy(state.stack_bytes, bytes + offset, state.stack_size);
    return true;
}

bool write_all(int fd, const void* source, size_t length) {
    const auto* bytes = static_cast<const uint8_t*>(source);
    while (length != 0U) {
        const ssize_t written = write(fd, bytes, length);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return false;
        bytes += written;
        length -= static_cast<size_t>(written);
    }
    return true;
}

std::string helper_path(const char* fixture_path) {
    const std::string path(fixture_path == nullptr ? "" : fixture_path);
    const size_t separator = path.find_last_of('/');
    if (separator == std::string::npos) return {};
    return path.substr(0, separator + 1U) + "libarmport_worker_child.so";
}

std::string sibling_path(const char* fixture_path, const char* name) {
    const std::string path(fixture_path == nullptr ? "" : fixture_path);
    const size_t separator = path.find_last_of('/');
    if (separator == std::string::npos || name == nullptr || strchr(name, '/') != nullptr) return {};
    return path.substr(0, separator + 1U) + name;
}

pid_t spawn_sibling(const char* fixture_path, const char* name,
                    int input_fd, int output_fd, const cpu_set_t* source_cpus = nullptr) {
    const std::string executable = sibling_path(fixture_path, name);
    if (executable.empty()) return -1;
    struct rlimit descriptor_limit {};
    if (getrlimit(RLIMIT_NOFILE, &descriptor_limit) != 0 ||
        descriptor_limit.rlim_cur == RLIM_INFINITY ||
        descriptor_limit.rlim_cur > 1024U * 1024U) return -1;
    struct sigaction default_sigchld {};
    default_sigchld.sa_handler = SIG_DFL;
    sigemptyset(&default_sigchld.sa_mask);
    if (sigaction(SIGCHLD, &default_sigchld, nullptr) != 0) return -1;
    const pid_t parent = getpid();
    const pid_t child = fork();
    const int fork_error = errno;
    if (child > 0) return child;
    if (child < 0) {
        errno = fork_error;
        return -1;
    }
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent ||
        dup2(input_fd, STDIN_FILENO) < 0 || dup2(output_fd, STDOUT_FILENO) < 0) _exit(125);
    if (source_cpus != nullptr &&
        sched_setaffinity(0, sizeof(*source_cpus), source_cpus) != 0) _exit(125);
    close_child_descriptors(static_cast<int>(descriptor_limit.rlim_cur));
    char* const arguments[] = {const_cast<char*>(executable.c_str()), nullptr};
    char* const environment[] = {const_cast<char*>("PATH=/system/bin"), nullptr};
    execve(executable.c_str(), arguments, environment);
    _exit(127);
}

struct OracleChildResult {
    int status = kIncomplete;
    int child_status = 0;
    bool child_reaped = false;
    // Pipes, fork or the output buffer were unavailable: nothing executed
    // or the result was not kept. Retryable worker resource pressure.
    bool resource_unavailable = false;
    std::vector<uint8_t> output;
};

enum class NativeBatchProtocol { kInstance, kFunction, kSupport, kLoader };

size_t batch_minimum_output(NativeBatchProtocol protocol) {
    switch (protocol) {
        case NativeBatchProtocol::kInstance: return sizeof(sr_oracle_output_header_v1);
        case NativeBatchProtocol::kFunction: return sizeof(sr_function_output_header_v1);
        case NativeBatchProtocol::kSupport: return sizeof(sr_support_output_header_v1);
        case NativeBatchProtocol::kLoader: return sizeof(sr_loader_output_header_v1);
    }
    return SIZE_MAX;
}

const char* batch_child_name(NativeBatchProtocol protocol) {
    switch (protocol) {
        case NativeBatchProtocol::kInstance: return "libarmport_instance_oracle.so";
        case NativeBatchProtocol::kFunction: return "libarmport_function_oracle.so";
        case NativeBatchProtocol::kSupport: return "libarmport_support_oracle.so";
        case NativeBatchProtocol::kLoader: return "libarmport_loader_oracle.so";
    }
    return nullptr;
}

// The common prefix of every batch child's output header.
struct BatchOutputPrefix {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t total_size;
    uint32_t status;
};

bool batch_output_complete(NativeBatchProtocol protocol, const std::vector<uint8_t>& output,
                           uint32_t* status) {
    const size_t minimum = batch_minimum_output(protocol);
    if (output.size() < minimum) return false;
    BatchOutputPrefix prefix {};
    memcpy(&prefix, output.data(), sizeof(prefix));
    uint32_t magic = 0U;
    uint32_t version = 0U;
    switch (protocol) {
        case NativeBatchProtocol::kInstance:
            magic = SR_ORACLE_OUTPUT_MAGIC; version = SR_ORACLE_ABI_VERSION; break;
        case NativeBatchProtocol::kFunction:
            magic = SR_FUNCTION_OUTPUT_MAGIC; version = SR_FUNCTION_ABI_VERSION; break;
        case NativeBatchProtocol::kSupport:
            magic = SR_SUPPORT_ORACLE_OUTPUT_MAGIC; version = SR_SUPPORT_ORACLE_ABI_VERSION; break;
        case NativeBatchProtocol::kLoader:
            magic = SR_LOADER_ORACLE_OUTPUT_MAGIC; version = SR_LOADER_ORACLE_ABI_VERSION; break;
    }
    if (prefix.magic != magic || prefix.abi_version != version ||
        prefix.header_size != minimum || prefix.total_size != output.size()) {
        return false;
    }
    *status = prefix.status;
    return true;
}

uint32_t batch_address_busy_status(NativeBatchProtocol protocol) {
    switch (protocol) {
        case NativeBatchProtocol::kInstance: return SR_ORACLE_ADDRESS_BUSY;
        case NativeBatchProtocol::kFunction: return SR_FUNCTION_ADDRESS_BUSY;
        case NativeBatchProtocol::kSupport: return SR_SUPPORT_ADDRESS_BUSY;
        case NativeBatchProtocol::kLoader: return UINT32_MAX;
    }
    return UINT32_MAX;
}

OracleChildResult run_batch_child(const uint8_t* input, size_t input_size,
                                  const char* fixture_path, int timeout_ms,
                                  size_t maximum_output, JNIEnv* env,
                                  jobject cancellation, jmethodID cancelled_method,
                                  NativeBatchProtocol protocol) {
    OracleChildResult result;
    int input_pipe[2] = {-1, -1};
    int output_pipe[2] = {-1, -1};
    const size_t minimum_output = batch_minimum_output(protocol);
    cpu_set_t source_cpus;
    if (protocol == NativeBatchProtocol::kFunction &&
        !armport_function::source_cpu_affinity(&source_cpus)) {
        result.resource_unavailable = true;
        return result;
    }
    try {
        result.output.reserve(std::min(maximum_output, size_t(64U * 1024U)));
    } catch (const std::bad_alloc&) {
        result.resource_unavailable = true;
        return result;
    }
    if (timeout_ms <= 0 || maximum_output < minimum_output ||
        pipe2(input_pipe, O_CLOEXEC) != 0 || pipe2(output_pipe, O_CLOEXEC) != 0) {
        if (input_pipe[0] >= 0) { close(input_pipe[0]); close(input_pipe[1]); }
        result.resource_unavailable = timeout_ms > 0 && maximum_output >= minimum_output;
        return result;
    }
    const pid_t child = spawn_sibling(
        fixture_path, batch_child_name(protocol), input_pipe[0], output_pipe[1],
        protocol == NativeBatchProtocol::kFunction ? &source_cpus : nullptr);
    close(input_pipe[0]);
    close(output_pipe[1]);
    if (child < 0) {
        close(input_pipe[1]);
        close(output_pipe[0]);
        result.resource_unavailable = true;
        return result;
    }
    record_child_started();
    const int input_flags = fcntl(input_pipe[1], F_GETFL);
    const int output_flags = fcntl(output_pipe[0], F_GETFL);
    int failure = 0;
    if (input_flags < 0 || output_flags < 0 ||
        fcntl(input_pipe[1], F_SETFL, input_flags | O_NONBLOCK) != 0 ||
        fcntl(output_pipe[0], F_SETFL, output_flags | O_NONBLOCK) != 0) failure = kIncomplete;
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(timeout_ms);
    size_t sent = 0U;
    bool input_closed = false;
    bool input_broken = false;
    bool output_eof = false;
    bool reaped = false;
    int child_status = 0;
    while (failure == 0 && !(output_eof && reaped)) {
        if (cancellation != nullptr &&
            (env->CallBooleanMethod(cancellation, cancelled_method) || env->ExceptionCheck())) {
            failure = kCancelled;
            break;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            failure = kTimeout;
            break;
        }
        if (!input_closed && sent == input_size) {
            close(input_pipe[1]);
            input_pipe[1] = -1;
            input_closed = true;
        }
        std::array<struct pollfd, 2> descriptors{{
            {input_closed ? -1 : input_pipe[1], POLLOUT, 0},
            {output_eof ? -1 : output_pipe[0], POLLIN, 0},
        }};
        const int ready = poll(descriptors.data(), descriptors.size(),
                               static_cast<int>(remaining < 20 ? remaining : 20));
        if (ready < 0 && errno != EINTR) {
            failure = kIncomplete;
            break;
        }
        const short input_error_events = descriptors[0].revents &
            (POLLERR | POLLHUP | POLLNVAL);
        if (!input_closed && input_error_events == 0 &&
            (descriptors[0].revents & POLLOUT) != 0) {
            const ssize_t count = write(input_pipe[1], input + sent, input_size - sent);
            if (count > 0) sent += static_cast<size_t>(count);
            else if (count < 0 && errno == EPIPE) {
                close(input_pipe[1]);
                input_pipe[1] = -1;
                input_closed = true;
                input_broken = sent != input_size;
            } else if (count < 0 && errno != EINTR && errno != EAGAIN) {
                failure = kIncomplete;
            }
        }
        if (!input_closed && input_error_events != 0 && sent != input_size) {
            close(input_pipe[1]);
            input_pipe[1] = -1;
            input_closed = true;
            input_broken = true;
        }
        bool output_progress = false;
        if (!output_eof && (descriptors[1].revents & (POLLIN | POLLHUP)) != 0) {
            // Drain a bounded group of ready bytes per wakeup. FP batches can
            // carry large vector/event snapshots; one 8 KiB read previously
            // repeated poll, JNI cancellation and waitpid for every fragment.
            // Nonblocking reads and the syscall bound preserve cancellation
            // and wall-deadline checks even under a continuous producer.
            uint8_t buffer[16384];
            for (unsigned reads = 0U; reads < 16U; ++reads) {
                const ssize_t count = read(output_pipe[0], buffer, sizeof(buffer));
                if (count == 0) {
                    output_eof = true;
                    break;
                }
                if (count > 0) {
                    if (static_cast<size_t>(count) > maximum_output - result.output.size()) {
                        failure = kIncomplete;
                        break;
                    }
                    try {
                        const size_t needed = result.output.size() + static_cast<size_t>(count);
                        if (needed > result.output.capacity()) {
                            result.output.reserve(std::min(maximum_output,
                                std::max(needed, result.output.capacity() * 2U)));
                        }
                        result.output.insert(result.output.end(), buffer, buffer + count);
                    } catch (const std::bad_alloc&) {
                        result.resource_unavailable = true;
                        failure = kIncomplete;
                        break;
                    }
                    output_progress = true;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else if (errno != EINTR) {
                    failure = kIncomplete;
                    break;
                }
            }
        }
        // Android may report POLLERR together with POLLHUP while the pipe's
        // final bytes are still readable.  A successful read is progress, not
        // a transport failure; the next poll must be allowed to observe EOF.
        if (!output_eof && !output_progress &&
            (descriptors[1].revents & (POLLERR | POLLNVAL)) != 0) {
            failure = kIncomplete;
        }
        if (!reaped) {
            const pid_t waited = waitpid(child, &child_status, WNOHANG);
            if (waited == child) reaped = true;
            else if (waited < 0 && errno != EINTR) failure = kCrash;
        }
    }
    if (input_pipe[1] >= 0) close(input_pipe[1]);
    close(output_pipe[0]);
    if (!reaped) {
        kill(child, SIGKILL);
        pid_t waited;
        do { waited = waitpid(child, &child_status, 0); } while (waited < 0 && errno == EINTR);
        reaped = waited == child;
    }
    uint32_t output_status = 0U;
    const bool complete_output = output_eof &&
        batch_output_complete(protocol, result.output, &output_status);
    const bool address_busy = complete_output &&
        output_status == batch_address_busy_status(protocol);
    if (!reaped) result.status = kCrash;
    else if (failure != 0) result.status = failure;
    else if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) result.status = kCrash;
    else if (!complete_output) result.status = kIncomplete;
    // Reservation is attempted before the oracle reads stdin.  A busy child
    // can therefore close a multi-megabyte input pipe after emitting its
    // complete, evidence-free status header.  Admit only that exact early
    // status so the bounded fresh-child retry can observe it.  Every other
    // early input close remains fail-closed.
    else if (input_broken && (result.output.size() != minimum_output || !address_busy)) {
        result.status = kIncomplete;
    }
    else result.status = 0;
    if (reaped) record_child_reaped(result.status);
    result.child_status = child_status;
    result.child_reaped = reaped;
    return result;
}

OracleChildResult run_oracle_child(const uint8_t* input, size_t input_size,
                                   const char* fixture_path, int timeout_ms,
                                   size_t maximum_output, JNIEnv* env,
                                   jobject cancellation, jmethodID cancelled_method) {
    return run_batch_child(input, input_size, fixture_path, timeout_ms, maximum_output,
                           env, cancellation, cancelled_method,
                           NativeBatchProtocol::kInstance);
}

OracleChildResult run_function_child(const uint8_t* input, size_t input_size,
                                     const char* fixture_path, int timeout_ms,
                                     size_t maximum_output, JNIEnv* env,
                                     jobject cancellation, jmethodID cancelled_method) {
    return run_batch_child(input, input_size, fixture_path, timeout_ms, maximum_output,
                           env, cancellation, cancelled_method,
                           NativeBatchProtocol::kFunction);
}

OracleChildResult run_support_child(const uint8_t* input, size_t input_size,
                                    const char* fixture_path, int timeout_ms,
                                    size_t maximum_output, JNIEnv* env,
                                    jobject cancellation, jmethodID cancelled_method) {
    return run_batch_child(input, input_size, fixture_path, timeout_ms, maximum_output,
                           env, cancellation, cancelled_method,
                           NativeBatchProtocol::kSupport);
}

OracleChildResult run_loader_child(const uint8_t* input, size_t input_size,
                                   const char* fixture_path, int timeout_ms,
                                   size_t maximum_output, JNIEnv* env,
                                   jobject cancellation, jmethodID cancelled_method) {
    OracleChildResult result = run_batch_child(
        input, input_size, fixture_path, timeout_ms, maximum_output,
        env, cancellation, cancelled_method, NativeBatchProtocol::kLoader);
    // If a trapped signal arrives after a normal frame has been written, the
    // signal-safe child handler appends one evidence-free status header.  Do
    // not admit the preceding frame: validate both boundaries and surface only
    // the trailing failure so its stage and signal remain observable.
    if (result.output.size() >= 2U * sizeof(sr_loader_output_header_v1)) {
        sr_loader_output_header_v1 primary{};
        memcpy(&primary, result.output.data(), sizeof(primary));
        if (primary.magic == SR_LOADER_ORACLE_OUTPUT_MAGIC &&
            primary.abi_version == SR_LOADER_ORACLE_ABI_VERSION &&
            primary.header_size == sizeof(primary) &&
            primary.total_size >= sizeof(primary) &&
            static_cast<size_t>(primary.total_size) + sizeof(primary) == result.output.size()) {
            sr_loader_output_header_v1 diagnostic{};
            memcpy(&diagnostic, result.output.data() + primary.total_size, sizeof(diagnostic));
            const uint32_t zero_reserved[4] = {};
            if (diagnostic.magic == SR_LOADER_ORACLE_OUTPUT_MAGIC &&
                diagnostic.abi_version == SR_LOADER_ORACLE_ABI_VERSION &&
                diagnostic.header_size == sizeof(diagnostic) &&
                diagnostic.total_size == sizeof(diagnostic) &&
                diagnostic.status == SR_LOADER_INTERNAL_ERROR &&
                diagnostic.image_count == 0U && diagnostic.relocation_count == 0U &&
                diagnostic.relro_bytes == 0U &&
                memcmp(diagnostic.reserved, zero_reserved, sizeof(zero_reserved)) == 0) {
                result.output.assign(
                    result.output.begin() + primary.total_size, result.output.end());
                result.status = 0;
                return result;
            }
        }
    }
    uint32_t framed_status = 0U;
    const bool exact_normal_frame = result.child_reaped &&
        WIFEXITED(result.child_status) && WEXITSTATUS(result.child_status) == 0 &&
        batch_output_complete(NativeBatchProtocol::kLoader, result.output, &framed_status);
    // Once the producer is definitely reaped, an exact self-sized frame is
    // complete even if Android reported an ambiguous terminal poll event.
    // The host parser still validates the status-specific table contract.
    if ((result.status == kIncomplete || result.status == kCrash) && exact_normal_frame) {
        result.status = 0;
        return result;
    }
    // Preserve a bounded, parseable diagnostic when the loader or one of its
    // constructors terminates before the child can emit its normal record.
    // This is still a failed device result; it only prevents the JNI layer
    // from collapsing the reason into NATIVE_OUTPUT_INCOMPLETE.
    if (result.status == kIncomplete || result.status == kCrash) {
        sr_loader_output_header_v1 header{};
        header.magic = SR_LOADER_ORACLE_OUTPUT_MAGIC;
        header.abi_version = SR_LOADER_ORACLE_ABI_VERSION;
        header.header_size = sizeof(header);
        header.total_size = sizeof(header);
        header.status = SR_LOADER_INTERNAL_ERROR;
        header.images_offset = sizeof(header);
        header.relocations_offset = sizeof(header);
        header.relro_offset = sizeof(header);
        BatchOutputPrefix prefix{};
        uint32_t mismatch = 0U;
        uint32_t payload = static_cast<uint32_t>(
            std::min<size_t>(result.output.size(), UINT32_C(0x000fffff)));
        if (result.output.size() < sizeof(sr_loader_output_header_v1)) {
            mismatch = 1U;
        } else {
            memcpy(&prefix, result.output.data(), sizeof(prefix));
            if (prefix.magic != SR_LOADER_ORACLE_OUTPUT_MAGIC) {
                mismatch = 2U;
                payload = prefix.magic & UINT32_C(0x000fffff);
            } else if (prefix.abi_version != SR_LOADER_ORACLE_ABI_VERSION) {
                mismatch = 3U;
                payload = prefix.abi_version & UINT32_C(0x000fffff);
            } else if (prefix.header_size != sizeof(sr_loader_output_header_v1)) {
                mismatch = 4U;
                payload = prefix.header_size & UINT32_C(0x000fffff);
            } else if (prefix.total_size != result.output.size()) {
                mismatch = 5U;
                const size_t delta = prefix.total_size > result.output.size()
                    ? prefix.total_size - result.output.size()
                    : result.output.size() - prefix.total_size;
                payload = static_cast<uint32_t>(std::min<size_t>(delta, UINT32_C(0x0007ffff)));
                if (result.output.size() > prefix.total_size) payload |= UINT32_C(0x00080000);
            } else {
                mismatch = 6U;
                payload = static_cast<uint32_t>(-result.status) & UINT32_C(0x000fffff);
            }
        }
        header.status_detail = UINT32_C(0xa0000000) | (mismatch << 20U) | payload;
        result.output.assign(reinterpret_cast<const uint8_t*>(&header),
                             reinterpret_cast<const uint8_t*>(&header) + sizeof(header));
        result.status = 0;
    }
    return result;
}

bool support_child_status_is(const OracleChildResult& result, uint32_t status) {
    uint32_t output_status = 0U;
    return result.status == 0 &&
        batch_output_complete(NativeBatchProtocol::kSupport, result.output, &output_status) &&
        output_status == status;
}

OracleChildResult run_support_child_with_reservation_retry(
    const uint8_t* input, size_t input_size, const char* fixture_path,
    int timeout_ms, size_t maximum_output, JNIEnv* env,
    jobject cancellation, jmethodID cancelled_method) {
    OracleChildResult result;
    if (timeout_ms <= 0) return result;
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(timeout_ms);
    for (uint32_t attempt = 0U;
         attempt < SR_SUPPORT_ORACLE_MAX_ADDRESS_RESERVATION_ATTEMPTS; ++attempt) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            result.status = kTimeout;
            return result;
        }
        result = run_support_child(
            input, input_size, fixture_path, static_cast<int>(remaining), maximum_output,
            env, cancellation, cancelled_method);
        if (!support_child_status_is(result, SR_SUPPORT_ADDRESS_BUSY)) return result;
    }
    return result;
}

bool oracle_child_status_is(const OracleChildResult& result, uint32_t status) {
    if (result.status != 0 || result.output.size() < sizeof(sr_oracle_output_header_v1)) {
        return false;
    }
    sr_oracle_output_header_v1 header {};
    memcpy(&header, result.output.data(), sizeof(header));
    return header.magic == SR_ORACLE_OUTPUT_MAGIC &&
        header.abi_version == SR_ORACLE_ABI_VERSION &&
        header.header_size == sizeof(header) &&
        header.total_size == result.output.size() &&
        header.status == status;
}

bool function_child_status_is(const OracleChildResult& result, uint32_t status) {
    if (result.status != 0 || result.output.size() < sizeof(sr_function_output_header_v1)) {
        return false;
    }
    sr_function_output_header_v1 header {};
    memcpy(&header, result.output.data(), sizeof(header));
    return header.magic == SR_FUNCTION_OUTPUT_MAGIC &&
        header.abi_version == SR_FUNCTION_ABI_VERSION &&
        header.header_size == sizeof(header) &&
        header.total_size == result.output.size() &&
        header.status == status;
}

OracleChildResult run_oracle_child_with_reservation_retry(
    const uint8_t* input, size_t input_size, const char* fixture_path,
    int timeout_ms, size_t maximum_output, JNIEnv* env,
    jobject cancellation, jmethodID cancelled_method) {
    OracleChildResult result;
    if (timeout_ms <= 0) return result;
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(timeout_ms);
    for (uint32_t attempt = 0U;
         attempt < SR_ORACLE_MAX_ADDRESS_RESERVATION_ATTEMPTS; ++attempt) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            result.status = kTimeout;
            return result;
        }
        result = run_oracle_child(
            input, input_size, fixture_path, static_cast<int>(remaining), maximum_output,
            env, cancellation, cancelled_method);
        if (!oracle_child_status_is(result, SR_ORACLE_ADDRESS_BUSY)) return result;
    }
    return result;
}

OracleChildResult run_function_child_with_reservation_retry(
    const uint8_t* input, size_t input_size, const char* fixture_path,
    int timeout_ms, size_t maximum_output, JNIEnv* env,
    jobject cancellation, jmethodID cancelled_method) {
    OracleChildResult result;
    if (timeout_ms <= 0) return result;
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(timeout_ms);
    for (uint32_t attempt = 0U;
         attempt < SR_FUNCTION_MAX_ADDRESS_RESERVATION_ATTEMPTS; ++attempt) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            result.status = kTimeout;
            return result;
        }
        result = run_function_child(
            input, input_size, fixture_path, static_cast<int>(remaining), maximum_output,
            env, cancellation, cancelled_method);
        if (!function_child_status_is(result, SR_FUNCTION_ADDRESS_BUSY)) return result;
    }
    return result;
}

pid_t spawn_helper(const char* mode, const char* fixture_path, int input_fd, int output_fd) {
    const std::string executable = helper_path(fixture_path);
    if (executable.empty()) return -1;
    struct rlimit descriptor_limit {};
    if (getrlimit(RLIMIT_NOFILE, &descriptor_limit) != 0 ||
        descriptor_limit.rlim_cur == RLIM_INFINITY || descriptor_limit.rlim_cur > 1024U * 1024U) return -1;
    // Keep helpers waitable even if the hosting Android process inherited a
    // SIGCHLD disposition that auto-reaps ordinary children.  This worker is
    // the sole owner of its forked helpers, so the default disposition must
    // remain installed while each helper is alive and being reaped.
    struct sigaction default_sigchld {};
    default_sigchld.sa_handler = SIG_DFL;
    sigemptyset(&default_sigchld.sa_mask);
    if (sigaction(SIGCHLD, &default_sigchld, nullptr) != 0) return -1;
    const pid_t parent = getpid();
    const pid_t child = fork();
    const int fork_error = errno;
    if (child > 0) return child;
    if (child < 0) {
        errno = fork_error;
        return -1;
    }
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent) _exit(125);
    if (input_fd >= 0) {
        if (dup2(input_fd, STDIN_FILENO) < 0) _exit(125);
    } else {
        // Android app processes do not guarantee that descriptor zero is open.
        // Readiness helpers have no input pipe, so give them a deterministic
        // read-only stdin before the child descriptor audit and exec.
        const int null_input = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (null_input < 0 || dup2(null_input, STDIN_FILENO) < 0) _exit(125);
        if (null_input != STDIN_FILENO) close(null_input);
    }
    if (dup2(output_fd, STDOUT_FILENO) < 0) _exit(125);
    // Close only live descriptors; the procfs helper retains the portable
    // bounded fallback without probing Android-forbidden close_range.
    close_child_descriptors(static_cast<int>(descriptor_limit.rlim_cur));
    char* const arguments[] = {
        const_cast<char*>(executable.c_str()), const_cast<char*>(mode),
        const_cast<char*>(fixture_path), nullptr,
    };
    char* const environment[] = {const_cast<char*>("PATH=/system/bin"), nullptr};
    execve(executable.c_str(), arguments, environment);
    _exit(127);
}

// Runs one argument-free sibling probe child and returns its bounded stdout.
std::string run_sibling_probe_child(const char* fixture_path, const char* name,
                                    size_t maximum_output) {
    const std::string executable = sibling_path(fixture_path, name);
    int output_pipe[2] = {-1, -1};
    if (executable.empty() || pipe2(output_pipe, O_CLOEXEC) != 0) return {};
    struct rlimit descriptor_limit {};
    if (getrlimit(RLIMIT_NOFILE, &descriptor_limit) != 0 ||
        descriptor_limit.rlim_cur == RLIM_INFINITY || descriptor_limit.rlim_cur > 1024U * 1024U) {
        close(output_pipe[0]);
        close(output_pipe[1]);
        return {};
    }
    struct sigaction default_sigchld {};
    default_sigchld.sa_handler = SIG_DFL;
    sigemptyset(&default_sigchld.sa_mask);
    if (sigaction(SIGCHLD, &default_sigchld, nullptr) != 0) {
        close(output_pipe[0]);
        close(output_pipe[1]);
        return {};
    }
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent ||
            dup2(output_pipe[1], STDOUT_FILENO) < 0) _exit(125);
        const int null_input = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (null_input < 0 || dup2(null_input, STDIN_FILENO) < 0) _exit(125);
        if (null_input != STDIN_FILENO) close(null_input);
        close_child_descriptors(static_cast<int>(descriptor_limit.rlim_cur));
        char* const arguments[] = {const_cast<char*>(executable.c_str()), nullptr};
        char* const environment[] = {const_cast<char*>("PATH=/system/bin"), nullptr};
        execve(executable.c_str(), arguments, environment);
        _exit(127);
    }
    close(output_pipe[1]);
    if (child < 0) {
        close(output_pipe[0]);
        return {};
    }
    const int flags = fcntl(output_pipe[0], F_GETFL);
    if (flags < 0 || fcntl(output_pipe[0], F_SETFL, flags | O_NONBLOCK) != 0) {
        kill(child, SIGKILL);
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    std::string output;
    bool eof = false;
    bool reaped = false;
    bool failed = flags < 0;
    int child_status = 0;
    while (!failed && std::chrono::steady_clock::now() < deadline && !(eof && reaped)) {
        if (!eof) {
            struct pollfd descriptor {output_pipe[0], POLLIN, 0};
            const int ready = poll(&descriptor, 1, 20);
            if (ready < 0 && errno != EINTR) failed = true;
            if (ready > 0 && (descriptor.revents & (POLLIN | POLLHUP)) != 0) {
                char buffer[1024];
                const ssize_t count = read(output_pipe[0], buffer, sizeof(buffer));
                if (count == 0) eof = true;
                else if (count > 0 && output.size() + static_cast<size_t>(count) <= maximum_output) {
                    output.append(buffer, static_cast<size_t>(count));
                } else if (count > 0 || (errno != EINTR && errno != EAGAIN)) failed = true;
            }
        } else {
            poll(nullptr, 0, 20);
        }
        if (!reaped) {
            const pid_t waited = waitpid(child, &child_status, WNOHANG);
            if (waited == child) reaped = true;
            else if (waited < 0 && errno != EINTR) failed = true;
        }
    }
    close(output_pipe[0]);
    if (!reaped) {
        kill(child, SIGKILL);
        pid_t waited;
        do { waited = waitpid(child, &child_status, 0); } while (waited < 0 && errno == EINTR);
        reaped = waited == child;
    }
    if (failed || !eof || !reaped || !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) return {};
    return output;
}

std::string run_sr_environment_child(const char* fixture_path) {
    return run_sibling_probe_child(fixture_path, "libarmport_sr_env_child.so", 16U * 1024U);
}

// SR-C4: hex-encoded log (at most 24 KiB of records) plus a short envelope.
constexpr size_t kSrEhReferenceMaxOutput = 64U * 1024U;

std::string run_sr_eh_reference_child(const char* fixture_path) {
    return run_sibling_probe_child(fixture_path, "libarmport_eh_reference.so",
                                   kSrEhReferenceMaxOutput);
}

ArmportChildResultV1 execute_child(const NativeInput& input, const char* fixture_path,
                                   int timeout_ms, JNIEnv* env, jobject cancellation,
                                   jmethodID cancelled_method, int execution_mode) {
    ArmportChildResultV1 result {};
    int input_pipe[2] = {-1, -1};
    int output_pipe[2] = {-1, -1};
    if (pipe2(input_pipe, O_CLOEXEC) != 0 || pipe2(output_pipe, O_CLOEXEC) != 0) {
        if (input_pipe[0] >= 0) { close(input_pipe[0]); close(input_pipe[1]); }
        return result;
    }
    const int effective_timeout_ms = execution_mode == 3
        ? kRestartQualificationTimeoutMs : timeout_ms;
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(effective_timeout_ms);
    const char* helper_mode = execution_mode == 0 ? "--execute" :
        execution_mode == 2 ? "--selftest-crash" :
        execution_mode == 4 ? "--selftest-fail" :
        execution_mode == 5 ? "--execute-isolation-success" : "--selftest-hang";
    const pid_t child = spawn_helper(helper_mode, fixture_path, input_pipe[0], output_pipe[1]);
    close(input_pipe[0]);
    close(output_pipe[1]);
    if (child < 0) {
        close(input_pipe[1]);
        close(output_pipe[0]);
        return result;
    }
    record_child_started();
    int failure = 0;
    if ((execution_mode == 0 || execution_mode == 5) &&
        !write_all(input_pipe[1], &input.state, sizeof(input.state))) failure = kIncomplete;
    close(input_pipe[1]);
    const int flags = fcntl(output_pipe[0], F_GETFL);
    if (flags < 0 || fcntl(output_pipe[0], F_SETFL, flags | O_NONBLOCK) != 0) failure = kIncomplete;
    size_t received = 0U;
    bool eof = false;
    bool reaped = false;
    int child_status = 0;
    while (failure == 0 && !(eof && reaped)) {
        if (execution_mode != 3 &&
            (env->CallBooleanMethod(cancellation, cancelled_method) || env->ExceptionCheck())) {
            failure = kCancelled;
            break;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) { failure = kTimeout; break; }
        if (!eof) {
            struct pollfd descriptor {output_pipe[0], POLLIN, 0};
            const int ready = poll(&descriptor, 1, static_cast<int>(remaining < 20 ? remaining : 20));
            if (ready < 0 && errno != EINTR) { failure = kIncomplete; break; }
            if (ready > 0 && (descriptor.revents & (POLLIN | POLLHUP)) != 0) {
                uint8_t extra = 0;
                void* destination = received < sizeof(result)
                    ? static_cast<void*>(reinterpret_cast<uint8_t*>(&result) + received)
                    : static_cast<void*>(&extra);
                const size_t capacity = received < sizeof(result) ? sizeof(result) - received : 1U;
                const ssize_t count = read(output_pipe[0], destination, capacity);
                if (count == 0) eof = true;
                else if (count > 0) {
                    if (received == sizeof(result)) { failure = kIncomplete; break; }
                    received += static_cast<size_t>(count);
                } else if (errno != EINTR && errno != EAGAIN) { failure = kIncomplete; break; }
            } else if (ready > 0 && (descriptor.revents & (POLLERR | POLLNVAL)) != 0) {
                failure = kIncomplete;
                break;
            }
        } else {
            poll(nullptr, 0, static_cast<int>(remaining < 20 ? remaining : 20));
        }
        if (!reaped) {
            const pid_t waited = waitpid(child, &child_status, WNOHANG);
            if (waited == child) reaped = true;
            else if (waited < 0 && errno != EINTR) { failure = kCrash; break; }
        }
    }
    close(output_pipe[0]);
    if (!reaped) {
        kill(child, SIGKILL);
        pid_t waited;
        do { waited = waitpid(child, &child_status, 0); } while (waited < 0 && errno == EINTR);
        reaped = waited == child;
    }
    if (!reaped) result.status = kCrash;
    else if (failure != 0) result.status = failure;
    else if (execution_mode == 4 && received == 0U && eof && WIFEXITED(child_status) &&
             WEXITSTATUS(child_status) == 70) result.status = kControlledFailure;
    else if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) result.status = kCrash;
    else if (received != sizeof(result) || !eof) result.status = kIncomplete;
    if (result.status == ARMPORT_CHILD_OK) {
        const bool isolation_valid = valid_isolation_audit(result.isolation);
        record_isolation_audit(isolation_valid);
        if (!isolation_valid) result.status = ARMPORT_CHILD_ISOLATION_INVALID;
    }
    if (reaped) record_child_reaped(result.status);
    return result;
}

enum class HelperProbeOutcome {
    kOk,
    kPipeFailed,
    kSpawnFailed,
    kPollFailed,
    kReadFailed,
    kWaitFailed,
    kReapFailed,
    kTimeout,
    kSignalled,
    kSigAbort,
    kSigBus,
    kSigFpe,
    kSigIll,
    kSigKill,
    kSigSegv,
    kSigSys,
    kSigTrap,
    kBindingFailed,
    kLoaderFailed,
    kCaptureFailed,
    kOutputWriteFailed,
    kIsolationFailed,
    kSetupFailed,
    kExecFailed,
    kExitFailed,
    kOutputInvalid,
};

HelperProbeOutcome probe_helper(const char* fixture_path) {
    int output_pipe[2] = {-1, -1};
    if (pipe2(output_pipe, O_CLOEXEC) != 0) return HelperProbeOutcome::kPipeFailed;
    const pid_t child = spawn_helper("--probe", fixture_path, -1, output_pipe[1]);
    close(output_pipe[1]);
    if (child < 0) { close(output_pipe[0]); return HelperProbeOutcome::kSpawnFailed; }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    uint32_t response = 0;
    size_t received = 0;
    bool eof = false;
    bool reaped = false;
    int status = 0;
    HelperProbeOutcome failure = HelperProbeOutcome::kOk;
    while (std::chrono::steady_clock::now() < deadline && !(eof && reaped)) {
        struct pollfd descriptor {output_pipe[0], POLLIN, 0};
        const int ready = poll(&descriptor, 1, 20);
        if (ready < 0 && errno != EINTR) {
            failure = HelperProbeOutcome::kPollFailed;
            break;
        }
        if (ready > 0 && (descriptor.revents & (POLLIN | POLLHUP)) != 0) {
            uint8_t extra = 0;
            void* destination = received < sizeof(response)
                ? static_cast<void*>(reinterpret_cast<uint8_t*>(&response) + received)
                : static_cast<void*>(&extra);
            const size_t capacity = received < sizeof(response) ? sizeof(response) - received : 1U;
            const ssize_t count = read(output_pipe[0], destination, capacity);
            if (count == 0) eof = true;
            else if (count > 0) {
                if (received == sizeof(response)) {
                    failure = HelperProbeOutcome::kOutputInvalid;
                    break;
                }
                received += static_cast<size_t>(count);
            } else if (errno != EINTR && errno != EAGAIN) {
                failure = HelperProbeOutcome::kReadFailed;
                break;
            }
        } else if (ready > 0 && (descriptor.revents & (POLLERR | POLLNVAL)) != 0) {
            failure = HelperProbeOutcome::kPollFailed;
            break;
        }
        // The child can exit before the pipe reaches EOF. Once reaped, keep
        // draining the pipe without waiting for the same PID a second time.
        if (!reaped) {
            const pid_t waited = waitpid(child, &status, WNOHANG);
            if (waited == child) reaped = true;
            else if (waited < 0 && errno != EINTR) {
                failure = HelperProbeOutcome::kWaitFailed;
                break;
            }
        }
    }
    close(output_pipe[0]);
    const bool deadline_expired = std::chrono::steady_clock::now() >= deadline;
    if (!reaped) {
        kill(child, SIGKILL);
        pid_t waited;
        do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
        if (waited != child) return HelperProbeOutcome::kReapFailed;
        if (failure == HelperProbeOutcome::kOk && deadline_expired) {
            failure = HelperProbeOutcome::kTimeout;
        }
    }
    if (failure != HelperProbeOutcome::kOk) return failure;
    if (!WIFEXITED(status)) {
        if (!WIFSIGNALED(status)) return HelperProbeOutcome::kSignalled;
        switch (WTERMSIG(status)) {
            case SIGABRT: return HelperProbeOutcome::kSigAbort;
            case SIGBUS: return HelperProbeOutcome::kSigBus;
            case SIGFPE: return HelperProbeOutcome::kSigFpe;
            case SIGILL: return HelperProbeOutcome::kSigIll;
            case SIGKILL: return HelperProbeOutcome::kSigKill;
            case SIGSEGV: return HelperProbeOutcome::kSigSegv;
            case SIGSYS: return HelperProbeOutcome::kSigSys;
            case SIGTRAP: return HelperProbeOutcome::kSigTrap;
            default: return HelperProbeOutcome::kSignalled;
        }
    }
    if (WEXITSTATUS(status) != 0) {
        switch (WEXITSTATUS(status)) {
            case 3: return HelperProbeOutcome::kBindingFailed;
            case 4: return HelperProbeOutcome::kLoaderFailed;
            case 5: return HelperProbeOutcome::kCaptureFailed;
            case 6: return HelperProbeOutcome::kOutputWriteFailed;
            case 7: return HelperProbeOutcome::kIsolationFailed;
            case 125: return HelperProbeOutcome::kSetupFailed;
            case 127: return HelperProbeOutcome::kExecFailed;
            default: return HelperProbeOutcome::kExitFailed;
        }
    }
    return eof && received == sizeof(response) && response == kProbeOk
        ? HelperProbeOutcome::kOk : HelperProbeOutcome::kOutputInvalid;
}

enum class IsolationOutcome {
    kFailed,
    kCrashed,
    kTimedOut,
};

enum class ReadinessCode {
    kReady,
    kUnsupportedProcessArchitecture,
    kFixturePathInvalid,
    kBaselineHelperFailed,
    kBaselinePipeFailed,
    kBaselineSpawnFailed,
    kBaselinePollFailed,
    kBaselineReadFailed,
    kBaselineWaitFailed,
    kBaselineReapFailed,
    kBaselineTimeout,
    kBaselineSignalled,
    kBaselineSigAbort,
    kBaselineSigBus,
    kBaselineSigFpe,
    kBaselineSigIll,
    kBaselineSigKill,
    kBaselineSigSegv,
    kBaselineSigSys,
    kBaselineSigTrap,
    kBaselineBindingFailed,
    kBaselineLoaderFailed,
    kBaselineCaptureFailed,
    kBaselineOutputWriteFailed,
    kBaselineIsolationFailed,
    kBaselineSetupFailed,
    kBaselineExecFailed,
    kBaselineExitFailed,
    kBaselineOutputInvalid,
    kFailureIsolationProbeFailed,
    kAfterFailureCaptureFailed,
    kCrashIsolationProbeFailed,
    kAfterCrashCaptureFailed,
    kTimeoutIsolationProbeFailed,
    kAfterTimeoutCaptureFailed,
};

struct ReadinessResult {
    ReadinessCode code;
    HelperProbeOutcome helper_outcome = HelperProbeOutcome::kOk;
};

const char* readiness_code_label(ReadinessCode code) {
    switch (code) {
        case ReadinessCode::kReady: return "READY";
        case ReadinessCode::kUnsupportedProcessArchitecture: return "UNSUPPORTED_PROCESS_ARCHITECTURE";
        case ReadinessCode::kFixturePathInvalid: return "FIXTURE_PATH_INVALID";
        case ReadinessCode::kBaselineHelperFailed: return "BASELINE_HELPER_FAILED";
        case ReadinessCode::kBaselinePipeFailed: return "BASELINE_PIPE_FAILED";
        case ReadinessCode::kBaselineSpawnFailed: return "BASELINE_SPAWN_FAILED";
        case ReadinessCode::kBaselinePollFailed: return "BASELINE_POLL_FAILED";
        case ReadinessCode::kBaselineReadFailed: return "BASELINE_READ_FAILED";
        case ReadinessCode::kBaselineWaitFailed: return "BASELINE_WAIT_FAILED";
        case ReadinessCode::kBaselineReapFailed: return "BASELINE_REAP_FAILED";
        case ReadinessCode::kBaselineTimeout: return "BASELINE_TIMEOUT";
        case ReadinessCode::kBaselineSignalled: return "BASELINE_SIGNALLED";
        case ReadinessCode::kBaselineSigAbort: return "BASELINE_SIGABRT";
        case ReadinessCode::kBaselineSigBus: return "BASELINE_SIGBUS";
        case ReadinessCode::kBaselineSigFpe: return "BASELINE_SIGFPE";
        case ReadinessCode::kBaselineSigIll: return "BASELINE_SIGILL";
        case ReadinessCode::kBaselineSigKill: return "BASELINE_SIGKILL";
        case ReadinessCode::kBaselineSigSegv: return "BASELINE_SIGSEGV";
        case ReadinessCode::kBaselineSigSys: return "BASELINE_SIGSYS";
        case ReadinessCode::kBaselineSigTrap: return "BASELINE_SIGTRAP";
        case ReadinessCode::kBaselineBindingFailed: return "BASELINE_BINDING_FAILED";
        case ReadinessCode::kBaselineLoaderFailed: return "BASELINE_LOADER_FAILED";
        case ReadinessCode::kBaselineCaptureFailed: return "BASELINE_CAPTURE_FAILED";
        case ReadinessCode::kBaselineOutputWriteFailed: return "BASELINE_OUTPUT_WRITE_FAILED";
        case ReadinessCode::kBaselineIsolationFailed: return "BASELINE_ISOLATION_FAILED";
        case ReadinessCode::kBaselineSetupFailed: return "BASELINE_SETUP_FAILED";
        case ReadinessCode::kBaselineExecFailed: return "BASELINE_EXEC_FAILED";
        case ReadinessCode::kBaselineExitFailed: return "BASELINE_EXIT_FAILED";
        case ReadinessCode::kBaselineOutputInvalid: return "BASELINE_OUTPUT_INVALID";
        case ReadinessCode::kFailureIsolationProbeFailed: return "FAILURE_ISOLATION_PROBE_FAILED";
        case ReadinessCode::kAfterFailureCaptureFailed: return "POST_FAILURE_CAPTURE_FAILED";
        case ReadinessCode::kCrashIsolationProbeFailed: return "CRASH_ISOLATION_PROBE_FAILED";
        case ReadinessCode::kAfterCrashCaptureFailed: return "POST_CRASH_CAPTURE_FAILED";
        case ReadinessCode::kTimeoutIsolationProbeFailed: return "TIMEOUT_ISOLATION_PROBE_FAILED";
        case ReadinessCode::kAfterTimeoutCaptureFailed: return "POST_TIMEOUT_CAPTURE_FAILED";
    }
    return "READINESS_STATUS_INVALID";
}

ReadinessCode baseline_readiness_code(HelperProbeOutcome outcome) {
    switch (outcome) {
        case HelperProbeOutcome::kOk: return ReadinessCode::kReady;
        case HelperProbeOutcome::kPipeFailed: return ReadinessCode::kBaselinePipeFailed;
        case HelperProbeOutcome::kSpawnFailed: return ReadinessCode::kBaselineSpawnFailed;
        case HelperProbeOutcome::kPollFailed: return ReadinessCode::kBaselinePollFailed;
        case HelperProbeOutcome::kReadFailed: return ReadinessCode::kBaselineReadFailed;
        case HelperProbeOutcome::kWaitFailed: return ReadinessCode::kBaselineWaitFailed;
        case HelperProbeOutcome::kReapFailed: return ReadinessCode::kBaselineReapFailed;
        case HelperProbeOutcome::kTimeout: return ReadinessCode::kBaselineTimeout;
        case HelperProbeOutcome::kSignalled: return ReadinessCode::kBaselineSignalled;
        case HelperProbeOutcome::kSigAbort: return ReadinessCode::kBaselineSigAbort;
        case HelperProbeOutcome::kSigBus: return ReadinessCode::kBaselineSigBus;
        case HelperProbeOutcome::kSigFpe: return ReadinessCode::kBaselineSigFpe;
        case HelperProbeOutcome::kSigIll: return ReadinessCode::kBaselineSigIll;
        case HelperProbeOutcome::kSigKill: return ReadinessCode::kBaselineSigKill;
        case HelperProbeOutcome::kSigSegv: return ReadinessCode::kBaselineSigSegv;
        case HelperProbeOutcome::kSigSys: return ReadinessCode::kBaselineSigSys;
        case HelperProbeOutcome::kSigTrap: return ReadinessCode::kBaselineSigTrap;
        case HelperProbeOutcome::kBindingFailed: return ReadinessCode::kBaselineBindingFailed;
        case HelperProbeOutcome::kLoaderFailed: return ReadinessCode::kBaselineLoaderFailed;
        case HelperProbeOutcome::kCaptureFailed: return ReadinessCode::kBaselineCaptureFailed;
        case HelperProbeOutcome::kOutputWriteFailed: return ReadinessCode::kBaselineOutputWriteFailed;
        case HelperProbeOutcome::kIsolationFailed: return ReadinessCode::kBaselineIsolationFailed;
        case HelperProbeOutcome::kSetupFailed: return ReadinessCode::kBaselineSetupFailed;
        case HelperProbeOutcome::kExecFailed: return ReadinessCode::kBaselineExecFailed;
        case HelperProbeOutcome::kExitFailed: return ReadinessCode::kBaselineExitFailed;
        case HelperProbeOutcome::kOutputInvalid: return ReadinessCode::kBaselineOutputInvalid;
    }
    return ReadinessCode::kBaselineHelperFailed;
}

bool probe_isolation_outcome(const char* fixture_path, const char* mode,
                             IsolationOutcome expected) {
    int output_pipe[2] = {-1, -1};
    if (pipe2(output_pipe, O_CLOEXEC) != 0) return false;
    const pid_t child = spawn_helper(mode, fixture_path, -1, output_pipe[1]);
    close(output_pipe[1]);
    if (child < 0) { close(output_pipe[0]); return false; }

    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(expected == IsolationOutcome::kTimedOut ? 1000 : 2000);
    int status = 0;
    bool reaped = false;
    bool emitted_output = false;
    while (std::chrono::steady_clock::now() < deadline && !reaped) {
        struct pollfd descriptor {output_pipe[0], POLLIN, 0};
        const int ready = poll(&descriptor, 1, 10);
        if (ready < 0 && errno != EINTR) break;
        if (ready > 0 && (descriptor.revents & POLLIN) != 0) {
            uint8_t byte = 0;
            const ssize_t count = read(output_pipe[0], &byte, 1U);
            if (count > 0) emitted_output = true;
            else if (count < 0 && errno != EINTR && errno != EAGAIN) break;
        }
        const pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) reaped = true;
        else if (waited < 0 && errno != EINTR) break;
    }
    close(output_pipe[0]);

    const bool timed_out = !reaped;
    if (!reaped) {
        kill(child, SIGKILL);
        pid_t waited;
        do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
        reaped = waited == child;
    }
    if (!reaped || emitted_output) return false;
    switch (expected) {
        case IsolationOutcome::kFailed:
            return !timed_out && WIFEXITED(status) && WEXITSTATUS(status) == 70;
        case IsolationOutcome::kCrashed:
            return !timed_out && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
        case IsolationOutcome::kTimedOut:
            return timed_out && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
    }
    return false;
}

ReadinessResult probe_fresh_process_isolation(const char* fixture_path) {
    // Every abnormal helper is followed by a fully re-execed load/binding/
    // capture probe.  Readiness is withheld if any prior process can poison
    // constructors, globals, TLS, mappings, descriptors, or fixture capture.
    const HelperProbeOutcome baseline = probe_helper(fixture_path);
    if (baseline != HelperProbeOutcome::kOk) return {baseline_readiness_code(baseline)};
    if (!probe_isolation_outcome(fixture_path, "--selftest-fail", IsolationOutcome::kFailed)) {
        return {ReadinessCode::kFailureIsolationProbeFailed};
    }
    const HelperProbeOutcome after_failure = probe_helper(fixture_path);
    if (after_failure != HelperProbeOutcome::kOk) {
        return {ReadinessCode::kAfterFailureCaptureFailed, after_failure};
    }
    if (!probe_isolation_outcome(fixture_path, "--selftest-crash", IsolationOutcome::kCrashed)) {
        return {ReadinessCode::kCrashIsolationProbeFailed};
    }
    const HelperProbeOutcome after_crash = probe_helper(fixture_path);
    if (after_crash != HelperProbeOutcome::kOk) {
        return {ReadinessCode::kAfterCrashCaptureFailed, after_crash};
    }
    if (!probe_isolation_outcome(fixture_path, "--selftest-hang", IsolationOutcome::kTimedOut)) {
        return {ReadinessCode::kTimeoutIsolationProbeFailed};
    }
    const HelperProbeOutcome after_timeout = probe_helper(fixture_path);
    if (after_timeout != HelperProbeOutcome::kOk) {
        return {ReadinessCode::kAfterTimeoutCaptureFailed, after_timeout};
    }
    return {ReadinessCode::kReady};
}

ReadinessResult readiness_for_path(JNIEnv* env, jstring fixture_path) {
#if defined(__arm__) && __SIZEOF_POINTER__ == 4 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    if (fixture_path == nullptr) return {ReadinessCode::kFixturePathInvalid};
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    if (path == nullptr) return {ReadinessCode::kFixturePathInvalid};
    const ReadinessResult result = probe_fresh_process_isolation(path);
    env->ReleaseStringUTFChars(fixture_path, path);
    return result;
#else
    (void)env;
    (void)fixture_path;
    return {ReadinessCode::kUnsupportedProcessArchitecture};
#endif
}

std::string readiness_status_label(const ReadinessResult& result) {
    std::string label(readiness_code_label(result.code));
    if (result.helper_outcome != HelperProbeOutcome::kOk) {
        label += '|';
        label += readiness_code_label(baseline_readiness_code(result.helper_outcome));
    }
    return label;
}

void throw_failure(JNIEnv* env, const char* reason, const char* label) {
    if (env->ExceptionCheck()) return;
    jclass type = env->FindClass("com/armport/remote/worker/ProtocolFailure");
    if (type == nullptr) return;
    jmethodID constructor = env->GetMethodID(type, "<init>", "(Ljava/lang/String;Ljava/lang/String;)V");
    if (constructor == nullptr) return;
    jstring code = env->NewStringUTF(reason);
    jstring message = env->NewStringUTF(label);
    if (code == nullptr || message == nullptr) return;
    jobject failure = env->NewObject(type, constructor, code, message);
    if (failure != nullptr) env->Throw(static_cast<jthrowable>(failure));
}

std::string registers_json(const uint32_t* registers, size_t begin, size_t end) {
    std::string result = "[";
    for (size_t index = begin; index < end; ++index) {
        if (index != begin) result += ',';
        result += std::to_string(registers[index]);
    }
    return result + ']';
}

jbyteArray make_observation(JNIEnv* env, const NativeInput& input, const ArmportChildResultV1& result) {
    const ArmportFixtureOutputV1& output = result.output;
    if (result.magic != ARMPORT_CHILD_RESULT_MAGIC || result.version != ARMPORT_CHILD_RESULT_VERSION ||
        result.struct_size != sizeof(result) || result.status != ARMPORT_CHILD_OK ||
        output.magic != ARMPORT_FIXTURE_OUTPUT_MAGIC || output.abi_version != ARMPORT_FIXTURE_ABI_VERSION ||
        output.struct_size != sizeof(output) || output.status != ARMPORT_FIXTURE_OK ||
        output.stack_size != input.state.stack_size || output.nzcv > 15U ||
        output.instruction_count != 2U || output.instruction_count > input.state.instruction_limit ||
        output.memory_region_count != 0U || output.completed_effect_count != 0U ||
        output.native_stack_pointer == 0U || output.native_entry_address == 0U ||
        output.native_exit_address == 0U) return nullptr;
    std::string json = "{\"callee_saved\":" + registers_json(output.registers, 4U, 12U);
    json += ",\"completed_effects\":[],\"entry_address\":1048576";
    json += ",\"executor_identity\":\"android-arm32-source-v1\",\"exit_address\":3145728";
    json += ",\"fault\":null,\"final_stack_pointer\":" + std::to_string(input.state.logical_stack_pointer);
    json += ",\"initial_callee_saved\":" + registers_json(input.state.registers, 4U, 12U);
    json += ",\"initial_stack_pointer\":" + std::to_string(input.state.logical_stack_pointer);
    json += ",\"instruction_count\":" + std::to_string(output.instruction_count);
    json += ",\"kind\":\"direct-rule-observation\",\"memory\":[],\"nzcv\":" + std::to_string(output.nzcv);
    json += ",\"registers\":" + registers_json(output.registers, 0U, 13U);
    json += ",\"schema_version\":1,\"side\":\"source\",\"stack_bytes_hex\":\"";
    const char* digits = "0123456789abcdef";
    for (size_t index = 0; index < output.stack_size; ++index) {
        const uint8_t byte = output.stack_bytes[index];
        json += digits[byte >> 4U];
        json += digits[byte & 15U];
    }
    json += "\"}";
    if (json.size() > 32U * 1024U) return nullptr;
    jbyteArray encoded = env->NewByteArray(static_cast<jsize>(json.size()));
    if (encoded != nullptr) env->SetByteArrayRegion(encoded, 0, static_cast<jsize>(json.size()),
        reinterpret_cast<const jbyte*>(json.data()));
    return encoded;
}

// Function batches and results live outside the Java heap. Kotlin owns each
// block (NativePayload, reference counted under the server lock); every access
// is bounds-checked here against the size recorded at allocation.
constexpr uint64_t kPayloadMagic = 0x31444c5950535241ULL;  // "ARSPYLD1"
constexpr size_t kPayloadMaximumBytes = 128U * 1024U * 1024U;

struct alignas(16) PayloadBlock {
    uint64_t magic;
    uint64_t size;
    // Completed results take ownership of the pipe buffer without allocating
    // the output limit or copying a second result buffer in the ARM32 parent.
    std::vector<uint8_t>* output;
    uint8_t* data() { return output ? output->data() : reinterpret_cast<uint8_t*>(this) + sizeof(PayloadBlock); }
};
static_assert(sizeof(PayloadBlock) % 16U == 0U, "payload data must stay 16-byte aligned");

PayloadBlock* payload_block(JNIEnv* env, jlong handle) {
    auto* block = reinterpret_cast<PayloadBlock*>(static_cast<uintptr_t>(handle));
    if (block == nullptr || block->magic != kPayloadMagic) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "native payload handle is invalid");
        return nullptr;
    }
    return block;
}

bool payload_extent(JNIEnv* env, const PayloadBlock* block, jint offset, jint length) {
    if (offset < 0 || length < 0 ||
        static_cast<uint64_t>(offset) + static_cast<uint64_t>(length) > block->size) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "native payload extent is invalid");
        return false;
    }
    return true;
}

bool array_extent(JNIEnv* env, jbyteArray array, jint offset, jint length) {
    if (array == nullptr || offset < 0 || length < 0 ||
        static_cast<int64_t>(offset) + length > env->GetArrayLength(array)) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "payload transfer extent is invalid");
        return false;
    }
    return true;
}

PayloadBlock* allocate_payload(size_t size) {
    if (size == 0U || size > kPayloadMaximumBytes) return nullptr;
    // ARM32 malloc guarantees 8-byte alignment, but this over-aligned type
    // permits NEON stores with a mandatory 16-byte alignment hint. Ordinary
    // malloc can therefore SIGBUS while initializing even a one-byte result.
    void* allocation = nullptr;
    if (posix_memalign(&allocation, alignof(PayloadBlock), sizeof(PayloadBlock) + size) != 0)
        return nullptr;
    auto* block = static_cast<PayloadBlock*>(allocation);
    block->magic = kPayloadMagic;
    block->size = size;
    block->output = nullptr;
    return block;
}

// Map a completed function child to its protocol failure. Returns true only
// for a complete output; every other outcome has thrown a ProtocolFailure.
bool function_child_succeeded(JNIEnv* env, const OracleChildResult& result) {
    if (env->ExceptionCheck()) return false;
    if (result.resource_unavailable) {
        throw_failure(env, "RESOURCE_LIMIT", "worker native resources are temporarily unavailable");
    } else if (result.status == kTimeout) {
        throw_failure(env, "EXECUTION_TIMEOUT", "function child exceeded its deadline");
    } else if (result.status == kCancelled) {
        throw_failure(env, "CANCELLED", "function child cancellation observed");
    } else if (result.status == kIncomplete) {
        throw_failure(env, "NATIVE_OUTPUT_INCOMPLETE", "function output is incomplete");
    } else if (result.status != 0) {
        throw_failure(env, "WORKER_EXECUTION_FAILURE", "function child crashed");
    } else {
        return true;
    }
    return false;
}
} // namespace

extern "C" JNIEXPORT jlong JNICALL
Java_com_armport_remote_worker_NativePayloadMemory_nativeAllocate(JNIEnv*, jobject, jint size) {
    if (size <= 0) return 0;
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(allocate_payload(static_cast<size_t>(size))));
}

extern "C" JNIEXPORT void JNICALL
Java_com_armport_remote_worker_NativePayloadMemory_nativeFree(JNIEnv* env, jobject, jlong handle) {
    PayloadBlock* block = payload_block(env, handle);
    if (block == nullptr) return;
    block->magic = 0U;
    delete block->output;
    free(block);
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_armport_remote_worker_NativePayloadMemory_nativeExtent(JNIEnv* env, jobject, jlong handle) {
    PayloadBlock* block = payload_block(env, handle);
    if (block == nullptr) return 0;
    const uint64_t capacity = block->output ? block->output->capacity() : block->size;
    return static_cast<jlong>((capacity << 32U) | block->size);
}

extern "C" JNIEXPORT void JNICALL
Java_com_armport_remote_worker_NativePayloadMemory_nativeWrite(
    JNIEnv* env, jobject, jlong handle, jint offset, jbyteArray source, jint source_offset, jint length) {
    PayloadBlock* block = payload_block(env, handle);
    if (block == nullptr || !payload_extent(env, block, offset, length) ||
        !array_extent(env, source, source_offset, length)) return;
    env->GetByteArrayRegion(source, source_offset, length,
                            reinterpret_cast<jbyte*>(block->data() + offset));
}

extern "C" JNIEXPORT void JNICALL
Java_com_armport_remote_worker_NativePayloadMemory_nativeRead(
    JNIEnv* env, jobject, jlong handle, jint offset, jbyteArray destination, jint destination_offset,
    jint length) {
    PayloadBlock* block = payload_block(env, handle);
    if (block == nullptr || !payload_extent(env, block, offset, length) ||
        !array_extent(env, destination, destination_offset, length)) return;
    env->SetByteArrayRegion(destination, destination_offset, length,
                            reinterpret_cast<const jbyte*>(block->data() + offset));
}

extern "C" JNIEXPORT void JNICALL
Java_com_armport_remote_worker_NativePayloadMemory_nativeCopy(
    JNIEnv* env, jobject, jlong destination, jint destination_offset, jlong source, jint source_offset,
    jint length) {
    PayloadBlock* target = payload_block(env, destination);
    PayloadBlock* origin = target == nullptr ? nullptr : payload_block(env, source);
    if (origin == nullptr || !payload_extent(env, target, destination_offset, length) ||
        !payload_extent(env, origin, source_offset, length)) return;
    memmove(target->data() + destination_offset, origin->data() + source_offset, static_cast<size_t>(length));
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_armport_remote_worker_NativePayloadMemory_nativeMatches(
    JNIEnv* env, jobject, jlong handle, jint offset, jbyteArray source, jint source_offset, jint length) {
    PayloadBlock* block = payload_block(env, handle);
    if (block == nullptr || !payload_extent(env, block, offset, length) ||
        !array_extent(env, source, source_offset, length)) return JNI_FALSE;
    void* bytes = env->GetPrimitiveArrayCritical(source, nullptr);
    if (bytes == nullptr) return JNI_FALSE;
    const bool same = memcmp(block->data() + offset, static_cast<uint8_t*>(bytes) + source_offset,
                             static_cast<size_t>(length)) == 0;
    env->ReleasePrimitiveArrayCritical(source, bytes, JNI_ABORT);
    return same ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jobject JNICALL
Java_com_armport_remote_worker_NativePayloadMemory_nativeBuffer(JNIEnv* env, jobject, jlong handle) {
    PayloadBlock* block = payload_block(env, handle);
    if (block == nullptr) return nullptr;
    // Expose only the live extent, never a moved vector's unused capacity.
    // This view borrows the caller's ownership and does not escape hashing.
    return env->NewDirectByteBuffer(block->data(), static_cast<jlong>(block->size));
}

// The caller reserves the output limit in the ledger. Actual storage grows
// with the child's output and is transferred to the retained payload.
extern "C" JNIEXPORT jlong JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeExecuteFunctionPayload(
    JNIEnv* env, jobject, jlong input_handle, jint output_limit, jstring fixture_path,
    jint timeout_ms, jobject cancellation) {
    PayloadBlock* input = payload_block(env, input_handle);
    if (input == nullptr) return 0;
    if (fixture_path == nullptr || cancellation == nullptr || timeout_ms <= 0 ||
        output_limit < static_cast<jint>(sizeof(sr_function_output_header_v1)) ||
        output_limit > 64 * 1024 * 1024 ||
        input->size < sizeof(sr_function_input_header_v1)) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "function execution input is invalid");
        return 0;
    }
    jclass cancellation_class = env->GetObjectClass(cancellation);
    jmethodID cancelled_method = cancellation_class == nullptr ? nullptr :
        env->GetMethodID(cancellation_class, "get", "()Z");
    if (cancelled_method == nullptr) return 0;
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    if (path == nullptr) return 0;
    // Allocate ownership metadata before execution. The large output buffer
    // itself remains demand-sized, bounded by the admitted output limit.
    PayloadBlock* output = allocate_payload(1U);
    if (output != nullptr) output->output = new (std::nothrow) std::vector<uint8_t>();
    if (output == nullptr || output->output == nullptr) {
        free(output);
        env->ReleaseStringUTFChars(fixture_path, path);
        throw_failure(env, "RESOURCE_LIMIT", "worker native resources are temporarily unavailable");
        return 0;
    }
    OracleChildResult result = run_function_child_with_reservation_retry(
        input->data(), static_cast<size_t>(input->size), path, timeout_ms,
        static_cast<size_t>(output_limit), env, cancellation, cancelled_method);
    env->ReleaseStringUTFChars(fixture_path, path);
    if (!function_child_succeeded(env, result)) {
        delete output->output;
        free(output);
        return 0;
    }
    if (result.output.empty() || result.output.size() > static_cast<size_t>(output_limit)) {
        delete output->output;
        free(output);
        throw_failure(env, "NATIVE_OUTPUT_INCOMPLETE", "function output exceeds its reservation");
        return 0;
    }
    output->size = result.output.size();
    *output->output = std::move(result.output);
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(output));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeProcessArchitecture(JNIEnv* env, jobject) {
#if defined(__arm__) && __SIZEOF_POINTER__ == 4 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return env->NewStringUTF("armeabi-v7a/32-bit");
#else
    return env->NewStringUTF("unsupported-process-architecture");
#endif
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativePageSize(JNIEnv*, jobject) {
    const long page_size = sysconf(_SC_PAGESIZE);
    return page_size > 0 ? static_cast<jlong>(page_size) : 0;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeFixtureBuildIdentity(JNIEnv* env, jobject) {
    return env->NewStringUTF(ARMPORT_FIXTURE_BUILD_ID);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeReadinessStatus(JNIEnv* env, jobject,
                                                                   jstring fixture_path) {
    const std::string label = readiness_status_label(readiness_for_path(env, fixture_path));
    return env->NewStringUTF(label.c_str());
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeSupportsArchitecturalCapture(
    JNIEnv* env, jobject, jstring fixture_path) {
    return readiness_for_path(env, fixture_path).code == ReadinessCode::kReady ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jlongArray JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeChildLifecycleSnapshot(JNIEnv* env, jobject) {
    jlong values[9];
    {
        const std::lock_guard<std::mutex> guard(g_child_lifecycle.lock);
        values[0] = static_cast<jlong>(g_child_lifecycle.started);
        values[1] = static_cast<jlong>(g_child_lifecycle.active);
        values[2] = static_cast<jlong>(g_child_lifecycle.reaped);
        values[3] = static_cast<jlong>(g_child_lifecycle.cancelled_reaped);
        values[4] = static_cast<jlong>(g_child_lifecycle.timed_out_reaped);
        values[5] = static_cast<jlong>(g_child_lifecycle.crashed_reaped);
        values[6] = static_cast<jlong>(g_child_lifecycle.controlled_failed_reaped);
        values[7] = static_cast<jlong>(g_child_lifecycle.isolation_audited);
        values[8] = static_cast<jlong>(g_child_lifecycle.isolation_rejected);
    }
    jlongArray result = env->NewLongArray(9);
    if (result != nullptr) env->SetLongArrayRegion(result, 0, 9, values);
    return result;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeSrEnvironmentProbe(
    JNIEnv* env, jobject, jstring fixture_path) {
    if (fixture_path == nullptr) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "SR environment probe path is invalid");
        return nullptr;
    }
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    const std::string output = path == nullptr ? std::string() : run_sr_environment_child(path);
    if (path != nullptr) env->ReleaseStringUTFChars(fixture_path, path);
    if (output.empty() || output.size() > 16U * 1024U) {
        throw_failure(env, "NATIVE_OUTPUT_INVALID", "SR environment probe failed");
        return nullptr;
    }
    jbyteArray result = env->NewByteArray(static_cast<jsize>(output.size()));
    if (result != nullptr) env->SetByteArrayRegion(
        result, 0, static_cast<jsize>(output.size()),
        reinterpret_cast<const jbyte*>(output.data()));
    return result;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeSrEhReference(
    JNIEnv* env, jobject, jstring fixture_path) {
    if (fixture_path == nullptr) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "SR EH reference path is invalid");
        return nullptr;
    }
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    const std::string output = path == nullptr ? std::string() : run_sr_eh_reference_child(path);
    if (path != nullptr) env->ReleaseStringUTFChars(fixture_path, path);
    if (output.empty() || output.size() > kSrEhReferenceMaxOutput) {
        throw_failure(env, "NATIVE_OUTPUT_INVALID", "SR EH reference child failed");
        return nullptr;
    }
    jbyteArray result = env->NewByteArray(static_cast<jsize>(output.size()));
    if (result != nullptr) env->SetByteArrayRegion(
        result, 0, static_cast<jsize>(output.size()),
        reinterpret_cast<const jbyte*>(output.data()));
    return result;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeOracleReadinessStatus(
    JNIEnv* env, jobject, jstring fixture_path) {
    if (fixture_path == nullptr) return env->NewStringUTF("ORACLE_PATH_INVALID");
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    if (path == nullptr) return env->NewStringUTF("ORACLE_PATH_INVALID");
    const OracleChildResult result = run_oracle_child_with_reservation_retry(
        nullptr, 0U, path, 2000, sizeof(sr_oracle_output_header_v1),
        env, nullptr, nullptr);
    env->ReleaseStringUTFChars(fixture_path, path);
    if (result.status != 0 || result.output.size() != sizeof(sr_oracle_output_header_v1)) {
        return env->NewStringUTF("ORACLE_PROBE_FAILED");
    }
    sr_oracle_output_header_v1 output {};
    memcpy(&output, result.output.data(), sizeof(output));
    if (output.status == SR_ORACLE_INPUT_INVALID) return env->NewStringUTF("READY");
    if (output.status == SR_ORACLE_ADDRESS_BUSY) return env->NewStringUTF("ORACLE_ADDRESS_BUSY");
    return env->NewStringUTF("ORACLE_PROBE_FAILED");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeFunctionReadinessStatus(
    JNIEnv* env, jobject, jstring fixture_path) {
    if (fixture_path == nullptr) return env->NewStringUTF("FUNCTION_PATH_INVALID");
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    if (path == nullptr) return env->NewStringUTF("FUNCTION_PATH_INVALID");
    const OracleChildResult result = run_function_child_with_reservation_retry(
        nullptr, 0U, path, 2000, sizeof(sr_function_output_header_v1),
        env, nullptr, nullptr);
    env->ReleaseStringUTFChars(fixture_path, path);
    if (result.status != 0 || result.output.size() != sizeof(sr_function_output_header_v1)) {
        return env->NewStringUTF("FUNCTION_PROBE_FAILED");
    }
    sr_function_output_header_v1 output {};
    memcpy(&output, result.output.data(), sizeof(output));
    if (output.status == SR_FUNCTION_INPUT_INVALID) return env->NewStringUTF("READY");
    if (output.status == SR_FUNCTION_ADDRESS_BUSY) {
        return env->NewStringUTF("FUNCTION_ADDRESS_BUSY");
    }
    return env->NewStringUTF("FUNCTION_PROBE_FAILED");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeSupportReadinessStatus(
    JNIEnv* env, jobject, jstring fixture_path) {
    if (fixture_path == nullptr) return env->NewStringUTF("SUPPORT_PATH_INVALID");
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    if (path == nullptr) return env->NewStringUTF("SUPPORT_PATH_INVALID");
    // An empty batch proves exec, the contract reservation, and the output
    // ABI: a healthy child reports SR_SUPPORT_INPUT_INVALID.
    const OracleChildResult result = run_support_child_with_reservation_retry(
        nullptr, 0U, path, 2000, sizeof(sr_support_output_header_v1),
        env, nullptr, nullptr);
    env->ReleaseStringUTFChars(fixture_path, path);
    uint32_t status = 0U;
    if (result.status != 0 ||
        !batch_output_complete(NativeBatchProtocol::kSupport, result.output, &status) ||
        result.output.size() != sizeof(sr_support_output_header_v1)) {
        return env->NewStringUTF("SUPPORT_PROBE_FAILED");
    }
    if (status == SR_SUPPORT_INPUT_INVALID) return env->NewStringUTF("READY");
    if (status == SR_SUPPORT_ADDRESS_BUSY) return env->NewStringUTF("SUPPORT_ADDRESS_BUSY");
    return env->NewStringUTF("SUPPORT_PROBE_FAILED");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeLoaderReadinessStatus(
    JNIEnv* env, jobject, jstring fixture_path) {
    if (fixture_path == nullptr) return env->NewStringUTF("LOADER_PATH_INVALID");
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    if (path == nullptr) return env->NewStringUTF("LOADER_PATH_INVALID");
    // Empty stdin proves the child can be exec'd and speaks the output ABI.
    const OracleChildResult result = run_loader_child(
        nullptr, 0U, path, 2000, sizeof(sr_loader_output_header_v1),
        env, nullptr, nullptr);
    env->ReleaseStringUTFChars(fixture_path, path);
    uint32_t status = 0U;
    if (result.status != 0 ||
        !batch_output_complete(NativeBatchProtocol::kLoader, result.output, &status) ||
        result.output.size() != sizeof(sr_loader_output_header_v1)) {
        return env->NewStringUTF("LOADER_PROBE_FAILED");
    }
    if (status == SR_LOADER_INPUT_INVALID) return env->NewStringUTF("READY");
    return env->NewStringUTF("LOADER_PROBE_FAILED");
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeExecuteLoader(
    JNIEnv* env, jobject, jbyteArray input_bytes, jstring fixture_path,
    jint timeout_ms, jint maximum_output_bytes, jobject cancellation) {
    if (input_bytes == nullptr || fixture_path == nullptr || cancellation == nullptr ||
        timeout_ms <= 0 ||
        maximum_output_bytes < static_cast<jint>(sizeof(sr_loader_output_header_v1)) ||
        maximum_output_bytes > static_cast<jint>(SR_LOADER_ORACLE_MAX_OUTPUT_BYTES)) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "loader execution input is invalid");
        return nullptr;
    }
    jclass cancellation_class = env->GetObjectClass(cancellation);
    jmethodID cancelled_method = cancellation_class == nullptr ? nullptr :
        env->GetMethodID(cancellation_class, "get", "()Z");
    if (cancelled_method == nullptr) return nullptr;
    const jsize length = env->GetArrayLength(input_bytes);
    if (length < static_cast<jsize>(sizeof(sr_loader_input_header_v1)) ||
        static_cast<size_t>(length) > 4096U) {
        throw_failure(env, "RESOURCE_LIMIT", "loader batch exceeds its input limit");
        return nullptr;
    }
    jbyte* bytes = env->GetByteArrayElements(input_bytes, nullptr);
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    OracleChildResult result;
    if (bytes != nullptr && path != nullptr) {
        result = run_loader_child(
            reinterpret_cast<const uint8_t*>(bytes), static_cast<size_t>(length),
            path, timeout_ms, static_cast<size_t>(maximum_output_bytes),
            env, cancellation, cancelled_method);
    }
    if (path != nullptr) env->ReleaseStringUTFChars(fixture_path, path);
    if (bytes != nullptr) env->ReleaseByteArrayElements(input_bytes, bytes, JNI_ABORT);
    if (env->ExceptionCheck()) return nullptr;
    if (bytes == nullptr || path == nullptr) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "loader execution input is invalid");
    } else if (result.status == kTimeout) {
        throw_failure(env, "EXECUTION_TIMEOUT", "loader child exceeded its deadline");
    } else if (result.status == kCancelled) {
        throw_failure(env, "CANCELLED", "loader child cancellation observed");
    } else if (result.status == kIncomplete) {
        throw_failure(env, "NATIVE_OUTPUT_INCOMPLETE", "loader output is incomplete");
    } else if (result.status != 0) {
        throw_failure(env, "WORKER_EXECUTION_FAILURE", "loader child crashed");
    } else {
        jbyteArray output = env->NewByteArray(static_cast<jsize>(result.output.size()));
        if (output != nullptr) {
            env->SetByteArrayRegion(output, 0, static_cast<jsize>(result.output.size()),
                                    reinterpret_cast<const jbyte*>(result.output.data()));
            return output;
        }
    }
    return nullptr;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeExecuteSupport(
    JNIEnv* env, jobject, jbyteArray input_bytes, jstring fixture_path,
    jint timeout_ms, jint maximum_output_bytes, jobject cancellation) {
    if (input_bytes == nullptr || fixture_path == nullptr || cancellation == nullptr ||
        timeout_ms <= 0 ||
        maximum_output_bytes < static_cast<jint>(sizeof(sr_support_output_header_v1)) ||
        maximum_output_bytes > 1024 * 1024) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "support execution input is invalid");
        return nullptr;
    }
    jclass cancellation_class = env->GetObjectClass(cancellation);
    jmethodID cancelled_method = cancellation_class == nullptr ? nullptr :
        env->GetMethodID(cancellation_class, "get", "()Z");
    if (cancelled_method == nullptr) return nullptr;
    const jsize length = env->GetArrayLength(input_bytes);
    if (length < static_cast<jsize>(sizeof(sr_support_input_header_v1)) ||
        static_cast<size_t>(length) > 4U * 1024U * 1024U) {
        throw_failure(env, "RESOURCE_LIMIT", "support batch exceeds its input limit");
        return nullptr;
    }
    jbyte* bytes = env->GetByteArrayElements(input_bytes, nullptr);
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    OracleChildResult result;
    if (bytes != nullptr && path != nullptr) {
        result = run_support_child_with_reservation_retry(
            reinterpret_cast<const uint8_t*>(bytes), static_cast<size_t>(length),
            path, timeout_ms, static_cast<size_t>(maximum_output_bytes),
            env, cancellation, cancelled_method);
    }
    if (path != nullptr) env->ReleaseStringUTFChars(fixture_path, path);
    if (bytes != nullptr) env->ReleaseByteArrayElements(input_bytes, bytes, JNI_ABORT);
    if (env->ExceptionCheck()) return nullptr;
    if (bytes == nullptr || path == nullptr) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "support execution input is invalid");
    } else if (result.status == kTimeout) {
        throw_failure(env, "EXECUTION_TIMEOUT", "support child exceeded its deadline");
    } else if (result.status == kCancelled) {
        throw_failure(env, "CANCELLED", "support child cancellation observed");
    } else if (result.status == kIncomplete) {
        throw_failure(env, "NATIVE_OUTPUT_INCOMPLETE", "support output is incomplete");
    } else if (result.status != 0) {
        throw_failure(env, "WORKER_EXECUTION_FAILURE", "support child crashed");
    } else {
        jbyteArray output = env->NewByteArray(static_cast<jsize>(result.output.size()));
        if (output != nullptr) {
            env->SetByteArrayRegion(output, 0, static_cast<jsize>(result.output.size()),
                                    reinterpret_cast<const jbyte*>(result.output.data()));
            return output;
        }
    }
    return nullptr;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeExecuteOracle(
    JNIEnv* env, jobject, jbyteArray input_bytes, jstring fixture_path,
    jint timeout_ms, jint maximum_output_bytes, jobject cancellation) {
    if (input_bytes == nullptr || fixture_path == nullptr || cancellation == nullptr ||
        timeout_ms <= 0 || maximum_output_bytes < static_cast<jint>(sizeof(sr_oracle_output_header_v1)) ||
        maximum_output_bytes > 64 * 1024 * 1024) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "oracle execution input is invalid");
        return nullptr;
    }
    jclass cancellation_class = env->GetObjectClass(cancellation);
    jmethodID cancelled_method = cancellation_class == nullptr ? nullptr :
        env->GetMethodID(cancellation_class, "get", "()Z");
    if (cancelled_method == nullptr) return nullptr;
    const jsize length = env->GetArrayLength(input_bytes);
    if (length < static_cast<jsize>(sizeof(sr_oracle_input_header_v1)) ||
        static_cast<size_t>(length) > 16U * 1024U * 1024U) {
        throw_failure(env, "RESOURCE_LIMIT", "oracle batch exceeds its input limit");
        return nullptr;
    }
    jbyte* bytes = env->GetByteArrayElements(input_bytes, nullptr);
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    OracleChildResult result;
    if (bytes != nullptr && path != nullptr) {
        result = run_oracle_child_with_reservation_retry(
            reinterpret_cast<const uint8_t*>(bytes), static_cast<size_t>(length),
            path, timeout_ms, static_cast<size_t>(maximum_output_bytes),
            env, cancellation, cancelled_method);
    }
    if (path != nullptr) env->ReleaseStringUTFChars(fixture_path, path);
    if (bytes != nullptr) env->ReleaseByteArrayElements(input_bytes, bytes, JNI_ABORT);
    if (env->ExceptionCheck()) return nullptr;
    if (bytes == nullptr || path == nullptr) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "oracle execution input is invalid");
    } else if (result.status == kTimeout) {
        throw_failure(env, "EXECUTION_TIMEOUT", "oracle child exceeded its deadline");
    } else if (result.status == kCancelled) {
        throw_failure(env, "CANCELLED", "oracle child cancellation observed");
    } else if (result.status == kIncomplete) {
        throw_failure(env, "NATIVE_OUTPUT_INCOMPLETE", "oracle output is incomplete");
    } else if (result.status != 0) {
        char label[96];
        if (result.child_reaped && WIFSIGNALED(result.child_status)) {
            snprintf(label, sizeof(label), "oracle child signal=%d",
                     WTERMSIG(result.child_status));
        } else if (result.child_reaped && WIFEXITED(result.child_status)) {
            snprintf(label, sizeof(label), "oracle child exit=%d",
                     WEXITSTATUS(result.child_status));
        } else {
            snprintf(label, sizeof(label), "oracle child not reaped");
        }
        throw_failure(env, "WORKER_EXECUTION_FAILURE", label);
    } else {
        jbyteArray output = env->NewByteArray(static_cast<jsize>(result.output.size()));
        if (output != nullptr) {
            env->SetByteArrayRegion(output, 0, static_cast<jsize>(result.output.size()),
                                    reinterpret_cast<const jbyte*>(result.output.data()));
            return output;
        }
    }
    return nullptr;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_armport_remote_worker_Arm32Adapter_nativeExecute(JNIEnv* env, jobject,
    jbyteArray input_bytes, jstring fixture_path, jint timeout_ms, jobject cancellation,
    jint execution_mode) {
    if (input_bytes == nullptr || fixture_path == nullptr || cancellation == nullptr ||
        timeout_ms <= 0 || execution_mode < 0 || execution_mode > 5) {
        throw_failure(env, "PROTOCOL_STATE_INVALID", "native input is invalid");
        return nullptr;
    }
    jclass cancellation_class = env->GetObjectClass(cancellation);
    jmethodID cancelled_method = cancellation_class == nullptr ? nullptr :
        env->GetMethodID(cancellation_class, "get", "()Z");
    if (cancelled_method == nullptr) return nullptr;
    const jsize length = env->GetArrayLength(input_bytes);
    if (length < 0 || static_cast<size_t>(length) > 76U + kMaxStackBytes) {
        throw_failure(env, "RESOURCE_LIMIT", "native input exceeds its limit");
        return nullptr;
    }
    jbyte* bytes = env->GetByteArrayElements(input_bytes, nullptr);
    const char* path = env->GetStringUTFChars(fixture_path, nullptr);
    NativeInput input;
    ArmportChildResultV1 result {};
    const bool valid = bytes != nullptr && path != nullptr &&
        decode_input(reinterpret_cast<uint8_t*>(bytes), static_cast<size_t>(length), &input);
    if (valid) result = execute_child(
        input, path, timeout_ms, env, cancellation, cancelled_method, execution_mode);
    if (path != nullptr) env->ReleaseStringUTFChars(fixture_path, path);
    if (bytes != nullptr) env->ReleaseByteArrayElements(input_bytes, bytes, JNI_ABORT);
    if (env->ExceptionCheck()) return nullptr;
    if (!valid) throw_failure(env, "PROTOCOL_STATE_INVALID", "native input is invalid");
    else if (result.status == kTimeout) throw_failure(env, "EXECUTION_TIMEOUT", "native child exceeded its deadline");
    else if (result.status == kCancelled) throw_failure(env, "CANCELLED", "native child cancellation observed");
    else if (result.status == kIncomplete) throw_failure(env, "NATIVE_OUTPUT_INCOMPLETE", "native output is incomplete");
    else if (result.status == kCrash) throw_failure(env, "WORKER_EXECUTION_FAILURE", "native child crashed");
    else if (result.status == kControlledFailure) throw_failure(env, "WORKER_EXECUTION_FAILURE", "native child reported a controlled failure");
    else if (result.status == ARMPORT_CHILD_BINDING_INVALID) throw_failure(env, "NATIVE_BINDING_FAILURE", "installed fixture binding is invalid");
    else if (result.status == ARMPORT_CHILD_LOADER_FAILED) throw_failure(env, "NATIVE_LOADER_FAILURE", "fixture could not be loaded");
    else if (result.status == ARMPORT_CHILD_INPUT_INVALID) throw_failure(env, "PROTOCOL_STATE_INVALID", "native child rejected its input");
    else if (result.status == ARMPORT_CHILD_ENTRY_FAILED) throw_failure(env, "WORKER_EXECUTION_FAILURE", "fixture entry failed");
    else if (result.status == ARMPORT_CHILD_ISOLATION_INVALID) throw_failure(env, "NATIVE_ISOLATION_FAILURE", "native child isolation audit failed");
    else if (result.status != ARMPORT_CHILD_OK) throw_failure(env, "NATIVE_OUTPUT_INVALID", "native child output is invalid");
    else {
        jbyteArray output = make_observation(env, input, result);
        if (output != nullptr) return output;
        throw_failure(env, "NATIVE_OUTPUT_INVALID", "native observation is invalid");
    }
    return nullptr;
}
