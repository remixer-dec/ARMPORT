#include <jni.h>
#include "armport_fixture.h"
#include "fixture_build_manifest.h"

#include <chrono>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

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
    // Android application seccomp policies can terminate a child with SIGSYS
    // for the direct close_range syscall even when the syscall is declared by
    // the NDK headers.  The bounded loop is already the portable fallback and
    // keeps stdin/stdout while closing every inherited descriptor above them.
    for (int descriptor = STDERR_FILENO;
         descriptor < static_cast<int>(descriptor_limit.rlim_cur); ++descriptor) close(descriptor);
    char* const arguments[] = {
        const_cast<char*>(executable.c_str()), const_cast<char*>(mode),
        const_cast<char*>(fixture_path), nullptr,
    };
    char* const environment[] = {const_cast<char*>("PATH=/system/bin"), nullptr};
    execve(executable.c_str(), arguments, environment);
    _exit(127);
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
} // namespace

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
