// SR-C4 native reference child: runs the packaged ARM32 EH fixture natively.
//
// The fixture (libsr_c4_eh_fixture.so) imports the EHABI unwinder from the
// packaged product libfmodex.so, exactly as libMBExpMobile.so does.  This
// child loads both from its own directory, calls sr_c4_eh_run once with a
// pipe, and prints one canonical JSON record carrying both image digests,
// the return value, and the complete log.  The SR-translated run on the
// linux flavor must reproduce the log byte for byte.

#include "sha256.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if !defined(__arm__) || __SIZEOF_POINTER__ != 4 || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the SR-C4 reference child must be built for little-endian 32-bit ARM"
#endif

namespace {

constexpr size_t kMaximumImageBytes = 16U * 1024U * 1024U;
constexpr size_t kMaximumLogBytes = 24U * 1024U;
int g_protocol_fd = STDOUT_FILENO;

bool sibling_directory(std::string* directory) {
    char path[1024];
    const ssize_t count = readlink("/proc/self/exe", path, sizeof(path) - 1U);
    if (count <= 0 || static_cast<size_t>(count) >= sizeof(path)) return false;
    path[count] = '\0';
    char* slash = strrchr(path, '/');
    if (slash == nullptr) return false;
    *slash = '\0';
    *directory = path;
    return true;
}

bool file_digest(const std::string& path, std::string* hex) {
    const int descriptor = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) return false;
    ArmportSha256 digest;
    armport_sha256_init(&digest);
    uint8_t buffer[4096];
    size_t total = 0U;
    bool ok = true;
    for (;;) {
        const ssize_t count = read(descriptor, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { ok = false; break; }
        if (count == 0) break;
        total += static_cast<size_t>(count);
        if (total > kMaximumImageBytes) { ok = false; break; }
        armport_sha256_update(&digest, buffer, static_cast<size_t>(count));
    }
    close(descriptor);
    if (!ok || total == 0U) return false;
    uint8_t raw[32];
    armport_sha256_finish(&digest, raw);
    static const char kHex[] = "0123456789abcdef";
    hex->clear();
    for (uint8_t byte : raw) {
        hex->push_back(kHex[byte >> 4]);
        hex->push_back(kHex[byte & 15U]);
    }
    return true;
}

bool write_all(int descriptor, const std::string& text) {
    const char* cursor = text.data();
    size_t size = text.size();
    while (size != 0U) {
        const ssize_t count = write(descriptor, cursor, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        cursor += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

[[noreturn]] void finish(const char* status, const std::string& fixture_sha256,
                         const std::string& fmodex_sha256, uint32_t result,
                         const std::vector<uint8_t>& log) {
    static const char kHex[] = "0123456789abcdef";
    std::string log_hex;
    log_hex.reserve(log.size() * 2U);
    for (uint8_t byte : log) {
        log_hex.push_back(kHex[byte >> 4]);
        log_hex.push_back(kHex[byte & 15U]);
    }
    // Keys are emitted in canonical (sorted) order without whitespace.
    std::string record = "{\"fixture_sha256\":\"" + fixture_sha256 +
        "\",\"fmodex_sha256\":\"" + fmodex_sha256 +
        "\",\"log_hex\":\"" + log_hex +
        "\",\"return_value\":" + std::to_string(result) +
        ",\"schema\":\"armport_sr_c4_eh_reference_v1\",\"status\":\"" + status + "\"}";
    const bool ok = write_all(g_protocol_fd, record);
    // Never run image destructors after the evidence is written.
    _exit(ok ? 0 : 1);
}

}  // namespace

int main() {
    // Image constructors are untrusted with respect to the protocol pipe.
    const int protocol = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    const int sink = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (protocol < 0 || sink < 0 || dup2(sink, STDOUT_FILENO) < 0 ||
        dup2(sink, STDERR_FILENO) < 0) {
        return 126;
    }
    g_protocol_fd = protocol;
    std::string directory;
    std::string fixture_sha256;
    std::string fmodex_sha256;
    const std::vector<uint8_t> empty;
    if (!sibling_directory(&directory)) finish("PATH_INVALID", "", "", 0U, empty);
    const std::string fmodex = directory + "/libfmodex.so";
    const std::string fixture = directory + "/libsr_c4_eh_fixture.so";
    if (!file_digest(fmodex, &fmodex_sha256) || !file_digest(fixture, &fixture_sha256)) {
        finish("IMAGE_UNREADABLE", fixture_sha256, fmodex_sha256, 0U, empty);
    }
    if (dlopen(fmodex.c_str(), RTLD_NOW | RTLD_GLOBAL) == nullptr) {
        finish("FMODEX_DLOPEN_FAILED", fixture_sha256, fmodex_sha256, 0U, empty);
    }
    void* handle = dlopen(fixture.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        finish("FIXTURE_DLOPEN_FAILED", fixture_sha256, fmodex_sha256, 0U, empty);
    }
    using Run = uint32_t (*)(int);
    const auto run = reinterpret_cast<Run>(dlsym(handle, "sr_c4_eh_run"));
    if (run == nullptr) finish("ENTRY_MISSING", fixture_sha256, fmodex_sha256, 0U, empty);
    int log_pipe[2] = {-1, -1};
    if (pipe2(log_pipe, O_CLOEXEC) != 0) {
        finish("PIPE_FAILED", fixture_sha256, fmodex_sha256, 0U, empty);
    }
    // The log is a few KiB, far below the default pipe capacity; an oversize
    // log blocks the writer and the parent's deadline fails the probe.
    const uint32_t result = run(log_pipe[1]);
    close(log_pipe[1]);
    std::vector<uint8_t> log;
    uint8_t buffer[4096];
    for (;;) {
        const ssize_t count = read(log_pipe[0], buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) finish("LOG_READ_FAILED", fixture_sha256, fmodex_sha256, result, empty);
        if (count == 0) break;
        if (log.size() + static_cast<size_t>(count) > kMaximumLogBytes) {
            finish("LOG_OVERSIZE", fixture_sha256, fmodex_sha256, result, empty);
        }
        log.insert(log.end(), buffer, buffer + count);
    }
    finish("OK", fixture_sha256, fmodex_sha256, result, log);
}
