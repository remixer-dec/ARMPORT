#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <time.h>
#include <unistd.h>

namespace armport::oracle {

inline bool read_exact(int fd, void* destination, size_t size) {
    auto* bytes = static_cast<uint8_t*>(destination);
    while (size != 0U) {
        const ssize_t count = read(fd, bytes, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        bytes += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

inline bool write_all(int fd, const void* source, size_t size) {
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

inline uint64_t elapsed_nanoseconds(const timespec& begin, const timespec& end) {
    int64_t seconds = static_cast<int64_t>(end.tv_sec) - begin.tv_sec;
    int64_t nanos = static_cast<int64_t>(end.tv_nsec) - begin.tv_nsec;
    if (nanos < 0) {
        --seconds;
        nanos += INT64_C(1000000000);
    }
    if (seconds < 0) return 0U;
    return static_cast<uint64_t>(seconds) * UINT64_C(1000000000) +
        static_cast<uint64_t>(nanos);
}

inline bool sibling_directory(std::string* directory) {
    char path[1024];
    const ssize_t count = readlink("/proc/self/exe", path, sizeof(path));
    if (count <= 0 || static_cast<size_t>(count) >= sizeof(path)) return false;
    path[count] = '\0';
    char* slash = strrchr(path, '/');
    if (slash == nullptr) return false;
    *slash = '\0';
    *directory = path;
    return true;
}

// Call before dlopen so constructor output cannot corrupt the protocol pipe.
inline int isolate_protocol_output() {
    const int protocol = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (protocol < 0) return -1;
    const int sink = open("/dev/null", O_WRONLY | O_CLOEXEC);
    const bool ok = sink >= 0 && dup2(sink, STDOUT_FILENO) >= 0 &&
        dup2(sink, STDERR_FILENO) >= 0;
    if (sink >= 0 && sink != STDOUT_FILENO && sink != STDERR_FILENO) close(sink);
    if (ok) return protocol;
    close(protocol);
    return -1;
}

}  // namespace armport::oracle
