#pragma once

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

// Called in the single surviving thread after fork, before exec. Do not use
// opendir/readdir or allocate here: another parent thread may have held a libc
// allocator lock at fork. Android permits getdents64 (also used by readdir),
// whereas close_range is not allowed by every supported app seccomp policy.
inline bool close_child_descriptors_from_proc(const char* directory) {
    const int listing = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (listing < 0) return false;
    alignas(uint64_t) unsigned char buffer[4096];
    bool complete = false;
    for (;;) {
        const long count = syscall(SYS_getdents64, listing, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            complete = count == 0;
            break;
        }
        size_t position = 0;
        while (position < static_cast<size_t>(count)) {
            // linux_dirent64: ino64, off64, reclen16, type8, name[].
            constexpr size_t name_offset = 19;
            if (static_cast<size_t>(count) - position <= name_offset) goto finished;
            uint16_t length = 0;
            memcpy(&length, buffer + position + 16, sizeof(length));
            if (length <= name_offset || length > static_cast<size_t>(count) - position)
                goto finished;
            const char* name = reinterpret_cast<const char*>(buffer + position + name_offset);
            const size_t available = length - name_offset;
            if (memchr(name, '\0', available) == nullptr) goto finished;
            if (name[0] != '.') {
                unsigned descriptor = 0;
                if (name[0] == '\0') goto finished;
                for (size_t index = 0; name[index] != '\0'; ++index) {
                    if (name[index] < '0' || name[index] > '9' ||
                        descriptor > (INT_MAX - static_cast<unsigned>(name[index] - '0')) / 10U)
                        goto finished;
                    descriptor = descriptor * 10U + static_cast<unsigned>(name[index] - '0');
                }
                if (descriptor >= STDERR_FILENO && static_cast<int>(descriptor) != listing)
                    close(static_cast<int>(descriptor));
            }
            position += length;
        }
    }
finished:
    close(listing);
    return complete;
}

inline void close_child_descriptors(int descriptor_limit) {
    if (close_child_descriptors_from_proc("/proc/self/fd")) return;
    // Preserve the existing bounded fallback if procfs is unavailable. This
    // intentionally never invokes close_range, including as a feature probe.
    for (int descriptor = STDERR_FILENO; descriptor < descriptor_limit; ++descriptor)
        close(descriptor);
}
