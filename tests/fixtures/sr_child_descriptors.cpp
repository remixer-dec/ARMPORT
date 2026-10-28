#include "child_descriptors.h"

#include <assert.h>
#include <chrono>
#include <cstdio>
#include <dirent.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <vector>

static void wait_success(pid_t child) {
    assert(child > 0);
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char** argv) {
    if (argc == 2 && strcmp(argv[1], "--inspect") == 0) {
        DIR* entries = opendir("/proc/self/fd");
        assert(entries != nullptr);
        while (const dirent* entry = readdir(entries)) {
            if (entry->d_name[0] == '.') continue;
            const int descriptor = atoi(entry->d_name);
            assert(descriptor < STDERR_FILENO || descriptor == dirfd(entries));
        }
        closedir(entries);
        assert(fcntl(STDIN_FILENO, F_GETFD) >= 0);
        assert(fcntl(STDOUT_FILENO, F_GETFD) >= 0);
        return 0;
    }
    rlimit limit {};
    assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
    assert(limit.rlim_cur >= 4096);
    std::vector<int> descriptors;
    // Multiple getdents buffers, sockets, non-CLOEXEC and sparse high FDs.
    for (int index = 0; index < 700; ++index) {
        const int fd = open("/dev/null", O_RDONLY);
        assert(fd >= 0);
        descriptors.push_back(fd);
    }
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    const int high = fcntl(descriptors[0], F_DUPFD, static_cast<int>(limit.rlim_cur) - 16);
    assert(high > pair[1]);
    assert(!close_child_descriptors_from_proc("/path/that/does/not/exist"));
    assert(!close_child_descriptors_from_proc("/dev/null"));
    assert(fcntl(high, F_GETFD) >= 0);
    for (int lower_limit : {0, 1}) {
        const pid_t child = fork();
        if (child == 0) {
            // No parent-side snapshot can include this descriptor.
            assert(open("/dev/null", O_RDONLY) >= 0);
            if (lower_limit) {
                rlimit reduced = limit;
                reduced.rlim_cur = 1024;
                assert(setrlimit(RLIMIT_NOFILE, &reduced) == 0);
            }
            close_child_descriptors(static_cast<int>(limit.rlim_cur));
            char* const args[] = {argv[0], const_cast<char*>("--inspect"), nullptr};
            char* const environment[] = {nullptr};
            execve(argv[0], args, environment);
            _exit(126);
        }
        wait_success(child);
    }
    assert(fcntl(high, F_GETFD) >= 0); // Parent descriptors remain untouched.
    for (const int fd : descriptors) close(fd);
    close(high); close(pair[0]); close(pair[1]);
    if (argc == 2 && strcmp(argv[1], "--benchmark") == 0) {
        for (bool fast : {false, true}) {
            const auto start = std::chrono::steady_clock::now();
            for (int index = 0; index < 5; ++index) {
                const pid_t child = fork();
                if (child == 0) {
                    if (fast) close_child_descriptors(static_cast<int>(limit.rlim_cur));
                    else for (int fd = 2; fd < static_cast<int>(limit.rlim_cur); ++fd) close(fd);
                    _exit(0);
                }
                wait_success(child);
            }
            const auto elapsed = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - start).count() / 5;
            printf("descriptor_close=%s limit=%llu mean_ms=%.3f\n", fast ? "live" : "bounded",
                static_cast<unsigned long long>(limit.rlim_cur), elapsed);
        }
    }
    puts("child_descriptor_checks=PASS dense=700 sparse=1 fresh_exec=2 unavailable=2");
}
