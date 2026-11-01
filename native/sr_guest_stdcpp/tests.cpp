#include <atomic>
#include <cassert>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstring>
#include <csignal>
#include <cstdio>
#include <sys/resource.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

extern "C" int sr_guest_guard_acquire(void*);
extern "C" void sr_guest_guard_release(void*);
extern "C" void sr_guest_guard_abort(void*);
extern "C" void sr_guest_pure_virtual();
static int log_fd = -1;
extern "C" int __android_log_write(int priority, const char* tag, const char* message) {
  assert(priority == 7 && std::strcmp(tag, "libc") == 0);
  assert(write(log_fd, message, std::strlen(message)) == (ssize_t)std::strlen(message));
  return 0;
}

int main() {
  // Guard starts at a four-byte offset: an eight-byte host ABI access corrupts
  // either the canary or the adjacent object, even when uncontended.
  struct alignas(8) Arena { uint32_t left, guard, right; };
  for (int iteration = 0; iteration != 100; ++iteration) {
    Arena arena{0x12345678, 0, 0x98765432};
    errno = EDOM;
    assert(sr_guest_guard_acquire(&arena.guard) == 1);
    assert((arena.guard & 1) == 0);
    sr_guest_guard_abort(&arena.guard);
    assert((arena.guard & 3) == 0);
    assert(sr_guest_guard_acquire(&arena.guard) == 1);
    sr_guest_guard_release(&arena.guard);
    assert(arena.guard == 1 && sr_guest_guard_acquire(&arena.guard) == 0);
    assert(errno == EDOM && arena.left == 0x12345678 && arena.right == 0x98765432);
  }
  for (bool retry : {false, true}) {
    for (int iteration = 0; iteration != 40; ++iteration) {
      Arena arena{0x12345678, 0, 0x98765432};
      std::atomic<int> ready{0}, owners{0}, failures{0};
      int published = 0;
      assert(sr_guest_guard_acquire(&arena.guard) == 1);
      std::vector<std::thread> waiters;
      for (int thread = 0; thread != 12; ++thread) {
        waiters.emplace_back([&] {
          errno = ERANGE;
          ready.fetch_add(1);
          if (sr_guest_guard_acquire(&arena.guard)) {
            owners.fetch_add(1);
            published = 42;
            sr_guest_guard_release(&arena.guard);
          }
          if (published != 42 || errno != ERANGE) failures.fetch_add(1);
        });
      }
      while (ready.load() != 12) std::this_thread::yield();
      // Require the real waiter transition before release/abort.
      while (__atomic_load_n(&arena.guard, __ATOMIC_RELAXED) != 0x200) std::this_thread::yield();
      errno = EDOM;
      if (retry) sr_guest_guard_abort(&arena.guard);
      else { published = 42; sr_guest_guard_release(&arena.guard); }
      assert(errno == EDOM);
      for (auto& thread : waiters) thread.join();
      assert(failures == 0 && owners == (retry ? 1 : 0));
      assert(arena.guard == 1 && arena.left == 0x12345678 && arena.right == 0x98765432);
    }
  }
  int channel[2];
  assert(pipe(channel) == 0);
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    close(channel[0]); log_fd = channel[1];
    rlimit limit{0, 0}; setrlimit(RLIMIT_CORE, &limit);
    sr_guest_pure_virtual();
    _exit(99);
  }
  close(channel[1]);
  char message[256] = {};
  ssize_t length = read(channel[0], message, sizeof(message) - 1);
  assert(length > 0); close(channel[0]);
  int status = 0; assert(waitpid(child, &status, 0) == child);
  assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
  assert(std::strcmp(message, "Pure virtual function called. Are you calling virtual methods from a destructor?") == 0);
  std::puts("guest-stdcpp: PASS lifecycle=100 contention=80 threads=960 pure_virtual=SIGABRT");
}
