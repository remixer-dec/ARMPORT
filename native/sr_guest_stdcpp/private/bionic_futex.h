/* Private adapter for the retained Android 7 __cxa_guard.cpp only.
 * Bionic's internal futex syscall leaves errno unchanged. The public syscall
 * import uses libc errno, so save/restore it at this guest boundary.
 */
#pragma once
#include <errno.h>
#include <linux/futex.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static inline int __futex_wait_ex(volatile void* word, bool shared, int value,
                                bool realtime, const timespec* timeout) {
  if (shared || realtime || timeout != nullptr) abort();
  int saved = errno;
  int result = syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, value, nullptr, nullptr, 0);
  int error = errno;
  errno = saved;
  return result == -1 ? -error : result;
}

static inline int __futex_wake_ex(volatile void* word, bool shared, int count) {
  if (shared) abort();
  int saved = errno;
  int result = syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, count, nullptr, nullptr, 0);
  int error = errno;
  errno = saved;
  return result == -1 ? -error : result;
}
