/* The retained pure-virtual entry has one constant diagnostic and terminates.
 * Route it through the same guest log/abort imports as SR-C1 stack failure.
 */
#pragma once
#include <stdlib.h>
#if defined(SR_STDCXX_HOST_TEST)
extern "C" int __android_log_write(int, const char*, const char*);
#else
#include <android/log.h>
#endif
static inline __attribute__((noreturn)) void __libc_fatal(const char* message) {
  __android_log_write(7, "libc", message);
  abort();
}
