#include <signal.h>
#include <stdint.h>
_Static_assert(SIG_BLOCK == 0 && SIG_UNBLOCK == 1 && SIG_SETMASK == 2, "mask operations");
_Static_assert(SIGUSR1 == 10 && SIGUSR2 == 12 && SIGKILL == 9 && SIGSTOP == 19, "signal numbering");
_Static_assert((uintptr_t)SIG_DFL == 0 && (uintptr_t)SIG_IGN == 1, "signal sentinels");
#if defined(__arm__)
_Static_assert(sizeof(sigset_t) == 4, "ARM32 signal mask");
#elif defined(__aarch64__)
_Static_assert(sizeof(sigset_t) == 8, "AArch64 Bionic signal mask");
#else
#error unsupported ABI
#endif
/* Exact legacy ndk_cruft.cpp body (Android 11), renamed for independent
 * compilation. The retained complete source records its LP32-only export. */
static sighandler_t sr_proof_bsd_signal(int signum, sighandler_t handler) {
  return signal(signum, handler);
}
static sighandler_t (*const proof)(int, sighandler_t) __attribute__((used)) = sr_proof_bsd_signal;
