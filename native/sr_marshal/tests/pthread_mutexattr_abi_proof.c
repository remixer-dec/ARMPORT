/* Public ABI facts; compiled against unchanged official NDK headers. */
#include <pthread.h>
#include <stdint.h>
_Static_assert(sizeof(pthread_mutexattr_t) == sizeof(long), "Bionic mutexattr width");
_Static_assert((pthread_mutexattr_t)-1 < 0, "signed Bionic mutexattr");
#if defined(__arm__)
_Static_assert(sizeof(pthread_mutexattr_t) == 4, "guest attribute width");
_Static_assert(_Alignof(pthread_mutexattr_t) == 4, "guest attribute alignment");
#elif defined(__aarch64__)
_Static_assert(sizeof(pthread_mutexattr_t) == 8, "native attribute width");
_Static_assert(_Alignof(pthread_mutexattr_t) == 8, "native attribute alignment");
#else
#error unsupported ABI
#endif
