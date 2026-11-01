#include <pthread.h>
#include <stdint.h>
/* Guest pthread_t is represented by an opaque runtime token. The provider
 * receives the full native pthread_t obtained from the owned registry. */
_Static_assert(sizeof(pthread_t)==sizeof(void *), "Bionic pthread width");
_Static_assert(_Generic((pthread_t)0, long: 1, default: 0), "Bionic pthread is long");
#if defined(__arm__)
_Static_assert(sizeof(pthread_t)==4, "guest token width");
#elif defined(__aarch64__)
_Static_assert(sizeof(pthread_t)==8, "native pthread width");
#else
#error unsupported ABI
#endif
