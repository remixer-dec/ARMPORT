#include <pthread.h>
#include <stdint.h>
/* Exit/join transport an opaque ARM32 value. They never dereference it or
 * translate it into the guest window. The public prototype is proved separately. */
_Static_assert(sizeof(uint32_t)==4, "guest result width");
_Static_assert(sizeof(uintptr_t)==sizeof(void *), "native pointer transport");
#if defined(__arm__)
_Static_assert(sizeof(void *)==4, "guest result transport width");
#elif defined(__aarch64__)
_Static_assert(sizeof(void *)==8, "native zero-extended result transport width");
#else
#error unsupported ABI
#endif
