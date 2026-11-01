#include <assert.h>
#include <stdint.h>
_Static_assert(sizeof(int)==4,"Bionic signed line number");
_Static_assert(sizeof(uint32_t)==4,"guest pointer word");
_Static_assert(sizeof(void *)==sizeof(uintptr_t),"native pointer transport");
static void (*const prototype)(const char *,int,const char *) __attribute__((unused))=&__assert;
#if defined(__arm__)
_Static_assert(sizeof(void *)==4,"ARM32 guest pointer ABI");
#elif defined(__aarch64__)
_Static_assert(sizeof(void *)==8,"AArch64 native pointer ABI");
#else
#error unsupported ABI
#endif
