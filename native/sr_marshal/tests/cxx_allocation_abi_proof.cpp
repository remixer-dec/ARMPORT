#include <new>
#include <stdint.h>
typedef void *(*allocation_type)(std::size_t);
typedef void (*deallocation_type)(void *);
static allocation_type const scalar __attribute__((used)) = &::operator new;
static allocation_type const array __attribute__((used)) = &::operator new[];
static deallocation_type const release_scalar __attribute__((used)) = &::operator delete;
static deallocation_type const release_array __attribute__((used)) = &::operator delete[];
#if defined(__arm__)
static_assert(sizeof(std::size_t)==4 && sizeof(void *)==4, "guest C++ ABI");
#elif defined(__aarch64__)
static_assert(sizeof(std::size_t)==8 && sizeof(void *)==8, "native C++ ABI");
#else
#error unsupported ABI
#endif
