#ifndef SR_SOURCE_NEW_PROVIDER_H
#define SR_SOURCE_NEW_PROVIDER_H
#include <new>
#include <stddef.h>
#include <stdlib.h>
extern "C" void *sr_source_malloc(size_t);
extern "C" void sr_source_free(void *);
extern "C" __attribute__((noreturn)) void sr_source_fatal(const char *, ...);
#define malloc sr_source_malloc
#define free sr_source_free
#define async_safe_fatal sr_source_fatal
#endif
