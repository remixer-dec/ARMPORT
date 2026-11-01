#include <stddef.h>
#undef malloc
#undef free
#undef async_safe_fatal
static void *(*allocate)(size_t);
static void (*release)(void *);
static void (*terminate)();
extern "C" void sr_source_bind(void *(*a)(size_t),void (*r)(void *),void (*f)()) {
 allocate=a;release=r;terminate=f;
}
extern "C" void *sr_source_malloc(size_t size) { return allocate(size); }
extern "C" void sr_source_free(void *pointer) { release(pointer); }
extern "C" __attribute__((noreturn)) void sr_source_fatal(const char *, ...) {
 terminate();__builtin_trap();
}
