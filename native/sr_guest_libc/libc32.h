#ifndef ARMPORT_LIBC32_H
#define ARMPORT_LIBC32_H
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

static inline int refuse(int error) { errno = error; return -1; }
#endif
