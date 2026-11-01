/* Host-only dependency shim for unchanged Bionic assert.h. */
#include_next <sys/cdefs.h>
#ifndef __noreturn
#define __noreturn __attribute__((__noreturn__))
#endif
