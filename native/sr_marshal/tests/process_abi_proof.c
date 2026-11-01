/* Real ARM targets against unchanged official Bionic public headers. */
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
_Static_assert(sizeof(pid_t)==4,"pid_t width");
_Static_assert(sizeof(long)==sizeof(void*),"native long width");
#define X(name,value) _Static_assert(name==value,"guest sysconf " #name);
#include "../sr_marshal_sysconf.inc"
#undef X
_Static_assert(_SC_UIO_MAXIOV==0x26,"sysconf alias");
#if defined(__arm__)
_Static_assert(_POSIX_V7_ILP32_OFF32==1,"guest default ABI");
_Static_assert(_POSIX_V7_ILP32_OFFBIG==-1,"guest large offsets");
_Static_assert(_POSIX_V7_LP64_OFF64==-1,"guest LP64");
_Static_assert(_POSIX_V7_LPBIG_OFFBIG==-1,"guest large model");
#endif
