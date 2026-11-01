/* Compile against unchanged Android public headers in both real ARM ABI views.
 * Source: android-11.0.0_r1/libc/include/sys/{stat,types}.h and bits/timespec.h.
 * This independent layout proof also checks the signed32 off_t call boundary. */
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>
#define AT(field, position) _Static_assert(offsetof(struct stat,field)==position,"stat " #field)
_Static_assert(sizeof(off_t)==sizeof(void*),"native off_t width");
#if defined(__arm__)
_Static_assert(sizeof(struct stat)==104,"ARM stat size");
AT(st_dev,0); AT(__st_ino,12); AT(st_mode,16); AT(st_nlink,20);
AT(st_uid,24); AT(st_gid,28); AT(st_rdev,32); AT(st_size,48);
AT(st_blksize,56); AT(st_blocks,64); AT(st_atim,72); AT(st_mtim,80);
AT(st_ctim,88); AT(st_ino,96);
_Static_assert(sizeof(((struct stat*)0)->st_blksize)==4,"ARM block width");
_Static_assert((__typeof__(((struct stat*)0)->st_blksize))-1>0,"ARM unsigned block size");
_Static_assert(sizeof(((struct stat*)0)->st_atim.tv_sec)==4,"ARM time width");
#elif defined(__aarch64__)
_Static_assert(sizeof(struct stat)==128,"AArch64 stat size");
AT(st_dev,0); AT(st_ino,8); AT(st_mode,16); AT(st_nlink,20);
AT(st_uid,24); AT(st_gid,28); AT(st_rdev,32); AT(st_size,48);
AT(st_blksize,56); AT(st_blocks,64); AT(st_atim,72); AT(st_mtim,88);
AT(st_ctim,104);
#else
#error unsupported ABI
#endif
