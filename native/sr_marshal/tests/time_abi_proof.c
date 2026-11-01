/* Compile with unchanged official NDK public headers for both actual ABIs. */
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <sys/time.h>
_Static_assert((time_t)-1 < 0, "signed time_t");
_Static_assert(sizeof(time_t)==sizeof(void *), "time_t width");
#define TM_AT(field, at) _Static_assert(offsetof(struct tm,field)==at,"tm " #field)
#define TM_INT(field, at) TM_AT(field,at); \
    _Static_assert(sizeof(((struct tm *)0)->field)==4,"tm int width " #field)
TM_INT(tm_sec,0); TM_INT(tm_min,4); TM_INT(tm_hour,8); TM_INT(tm_mday,12);
TM_INT(tm_mon,16); TM_INT(tm_year,20); TM_INT(tm_wday,24);
TM_INT(tm_yday,28); TM_INT(tm_isdst,32);
_Static_assert(sizeof(((struct tm *)0)->tm_gmtoff)==sizeof(void *),"offset width");
_Static_assert((__typeof__(((struct tm *)0)->tm_gmtoff))-1 < 0,"signed offset");
_Static_assert(sizeof(((struct timeval *)0)->tv_sec)==sizeof(void *),"timeval seconds");
_Static_assert(sizeof(((struct timeval *)0)->tv_usec)==sizeof(void *),"timeval useconds");
_Static_assert((__typeof__(((struct timeval *)0)->tv_usec))-1 < 0,"signed useconds");
_Static_assert(offsetof(struct timeval,tv_sec)==0,"seconds position");
#if defined(__arm__)
_Static_assert(sizeof(struct tm)==44,"ARM tm size");
TM_AT(tm_gmtoff,36); TM_AT(tm_zone,40);
_Static_assert(sizeof(struct timeval[2])==16,"ARM timevals size");
_Static_assert(offsetof(struct timeval,tv_usec)==4,"ARM useconds position");
#elif defined(__aarch64__)
_Static_assert(sizeof(struct tm)==56,"AArch64 tm size");
TM_AT(tm_gmtoff,40); TM_AT(tm_zone,48);
_Static_assert(sizeof(struct timeval[2])==32,"AArch64 timevals size");
_Static_assert(offsetof(struct timeval,tv_usec)==8,"AArch64 useconds position");
#else
#error unsupported ABI
#endif
