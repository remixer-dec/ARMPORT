/* Compile against unchanged NDK public headers in both actual Android ABIs. */
#include <stddef.h>
#include <stdint.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#define INFO_AT(field, at) _Static_assert(offsetof(struct sysinfo, field)==at, "sysinfo " #field)
_Static_assert(sizeof(((struct sysinfo *)0)->procs)==2, "process count width");
_Static_assert(sizeof(((struct sysinfo *)0)->mem_unit)==4, "memory unit width");
_Static_assert((__typeof__(((struct sysinfo *)0)->uptime))-1<0, "signed uptime");
_Static_assert((__typeof__(((struct sysinfo *)0)->loads[0]))-1>0, "unsigned loads");
_Static_assert((__typeof__(((struct sysinfo *)0)->totalram))-1>0, "unsigned memory");
_Static_assert(sizeof(((struct sysinfo *)0)->uptime)==sizeof(void*), "uptime width");
_Static_assert(sizeof(((struct sysinfo *)0)->loads[0])==sizeof(void*), "load width");
#if defined(__arm__)
_Static_assert(sizeof(struct sysinfo)==64, "ARM sysinfo size");
INFO_AT(uptime,0); INFO_AT(loads,4); INFO_AT(totalram,16); INFO_AT(freeram,20);
INFO_AT(sharedram,24); INFO_AT(bufferram,28); INFO_AT(totalswap,32); INFO_AT(freeswap,36);
INFO_AT(procs,40); INFO_AT(pad,42); INFO_AT(totalhigh,44); INFO_AT(freehigh,48);
INFO_AT(mem_unit,52); INFO_AT(_f,56);
#elif defined(__aarch64__)
_Static_assert(sizeof(struct sysinfo)==112, "AArch64 sysinfo size");
INFO_AT(uptime,0); INFO_AT(loads,8); INFO_AT(totalram,32); INFO_AT(freeram,40);
INFO_AT(sharedram,48); INFO_AT(bufferram,56); INFO_AT(totalswap,64); INFO_AT(freeswap,72);
INFO_AT(procs,80); INFO_AT(pad,82); INFO_AT(totalhigh,88); INFO_AT(freehigh,96);
INFO_AT(mem_unit,104); INFO_AT(_f,108);
#else
#error unsupported ABI
#endif
#define NAME_AT(field, at) \
    _Static_assert(offsetof(struct utsname,field)==at, "utsname " #field); \
    _Static_assert(sizeof(((struct utsname *)0)->field)==65, "utsname field size " #field)
_Static_assert(SYS_NMLN==65 && sizeof(struct utsname)==390, "utsname size");
NAME_AT(sysname,0); NAME_AT(nodename,65); NAME_AT(release,130);
NAME_AT(version,195); NAME_AT(machine,260); NAME_AT(domainname,325);
