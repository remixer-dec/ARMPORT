#include <stddef.h>
#include <zlib.h>
_Static_assert(sizeof(uInt)==4 && sizeof(z_crc_t)==4,"zlib word widths");
#if defined(__arm__)
_Static_assert(sizeof(z_stream)==56 && sizeof(uLong)==4 && sizeof(gzFile)==4,"ARM32 zlib ABI");
#define FIELD(n,off) _Static_assert(offsetof(z_stream,n)==off,"ARM32 z_stream field " #n)
FIELD(next_in,0);FIELD(avail_in,4);FIELD(total_in,8);FIELD(next_out,12);FIELD(avail_out,16);FIELD(total_out,20);
FIELD(msg,24);FIELD(state,28);FIELD(zalloc,32);FIELD(zfree,36);FIELD(opaque,40);FIELD(data_type,44);FIELD(adler,48);FIELD(reserved,52);
#elif defined(__aarch64__)
_Static_assert(sizeof(z_stream)==112 && sizeof(uLong)==8 && sizeof(gzFile)==8,"AArch64 zlib ABI");
#define FIELD(n,off) _Static_assert(offsetof(z_stream,n)==off,"AArch64 z_stream field " #n)
FIELD(next_in,0);FIELD(avail_in,8);FIELD(total_in,16);FIELD(next_out,24);FIELD(avail_out,32);FIELD(total_out,40);
FIELD(msg,48);FIELD(state,56);FIELD(zalloc,64);FIELD(zfree,72);FIELD(opaque,80);FIELD(data_type,88);FIELD(adler,96);FIELD(reserved,104);
#else
#error Expected Android ARM ABI
#endif
#undef FIELD
