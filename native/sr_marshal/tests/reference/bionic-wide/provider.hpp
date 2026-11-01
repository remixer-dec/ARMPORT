// Test-only host ABI shim. The upstream source files remain unchanged.
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <climits>
#include <sys/param.h>
#include <uchar.h>
#include <wchar.h>
struct sr_bionic_mbstate { uint8_t __seq[4]; uint8_t reserved[4]; };
#define mbstate_t sr_bionic_mbstate
extern "C" {
int sr_ref_mbsinit(const mbstate_t*) asm("mbsinit");
size_t sr_ref_mbrtowc(wchar_t*, const char*, size_t, mbstate_t*) asm("mbrtowc");
size_t sr_ref_mbrlen(const char*, size_t, mbstate_t*) asm("mbrlen");
size_t sr_ref_mbrtoc32(char32_t*, const char*, size_t, mbstate_t*) asm("mbrtoc32");
size_t sr_ref_c32rtomb(char*, char32_t, mbstate_t*) asm("c32rtomb");
size_t sr_ref_wcrtomb(char*, wchar_t, mbstate_t*) asm("wcrtomb");
size_t sr_ref_mbsrtowcs(wchar_t*, const char**, size_t, mbstate_t*) asm("mbsrtowcs");
size_t sr_ref_wcsrtombs(char*, const wchar_t**, size_t, mbstate_t*) asm("wcsrtombs");
size_t sr_ref_mbsnrtowcs(wchar_t*, const char**, size_t, size_t, mbstate_t*) asm("mbsnrtowcs");
size_t sr_ref_wcsnrtombs(char*, const wchar_t**, size_t, size_t, mbstate_t*) asm("wcsnrtombs");
}
#define mbsinit sr_ref_mbsinit
#define mbrtowc sr_ref_mbrtowc
#define mbrlen sr_ref_mbrlen
#define mbrtoc32 sr_ref_mbrtoc32
#define c32rtomb sr_ref_c32rtomb
#define wcrtomb sr_ref_wcrtomb
#define mbsrtowcs sr_ref_mbsrtowcs
#define wcsrtombs sr_ref_wcsrtombs
#define mbsnrtowcs sr_ref_mbsnrtowcs
#define wcsnrtombs sr_ref_wcsnrtombs
#define DEF_STRONG(name)
