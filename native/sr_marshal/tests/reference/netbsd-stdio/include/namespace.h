/* Test-only namespace shims; upstream sources remain unchanged. */
#undef __weak_alias
#define __weak_alias(a,b)
#define fgetwln sr_ref_fgetwln
#define fparseln sr_ref_fparseln
#define _fileno sr_ref_fileno
#define _DIAGASSERT assert
