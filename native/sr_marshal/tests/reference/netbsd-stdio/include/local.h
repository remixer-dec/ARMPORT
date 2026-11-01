#include <stddef.h>
struct sr_ref_extension { void *_fgetstr_buf; size_t _fgetstr_len; };
struct sr_ref_extension *sr_ref_extension(FILE *);
char *sr_ref_fgetstr(FILE *, size_t *, int);
#define _EXT(fp) sr_ref_extension(fp)
#define _SET_ORIENTATION(fp,n) ((void)fwide(fp,n))
#define __fgetwc_unlock fgetwc
#define __sfileno fileno
#define __fgetstr sr_ref_fgetstr
#define fgetln(f,l) sr_ref_fgetstr(f,l,'\n')
#define FPARSELN_UNESCESC 1
#define FPARSELN_UNESCCONT 2
#define FPARSELN_UNESCCOMM 4
#define FPARSELN_UNESCREST 8
#define FPARSELN_UNESCALL 15
