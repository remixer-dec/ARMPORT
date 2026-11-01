/* Independent actual public Bionic layouts, compiled in both ARM ABI views. */
#include <dirent.h>
#include <stddef.h>
#include <stdint.h>
_Static_assert(sizeof(struct dirent)==280,"Bionic dirent size");
_Static_assert(offsetof(struct dirent,d_ino)==0,"inode offset");
_Static_assert(sizeof(((struct dirent*)0)->d_ino)==8,"inode width");
_Static_assert(offsetof(struct dirent,d_off)==8,"cookie offset");
_Static_assert(sizeof(((struct dirent*)0)->d_off)==8,"cookie width");
_Static_assert(offsetof(struct dirent,d_reclen)==16,"record length");
_Static_assert(offsetof(struct dirent,d_type)==18,"type offset");
_Static_assert(offsetof(struct dirent,d_name)==19,"name offset");
_Static_assert(sizeof(((struct dirent*)0)->d_name)==256,"name capacity");
_Static_assert(sizeof(struct dirent64)==sizeof(struct dirent),"dirent64 alias");
