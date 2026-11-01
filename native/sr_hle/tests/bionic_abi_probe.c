#define _GNU_SOURCE 1
/* Bionic ABI ground truth for every guest-visible layout the runtime encodes.
 * Compiled by the NDK for armeabi-v7a and arm64-v8a (never executed): the
 * test reads sr_abi_values from the assembly and compares each row with the
 * runtime's declared layouts. Under ARM32 the shared guest ABI header is also
 * checked at compile time, so a layout mismatch cannot even build.
 *
 * Rows are R(name, value); the name order is parsed from this file. */
#include <android/native_activity.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <utime.h>
#include <wchar.h>

#include "../sr_guest_abi32.h"

#define ABSENT 0xffffffffu
#define O(type, member) ((unsigned)offsetof(type, member))
#define S(type) ((unsigned)sizeof(type))
#define W(type, member) ((unsigned)sizeof(((type *)0)->member))

#if defined(__LP64__)
#define PASSWD_GECOS O(struct passwd, pw_gecos)
#define STAT_LEGACY_INO ABSENT
#else
#define PASSWD_GECOS ABSENT
#define STAT_LEGACY_INO O(struct stat, __st_ino)
#endif

const unsigned sr_abi_values[] = {
#define R(name, value) (value),
#include "bionic_abi_rows.inc"
#undef R
};

#if defined(__arm__)
#define G(constant, value) _Static_assert((constant) == (value), #constant " != Bionic ARM32");
#include "bionic_abi_guest32.inc"
#undef G
#endif
