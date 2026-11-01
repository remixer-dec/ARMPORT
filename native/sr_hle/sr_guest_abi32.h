#ifndef SR_GUEST_ABI32_H
#define SR_GUEST_ABI32_H

/* Public Android armeabi-v7a (Bionic LP32) layouts and flag values that
 * translated code shares with the runtime. Translated code was compiled
 * against these exact layouts; the AArch64 host's own structs differ in field
 * order (addrinfo vs glibc), field set (passwd, sigaction) or width (ifreq,
 * cmsghdr). Flag and request numbers (O_*, SA_*, SO_*, ioctl) are identical on
 * both Android ABIs and pass through. Every value is verified against the NDK's
 * ARM32 headers by tests/bionic_abi_probe.c, which refuses to compile on any
 * mismatch. Never derive one of these from a host header. */

/* struct addrinfo: BSD order, ai_canonname before ai_addr. */
#define SR_G32_ADDRINFO_FLAGS 0
#define SR_G32_ADDRINFO_FAMILY 4
#define SR_G32_ADDRINFO_SOCKTYPE 8
#define SR_G32_ADDRINFO_PROTOCOL 12
#define SR_G32_ADDRINFO_ADDRLEN 16
#define SR_G32_ADDRINFO_CANONNAME 20
#define SR_G32_ADDRINFO_ADDR 24
#define SR_G32_ADDRINFO_NEXT 28
#define SR_G32_ADDRINFO_SIZE 32

/* struct hostent. */
#define SR_G32_HOSTENT_NAME 0
#define SR_G32_HOSTENT_ALIASES 4
#define SR_G32_HOSTENT_ADDRTYPE 8
#define SR_G32_HOSTENT_LENGTH 12
#define SR_G32_HOSTENT_ADDR_LIST 16
#define SR_G32_HOSTENT_SIZE 20

/* struct passwd: LP32 Bionic has no pw_gecos member. */
#define SR_G32_PASSWD_NAME 0
#define SR_G32_PASSWD_PASSWD 4
#define SR_G32_PASSWD_UID 8
#define SR_G32_PASSWD_GID 12
#define SR_G32_PASSWD_DIR 16
#define SR_G32_PASSWD_SHELL 20
#define SR_G32_PASSWD_SIZE 24

/* struct iovec, struct msghdr, struct cmsghdr (4-byte CMSG alignment). */
#define SR_G32_IOVEC_BASE 0
#define SR_G32_IOVEC_LEN 4
#define SR_G32_IOVEC_SIZE 8
#define SR_G32_MSGHDR_NAME 0
#define SR_G32_MSGHDR_NAMELEN 4
#define SR_G32_MSGHDR_IOV 8
#define SR_G32_MSGHDR_IOVLEN 12
#define SR_G32_MSGHDR_CONTROL 16
#define SR_G32_MSGHDR_CONTROLLEN 20
#define SR_G32_MSGHDR_FLAGS 24
#define SR_G32_MSGHDR_SIZE 28
#define SR_G32_CMSGHDR_LEN 0
#define SR_G32_CMSGHDR_LEVEL 4
#define SR_G32_CMSGHDR_TYPE 8
#define SR_G32_CMSGHDR_SIZE 12
#define SR_G32_CMSG_ALIGN 4

/* struct sigaction: the LP32 userspace layout with a one-word sa_mask, not
 * the kernel's rt_sigaction layout. */
#define SR_G32_SIGACTION_HANDLER 0
#define SR_G32_SIGACTION_MASK 4
#define SR_G32_SIGACTION_FLAGS 8
#define SR_G32_SIGACTION_RESTORER 12
#define SR_G32_SIGACTION_SIZE 16
#define SR_G32_SIGSET_SIZE 4

/* struct stat (the stat64 body). */
#define SR_G32_STAT_DEV 0
#define SR_G32_STAT_LEGACY_INO 12
#define SR_G32_STAT_MODE 16
#define SR_G32_STAT_NLINK 20
#define SR_G32_STAT_UID 24
#define SR_G32_STAT_GID 28
#define SR_G32_STAT_RDEV 32
#define SR_G32_STAT_SIZE_FIELD 48
#define SR_G32_STAT_BLKSIZE 56
#define SR_G32_STAT_BLOCKS 64
#define SR_G32_STAT_ATIM 72
#define SR_G32_STAT_MTIM 80
#define SR_G32_STAT_CTIM 88
#define SR_G32_STAT_INO 96
#define SR_G32_STAT_SIZE 104

/* struct tm, timeval/timespec (time_t and long are 32 bits). */
#define SR_G32_TM_GMTOFF 36
#define SR_G32_TM_ZONE 40
#define SR_G32_TM_SIZE 44
#define SR_G32_TIMEVAL_SIZE 8
#define SR_G32_TIMESPEC_SIZE 8
#define SR_G32_TIME_T_SIZE 4

/* struct ifreq / struct ifconf (socket ioctls). */
#define SR_G32_IFREQ_NAME 0
#define SR_G32_IFREQ_UNION 16
#define SR_G32_IFREQ_SIZE 32
#define SR_G32_IFCONF_LEN 0
#define SR_G32_IFCONF_BUF 4
#define SR_G32_IFCONF_SIZE 8

/* sigjmp_buf: the runtime's private record must fit inside it. */
#define SR_G32_SIGJMP_BUF_SIZE 260

#endif
