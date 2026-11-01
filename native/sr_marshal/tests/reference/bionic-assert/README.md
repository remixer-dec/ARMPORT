assert.cpp is unchanged android-11.0.0_r1 Bionic; android-16.0.0_r1 is byte-identical.
include/assert.h is unchanged official NDK r23 public assert.h. The host-only
sys/cdefs.h shim adds Bionic __noreturn to glibc dependency definitions. The
async_safe/log.h dependency and fatal.c replace only the fatal log sink, preserving
source formatting and native abort. This qualifies Bionic argument ordering and
formatting plus real SIGABRT; it does not qualify Android logcat/tombstones.
The provider is privately built for tests; it is not a product runtime substitute.
https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/bionic/assert.cpp
https://android.googlesource.com/platform/bionic/+/android-16.0.0_r1/libc/bionic/assert.cpp
