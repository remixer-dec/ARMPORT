Bionic's `bionic_arm_atomics.c` is copied unchanged from Android 11:
https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/arch-arm/bionic/atomics_arm.c

Its BSD license is retained in the file. Tests rename its symbols and compile
it as an independent `__sync` reference alongside the runtime's `__atomic`
implementation. Android 4.4 uses the same source behavior. This contract has full
barriers, old-value inc/dec/swap, and cmpxchg returns 0 on success or 1 on failure.
The older Android 4.0 ARM assembly has no barriers and returns 2 on mismatch;
that obsolete implementation is not the selected Android 11 runtime contract.

`bionic_fpclassify.cpp` is retained unchanged from Android 11 Bionic's
[libc/bionic/fpclassify.cpp](https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/bionic/fpclassify.cpp).
Its definitions establish the legacy predicate signatures, absent from current
public math headers. The native bridge test supplies builtin macro definitions
and omits unrelated strong aliases to compile this source in the Linux fixture.

`bionic_gethostname.cpp` is copied unchanged from Android 11 Bionic's
[libc/bionic/gethostname.cpp](https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/bionic/gethostname.cpp).
Its BSD license is retained. The process fixture builds this file into a private
native provider and binds the oracle to its exact exported symbol, avoiding
host fortified inline calls that would bypass the independent provider.

`bionic-sysconf.h` is the unchanged official NDK r23 `bits/sysconf.h` copied from
the remote worker's retained sysroot. It independently checks the complete
marshal query table. Actual ARMv7/AArch64 target proofs validate the identifier
values and ARM32 V7 model flags against the official dependency headers.

`linux_compat_sysinfo.inc` retains the unchanged `COMPAT_SYSCALL_DEFINE1(sysinfo)`
body from Linux's
[kernel/sys.c](https://android.googlesource.com/kernel/common/+/7d2a07b769330c34b4deabeed939325c77a7ec2f/kernel/sys.c),
with the original SPDX GPL-2.0 notice. It is compiled only in the independent
system-record test fixture. The host shim supplies the captured native input,
ARM public record type, page size and user copy; it does not alter conversion.
Production uses its own checked serializer and rejects values the kernel would
silently narrow. This reference does not qualify those rejected cases as native
successes or change the existing Bionic references.

`bionic_mutexattr_destroy.inc` retains the unchanged function body and BSD
license from Android 11 Bionic's
[libc/bionic/pthread_mutex.cpp](https://android.googlesource.com/platform/bionic/+/refs/tags/android-11.0.0_r1/libc/bionic/pthread_mutex.cpp).
The complete unchanged source and transport URL are retained in
`armport-workspace/projects/dmtest/runs/pthread-mutexattr-destroy-20261029-v1/`.
The native fixture renames the function and supplies int32_t as its ARM guest
attribute type; its body independently establishes the four-byte -1 publication.
Host opaque attribute lifecycle tests use separate native libc objects. The
reference is test-only and is never part of the production native inventory.

`bionic-detach/` compiles Android 11's complete unchanged `pthread_detach.cpp`
against controlled private-state shims. Its [provenance and limits](bionic-detach/README.md)
describe the independent decision oracle. Native thread lifetime controls and
actual production context/stack cleanup are checked separately.
