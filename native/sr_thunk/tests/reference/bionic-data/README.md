Unchanged Android 11 Bionic source. `ndk_cruft_data.cpp` is also byte-identical
to android-16.0.0_r1. The native source control undefines __LP64__ only for this
header-free table unit; no system headers are compiled under the wrong ABI.
DSO control includes __dso_handle.h with a preprocessor symbol rename and
CRT_LEGACY_WORKAROUND, preserving the zero-initialized legacy object body.

https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/bionic/ndk_cruft_data.cpp
https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/arch-common/bionic/__dso_handle.h

`sys-user.h` is the unchanged official NDK r23 sysroot `usr/include/sys/user.h`
retained in the filesystem-libc checkpoint. Its PAGE_SIZE=4096 macro supplies
the Bionic source control independently of the Linux host header. API-specific
ARM32/AArch64 compiler proofs use that official sysroot directly.
