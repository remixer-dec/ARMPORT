# Guest Bionic C++ ABI dependency

`__cxa_guard.cpp` and `__cxa_pure_virtual.cpp` are unchanged Android 7 sources:

- https://android.googlesource.com/platform/bionic/+/android-7.0.0_r1/libc/bionic/__cxa_guard.cpp
- https://android.googlesource.com/platform/bionic/+/android-7.0.0_r1/libc/bionic/__cxa_pure_virtual.cpp

Their original Apache 2.0 notices are retained. `build.sh` builds ARM-state,
softfp guest code with NDK r23. The guest guard remains a four-byte ARM EABI
object; host AArch64 C++ guard functions must never receive it. All four guard
and pure-virtual exports are retained, including abort/retry after a failed
initializer. The private futex adapter supports exactly the untimed private
operations used by this source and preserves errno across the public guest
`syscall` route. The diagnostic adapter logs the original message at FATAL
under `libc` and aborts; Bionic's process abort-message metadata is not copied.
Temporary linker providers never enter the published dependency.

The artifact supplies only these C++ ABI functions, not a replacement C++
standard library. Other imports continue through their declared contracts.
Its source and native concurrency checks do not qualify translated execution;
the new guest code must pass extraction, emission and execution gates before
runnable packaging. It adds no checks to ordinary Android entry or TLS paths.

Bionic's public `libstdc++` and libc symbol maps do not export GCC's optional
`__cxa_begin_cleanup`, `__cxa_call_unexpected`, or `__cxa_type_match` hooks.
Weak hooks bind to zero only when no product guest runtime exports them.
A strong reference still requires a provider.
