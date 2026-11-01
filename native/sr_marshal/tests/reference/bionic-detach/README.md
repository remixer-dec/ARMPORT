The complete `pthread_detach.cpp` is unchanged Android 11 Bionic source, including
its BSD license, from
[android-11.0.0_r1](https://android.googlesource.com/platform/bionic/+/refs/tags/android-11.0.0_r1/libc/bionic/pthread_detach.cpp).
The transport copy is retained in the `pthread-detach-20261029-v1` run.

`provider.cpp` renames the two exported pthread functions and compiles that source
with a minimal private-header shim. The shim supplies a controlled atomic join
state, lookup result and join result. Tests exercise all logical join states,
lookup failure and failed cleanup. This checks Bionic's actual decision algorithm;
it does not emulate its scheduler, native thread reclamation or SDK-dependent
invalid-native-handle aborts. Separate native pthread controls and production
runtime cleanup tests cover real Linux thread lifetimes.

These files are test-only and are excluded from the production source inventory.
