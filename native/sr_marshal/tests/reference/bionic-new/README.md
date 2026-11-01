Retained unchanged Android 11 Bionic system allocation source and minimal
public C++ header:
- https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/bionic/new.cpp
- https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libstdc++/include/new

Exact downloaded inputs and source URLs are retained in
`armport-workspace/projects/dmtest/runs/cxx-allocation-20261029-v4/` from the
repository root; the handoff check compares the retained bytes.

Host-only provider.hpp substitutes exactly malloc/free/fatal boundaries after
including their native public declarations. provider.cpp binds these callbacks;
the empty async_safe/log.h stands in for the private Android logging declaration
already supplied by provider.hpp. Allocation/deallocation bodies are unchanged.
Compile as a private RTLD_LOCAL/-Bsymbolic source oracle; invoke its own exported
operators directly, never interpose it on process or mod operators. C++ mangling
and actual ARM32/AArch64 header proofs use the unmodified retained header.
