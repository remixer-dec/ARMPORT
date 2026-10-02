# SR-C1 guest support image

`libsr_guest_support.so` is an ARM32 (armeabi-v7a, softfp, ARM state) shared
object. It defines the runtime symbols that the product guest images import and
that no guest image exports. SR translates it like any other guest image and
maps it at the contract base `0x16000000`. Its guest `.init_array` is empty.

## Export set

The export set is derived and never hand-listed: it is every SR-D1 ledger
import classified `G2G` with target image `sr_guest_support`. For MBExp and
fmodex that is 8 symbols: `__aeabi_memcpy`, `__aeabi_memmove`,
`__aeabi_memset`, `__aeabi_atexit`, `__cxa_atexit`, `__cxa_finalize`,
`__gnu_Unwind_Find_exidx`, `__stack_chk_fail`. The `_Unwind_*` and
`__aeabi_*` arithmetic helpers that MBExp imports resolve `G2G` to
`libfmodex.so`, which statically contains libgcc's EHABI unwinder and
re-exports it (MBExp's first `DT_NEEDED` is `libfmodex.so`).

## Provider diff (AD-6)

The build links both NDK r23 archives, `libclang_rt.builtins-arm-android.a`
and `arm/libunwind.a`. Both define their symbols with **hidden** visibility, so
neither can provide an export from a shared object. `armport.sr_support.provider_diff`
counts only default-visibility definitions as providers. It records hidden
archive definitions separately, and a shim that shadows an exportable archive
definition fails the diff. Today every required symbol is a shim:

- `aeabi_mem.S`: the compiler-rt instruction sequences with default
  visibility, tail-branching through the PLT to the `memcpy`/`memmove`/`memset`
  imports (boundary thunks under SR);
- `shims.c`: the atexit family, `__gnu_Unwind_Find_exidx`, `__stack_chk_fail`.

## Behavior

- **atexit family.** Reproduces the reference device's (Android 11) bionic
  OpenBSD-derived algorithm: newest-first order, per-dso finalization,
  clear-before-call with the lock released, per-finalizer observation of the
  global registration generation, NULL functions rejected with `-1`, and a
  list reset only by an outermost
  `__cxa_finalize(NULL)`. Two differences are not guest-observable:
  - no stdio flush on `__cxa_finalize(NULL)`: guest `FILE*` objects are host
    handles, and the host `exit()` flushes them;
  - no `pthread_atfork` unregistration: no guest image imports it.
- **`__gnu_Unwind_Find_exidx`.** Answers from a guest image table in section
  `.sr_image_table` (`sr_guest_support_abi.h`). The table is filled at prelink
  time by SR-C2 (`sr_image.build_guest_images`) with every PT_LOAD of every
  guest image. The semantics mirror bionic's `find_containing_library`. A
  corrupted table header aborts; it is never treated as "no module".
- **`__stack_chk_fail`.** Logs bionic's message at FATAL under tag `libc`, then
  calls `abort()`.

The image is built without unwind tables. Compact `.ARM.exidx` entries would
reference `__aeabi_unwind_cpp_pr0`, and linking that reference would pull the
whole (hidden) LLVM unwinder into the image. The consequence: an exception
cannot propagate through a support-image frame. Only a handler run by
`__cxa_finalize` could throw there, and a throwing destructor is
`std::terminate` in C++11.

The build uses temporary unversioned link-only providers with SONAMEs
`libc.so` and `liblog.so`. They retain the image's ordinary undefined imports
and `DT_NEEDED` contract without copying provider code or the NDK stubs' GNU
symbol-version metadata into the image. The temporary providers are never
published or packaged.

## Build, audit, and gates

```sh
PYTHONPATH=src python3 tools/sr_support_build.py \
  --boundary-ledger armport-workspace/configs/sr-boundary-ledger-v1.json \
  --image libMBExpMobile.so:PATH --image libfmodex.so:PATH \
  -o armport-workspace/runs/sr-c1-support-build-v1-YYYYMMDD
```

The tool derives the plan, then runs two independent builds in fresh remote
directories to prove byte identity. It fetches the outputs and writes
`sr-c1-build-report.json`, which contains the provider diff, the ELF audit
(export set, relocation types, no initializers or TEXTREL, span within the
32 MiB reservation, table section, import classification), and the toolchain
identities.

Device equivalence needs the `a32_support_equivalence_v1` worker capability
(child `libarmport_support_oracle.so`):

```sh
ARMPORT_TOKEN=... PYTHONPATH=src python3 tools/sr_support_equivalence.py \
  --endpoint http://DEVICE:49321 --boundary-ledger ... --image ... \
  --build-report RUN/sr-c1-build-report.json --support-image RUN/build-1/libsr_guest_support.so \
  -o armport-workspace/runs/sr-c1-support-equivalence-v1-YYYYMMDD
```

The child loads the image at `0x16000000` with the SR-C2 relocation semantics,
binding imports to the device libraries. It resolves each shim and the
same-named `libc.so` symbol (`dlsym` plus a `dladdr` check), fills the table
from `dl_iterate_phdr`, and runs both on 10^5 seeded trials per family:

- memcpy, memmove, memset: arenas, overlap, and edge lengths and values;
- atexit: scenarios with nested registration and finalization. Scenarios that
  finalize NULL run in a fresh fork;
- find_exidx: module interiors, edges, gaps, and random PCs.

`__stack_chk_fail` runs 64 forked trials: its input domain is empty and each
trial aborts a process.

`armport sr support-gate` aggregates the SR-C1 gate from these reports and the
support image's SR-0.3 ownership, SR-0.4 census, and SR-B2 summaries. F-tier
and S-tier publication remain `BLOCKED_ON_SR_A9` for every image.
