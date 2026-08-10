# Mproj System Integration & Kernel Module — Documentation

## Overview

This document bridges the gap between the two Mproj binaries (pretranslator and runtime translator) by documenting the complete system integration architecture: the kernel module (`mproj32.ko`), the Android/Linux integration layers, the build-time and on-device pretranslation pipelines, the binfmt_misc auto-launch mechanism, and the SE policy model.

**Architecture note**: Mproj provides two pretranslator host architectures (AArch64 for on-device, x86_64 for build servers) but only one target (AArch64). The x86_64 pretranslator is a cross-compiler: it runs on x86_64 build hosts and emits AArch64 code for ARM64 target devices. See [Binary Architecture Matrix](#binary-architecture-matrix) for details.

---

## Binary Architecture Matrix

The Mproj distribution ships binaries for two host architectures, but the **target output is always AArch64** for current-generation devices (Pixel 6/7/8). The DBT engine has a pluggable emit layer (ARM32 in → target out) used identically by both pretranslator and translator.

| Binary | Host Arch | Target Arch | Role |
|--------|-----------|-------------|------|
| `mproj_pretranslator.arm64` | AArch64 | AArch64 | On-device pretranslator (installd/dexopt) |
| `mproj_pretranslator.x86_64` | x86_64 | AArch64 | **Cross-compiler**: runs on x86_64 build servers, emits AArch64 .mproj for ARM64 targets |
| `mproj_translator` | AArch64 | AArch64 | On-device runtime JIT + .mproj loader |
| `mproj-coredump.arm64` | AArch64 | — | Core dump pipe handler (on-device) |
| `mproj-coredump.x86_64` | x86_64 | — | Core dump pipe handler (build system) |

**Linux distribution** (in `integration-package/linux/files/`):
| Binary | Host Arch | Target Arch |
|--------|-----------|-------------|
| `mproj_pretranslator` | AArch64 | AArch64 |
| `mproj_translator` | AArch64 | AArch64 |
| `mproj-coredump` | AArch64 | — |

The Linux distro targets AArch64 Linux hosts only — there is **no x86_64 Linux translator** in the released package. The `mproj_pretranslator.x86_64` is strictly an Android build-system tool.

**Why a cross-compiler pretranslator?** Android build servers are x86_64 Linux. During AOSP compilation, Soong/Make invokes the x86_64 pretranslator to translate ARM32 .so files extracted from APKs into AArch64 .mproj cache files. The .mproj then ships to the AArch64 device alongside the original ARM32 ELF. The host architecture of the pretranslator is irrelevant to the output — the emit layer always produces code for the configured target (AArch64 for current Pixel devices).

**Key consequence**: You cannot use this to produce x86_64 Linux binaries from ARM32 input. The x86_64 pretranslator emits AArch64, not x86_64. It is a cross-*host* tool, not a cross-*target* tool. The DBT engine could theoretically target x86_64 (the emit layer is pluggable), but no such configuration is shipped.

---

## Architecture: How the Pieces Fit Together

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         BUILD TIME (x86_64 host)                        │
│                                                                         │
│  Android Build System (Soong + Make)                                    │
│  ├─ Spots 32-bit ARM ELF (ARCH=arm, shared libs, executables)          │
│  ├─ Invokes: mproj_pretranslator.x86_64 -j 2 --input-file-name=IN      │
│  │           --extra-symbols=SYM --output-file-name=OUT.mproj           │
│  ├─ For APKs: --apk flag extracts embedded .so files                   │
│  ├─ For .odex: uses oatdump --symbolize for entry point detection      │
│  └─ Installs .mproj alongside original file in system image            │
│                                                                         │
│  Output: /system/lib/libfoo.so  +  /system/lib/libfoo.so.mproj         │
│          /system/app/Bar/Bar.apk + /system/app/Bar/Bar.apk.mproj       │
└─────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────┐
│                         ON-DEVICE (AArch64)                             │
│                                                                         │
│  [App Installation / Idle Background]                                   │
│  │                                                                      │
│  ├─ installd (NativeService)                                            │
│  │   └─ mprojPretranslate(path, uid, bootComplete, isApk)              │
│  │       ├─ First: check-signature pass (reuse existing .mproj?)       │
│  │       ├─ Fork child, drop capabilities to app uid                   │
│  │       ├─ execv: mproj_pretranslator.arm64 --input-fd=N --output-fd=M│
│  │       └─ Commit .mproj file atomically (CreateBackupFile pattern)   │
│  │                                                                      │
│  └─ Generates: /data/app/com.example/lib/arm/libfoo.so.mproj           │
│                                                                         │
│  [Boot Time - binfmt_misc]                                              │
│  │                                                                      │
│  ├─ init triggers: mount binfmt_misc                                   │
│  ├─ Register: ":mproj_translator:M::\x7fELF\x01\x01\x01...:\            │
│  │              ...:/system_ext/bin/mproj_translator:POCF"             │
│  ├─ P = Preserve Argv0, O = Open binary, C = Credentials, F = Fix      │
│  └─ When mproj.enabled=1 → enable handler                              │
│                                                                         │
│  [32-bit ARM ELF Launched]                                              │
│  │                                                                      │
│  ├─ Kernel recognizes ELF magic + EM_ARM (0x28) via binfmt_misc        │
│  ├─ Launches: mproj_translator /path/to/32bit/elf [args...]            │
│  │                                                                      │
│  └─ mproj_translator (DOC2.md's binary):                               │
│      ├─ Opens /dev/mproj32 kernel module                               │
│      ├─ ioctl(MPROJ32_GET_VERSION): verify ABI v2.0                    │
│      ├─ ioctl(MPROJ32_SET_MMAP_BASE): configure 32-bit address space   │
│      ├─ ioctl(MPROJ32_SET_MM): set process memory map descriptor       │
│      ├─ Loads 32-bit ARM ELF (manual loader, 0x8104c in DOC2)          │
│      ├─ Optionally loads .mproj cache files (if --no-pretrans absent)  │
│      ├─ Initializes embedded DBT engine (api.c FFI boundary, 0x98d70)  │
│      ├─ Spawns translation threads                                     │
│      ├─ Sets up ptrace for syscall interception                        │
│      └─ Enters dispatcher loop (0xa1ebc) → executes translated code    │
│                                                                         │
│  [Runtime: Syscall Interception]                                        │
│  │                                                                      │
│  ├─ Guest ARM32: SVC #0 → translated to BRK #imm                       │
│  ├─ Signal handler / ptrace intercepts                                 │
│  ├─ Routes to Rust syscall handlers (syscall/mod.rs)                   │
│  ├─ For 32-bit-specific ioctls: uses /dev/mproj32 compat ioctl         │
│  │   ├─ ioctl(MPROJ32_COMPAT_IOCTL): exec 32-bit ioctl on FD          │
│  │   ├─ ioctl(MPROJ32_COMPAT_GETDENTS64): 32-bit getdents             │
│  │   └─ ioctl(MPROJ32_COMPAT_LSEEK): 32-bit lseek                     │
│  └─ For robust futex list: MPROJ32_COMPAT_{GET,SET}_ROBUST_LIST       │
│                                                                         │
│  [Runtime: Signal / Fault Handling]                                     │
│  │                                                                      │
│  ├─ Translated code SIGSEGV → check safemem_trap_list (0x11b050)       │
│  ├─ Found → emulate guest memory access, resume                        │
│  ├─ check interrupt_restart_list (0x11e8e0) → rollback if needed       │
│  └─ Guest signal → build ARM32 sigframe, forward to guest handler      │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## The Kernel Module: mproj32.ko (/dev/mproj32)

### Why a Kernel Module?

A 64-bit process cannot natively make 32-bit syscalls. The `mproj_translator` is a 64-bit AArch64 process, but its guest is 32-bit ARM. When translated guest code executes `SVC #0` (ARM32 syscall), the syscall number, argument structs, and calling convention are all 32-bit. The kernel's 64-bit syscall path doesn't understand them.

**The kernel module's trick**: temporarily lie to the kernel about who's calling:

```c
set_32bit(true);   // set TIF_32BIT on this thread
// ... kernel now treats us as a 32-bit process for this call ...
set_32bit(false);  // restore
```

Most syscalls (read, write, open, close, mmap, futex, nanosleep...) are translated entirely in userspace — the Rust runtime remaps ARM32 arguments to AArch64 and calls the native 64-bit syscall directly. This works fine for the vast majority. The kernel module only handles the handful that **cannot** be translated in userspace.

### The Hard Cases

#### ioctl — the real reason the module exists

Every GPU, camera, codec, and input driver has its own ioctl commands. ioctl command numbers encode the size of the argument struct. 32-bit structs differ from 64-bit in pointer size, layout, and alignment:

```c
// 32-bit guest calls:
struct driver_arg32 { void *ptr; int fd; int flags; };  // 12 bytes
ioctl(gpu_fd, _IOW('G', 1, struct driver_arg32), &arg);  // cmd encodes 12

// 64-bit kernel expects:
struct driver_arg64 { void *ptr; int fd; int flags; };  // 16 bytes
// cmd would encode 16, but we're passing cmd that says 12
```

The kernel validates `sizeof(passed_struct) == sizeof(expected_struct)`. They don't match → `-EINVAL`. To translate this in userspace, Mproj would need a complete schema of every ioctl command for every driver on every kernel version — the ioctl struct layouts aren't documented in any machine-readable way. There are hundreds across GPU, camera, codec, input, sound, etc.

The kernel module bypasses this: `MPROJ32_COMPAT_IOCTL` flips `TIF_32BIT`, calls `f_op->compat_ioctl()`, and lets the kernel's own compat layer do the struct translation — the same compat code that runs when a real 32-bit process makes the ioctl.

#### ext4 directory offsets

ext4 stores directory offsets in a hash-tree encoding. The encoding is different for 32-bit vs 64-bit consumers. If you call the 64-bit `getdents64()` and pass the resulting offset to a 32-bit `lseek()`, it seeks to the wrong position. `MPROJ32_COMPAT_GETDENTS64` and `MPROJ32_COMPAT_LSEEK` use the 32-bit encoding, keeping offsets consistent across mixed 32/64 calls.

#### Futex robust list

The kernel maintains a per-thread pointer to the futex robust list for cleanup when a thread dies. 32-bit uses `compat_robust_list` (4-byte pointers), 64-bit uses `robust_list` (8-byte pointers). `MPROJ32_COMPAT_SET_ROBUST_LIST` tells the kernel about the 32-bit list so the 64-bit process's thread gets proper futex cleanup on crash.

#### Memory map descriptor

`MPROJ32_SET_MM` and `MPROJ32_SET_MMAP_BASE` configure the kernel's view of the process address space so `/proc/self/maps` shows 32-bit-appropriate boundaries (start_code, end_code, start_brk, brk, start_stack). This could be done via `prctl(PR_SET_MM_MAP)` on kernels that have `CONFIG_CHECKPOINT_RESTORE` enabled, but Android kernels don't — so the module writes `mm_struct` fields directly under `mm->arg_lock`.

### Syscall Handling: Who Does What

| Category | Mechanism | Examples |
|----------|-----------|----------|
| Simple syscalls | Userspace translation (Rust runtime) | read, write, open, close, exit, getpid, nanosleep, futex, mmap... |
| ioctl | Kernel module (`MPROJ32_COMPAT_IOCTL`) | GPU, camera, codec, any driver ioctl |
| ext4 directory ops | Kernel module (`MPROJ32_COMPAT_GETDENTS64/LSEEK`) | readdir, lseek on ext4 |
| Futex robust list | Kernel module (`MPROJ32_COMPAT_*_ROBUST_LIST`) | Thread crash cleanup |
| Memory descriptor | Kernel module (`MPROJ32_SET_MM/MMAP_BASE`) | /proc/self/maps |

### Module Identity
- **ABI**: Major 2, Minor 0
- **License**: GPL-2.0
- **Required kernel**: ≥ v5.6 (for `compat_ioctl` on all devices + safer API)
- **Kconfig**: `CONFIG_MPROJ32`, depends on `64BIT && COMPAT`
- **Device node**: `/dev/mproj32` (MISC_DYNAMIC_MINOR, 0666)
- **Location**: `kernel-module/mproj32.c` + `kernel-module/mproj32.h`

### Why a Module Instead of Kernel Patches?

v1.x of Mproj required actual kernel source patches — modifying the kernel tree, recompiling. This was a major deployment barrier, especially on Android where Google controls the kernel via GKI (Generic Kernel Image).

v2.0.0-beta switched to a loadable kernel module. No kernel source changes needed. The module uses only symbols in the **KMI symbol list for Android 5.15+ Common Kernels**. This means it works with stock GKI kernels — a massive deployment simplification. (On earlier kernel versions, you may need to disable KMI enforcement for the module to load.)

### Degraded Mode: What Happens Without /dev/mproj32

From RELNOTES v2.0.0: *"Fixed sandboxed processes when running without access to /dev/mproj32 (limited support)."*

Without the kernel module, Mproj can still translate and run ARM32 code, but:
- **32-bit ioctls fail** — GPU, camera, codec don't work
- **ext4 directory offsets are wrong** — readdir/lseek break
- **/proc/self/maps looks like a 64-bit process** — confuses the guest
- **Futex robust list doesn't work** — deadlock on thread crash
- **Some syscalls must be fully userspace-emulated via ptrace** — slow, fragile

The module isn't strictly required for "hello world" but is essential for anything that talks to hardware or does filesystem operations.

### Core Mechanism: TIF_32BIT Flipping

```c
static void set_32bit(bool val) {
    if (val)
        set_thread_flag(TIF_32BIT);
    else
        clear_thread_flag(TIF_32BIT);
}
```

**Sanity check**: On `MPROJ32_GET_VERSION`, the module sets `TIF_32BIT`, checks that `in_compat_syscall()` returns true, then clears it. If this fails, the module returns `-EIO` — the kernel doesn't properly support the mechanism.

### ioctl Commands

| ioctl | Code | Direction | Purpose |
|-------|------|-----------|---------|
| `MPROJ32_GET_VERSION` | `0xa0` | `_IOR` | Returns `{major:2, minor:0}`. Verifies TIF_32BIT mechanism works. |
| `MPROJ32_SET_MM` | `0xa1` | `_IOW` | Set process memory map descriptor fields (start_code, end_code, start_data, end_data, start_brk, brk, start_stack, arg_start, arg_end, env_start, env_end, auxv, auxv_size). Like `prctl(PR_SET_MM_MAP)` but with u64 fields. |
| `MPROJ32_SET_MMAP_BASE` | `0xa2` | `_IO` | Set `mm->mmap_base` for 32-bit address space layout. Must be > `0x10000000` and < `TASK_SIZE`. |
| `MPROJ32_COMPAT_IOCTL` | `0xa3` | `_IOW` | Execute a 32-bit compat ioctl on a file descriptor. Sets TIF_32BIT, calls `security_file_ioctl`, dispatches to `f_op->compat_ioctl` (or `unlocked_ioctl` as fallback on kernels <5.6). |
| `MPROJ32_COMPAT_SET_ROBUST_LIST` | `0xa4` | `_IOW` | Set `current->compat_robust_list` for the calling thread. |
| `MPROJ32_COMPAT_GET_ROBUST_LIST` | `0xa5` | `_IOR` | Get `current->compat_robust_list` for the calling thread. |
| `MPROJ32_COMPAT_GETDENTS64` | `0xa6` | `_IOW` | Execute 32-bit getdents64 syscall. Implements `filldir64` with `user_write_access_begin` for hardened usercopy. |
| `MPROJ32_COMPAT_LSEEK` | `0xa7` | `_IOWR` | Execute 32-bit lseek syscall. Returns 64-bit offset via `result` field. |

### MPROJ32_SET_MM Validation

The `validate_mm_fields` function mimics the kernel's `validate_prctl_map_addr`:
1. All fields (start_code, end_code, start_data, end_data, start_brk, brk, start_stack, arg_start, arg_end, env_start, env_end) must be within `[PAGE_SIZE, TASK_SIZE)`
2. Pairs must be ordered (start_code < end_code, start_data ≤ end_data, etc.)
3. `brk` must pass `check_data_rlimit` validation against `RLIMIT_DATA`

This ensures the 32-bit guest's `/proc/self/maps` and memory descriptor look authentic.

### Device Permissions
- Set via ueventd: `/dev/mproj32 0666 system system`
- Device-specific udev rules in `device/google/gs101/0001-mproj-Set-permissions-for-dev-mproj32.patch`

---

## binfmt_misc Integration: System-Wide Auto-Translation

### Linux

Single file: `/usr/local/lib/binfmt.d/mproj.conf`:
```
:mproj_translator:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/local/bin/mproj_translator:POCF
```

**Magic pattern decoded**:
- `\x7fELF` — ELF magic
- `\x01` — 32-bit (ELFCLASS32)
- `\x01` — Little-endian (ELFDATA2LSB)
- `\x01` — ELF version 1
- `\x00\x00\x00\x00\x00\x00\x00\x00` — OS/ABI padding
- `\x02\x00` — ET_EXEC (executable type)
- `\x28\x00` — EM_ARM (machine = ARM, 0x0028)

**Mask**: `\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff`
- The `\x00` at byte 7 allows any OS/ABI byte through
- The `\xfe` at byte 16 masks off the ET_DYN bit (allows both ET_EXEC=2 and ET_DYN=3 for PIE executables and shared libraries)

**Flags** (`POCF`):
- **P** = Preserve Argv0 (keep original program name as argv[0])
- **O** = Open binary (kernel opens the *target* ELF and passes an fd to the interpreter, rather than passing a path string)
- **C** = Credentials (run with credentials of original caller, not root)
- **F** = Fix binary (kernel opens the *interpreter* binary at registration time and keeps the fd for the lifetime of the entry — ensures the interpreter remains accessible even if the filesystem entry is later changed or deleted. Distinct from O: O is about the target, F is about the interpreter.)

(Flag descriptions per Linux kernel `Documentation/admin-guide/binfmt-misc.rst`.)

### Android

Init script (`mproj-binfmt.rc`):
```
on early-init
    mount binfmt_misc none /proc/sys/fs/binfmt_misc
    write /proc/sys/fs/binfmt_misc/register ":mproj_translator:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00:\xff\xff\xff\xff\xff\xff\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00\xfe\xff\xff\xff:/system_ext/bin/mproj_translator:POCF"

on property:mproj.enabled=1
    write /proc/sys/fs/binfmt_misc/mproj_translator 1

on property:mproj.enabled=0
    write /proc/sys/fs/binfmt_misc/mproj_translator 0
```

Key difference from Linux: Android's mask uses `\x00\x00\x00\x00\x00\x00\x00\x00\x00` for bytes 8-16 (stricter matching of padding bytes since Android ELFs are more homogenous), while Linux's mask uses `\xff\xff\xff\xff\xff\xff\xff\xff` for those bytes (more permissive).

The `mproj.enabled` property provides dynamic enable/disable without rebooting.

---

## Prebuilts (Binaries Shipped With Mproj)

| Binary | Architecture | Location | Purpose |
|--------|-------------|----------|---------|
| `mproj_translator` | ARM64 | `/system_ext/bin/` (Android), `/usr/local/bin/` (Linux) | Runtime JIT engine — DOC2.md's binary |
| `mproj_pretranslator.arm64` | ARM64 | `/system_ext/bin/` (Android) | On-device pretranslation (run by installd) |
| `mproj_pretranslator.x86_64` | x86_64 | Build system only | Build-time pretranslation (run by Soong/Make) |
| `mproj-coredump.arm64` | ARM64 | Device | Convert 64-bit native core dumps → 32-bit ARM core dumps |
| `mproj-coredump.x86_64` | x86_64 | Build system | Core dump conversion (host-side) |
| `mproj-coredump-pipe` | ARM64 | Device | `kernel.core_pattern` pipe handler for automatic core dump translation |

The pretranslator is shipped for **both** x86_64 (build host) and ARM64 (on-device). This is because:
- **Build-time**: Android builds run on x86_64 hosts → `mproj_pretranslator.x86_64` translates ARM32→AArch64 code on the build server
- **On-device**: App installation/update → `mproj_pretranslator.arm64` runs on the device itself

Both produce identical `.mproj` output files (deterministic translation).

---

## Pretranslation Pipeline

### Three Paths to .mproj Files

```
┌───────────────────────────────────────────────────────────────────────┐
│ PATH 1: Build-Time (System Image)                                    │
│                                                                       │
│  Trigger: Android build system (Soong cc rules + Make definitions)   │
│  Input:   32-bit ARM ELF (.so, executable, .odex, .oat)              │
│  Symbols: unstripped ELF (for function entry point discovery)        │
│           or oatdump --symbolize (for .odex/.oat files)              │
│  Runner:  mproj_pretranslator.x86_64 (x86 host binary)               │
│  Output:  {input}.mproj alongside {input} in system/vendor/apex     │
│  Control: MPROJ_PRETRANSLATE=true, MPROJ_PRETRANSLATE_BINARY/APK/ODEX│
│                                                                       │
├───────────────────────────────────────────────────────────────────────┤
│ PATH 2: On-Device (App Install)                                      │
│                                                                       │
│  Trigger: PackageManager → installd.mprojPretranslate()             │
│  Input:   32-bit ARM .so from app APK (extracted)                    │
│  Runner:  mproj_pretranslator.arm64 (forked by installd)             │
│  Sandbox: Drops capabilities to app UID, uses --input-fd/--output-fd│
│  Output:  /data/app/{pkg}/lib/arm/{lib}.so.mproj                     │
│  Control: mproj.pretrans_on_install=true, mproj.pretrans.lib=true    │
│                                                                       │
├───────────────────────────────────────────────────────────────────────┤
│ PATH 3: On-Device (Idle Background)                                  │
│                                                                       │
│  Trigger: Background dexopt service (same as dexpreopt idle jobs)    │
│  Runner:  Same as PATH 2                                             │
│  Control: cmd package compile -m space <pkg> (manual trigger)        │
│           mproj.pretrans.odex=true, mproj.pretrans.apk=true          │
└───────────────────────────────────────────────────────────────────────┘
```

### Signature Verification & Incremental Translation

The pretranslator supports `--check-signature` mode to avoid re-translating unchanged binaries:

1. **Open existing .mproj file** (if any) with read-only FD
2. **Spawn pretranslator child** with `--check-signature --input-fd=N --output-fd=M`
3. If source unchanged (signature matches) → **exit 0**, reuse existing .mproj
4. If source changed or no existing .mproj → **exit non-zero**
5. Parent then opens **new write-only FD**, spawns pretranslator for full translation

This is crucial for on-device pretranslation where the same app may be re-installed multiple times without code changes.

On installd, if the signature check fails (or for .oat files where `--force` is always used), the full translation runs. The output file is committed atomically via `CreateBackupFile()` / `CommitWorkFile()` pattern to prevent corruption.

### .odex/.oat Pre-translation

For ART-compiled code (.odex and .oat files), Mproj needs symbol information to discover function entry points:

1. `oatdump --symbolize={input} --output=/proc/self/fd/{sym_fd}` generates symbol table
2. `mproj_pretranslator --input-file-name={odex} --extra-symbols={sym} --output-file-name={odex}.mproj --force`
3. The `--force` flag is always used for oat files because signature tracking doesn't work well with generated files

For boot jars (boot.oat), symbols come from the unstripped oat file directly.

### Build System Integration Details

**Soong (Go)**: `cc/builder.go` defines `mprojPretranslate` and `mprojPretranslateSym` rules. The `cc.Module.GenerateAndroidBuildActions` function checks:
- `MprojPretranslateBinary()` config flag
- `ARCH == "arm"` (32-bit ARM only)
- Device target (not host)
- Module is binary or shared library

If all conditions met, mproj pretranslation runs as a build action.

**Make**: `dynamic_binary.mk` and `cc_prebuilt_internal.mk` invoke `mproj-pretranslate-sym` (with unstripped symbols) or `mproj-pretranslate` (without).

**APK**: `package_internal.mk`, `app_prebuilt_internal.mk`, `soong_app_prebuilt.mk` invoke `mproj-pretranslate-apk` which passes `--apk` flag.

**APEX**: The Soong apex builder (`apex/builder.go`) automatically includes `.mproj` files in the APEX image, with correct permissions matching the executable.

---

## SE Policy (SELinux) Model

### System-Wide Types

**Public** (`sepolicy/system/public/mproj.te`):
```
type mproj32_device, dev_type, mlstrustedobject;  # /dev/mproj32
system_public_prop(mproj_prop)                     # mproj.* properties  
```

**Private** (`sepolicy/system/private/mproj.te`):
```
# init mounts binfmt_misc
allow init proc:dir { mounton };
allow init binfmt_miscfs:file rw_file_perms;

# Each translated domain gets mproj_translated() macro applied
mproj_translated(zygote, zygote_tmpfs)
mproj_translated(app_zygote, app_zygote_tmpfs)
mproj_translated(webview_zygote, webview_zygote_tmpfs)
mproj_translated(appdomain, appdomain_tmpfs)
mproj_translated(crash_dump, tmpfs)
mproj_translated(boringssl_self_test, tmpfs)
mproj_translated(vendor_boringssl_self_test, tmpfs)
```

The `mproj_translated(domain, tmpfs)` macro (from `te_macros`) presumably grants:
- Access to `/dev/mproj32`
- Access to `/system_ext/bin/mproj_translator`
- Access to `.mproj` files in the domain's data directories
- Access to mproj properties

### Pretranslator Domain

**Pretranslator** (`sepolicy/pretranslator/mproj_pretranslator.te`):
```
type mproj_pretranslator, domain, coredomain;
type mproj_pretranslator_exec, system_file_type, exec_type, file_type;

# Domain transition from installd → mproj_pretranslator
domain_auto_trans(installd, mproj_pretranslator_exec, mproj_pretranslator)

# Access to app APK/data files for pretranslation
allow mproj_pretranslator { apk_tmp_file apk_private_tmp_file }:file { r_file_perms write };
allow mproj_pretranslator { apk_data_file apk_private_data_file }:file { r_file_perms write };
allow mproj_pretranslator { apk_tmp_file apk_private_tmp_file }:dir r_dir_perms;
allow mproj_pretranslator { apk_data_file apk_private_data_file }:dir r_dir_perms;

# installd creates .mproj files in app directories
allow installd { apk_tmp_file apk_private_tmp_file }:file create_file_perms;
allow installd { apk_data_file apk_private_data_file }:file create_file_perms;

# Property access for configuration
get_prop(system_server, mproj_prop)
get_prop(mproj_pretranslator, mproj_prop)
get_prop(installd, mproj_prop)
```

Note: `.odex` pretranslation is **currently disabled** due to `neverallow` SELinux rules:
```
# Currently disabled due to neverallow sepolicy rules
#allow mproj_pretranslator dalvikcache_data_file:file { r_file_perms write };
```

### File Contexts

- `.mproj` files in system/vendor: labeled with appropriate system/vendor file types
- `.mproj` files in app data: labeled with `apk_data_file` / `apk_tmp_file` types
- `/dev/mproj32`: labeled `mproj32_device`
- `mproj_pretranslator` (system_ext): labeled `mproj_pretranslator_exec`
- `mproj_translator` (system_ext): labeled as system file (binfmt_misc handler)

### Device-Specific Policy (GS101/Pixel 6)

- **ueventd**: `/dev/mproj32 0666 system system` — wide-open permissions (world readable/writable) since the device is only accessible through ioctl and the kernel module validates the calling process is 64-bit
- **SE Policy**: `0002-mproj-Support-pre-built-32-bit-vendor-binaries-under.patch` adds rules for vendor shared libraries with `.mproj` files

---

## System Properties Reference

### Core Properties

| Property | Default (user) | Default (userdebug/eng) | Purpose |
|----------|---------------|------------------------|---------|
| `mproj.enabled` | `1` | `1` | Global enable/disable binfmt_misc handler. Values "0"/"1" only. |
| `mproj.use_pretrans` | `true` | `true` | Whether translator loads .mproj cache files (`--no-pretrans` negates) |
| `mproj.debug` | `off` | `info` | Translator log level (outputs to logd + log files) |
| `mproj.log_dir` | `""` | `/data/mproj/log` | Directory for translator debug logs (needs `setenforce 0`) |

### Pretranslation Properties

| Property | Default (user) | Default (userdebug/eng) | Purpose |
|----------|---------------|------------------------|---------|
| `mproj.pretrans_on_install` | `true` | `true` | Pre-translate on app install (vs idle background only) |
| `mproj.pretrans.odex` | `false` | `false` | Pre-translate .odex files (***disabled by neverallow***) |
| `mproj.pretrans.apk` | `true` | `true` | Pre-translate embedded .so in APKs |
| `mproj.pretrans.lib` | `true` | `true` | Pre-translate extracted ELF libraries |
| `mproj.pretrans.max_size` | `67108864` (64MB) | `67108864` | Skip files larger than this limit |
| `mproj.pretrans.debug` | `off` | `info` | Pre-translator log level |
| `mproj.pretrans.log_dir` | `""` | `/data/mproj/pretrans_log` | Pre-translator log directory |

### Runtime Configuration (via `--translator-config` string)

Passed to `mproj_translator` as `--translator-config "key=value,..."`:

| Key | Purpose |
|-----|---------|
| `strict_neon_fpcr` | Strict NEON FPCR flag handling |
| `dbt::signal` | Signal handling mode |
| `dbt::translate` | Translation mode |
| `dbt::disasm` | Disassembly output |
| `dbt::vm` | VM mode |
| `dbt::dispatcher` | Dispatcher mode |
| `dbt::persist` | Persistence/caching mode |

---

## Android-Specific Integration Details

### Zygote & 32-bit Process Handling

On Android, 32-bit processes are spawned from `zygote32` or `app_zygote32`. The binfmt_misc handler catches the exec of the 32-bit zygote binary itself, so the zygote runs under Mproj. From then on, all child processes forked from it also run under Mproj (the translator propagates via `CLONE_VM`/`CLONE_FILES` sharing in the clone handler at `0x7b8d8`).

The SE policy macros apply to:
- `zygote` → main 32-bit zygote
- `app_zygote` → app-specific zygote (isolated processes, WebView)
- `webview_zygote` → WebView renderer zygote
- `appdomain` → all app processes
- `crash_dump` → crash dump handler
- `boringssl_self_test` → BoringSSL self-test at boot (can be disabled: `0001-mproj-Disable-boringssl_self_test32-at-boot.patch`)

### Prefer-64-bit

Mproj forces 64-bit where possible:
- `IGNORE_PREFER32_ON_DEVICE := true` — any `prefer32` targets are compiled as 64-bit
- `dalvik.vm.dex2oat64.enabled=true` — use 64-bit dex2oat
- `0001-mproj-Prefer-64-bit-mediaserver-and-drmserver.patch` — media/drm servers run 64-bit
- BUT: audioserver runs as 32-bit translated because "64-bit audioserver is buggy and not supported by Android" (per RELNOTES)

### Userfaultfd (UFFD) and ART GC

Android 15 patches include `0001-mproj-Disable-UFFD-GC-in-dexpreopt-for-32-bit-ARM.patch`:
- Mproj doesn't support `userfaultfd` (UFFD) for 32-bit translated processes
- The new ART Concurrent Compacting GC uses UFFD
- Without UFFD, ART automatically falls back to the old CC GC
- The patch builds 32-bit oat files for the CC GC (not the UFFD GC) at dexpreopt time to avoid slow boot times from runtime fallback

### vfork Deadlock Workaround

`0001-UnixProcess_md.c-avoid-potential-deadlock-after-vfor.patch` (libcore patch):
- Android's libcore had a deadlock bug due to code that misused `vfork`
- The patch is a workaround specifically for Mproj's process model
- vfork semantics are tricky under binary translation because the parent and child share the address space — Mproj's clone handler at `0x7b8d8` handles vfork specially with the `CLONE_VFORK` flag check

---

## Linux-Specific Integration Details

### Installation (`install-mproj.sh`)

1. Build kernel module: `make -C /lib/modules/$(uname -r)/build M=... modules`
2. Install module: `make modules_install` + `echo mproj32 >> /etc/modules` + `depmod`
3. Install binaries to `/usr/local/bin/`
4. Install binfmt config: `/usr/local/lib/binfmt.d/mproj.conf`
5. Restart systemd-binfmt: `systemctl restart systemd-binfmt`

### Mproj Helper Script (`/usr/local/bin/mproj`)

Commands:
- `mproj enable` — enable system-wide translation (enable binfmt_misc entry)
- `mproj disable` — disable system-wide translation
- `mproj status` — check if enabled
- `mproj pretranslate <elf>` — pre-translate a single ELF
- `mproj pretranslate_dir <dir>` — pre-translate all ELFs in a directory

### Core Dump Handling

Native 64-bit core dumps (generated when translated code crashes) need conversion to 32-bit core dumps for GDB:

```
Method 1 (direct):
  mproj-coredump <native_core> <output_32bit_core>

Method 2 (automatic pipe):
  sysctl kernel.core_pattern="|/path/to/mproj-coredump-pipe %I |/path/to/coredump_handler"
```

The `%I` format specifier passes the PID, and the pipe handler reads the raw core dump, translates it, and passes it to the next handler.

---

## Key Integration Points: How DOC.md and DOC2.md Connect

### Static Analysis (DOC.md) → Runtime Loading (DOC2.md)

| DOC.md (Pretranslator) | DOC2.md (Runtime) | Connection |
|------------------------|-------------------|------------|
| `.mproj` file format (MX64 magic, v15) | `--no-pretrans` flag | Runtime loads .mproj via `persist_load` in `dbt_persist.c` |
| Signature verification (`verify_signature` at 0x407e80) | `--check-signature` in pretranslation pipeline | installd calls pretranslator with `--check-signature` before full translation |
| Fragment hash (build_fragment_hash) | Dispatcher hash (0xa1ebc, double-hash) | Same hash algorithm, different instances — persist writes fragments, runtime loads and looks up |
| Future hash (build_future_hash) | Trampoline patching at runtime | Futures are metadata for indirect branches; runtime JITs undiscovered targets |
| Exception recovery table (`metadata_encode_fault_point`) | `safemem_trap_list` (0x11b050, 14KB) | Pretranslator embeds recovery data in .mproj; runtime populates in-memory trap list |
| Cold/hot code splitting (`emit_cold_code`) | Same | Both binaries use the same emit_cold_code flag in the DBT engine |
| ARM decoder (0x412cd8, 9.5KB) | Inlined into dispatch switch (0x58674) | Same logic, LTO-inlined in runtime |
| Thumb32 decoder (0x40b368, 12KB) | NEON vectorized (0xd9f94, 8.5KB) | **Completely rewritten** in runtime for performance |
| translate_orchestrator (0x41daa0, 9KB) | Orchestrator/dispatcher (0xa1ebc, 22KB) | **2.4× larger** in runtime — includes dispatcher loop, spinlocks, context switching |

### Kernel Module as Bridge

The kernel module is the **hardware-enforced isolation boundary** between the 64-bit host and the 32-bit guest:

1. **Address space**: `MPROJ32_SET_MMAP_BASE` places 32-bit mmap regions below 4GB, keeping them separate from 64-bit host allocations
2. **Memory map**: `MPROJ32_SET_MM` makes `/proc/self/maps` look authentic to the 32-bit guest
3. **Syscall translation**: `MPROJ32_COMPAT_IOCTL` allows the 64-bit process to execute 32-bit compat ioctls — crucial for GPU, camera, codec drivers that have different ioctl structures for 32-bit vs 64-bit
4. **Futex robust list**: `MPROJ32_COMPAT_{GET,SET}_ROBUST_LIST` — 32-bit processes use a different robust list pointer size; Mproj maintains the 32-bit version

### File Path: .mproj → Runtime Consumption

```
Build time:
  /system/lib/libfoo.so ──[mproj_pretranslator.x86_64]──► /system/lib/libfoo.so.mproj

On device, at runtime:
  mproj_translator loads libfoo.so
  ├─ Opens /system/lib/libfoo.so.mproj (if exists and --no-pretrans not set)
  ├─ verify_signature() checks MX64 magic, build ID, CRC
  ├─ If valid: maps fragment table, populates hash tables
  │   └─ Dispatcher (0xa1ebc) directly jumps to cached AArch64 code
  └─ If invalid/missing: JIT-compiles on demand via DBT engine
      └─ Falls through to dispatch switch (0x58674) → IR → AArch64 emit
```

---

## System Properties → Binary Behavior Map

```
mproj.enabled=1
  └─► init writes "1" to /proc/sys/fs/binfmt_misc/mproj_translator
       └─► Kernel intercepts all 32-bit ARM ELF execs
            └─► Launches: mproj_translator <guest_elf> <args...>

mproj.use_pretrans=true
  └─► mproj_translator main() passes to DBT init
       └─► api.c (0x98d70) → dbt_persist.c: loads .mproj files
            └─► Hash tables populated with pre-translated fragments

mproj.debug=info
  └─► Rust log::set_max_level() + log file creation
       └─► DBT engine's log.c calls back into Rust log crate
            └─► Output to Android logd + /data/mproj/log/

mproj.pretrans_on_install=true
  └─► PackageManager → installd.mprojPretranslate()
       └─► Spawns mproj_pretranslator.arm64 during app install
            └─► Generates .mproj alongside extracted .so files

mproj.pretrans.max_size=67108864
  └─► installd checks file size before spawning pretranslator
       └─► Skips large binaries (>64MB) to avoid excessive time
```

---

## What Does NOT Work Under Mproj

From RELNOTES and integration code analysis:

| Feature | Status | Notes |
|---------|--------|-------|
| 32-bit ARM execution | ✅ Full | All ARM32 instructions translated |
| VFP/NEON floating point | ✅ Full | dbt_fpsimd.c, NEON-vectorized decoder |
| Syscalls (standard) | ✅ Full | Ptrace interception + passthrough |
| 32-bit compat ioctls | ✅ via kernel module | MPROJ32_COMPAT_IOCTL |
| Ptrace debugging of guest | ✅ Full | Ptrace emulation (v2.0.0+) |
| Core dumps (32-bit) | ✅ via mproj-coredump | Conversion from 64-bit native dumps |
| Seccomp BPF filters | ✅ Emulated in userspace | seccomp.rs |
| /proc filesystem | ✅ Emulated | proc.rs: cpuinfo, maps, exe, fd |
| userfaultfd (UFFD) | ❌ Disabled | ART falls back to old CC GC |
| Hardware breakpoints | ❌ Not supported | Reported to ptrace as unsupported |
| execve() natively by kernel | ❌ Not possible | Manual ELF loader at 0x8104c |
| mprotect from guest on last page of 4G | ❌ Fixed in v2.0.0-beta | Edge case at 0xFFFFF000 |
| Signal handlers set to SIG_IGN on startup | ❌ Fixed in v2.0.0 | Properly handled now |

---

## Anti-Emulation Detection Workarounds

Mproj includes workarounds for apps that try to detect they're running under emulation:

1. **AntiFakerAndroidChecker** (v2.0.0-beta): Workaround for detection code from https://github.com/happylishang/AntiFakerAndroidChecker
2. **Meituan app** (v2.0.3): Workaround for anti-emulation code
3. **libjiagu** (v2.0.3): Workaround for apps using libjiagu packer/protector
4. **Personality syscall** (v2.0.3): Always returns `PER_LINUX32` even on kernels where it's not actually allowed
5. **Semi-hosting / Yamaha DRM**: Emulated at runtime — JIT emits trap sequence, runtime handler emulates the hypercall

---

## Version History: Key Integration Changes

| Version | Key Changes |
|---------|------------|
| v2.1.0 (2024-11) | Android 15 patches, UFFD GC workaround for boot time |
| v2.0.7 (2024-07) | Seccomp fixes, signal race fix, UFFD disabled |
| v2.0.6 (2023-10) | Packaging fix, deadlock fix |
| v2.0.5 (2023-10) | Android 14 support, /system_ext installation, simplified patches |
| v2.0.4 (2023-09) | Codegen regression fix |
| v2.0.3 (2023-09) | Jump table fix, kernel v6.1+ support, anti-emulation workarounds, PER_LINUX32 |
| v2.0.2 (2023-08) | Hardware breakpoint reporting, _llseek fix, kernel module v2.0, binfmt_misc POCF |
| v2.0.1 (2023-06) | SELinux app_zygote fix, nanosleep fix, CLONE_SIGHAND handling, /proc/cpuinfo emulation |
| v2.0.0 (2022-11) | First public release, Android 12.1/13, Pixel 6 reference, new license scheme |
| v2.0.0-beta (2022-10) | **Kernel module replaces kernel patches**, PIE translator, core dump translation |
| v2.0.0-beta (2022-03) | Ptrace emulation, Android 11/12, new kernel patches for LTS |
| v1.0.2 (2020-01) | mproj.enabled property, Android 9, v5.4 kernel patch |
| v1.0.1 (2019-07) | First release, license control, NEON+VFP optimization, Nexus 5X + AWS ref |

---

## Summary: The Complete Picture

```
                   ┌──────────────────────────────────┐
                   │   mproj_pretranslator (DOC.md)    │
                   │   Offline ARM32→AArch64 AOT       │
                   │   - Custom ELF loader             │
                   │   - 4 massive decoders (~44KB)     │
                   │   - Static liveness analysis       │
                   │   - .mproj cache file generation   │
                   │   - Direct block chaining          │
                   └──────────┬───────────────────────┘
                              │ produces .mproj files
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                    INTEGRATION LAYER (this doc)                  │
│                                                                  │
│  Build-time:  Soong/Make → mproj_pretranslator.x86_64           │
│  On-device:   installd → mproj_pretranslator.arm64              │
│  Boot-time:   binfmt_misc → mproj_translator (auto-launch)      │
│  Runtime:     /dev/mproj32 kernel module (syscall bridging)     │
│  Security:    SELinux domains, property controls                │
└──────────┬──────────────────────────────────────────────────────┘
           │ feeds .mproj + syscall support to
           ▼
┌──────────────────────────────────┐
│  mproj_translator (DOC2.md)      │
│  Runtime JIT + Execution         │
│  - Rust runtime (syscall/ptrace) │
│  - Embedded C DBT engine         │
│  - NEON-vectorized decoder       │
│  - Hash-table dispatcher         │
│  - safemem fault recovery        │
│  - .mproj cache loading          │
│  - Clone/execve ELF loader       │
└──────────────────────────────────┘
```
