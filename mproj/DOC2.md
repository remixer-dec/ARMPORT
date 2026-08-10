# mproj-translator (Runtime JIT Engine) — Reverse Engineering Documentation

## Binary Overview
- **Type**: ARM64 ELF executable (PIE - Position Independent Executable)
- **Language**: Rust (high-level runtime) + embedded C DBT library
- **Version**: v2.0.7 (Linux reference) / v2.1.0 (Android 15 reference)
- **Copyright**: 2023 Amanieu Systems Ltd
- **Codebase**: **Unified Linux+Android binary** — the same executable supports both platforms. Android-specific modules (`src/sys/android.rs`, `src/sys/android_log.rs`) are compiled in but conditionally active based on the runtime environment. Section sizes are nearly identical across builds (`.text` differs by 64 bytes between v2.0.7 and v2.1.0).
- **Purpose**: **Runtime binary translator for ARM32→AArch64**. Loads 32-bit ARM ELF binaries, executes them via JIT translation through a kernel module (/dev/mproj32), intercepts syscalls via ptrace, emulates signals, memory, and /proc filesystem. Wraps the same DBT engine found in the pretranslator as `external/dbt`.

### Section Layout
| Section | VAddr | Size | Notes |
|---------|-------|------|-------|
| .text | 0x16c00 | 841,400B (822KB) | All code |
| .rodata | 0xe42c0 | 74,923B (73KB) | Strings + constants |
| .tdata | 0x114b88 | 840B | Thread-local data (initialized) |
| .tbss | 0x114ed0 | 5,672B | Thread-local BSS |
| .data.rel.ro | 0x114ed0 | 24,288B | Relocatable read-only data |
| .got | 0x11aec0 | 320B | Global offset table |
| .data | 0x11b000 | 80B | Initialized data |
| safemem_trap_list | 0x11b050 | 14,480B | **Safe memory trap table** — maps AArch64 PC→ARM32 PC for fault recovery |
| interrupt_restart_list | 0x11e8e0 | 4,736B | **Interrupt restart table** — tracks interruptible instruction sequences |
| .license | 0x11fb60 | 472B | License data (zeros in static view, populated at runtime) |
| dbt_safemem_trap_list | 0x11fd38 | 112B | **DBT-specific safemem traps** (smaller, for C library use) |
| .bss | 0x11fdb0 | 1,063,336B (~1MB) | Uninitialized data — large JIT code cache + VM state |
| .rela.dyn | 0x298 | 92,496B | Relocations (large due to Rust generics+monomorphization) |

- **Entry point**: 0x8a2f8 (`entry0`)
- **Total functions**: 1,160 identified by static analyzer
- **Note**: Rust binaries use heavy monomorphization + unwinding tables, so many functions are small generic instantiations or landing pads. True logic density is lower.

---

## Architecture Overview (Eagle View)

### Two-Layer Design

```
┌──────────────────────────────────────────────────────────────────┐
│                   RUST RUNTIME LAYER                              │
│  main.rs → loader.rs → vm/kernel.rs → syscall/ptrace/ → signal   │
│                                                                   │
│  Responsibilities:                                                │
│  • CLI parsing, ELF loading of 32-bit ARM guest                   │
│  • /dev/mproj32 kernel module communication (ioctl)              │
│  • Ptrace-based syscall interception                              │
│  • /proc filesystem emulation                                     │
│  • Signal forwarding, seccomp emulation                           │
│  • License validation, JIT dump (perf support)                    │
│  • Thread management, translation thread spawning                 │
└─────────────┬────────────────────────────────────────────────────┘
              │ C FFI (api.c)
┌─────────────▼────────────────────────────────────────────────────┐
│                 EMBEDDED C DBT ENGINE                             │
│  external/dbt/src/dbt/ → dbt_core, dbt_translate, dbt_analyze,   │
│  dbt_fpsimd, dbt_persist, dbt_metadata, fragment, mempool, etc.   │
│                                                                   │
│  Responsibilities:                                                │
│  • ARM32→AArch64 JIT translation (same engine as pretranslator)  │
│  • Fragment caching (in-memory + .mproj files via persist)       │
│  • Dynamic dispatcher (hash lookup per indirect branch)           │
│  • Safemem fault recovery (guest memory access emulation)         │
│  • Interrupt restart (interruptible sequence recovery)            │
└──────────────────────────────────────────────────────────────────┘
```

### How It Differs From the Pretranslator

| Aspect | Pretranslator | Runtime Translator (this binary) |
|--------|--------------|----------------------------------|
| Purpose | Offline AOT translation | Online JIT + execution |
| Runs | As a build/analysis tool | As the actual process host |
| Executes guest code? | No | **Yes** — maps and runs translated AArch64 |
| Guest memory | Read-only analysis | **Full virtual address space** (32-bit) |
| Syscalls | N/A | **Ptrace-intercept** all ARM32 syscalls |
| Signals | N/A | **Handle and forward** ARM32→host signals |
| .mproj files | **Writes** cache files | **Reads** cache files (optional, `--no-pretrans`) |
| Kernel module | Not needed | **Requires /dev/mproj32** for VM setup |
| Dispatch | Direct block chaining | **Hash-table dispatcher** for runtime indirection |

---

## Source Module Map

### Rust Runtime (`src/mproj/` + `src/sys/`)

| Source File | String Addr | Purpose |
|-------------|-------------|---------|
| `src/mproj/main.rs` | 0xe9847 | CLI parsing, orchestration entry |
| `src/mproj/loader.rs` | 0xe8174 | 32-bit ARM ELF loading, address space setup |
| `src/mproj/vm/kernel.rs` | 0xe5a00 | /dev/mproj32 ioctl interface |
| `src/mproj/vm/mod.rs` | 0xe87de | Virtual memory manager |
| `src/mproj/syscall/mod.rs` | 0xe774b | Syscall routing hub |
| `src/mproj/syscall/proc.rs` | 0xe4b5f | /proc filesystem emulation |
| `src/mproj/syscall/signal.rs` | 0xe7e92 | Signal dispatching |
| `src/mproj/syscall/ptrace/parent.rs` | 0xe669c | Ptrace parent (syscall interceptor) |
| `src/mproj/syscall/ptrace/child.rs` | 0xe7ce1 | Ptrace child (syscall exit handler) |
| `src/mproj/syscall/seccomp.rs` | 0xe62ea | Seccomp BPF filter emulation |
| `src/mproj/syscall/core_dump.rs` | 0xe5363 | Core dump generation |
| `src/mproj/syscall/resource.rs` | 0xe8728 | rlimit handling |
| `src/mproj/arm_syscall/mod.rs` | 0xe483b | ARM-specific syscall handlers |
| `src/mproj/arm_syscall/emulated.rs` | 0xe483b | Emulated syscalls (ioctl, etc.) |
| `src/mproj/trans_thread.rs` | 0xe5478 | Translation thread spawn/messaging |
| `src/mproj/license.rs` | 0xe5727 | License validation |
| `src/mproj/jitdump.rs` | 0xe5697 | JIT dump for `perf record` |
| `src/mproj/linux/time.rs` | 0xe531c | Time-related utilities |
| `src/sys/init.rs` | 0xeb623 | CPU feature detection, kernel helper setup |
| `src/sys/thread.rs` | 0xe58e2 | Thread creation |
| `src/sys/signal.rs` | 0xe481f | Signal setup/blocking |
| `src/sys/memmap.rs` | 0xe50a3 | Memory mapping |
| `src/sys/vm.rs` | 0xeaab2 | VM region tracking |
| `src/sys/io/fd_manager.rs` | 0xe55c4 | FD management |
| `src/sys/sync/futex.rs` | 0xe5108 | Futex operations |
| `src/sys/log.rs` | 0xea63a | Logging |
| `src/sys/safemem.rs` | 0xea6f2 | Safe memory access (watchpoints) |
| `src/sys/android.rs` | 0xea8a4 | Android-specific compat |
| `src/sys/android_log.rs` | 0xea9b9 | Android logging |

### Dynamic Translator Crate (`src/dynamic_translator_aarch64/`)

| Source File | String Addr | Purpose |
|-------------|-------------|---------|
| `src/dynamic_translator_aarch64/lib.rs` | 0xea36e | Config parsing, module init |
| `src/dynamic_translator_aarch64/api.rs` | 0xea103 | Public C API (called from Rust) |
| `src/dynamic_translator_aarch64/file.rs` | 0xea409 | .mproj file I/O |

### Embedded C DBT Engine (`src/mproj/external/dbt/src/dbt/`)

| Source File | String Addr | Panic Sites | Purpose |
|-------------|-------------|-------------|---------|
| `dbt_core.c` | 0xefd85 | 141 | Core DBT routines |
| `dbt_translate.c` | 0xf3372 | — | Translation engine |
| `dbt_analyze.c` | 0xf6458 | 4 | CFG analysis |
| `dbt_fpsimd.c` | 0xf1795 | — | FP/SIMD handling |
| `dbt_persist.c` | 0xf2c6d | — | Persistence/caching |
| `dbt_metadata.c` | 0xf27c6 | — | Metadata handling |
| `fragment.c` | 0xf5213 | 56 | Fragment (translation unit) management |
| `api.c` | 0xef9a0 | — | Rust↔C FFI boundary |
| `common.c` | 0xefa6d | — | Common utilities |
| `mempool.c` | 0xf5fa1 | — | Memory pool allocator |
| `fcache_dlmalloc.c` | 0xf6054 | — | Fragment cache allocator (dlmalloc-based) |
| `log.c` | 0xf5f4e | — | Logging |
| `mutex.h` | 0xefb39 | — | Mutex (header) |
| `hashtable.h` | 0xf0502 | — | Hash table (header) |
| `arm_arch.h` | 0xf0c28 | — | ARM architecture defs (header) |
| `vector.h` | 0xf1469 | — | Vector container (header) |

### Generated Decoders (build artifacts)

| File | String Addr | Purpose |
|------|-------------|---------|
| `decoder/thumb16.h` | 0xf0c64 | Thumb-16 instruction decode tables |
| `decoder/thumb32.h` | 0xf0ce4 | Thumb-32 instruction decode tables |
| `decoder/arm.h` | 0xf0d64 | ARM (A32) instruction decode tables |
| `decoder/aarch64.h` | 0xf0fc0 | AArch64 instruction decode tables |
| `decoder/fp_simd.h` | 0xf1b76 | FP/SIMD decode tables |

---

## Address Space Map

```
0x000200  .note.gnu.build-id
0x000228  .gnu.hash, .dynsym, .dynstr
0x000298  .rela.dyn (92KB relocations)

0x016c00 ═══════════════════════════════════ .text START (822KB)
           │
0x016c00  Early init + small Rust helpers (lazy_static, once_cell, etc.)
0x01f14c  Large init functions (syscall/ptrace setup?) — fcn.0001f14c (14,884B)
0x03f68   loader.rs panic sites begin → ELF loading code
0x064xxx  loader.rs code cluster
0x06fb48  ★ MAIN FUNCTION (6,728B, 133 BBs) — contains main.rs panic sites
0x070a40    ↑ actual main entry point (data ref from main.rs string)
0x08a2f8  entry0 (_start) — 920B, 27 BBs
           │
           │  [Rust syscall/ptrace/signal modules interleaved]
           │  [Exact boundaries unclear without symbols — Rust monomorphization
           │   creates dense clusters of small generic functions]
           │
0x09a000  ───────────────────────────────── dbt_core.c region (141 panic sites)
0x0a8000    ↑ DBT core: fragment creation, cache management, dispatch
           │
0x0c7000  ───────────────────────────────── fragment.c region (56 panic sites)
0x0cf000    ↑ Fragment lifecycle: alloc, free, hash, compare
           │
0x0d4000  ───────────────────────────────── dbt_analyze.c region (4 panic sites)
0x0e0400    ↑ CFG analysis entry points
           │
0x0e042c0 ═══════════════════════════════════ .rodata START (73KB strings)
0x0e42c0  Error messages, source paths, config strings
0x0e92e8  CLI usage text, version string (v2.0.7)
0x0ef9a0  external/dbt source paths (panic location table)
0x0f0c64  Generated decoder paths
0x0f676c  .eh_frame_hdr (exception handling)
0x0f8ca8  .eh_frame

0x114b88  .tdata, .tbss (thread-local storage)
0x114ed0  .data.rel.ro (24KB relocatable data)
0x11adb0  .dynamic
0x11aec0  .got
0x11b000  .data
0x11b050  safemem_trap_list (14KB) — ★ KEY DATA STRUCTURE
0x11e8e0  interrupt_restart_list (4.7KB) — ★ KEY DATA STRUCTURE
0x11fb60  .license (472B)
0x11fd38  dbt_safemem_trap_list (112B)
0x11fdb0  .bss (1MB+) — JIT code cache + VM state
```

---

## Key CLI Interface

From the usage string at 0xe92e8:

```
Mproj binary translator

Usage:
     [options] PROGRAM [ARGS...]

Options:
-h | --help                             Display this message
-V | --version                          Print version info and exit
-e EXE | --exe EXE                      Executable to use instead of argv[0]
-l LOG_FILE | --log-file LOG_FILE       Path to a log file to use
-l - | --log-file -                     Log to standard error
-L LOG_DIR | --log-dir LOG_DIR          Directory in which to place log files
-d LOG_CONFIG | --log-config LOG_CONFIG Log level configuration
--no-pretrans                           Don't use pre-translated .mproj files
--jit-dump-dir DIR                      Generate JIT dumps for perf profiling
--translator-config CONFIG              Configuration string for the translator
```

### Translator Config Options
Parsed in `src/dynamic_translator_aarch64/lib.rs`:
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

## Key Data Structures

### safemem_trap_list (0x11b050, 14,480 bytes)
**Exception Recovery Table**: Maps translated AArch64 instruction addresses back to original ARM32 PCs. When translated code touches guest memory and faults (SIGSEGV), this table is consulted to:
1. Identify that the fault came from translated code
2. Recover the original ARM32 instruction PC
3. Emulate the faulting memory access
4. Resume execution past the faulting instruction

This is the **runtime equivalent** of the pretranslator's `metadata_encode_fault_point` — populated at JIT time, consumed by the signal handler.

### interrupt_restart_list (0x11e8e0, 4,736 bytes)
**Interrupt Restart Table**: Some ARM32 instructions are non-atomic when translated to AArch64 sequences (e.g., LDM/STM expanded to LDP/STP pairs, SWP expanded to load+store). If a signal arrives mid-sequence, the CPU state must be rolled back to the start of the sequence. This table tracks which AArch64 PC ranges are interruptible and where to restart.

### .license (0x11fb60, 472 bytes)
License data. Initially zero-filled. Populated at runtime from license file or environment. Contains: licensed-to name, expiration date, CPU type restriction, evaluation period flag.

### .bss (0x11fdb0, ~1MB)
The large BSS section contains:
- **JIT code cache**: Where translated AArch64 code is emitted (likely multiple 512KB chunks via mempool/fcache_dlmalloc)
- **Fragment hash tables**: Lookup translated blocks by ARM32 PC
- **VM state**: Per-process VM region tracking
- **Thread-local translation contexts**: One per translation thread
- **Syscall/state tables**: Ptrace state, signal queues, FD mappings

---

## Runtime Architecture — How It Works

### Startup Sequence
```
entry0 (_start) [0x8a2f8]
  └─ Rust runtime init (std::rt::lang_start)
       └─ main() [0x6fb48]
            │
            ├─ [1] Parse CLI args
            │
            ├─ [2] License check (license.rs)
            │      └─ Timer-based evaluation period
            │      └─ CPU type validation
            │
            ├─ [3] Open /dev/mproj32 kernel module
            │      └─ ioctl(MPROJ32_GET_VERSION): verify module version
            │      └─ ioctl(MPROJ32_SET_MMAP_BASE): configure 32-bit address space
            │      └─ ioctl(MPROJ32_SET_MM): set memory map
            │
            ├─ [4] sys/init.rs: CPU feature detection
            │      └─ Check for "neon" feature
            │      └─ Set up __kernel_gettimeofday, __kernel_clock_gettime,
            │         __kernel_clock_getres VDSO-like helpers
            │
            ├─ [5] loader.rs: Load the 32-bit ARM ELF
            │      └─ Reserve 32-bit address space
            │      └─ Map ELF segments
            │      └─ Map kernel user helper page at 0xffff0000
            │      └─ Zero-fill .bss
            │      └─ Set up initial stack (argc, argv, envp, auxv)
            │      └─ Map ELF interpreter (if dynamically linked)
            │
            ├─ [6] Initialize DBT engine (api.c FFI boundary)
            │      └─ Set up fragment hash tables
            │      └─ Configure dispatcher mode
            │      └─ Optionally load .mproj pretranslated cache
            │
            ├─ [7] Spawn translation threads (trans_thread.rs)
            │      └─ Worker threads for background JIT compilation
            │
            ├─ [8] Ptrace setup (syscall/ptrace/)
            │      └─ Fork child process or attach to self
            │      └─ Set ptrace options (PTRACE_O_TRACESYSGOOD, etc.)
            │      └─ Block signals until handlers ready
            │
            └─ [9] Execute translated code
                   └─ Enter dispatcher loop
                   └─ On syscall: ptrace-stop → Rust handler → resume
                   └─ On signal: forward to guest signal handler or perform default action
```

### Syscall Interception (Ptrace-Based)

The runtime uses ptrace to intercept all ARM32 syscalls:

```
[Guest ARM32 code issues SVC #0]
         │
         ▼
[AArch64 translated code: SVC instruction → BRK #imm]
         │
         ▼
[SIGTRAP delivered to tracer thread]
         │
         ▼
ptrace_syscall_enter (child.rs)
  ├─ Read ARM32 registers via PTRACE_GETREGSET
  ├─ Decode syscall number (ARM32 r7)
  ├─ Route to appropriate handler:
  │    ├─ arm_syscall/emulated.rs: IO, memory, /proc
  │    ├─ syscall/mod.rs: process, thread, signal, futex
  │    └─ "Unsupported syscall" → forward to kernel
  ├─ Modify ARM32 registers (set return value in r0)
  └─ PTRACE_CONT / PTRACE_SYSCALL
         │
         ▼
ptrace_syscall_exit (child.rs)
  └─ Handle post-syscall state changes
```

### /proc Emulation

The runtime emulates key /proc files so the ARM32 guest sees a consistent 32-bit environment.
On Android this is critical — the guest must see Android-format `/proc` entries, not the host's 64-bit Linux `/proc`.

**Emulated paths:**
- `/proc/self/exe` → redirected to the actual guest ELF (Android: uses `memfd` for fixed-mapping when `/proc` is unavailable)
- `/proc/self/maps` → shows the 32-bit virtual address space layout, built from `vm/kernel.rs` region tracking
- `/proc/self/fd/` → emulated directory mapping guest FDs to host FDs, hiding Mproj's internal FDs
- `/proc/cpuinfo` → presents synthetic 32-bit ARM CPU info with fields:
  - `processor`, `model name`, `BogoMIPS`, `Features`
  - `CPU implementer`, `CPU architecture: 8`, `CPU variant`, `CPU part`, `CPU revision`
  - All values hardcoded (host CPU info is never leaked to guest)
- `/proc/thread-self/` → thread-local proc entries (used instead of `/proc/self` to avoid issues when the main thread exits)
- `/proc/sys/kernel/randomize_va_space` → ASLR configuration

### Signal Handling

ARM32 signals are intercepted and forwarded:
1. Host signal arrives (SIGSEGV, SIGILL, SIGTRAP, etc.)
2. Runtime determines if it's a translated code fault or guest signal
3. If translated code fault → check `safemem_trap_list`:
   - Found → emulate guest memory access, resume
   - Not found → check `interrupt_restart_list` → rollback if needed
4. If guest signal → build ARM32 sigframe on guest stack, set ARM32 PC to signal handler
5. Signal suppression by ptrace parent ("Signal suppressed by ptrace parent")

### Translation Threads

Background JIT threads:
- Spawned at startup to pre-translate hot code
- Communicate via internal signal mechanism
- Can be triggered by dispatcher on fragment cache miss
- Handle "CoreDump message" for coordinated crash dumps
- Message: "threads did not respond to the CoreDump message" if threads are stuck

### License System

The binary has a built-in license validation:
- **Evaluation period**: "Mproj binary translator evaluation period exceeded"
- **CPU type restriction**: "Invalid CPU type for license"
- **Expiration date**: "License expired on ..."
- **Timer-based**: Uses `timer_create`/`timer_settime` for periodic checks
- Stored in `.license` section (populated at runtime)

---

## Key Functions at a Glance

| Address | Size | BBs | Role |
|---------|------|-----|------|
| 0x6fb48 | 6,728B | 133 | **Rust main()** — CLI parsing, orchestration |
| 0x8a2f8 | 920B | 27 | **entry0** — `_start`, Rust CRT |
| 0xa1ebc | 22,496B | 760 | **★ Orchestrator/Dispatcher** — hash-table dispatch, fragment cache, spinlocks, context switching |
| 0x58674 | 9,848B | 23 | **★ Instruction Dispatch Switch** — 442 cases, produces IR |
| 0x51e78 | 11,332B | 216 | **LDM/STM/PUSH/POP handler** — base-register-in-list hazard handling |
| 0xd9f94 | 8,492B | 9 | **★ NEON Thumb Decoder** — branchless SIMD, Thumb-16 + Thumb-32 |
| 0x9f4d0 | 7,328B | 321 | **Exception Recovery** — LEB128 linear-scan PC mapping |
| 0x4f8cc | 7,616B | 345 | Heavily-conditional sub-handler |
| 0x4c564 | 6,984B | 121 | ALU operations sub-handler |
| 0x4e4a8 | 5,156B | 207 | Branch/call sub-handler (80 loops) |
| 0x5ad18 | 3,232B | 99 | **Syscall Interceptor** — clone/fork/ptrace entry |
| 0x7b8d8 | 2,924B | 130 | **Clone/Execve Handler** — clone flag parser, ptrace emulation |
| 0x8104c | 1,500B | 97 | **ELF Binary Loader** — manual 32-bit ARM ELF parsing |
| 0x98d70 | 204B | 11 | **api.c FFI trampoline** — Rust↔C boundary |

---

## DBT Engine: Key Function Map (Deep Dive)

After decompiling and tracing the call graph, the DBT engine functions have been identified. The DBT engine spans from ~0x4c000 to ~0xe0000, with two distinct types of functions:

### Type 1: Normal Code Functions
These are standard functions with proportional BB counts:

| Address | Size | BBs | Insns | Callers | Role |
|---------|------|-----|-------|---------|------|
| **0xa1ebc** | 22,496B | 760 | 4,601 | (none found) | **★ LARGEST FUNCTION — Translation Orchestrator + Dispatcher Loop**. Hash-table dispatch, fragment cache, edge stitching, spinlock synchronization, context switching (loads/stores guest registers from TLS). References `dbt::dispatcher`. 2.4× larger than pretranslator equivalent due to LTO inlining |
| **0x58674** | 9,848B | 23 | 136 | 0x5b550 | **★ MAIN INSTRUCTION DISPATCH SWITCH** — 442 cases (0x000-0x1b9). **Produces IR, not AArch64 directly** — a significant architectural departure from the pretranslator. Each case delegates to specific IR emitters for different instruction families |
| **0x51e78** | 11,332B | 216 | 1,997 | 3 callers | **LDM/STM/PUSH/POP handler**. Uses software popcount on the 16-bit register list to calculate memory offsets. Isolates register bits via `uVar37 = (uVar37 - 1) & uVar37`. Emits LDP/STP pairs for adjacent registers. Handles mid-instruction page-fault rollback |
| **0x9f4d0** | 7,328B | 321 | 1,680 | (none found) | **Precise Exception Recovery Engine**. Uses LEB128/VLQ-compressed PC mapping tables (`ptr & 0x7f; ptr >>= 7`) to map faulting AArch64 PC → original ARM32 PC. 7 return points = different signal outcomes (exact match, speculation failure, pre-compiled breakpoint, etc.). References `dbt::signal` |
| **0x4f8cc** | 7,616B | 345 | 1,904 | 1 caller (0x59594 via 0x58674) | Heavily-conditional handler, 6 args, 83 locals |
| **0x4c564** | 6,984B | 121 | 964 | 1 caller (0x58c10 via 0x58674) | Case 0x1a dispatch target (ALU operations). 5 args |
| **0x4e4a8** | 5,156B | 207 | 1,277 | 1 caller (0x58f14 via 0x58674) | Loop-heavy (80 loops), case 0x72 dispatch target (branch/call handling). 5 args, 53 locals |
| **0x5ad18** | 3,232B | 99 | 769 | (none found) | **★ SYSCALL INTERCEPTOR + THREAD SPAWNER (clone/fork)**. Bridges the ABI gap between JIT code and the Rust hypervisor. Saves X0-X31, PC, PSTATE, Q0-Q31 from TLS. Handles clone() flag checking (CLONE_VM, CLONE_FILES, CLONE_SIGHAND, CLONE_VFORK). Allocates CompatSyscallContext for child threads. Contains ptrace hooks ("PTRACE_POKEDATA", "Failed to inject ptrace-stop signal"). Translates ARM32 syscalls to 64-bit equivalents |
| **0x7b8d8** | 2,924B | 130 | 731 | 0x45bf8 | **★ CLONE/EXECVE HANDLER**. Called from the main syscall dispatcher when guest calls clone()/execve(). Parses clone flags (CLONE_VM, CLONE_SIGHAND, CLONE_VFORK, CLONE_FILES). Duplicates parent thread's JIT context into child's TLS via `tpidr_el0`. Implements full ptrace emulation ("PTRACE_POKEDATA", "ptrace_syscall_exit"). Delegates ELF loading to 0x8104c on execve() |
| **0x8104c** | 1,500B | 97 | — | 0x7b8d8 | **★ ELF BINARY LOADER**. Manually parses 32-bit ARM ELFs (checks "ELF\x02\x01\x01" / "ELF\x01\x01\x01" magic). Because Mproj can't use the kernel's native execve() for 32-bit guests, this maps segments, sets up initial stack + auxv, and prepares the DBT entry point. Uses spinlocks protecting a global VFS/module registry. Allocates 0x5c-byte execution context objects |
| **0x5168c** | 2,028B | 29 | 507 | (none found) | Smaller handler, calls 0x51e78 |
| **0xe1980** | 3,220B | 158 | — | — | Multi-branch tail function |
| **0xe322c** | 2,752B | 152 | — | — | Complex function near end of DBT area |

### Type 2: Table-Driven Decoders (Code + Embedded Data)
These functions have extremely low BB counts relative to size — the decompiler misinterprets embedded data/jump tables as unreachable code:

| Address | Size | BBs | Insns | Density | Role |
|---------|------|-----|-------|---------|------|
| **0xd9f94** | 8,492B | 9 | 125 | 68 B/insn | **★ THUMB-ONLY BRANCHLESS VECTORIZED DECODER** (Thumb-16 + Thumb-32). Uses NEON SIMD instructions (NEON_ushl, NEON_cmeq, NEON_ext, a64_TBL) to parse instruction fields in parallel — a masterpiece of performance engineering. Checks Thumb-2 prefixes `0xe8d0f000`, `0xf0000000`, `0xc000000`, `0xe000000`. 1 caller (0xd8ec8) |
| **0x58674** | 9,848B | 23 | 136 | 72 B/insn | Also partially table-driven — 442-entry dispatch with embedded jump table (~8KB of the 9.8KB is table data) |

### Main Instruction Dispatch (0x58674) — Detailed Analysis

This function is the heart of the translation pipeline. **Unlike the pretranslator which emits AArch64 directly, this function produces an Intermediate Representation (IR).** Each switch case delegates to IR emitter functions rather than writing machine code bytes.

1. Takes a **decoded IR descriptor struct** as `arg2` — a **fixed-size struct (minimum 80 bytes / 0x50 hex)**:
   - `+0x00`: Raw 32-bit ARM instruction word
   - `+0x04`: Auxiliary opcode data (e.g., Thumb-2 second halfword)
   - `+0x08`: Guest PC (Program Counter) / immediate value
   - `+0x0C` to `+0x14`: Extracted register operands (Rd, Rn, Rm)
   - `+0x1C` (uVar25): **Primary Opcode Class ID** — drives the 442-case switch
   - `+0x34` / `+0x3C` / `+0x48`: Extended metadata (shift types, condition codes, flags)
2. Extracts the **instruction class** from `arg2 + 0x1c` (stored as `uVar25`)
3. **Bounds-checks**: if `uVar25 > 0x1b9` (441), handles special high-value cases (0xf0002, 0xf0005)
4. **Dispatches** via `switch(uVar26)` with 442 cases to **IR emitter functions**

**Key switch cases mapped:**
| Case | Handler Called | Instruction Type |
|------|---------------|------------------|
| 0x00 | returns 0xfffffffc | NOP/no-op |
| 0x01-0x02 | log + panic | Reserved/invalid |
| 0x05 | fcn.00030060 | Data processing (register) |
| 0x06 | fcn.0003df74 → fcn.00048c34 | **SIMD/VFP** (passes `in_d0`, `in_s0` registers) |
| 0x0b | fcn.0006f1bc, fcn.0002a86c | Load/store |
| 0x13 | fcn.000292a8 | Load/store (variant) |
| 0x1a | fcn.0005c164 or fcn.0004c564 | ALU operation |
| 0x21 | fcn.0002d3c8 | Multiply/divide? |
| 0x2d | fcn.0006ba44 | FP/SIMD |
| 0x37, 0xdd | fcn.00048cf8 | Memory barrier / sync |
| 0x3f | fcn.0003df74 → fcn.00048ef8 | System register access |
| 0x43 | fcn.0005dec4 | Move register |
| 0x48 | fcn.0005ebf8 | Exception-related |
| 0x49 | fcn.0005e58c | System instruction |
| 0x4b, 0xbf | NEON_cmeq → fcn.0006ad28 | **Memory barriers** (ISB, DSB, DMB). Isolates `uVar15 == 9` (SY) and `uVar15 == 2` (ST) matching ARM barrier encodings |
| 0x4e, 0x107, 0x108 | indirect ptr `**(code **)0x222290` | **Coprocessor / undefined instructions**. Defers to slow-path interpreter via indirect call |
| 0x55 | fcn.0002eee0 | Load/store exclusive? |
| 0x56, 0x184, 0x18e | log + error | Unsupported |
| 0x5b | fcn.0006b8e8 | Coprocessor access |
| 0x6a, 0xc3 | fcn.0002b0b8 | Load/store (variant) |
| 0x6b, 0xc4 | fcn.0002ba24 | Load/store (variant) |
| 0x6c | fcn.00029c8c | Load/store (variant) |
| 0x72 | **fcn.0004e4a8** | Branch/call |
| 0x7a | fcn.0005bad8 → fcn.000578e8 | Hints/prefetch |
| 0x7d | fcn.0006b770 | FP/SIMD (variant) |
| 0x7e | fcn.0005e350 | Status register access |
| 0x88 | fcn.0005bad8 | Conditional execution |
| 0x8c | fcn.00029780 | Load/store (variant) |
| 0x8d | fcn.000280ac | Load/store (variant) |
| 0xa3 | fcn.0006bb8c | FP/SIMD (variant) |
| 0xac | fcn.0006b258 / fcn.0006d450 / fcn.0005bf10 | **Semi-hosting + Yamaha DRM hypercalls**. Checks `uVar15` against `0x53564d41` ("AMVS" = ARM Semi-hosting) and `0x59616d61` ("amaY" = Yamaha Audio/DRM from old Android games). Does NOT read guest registers at JIT time — instead emits an AArch64 trap sequence (SVC/BRK) that, at runtime, reads guest R0-R3 and emulates the hypercall |

**Note**: The 442 cases map to ARM/Thumb instruction classes. This matches the decoder architecture from the pretranslator but consolidated into one massive switch (rather than separate decoder .c files). Unlike the pretranslator, each case produces IR rather than AArch64 machine code — the IR→native emission happens in a separate downstream pass.

### Translation Pipeline Flow

```
Rust main() [0x6fb48]
  │
  └─► (FFI boundary via api.c / dynamic_translator_aarch64)
       │
       ▼
  [Thumb Decoder: 0xd9f94]
       │ NEON SIMD vectorized bit-pattern matching
       │ Extracts fields → normalized IR descriptor struct
       │
       ▼
  fcn.00058674 (MAIN DISPATCH SWITCH) [0x58674]
       │
       │ Reads instruction descriptor struct
       │ Extracts class ID from offset 0x1c
       │ switch(class) → 442 cases
       │ Produces IR (not AArch64 directly!)
       │
       ├─► fcn.0004e4a8 [case 0x72] — Branch/call IR
       ├─► fcn.0004c564 [case 0x1a] — ALU IR
       ├─► fcn.0004f8cc [case internal] — Complex ops IR
       ├─► fcn.00051e78 [called by 0x4e4a8/0x4f8cc] — LDM/STM/PUSH/POP IR
       ├─► fcn.00030060 [case 0x05] — Data processing IR
       ├─► fcn.00048c34 [case 0x06 path] — SIMD/VFP IR
       ├─► fcn.0002a86c [case 0x0b path] — Load/store IR
       ├─► ... (35+ distinct IR emitter functions)
       │
       ▼
  [IR → AArch64 Emission] (separate downstream pass)
       │
       ▼
  fcn.000a1ebc [ORCHESTRATOR / DISPATCHER LOOP]
       │
       ├─ Double-hash fragment lookup: hash(ARM32_PC * -0x3f ^ ...)
       ├─ Secondary step-hash on collision: uVar36 ^ uVar66 * -0x1c00
       ├─ Spinlocks via ARM Exclusive Monitors (LDXR/STXR)
       ├─ CallSupervisor(0) trap → Rust runtime on contention
       ├─ Context switching: load guest X0-X31, Q0-Q31 from TLS (tpidr_el0)
       ├─ Direct block chaining (B-patching) for known targets
       └─ Trampoline insertion for untranslated targets
```

### Syscall / Thread Flow (0x5ad18 + 0x7b8d8 + 0x8104c)

```
[Guest ARM32 code: SVC #0]
       │
       ▼
  fcn.0005ad18 [SYSCALL INTERCEPTOR]
       │
       ├─ Save full guest context (X0-X31, PC, PSTATE, Q0-Q31) to TLS
       ├─ Decode ARM32 syscall number → translate to 64-bit equivalent
       ├─ Handle simple syscalls directly (read, write, mmap, etc.)
       │
       ├─ clone()/execve() path:
       │    │
       │    └─► fcn.0007b8d8 [CLONE/EXECVE HANDLER]
       │         │
       │         ├─ Parse clone() flags (CLONE_VM, CLONE_FILES,
       │         │   CLONE_SIGHAND, CLONE_VFORK)
       │         ├─ Duplicate JIT context to child TLS (tpidr_el0)
       │         ├─ Ptrace emulation for debugger support
       │         │
       │         ├─ On execve():
       │         │    │
       │         │    └─► fcn.0008104c [ELF LOADER]
       │         │         ├─ Parse 32-bit ARM ELF (checks magic
       │         │         │   "ELF\x02\x01\x01" / "ELF\x01\x01\x01")
       │         │         ├─ Map segments into guest address space
       │         │         ├─ Set up initial stack + auxv
       │         │         ├─ Allocate 0x5c-byte execution context
       │         │         └─ Prepare DBT entry point
       │         │
       │         └─ Return to Rust supervisor to re-enter dispatcher
       │
       └─ Return to translated code (or new process entry point)

### Comparison: Pretranslator vs Runtime Translator DBT Functions

| Pretranslator Function | Size | Runtime Equiv | Size | Notes |
|------------------------|------|---------------|------|-------|
| translate_basic_block | 10,368B | (split across 0x58674 + handlers) | ~40KB total | Massively inlined by LTO |
| translate_common | 8,656B | 0x58674 (dispatch) | 9,848B | Same role, now produces IR instead of direct AArch64 emission |
| thumb32_decoder | 12,152B | 0xd9f94 (**Thumb only!**) | 8,492B | NEON vectorized — completely different implementation. A32 (ARM) decoder still unidentified, likely inlined into switch cases |
| arm_decoder | 9,536B | **FULLY INLINED** | — | **CONFIRMED**. `arm.h` has 130 DATA xrefs spread across entire DBT engine (0xa18d0→0xe196c). Simple shift-and-mask ARM decoding (top 4 bits = condition, bits 20-27 = opcode) was completely dissolved by LTO into 0x58674's switch cases and handler functions. No separate A32 decoder exists |
| common_decoder_1 | 11,980B | (distributed across handlers) | — | Inlined |
| common_decoder_2 | 10,832B | (distributed across handlers) | — | Inlined |
| translate_orchestrator | 9,288B | **0xa1ebc** | **22,496B** | 2.4× larger — hash-table dispatcher with double-hash, CallSupervisor(0) trap convention, NEON callee-saved mapping (V8-V15 = host, V16-V31 = guest), non-blocking MISS handling (returns NULL, Rust re-enters) |
| (ELF loader) | N/A | **0x8104c** | 1,500B | **NEW** — runtime-only. Manual 32-bit ELF parsing because kernel can't execve() 32-bit binaries in 64-bit process |
| (clone/execve) | N/A | **0x7b8d8** | 2,924B | **NEW** — runtime-only. Clone flag parser + ptrace emulation. Calls ELF loader on execve |
| (syscall handler) | N/A | **0x5ad18** | 3,232B | **NEW** — runtime-only. Syscall interception, clone/fork, ptrace hooks |
| (exception recovery) | N/A | **0x9f4d0** | 7,328B | **NEW** — runtime-only. LEB128-compressed PC reverse-mapping, state de-optimization |

**Key architectural differences from pretranslator:**
1. **IR layer introduced**: The pretranslator goes decoder → direct AArch64 emit. The runtime goes decoder → IR → AArch64 emit. This extra abstraction supports runtime features (rollback, precise exceptions, state de-optimization).
2. **Thumb decoder vectorized**: 0xd9f94 uses NEON SIMD for parallel bit-field extraction — a radical rewrite from the pretranslator's traditional if-else chains.
3. **Orchestrator explosion**: 0xa1ebc at 22KB is a monolith containing logic that was split across 5+ files in the pretranslator.
4. **ARM (A32) decoder missing**: The pretranslator had a separate 9,536B `arm_decoder`. In the runtime, it may be fully inlined into 0x58674's switch cases since ARM decoding is simpler than Thumb.

### Thumb Decoder (0xd9f94) — NEON Vectorized Bit-Pattern Matching

This function is a **branchless vectorized Thumb-16/Thumb-32 decoder** — a radical departure from the pretranslator's traditional nested-if decoder architecture.

**Thumb-16 vs Thumb-32 Fast-Path Radix Tree**:
- Before entering the NEON SIMD pipeline, a fast-path radix tree checks the top bits:
- `switch((uVar69 & 0xe000000) + 0xfe000000 >> 0x19)` — isolates bits 25-27
- If Thumb instruction starts with `11101`, `11110`, or `11111` → 32-bit Thumb-2
- Otherwise → 16-bit Thumb. This routes the pipeline to the correct NEON extraction block.

**NEON SIMD Decoding Architecture**:
1. Loads the instruction into a **128-bit NEON vector register**
2. Applies **parallel bit-shifts** via NEON USHL to align scattered bit-fields into specific byte lanes (Thumb instructions split register indices and immediates across non-contiguous bits)
3. Uses **NEON TBL (Table Lookup)** with a byte-shuffle mask (`0x0f0e0d040b0a0100`) to gather aligned bits into contiguous 32-bit integers
4. Drops the extracted fields directly into the **IR descriptor struct** consumed by 0x58674
5. Completes in just a few cycles — textbook vectorization of bit-field extraction

**The TBL magic**: The constant `0x0f0e0d040b0a0100` is a byte-shuffle mask that maps scattered instruction bits into the canonical IR layout. Instead of sequential `(insn >> N) & M` operations, a single TBL instruction reorders all bytes at once.

**Instruction set coverage**: Thumb-16 + Thumb-32 only (NOT ARM/A32). Key bit-pattern checks:
- `0xe8d0f000` — Thumb-2 32-bit instruction prefix check
- `0xf0000000`, `0xc000000`, `0xe000000` — Thumb-2 encoding space boundaries

**Characteristics**:
- 125 actual instructions + ~8,367 bytes of embedded lookup table data
- Only 9 basic blocks (NEON parallelism + radix tree eliminates branching)
- Called from 0xd8ec8 (1 caller)
- Sets flags like `*(puVar86+0x12) |= 0x200` (SIMD/NEON flags in the descriptor)

### Orchestrator/Dispatcher (0xa1ebc) — Detailed Analysis

At 22,496 bytes and 760 BBs, this is the runtime JIT engine's main loop.

**Hash-Table Dispatcher**:
- **Fast-path double hashing**: `hash = ARM32_PC * -0x3f ^ (ARM32_PC >> 17)`
- Mask against table size (`*(uint64_t *)0x222fb0`)
- On collision: secondary step-hash `uVar36 = uVar36 ^ uVar66 * -0x1c00`, linear probe
- The dispatcher acts as an ultra-fast trampoline — AArch64 can't patch indirect branches like x86
- **On MISS**: returns NULL immediately (does NOT block to JIT compile). The Rust supervisor catches this, manages the translation queue (compiles on another thread or synchronously), updates the hash table, then re-enters the C dispatcher

**CallSupervisor(0) Trap Convention**:
- `CallSupervisor(0)` is an inline assembly macro for `SVC #0` or `HLT #0`
- Before calling, the code sets up: `iVar46 = 0x80` (trap code in X1), `pcVar32 = 0` (X2), `puVar33 = 0` (X3), `in_x5 = 0` (X5)
- Trap codes: `0x80` = lock contended/yield, `0x81` = heavy lock contention, `0x1` = memory fault
- The Rust hypervisor catches the synchronous exception, reads X1, and uses a Rust-side `match` to dispatch

**Synchronization**:
- **Lightweight spinlocks** via ARM Exclusive Monitors (LDXR/STXR loop)
- Decompiled as `ExclusiveMonitorPass(ptr, 0x10)` + `ExclusiveMonitorsStatus()`
- Avoids expensive futex syscalls in the hot path
- Only falls back to `CallSupervisor(0)` on high contention

**NEON Register Convention**:
- Mproj adheres to standard AAPCS64 ABI at JIT boundaries
- References `unaff_d8` through `unaff_d12` — these are the **callee-saved** NEON registers (v8-v15)
- Translated ARM32 code **cannot permanently store guest state in V8-V15** without saving
- **Guest's 32 NEON registers are mapped to host caller-saved V16-V31**, allowing generated code to use them freely without push/pop when calling C/Rust helpers

**Context Switching**:
- Loads virtual ARM registers (X0-X31) from `tpidr_el0` (thread-local storage) context struct
- Saves/restores integer and floating-point registers via massive `piVar80[x] = puVar43[y]` sequences
- This is **generated entry/exit prologue** — the function copies guest state into native registers before executing translated code, saves back on exit

### Signal Handler (0x9f4d0) — Precise Exception Recovery

At 7,328 bytes with 321 BBs and 7 return points.

**PC Reverse-Mapping**:
- Uses **LEB128/VLQ-compressed** mapping tables (variable-length quantity encoding)
- Decompression loop: `do { ... = ptr & 0x7f; ptr >>= 7 } while (... & 0x80)`
- Maps faulting AArch64 PC back to original ARM32 PC with byte-efficient storage

**State De-optimization**:
- When a synchronous trap occurs mid-translated-sequence, reconstructs guest registers at the exact boundary of the faulting ARM instruction
- Reads side-table metadata generated during JIT compilation
- Handles fused instruction sequences (multiple AArch64 instructions per one ARM instruction)

**7 Return Points** (signal outcomes):
1. Exact PC match found → forward signal to guest
2. PC not found / speculation failure → "failed_speculation"
3. Hit pre-compiled breakpoint → debugger trap
4-7. Various edge cases (cache miss, lock contention, etc.)

**Rust Communication**: Calls `fcn.0001b620(..., "dbt::signal", ...)` to communicate unwound state back to the Rust `sys::signal` module, which delivers a synthetic POSIX signal to the translated 32-bit guest.

### LDM/STM Handler (0x51e78) — Load/Store Multiple with Fault Safety

At 11,332 bytes with 216 BBs. Handles ARM's LDM, STM, PUSH, and POP instructions.

**Algorithm**:
1. **Software popcount** on the 16-bit register list: `uVar36 = uVar36 | uVar36 >> 1; uVar36 = ((uVar36 & 0xaaaa...) >> 1) + ...` — counts set bits to calculate total memory offset
2. **Register isolation**: `uVar37 = (uVar37 - 1) & uVar37` — clears lowest set bit, iterating through each register in the list
3. **Adjacency optimization**: Detects adjacent register pairs, emits AArch64 LDP/STP (Load/Store Pair) for 2 registers at once, LDR/STR for singletons
4. **Fault rollback**: Calculates precise boundaries so if a page fault occurs mid-instruction, execution can safely restart from the first register

**Why this is hard**: A single ARM LDM instruction can touch up to 16 registers across multiple memory pages. If the 5th access faults, the side-table must know to restart the entire instruction, not just the faulting access.

---

## Kernel Module Interface (/dev/mproj32)

The binary communicates with a kernel module through ioctl:

| ioctl | Purpose |
|-------|---------|
| `MPROJ32_GET_VERSION` | Verify module version compatibility |
| `MPROJ32_SET_MMAP_BASE` | Set the base address for 32-bit mmap space |
| `MPROJ32_SET_MM` | Configure the memory map for 32-bit process emulation |

The module provides:
- 32-bit address space isolation (the 64-bit host process can have a 32-bit "sandbox")
- Memory layout that matches ARM32 expectations via `MPROJ32_SET_MM`, which writes `mm_struct` fields directly under `mm->arg_lock` — bypassing `prctl` entirely, since Android kernels lack `CONFIG_CHECKPOINT_RESTORE`

Additionally, the runtime calls `prctl(PR_SET_MM_MAP)` on kernels where it is available (non-Android), as a supplementary mechanism to set the `/proc/self/maps` descriptor

The kernel user helper page at `0xffff0000` (classic ARM kernel helper address) is mapped for compatibility with ARM32 code that uses `__kernel_*` functions via this page.

> **Note:** The ioctl table above lists the VM setup ioctls surfaced in `src/mproj/vm/kernel.rs`. The kernel module exposes 5 additional compat ioctls (`MPROJ32_COMPAT_IOCTL`, `MPROJ32_COMPAT_GETDENTS64`, `MPROJ32_COMPAT_LSEEK`, `MPROJ32_COMPAT_GET_ROBUST_LIST`, `MPROJ32_COMPAT_SET_ROBUST_LIST`) used by the syscall handler modules at runtime. See DOC3.md for the full kernel module ABI.

---

## Special Custom Sections

### safemem_trap_list
Populated at JIT time. Each entry maps:
```
[ AArch64_PC | ARM32_PC | access_info ]
```
When translated code faults on a guest memory access, the signal handler binary-searches this table to find the original ARM32 instruction and emulate the access.

### interrupt_restart_list
Populated at JIT time. Each entry maps:
```
[ AArch64_PC_range_start | AArch64_PC_range_end | ARM32_restart_PC ]
```
Non-atomic sequences (LDM→LDP+STP, SWP→LDR+STR, etc.) register here. If a signal arrives during the sequence, execution restarts from the first instruction.

### dbt_safemem_trap_list
A smaller (112B) trap list used specifically by the C DBT library for its own internal safe memory access (when the DBT reads guest memory for translation).

---

## Android-Specific Runtime Behavior

The binary is a unified codebase supporting both Linux and Android. On Android, the following subsystems activate:

### Android Property System Access

Accesses `/dev/__properties__/` with SELinux contexts (`u:object_r:mproj_prop:s0` and `u:object_r:default_prop:s0`) to read system properties at runtime. The ELF loader function at 0x8106c contains an inline Android property value parser that recognizes:
- `"true"`, `"yes"`, `"1"` → boolean true
- `"false"`, `"no"`, `"0"`, `"off"` → boolean false
- `"on"` → error state (unexpected)

The `PROP_VALUE_MAX` assertion from `src/sys/android.rs` confirms the property value length check.

On Linux, this code path is never reached — properties are read from environment variables / config strings instead.

### ARM Private Syscalls

The syscall dispatch table includes 6 ARM-specific private syscalls (opcodes 0xf0000–0xf0005):

| Syscall | Purpose |
|---------|---------|
| `ARM_get_tls` | Get thread-local storage pointer (CP15 register) |
| `ARM_set_tls` | Set thread-local storage pointer |
| `ARM_usr32` | Switch to 32-bit user mode (no-op under translation) |
| `ARM_usr26` | Switch to 26-bit user mode (no-op under translation) |
| `ARM_cacheflush` | Flush I-cache after self-modifying code |
| `ARM_breakpoint` | Software breakpoint (BKPT instruction) |

These are Android/bionic-specific — Linux ARM32 binaries use the kernel VDSO for TLS and the `cacheflush` syscall is ARM-specific. All 6 are handled by `src/mproj/arm_syscall/mod.rs`.

### Android Logging

`src/sys/android_log.rs` routes log output to Android's logd (instead of stderr/files on Linux). The log tag is `mproj_translator`.

---

## Differences From Pretranslator DBT

The C DBT engine embedded here is the **same codebase** as the pretranslator (`external/dbt/src/dbt/`), but configured differently for runtime mode:

| Feature | Pretranslator | Runtime Translator |
|---------|--------------|-------------------|
| Decoder tables | Same generated .h files | Same generated .h files |
| Fragment cache | File-backed (.mproj) | In-memory + optionally file-backed |
| Code emission | Fixed base address | Position-independent (JIT) |
| Safemem | `try_guestmem_load` for constant pools | Full safemem trap table for all guest accesses |
| Dispatch | Direct block chaining (B patching) | Hash-table dispatcher for runtime targets |
| Interrupt restart | Not needed (offline only) | Fully supported for signal safety |
| Concurrency | Worker threads for analysis (-j flag) | Translation threads + thread-safe JIT |
| Persistence | Primary output (.mproj files) | Optional input (via `--no-pretrans` flag) |

### The `--no-pretrans` Flag
Disables loading pre-translated .mproj files from the pretranslator. When used, all code is JIT-compiled at runtime. Without it, .mproj cache files are loaded to accelerate startup and avoid re-translating code that was already pretranslated.

### dynamic_translator_aarch64 Crate
This is the Rust crate that wraps the C DBT engine. It provides:
- Safe Rust bindings to the C API
- Configuration parsing for translator modes
- File I/O for .mproj cache files (file.rs)
- Build script that generates decoder tables at compile time

---

## Dependency Crates (from panic strings)

| Crate | Version | Purpose |
|-------|---------|---------|
| hashbrown | 0.12.3 / 0.13.2 | High-performance hash tables (Rust) |
| indexmap | 1.9.3 | Ordered hash map |
| arrayvec | 0.7.2 | Stack-allocated vector |
| intrusive-collections | 0.9.5 | Intrusive linked list |
| ecdsa | 0.14.8 | ECDSA signature verification (license?) |
| crypto-bigint | 0.4.9 | Big integer arithmetic |
| subtle | 2.4.1 | Constant-time comparison |
| const-oid | 0.9.2 | Const-generic OID types |
| sec1 | 0.3.0 | SEC1 elliptic curve encoding |
| rand / rand_core | 0.8.5 / 0.6.4 | Random number generation |
| cstr_core | 0.2.6 | C string handling |
| log | 0.4.17 | Logging facade |

**Notable**: `ecdsa` + `crypto-bigint` + `sec1` — these are cryptographic crates, likely used only for license signature verification, not for the translation itself.

---

## Q&A

**Q: Why is this binary so much bigger than the pretranslator?**
The pretranslator is ~470KB of pure C code. This binary is ~840KB of mixed Rust + C. The difference comes from:
1. Rust's monomorphization (each generic instantiation becomes a separate function)
2. Exception handling tables (.eh_frame = 48KB)
3. Syscall emulation, /proc emulation, ptrace handling (not needed by pretranslator)
4. License validation, JIT dump support
5. The embedded C DBT is the same size but configured with runtime features

**Q: Does this binary contain the same decoders as the pretranslator?**
✅ **Yes**. The generated decoder headers (`thumb16.h`, `thumb32.h`, `arm.h`, `aarch64.h`, `fp_simd.h`) are identical — they're built from the same generator and produce the same instruction-to-AArch64 mappings. The runtime DBT uses the same decoders but operates in JIT mode (emit to memory, dispatch via hash table) instead of AOT mode (emit to .mproj file, dispatch via direct chaining).

**Q: How does the Rust code communicate with the C DBT engine?**
Through `api.c` — a C FFI boundary. The Rust `dynamic_translator_aarch64` crate calls into the C library via `extern "C"` functions. The C library calls back into Rust for:
- Memory allocation (mempool → Rust/Zalloc)
- Safe memory access (safemem traps)
- Logging (log.c → Rust log crate)
- Fragment persistence (persist → Rust file I/O)

**Q: What is the flow when translated code hits an untranslated branch target?**
The dispatcher (0xa1ebc) uses a **double-hash lookup** on every indirect branch:
```
[AArch64 indirect branch (BX R0)]
         │
         ▼
[Hash-table dispatcher trampoline (in 0xa1ebc)]
  ├─ hash = ARM32_target_PC * -0x3f ^ (ARM32_target_PC >> 17)
  ├─ slot = hash & (table_size - 1)
  ├─ Probe: if table[slot].key == ARM32_target_PC → HIT
  │    └─ Jump to table[slot].translated_code
  ├─ Collision: step_hash = hash ^ (hash * -0x1c00)
  │    └─ slot = (slot + step_hash) & mask, re-probe
  └─ MISS → CallSupervisor(0) → Rust runtime triggers JIT translation
         └─ On completion, patched into hash table for next hit
```

---

## Rust↔C FFI Boundary (api.c)

### api.c Trampoline (0x98d70)

Decompiled: 204 bytes, 11 BBs. This is the main DBT initialization trampoline called from Rust:

```c
// fcn.00098d70 - api_init / api_create_context
void *api_init(int64_t arg2) {
    // Spinlock at global 0x120e98 (like pretranslator's init_flag_check)
    ExclusiveMonitorPass(&g_dbt_lock, 0x10);
    
    // Allocate DBT context from mempool (0xa0 = 160 bytes)
    dbt_ctx = mempool_alloc(&g_mempool, 0xa0);
    
    // Initialize context
    dbt_init_context(dbt_ctx);  // fcn.0009e6a0
    
    // Set up code cache and dispatcher
    dbt_setup_cache(dbt_ctx, code_cache_base, code_cache_size);  // fcn.0008389c
    
    return dbt_ctx;
}
```

Key strings referenced:
- `/src/mproj/external/dbt/src/dbt/api.c` (0xef9a0) — C source file
- `api_thread_init` (0xef9c6) — thread-local DBT init
- `"Out of memory: xmalloc(%zd) from %s:%d"` (0xefa14) — mempool allocator

### FFI Contract

- Rust owns memory allocation: `mempool` calls back into Rust's allocator
- C owns the DBT engine: translate, dispatch, persist are all C functions
- Communication via: direct function calls for sync ops, `CallSupervisor(0)` traps for async (lock contention, cache miss)
- Thread init: `api_thread_init` called per translation thread, sets up `tpidr_el0`-based TLS context

---

## Remaining Questions

1. **Where does IR→AArch64 emission happen?** The pretranslator had `emit_data_proc_reg`, `emit_ldm_stm`, etc. The string `emit_data_proc_reg` at 0xf3606 confirms these survived LTO. They're likely the handler functions in the 0x29xxxx–0x31xxxx range called from the dispatch switch. Understanding whether they emit AArch64 directly or go through another IR layer would clarify the pipeline depth.

2. **Where does .mproj cache loading happen?** The `--no-pretrans` flag disables `.mproj` usage. The `dynamic_translator_aarch64/file.rs` Rust code must trigger `persist_load` (string at 0xf2c9b) through the C API. The exact Rust-side orchestration (when and how .mproj files are opened and mapped) remains to be traced.

3. **What does the semi-hosting emulation actually do at runtime?** The JIT-time handler emits a trap. At runtime, when this trap fires, some Rust-side code must read guest R0-R3 and emulate the semi-hosting/Yamaha DRM operation. Finding that runtime trap handler would complete the picture.

4. **How does the main syscall dispatcher work?** The function at 0x45bf8 (inside `fcn.000459c4`) is heavily inlined Rust with 40+ unreachable blocks removed by the decompiler. It appears to handle kernel VM operations (references `mproj::vm::kernel`, `/proc/thread-self/maps`) rather than being a general syscall dispatcher. The actual syscall dispatch is likely in the Rust `syscall/mod.rs` module, not a single C function.

5. **Full syscall table mapping:** The ARM syscall table at 0xeba10 lists handled syscalls. Which are emulated in userspace vs passed through to the kernel via ptrace remains to be categorized.

---

## JIT Code Cache Management

### Eviction Policy: VM Region-Based Flushing

The runtime does **NOT** use traditional LRU eviction. Instead, it tracks VM region properties and flushes fragments when code pages are modified:

```
Setting VM region properties: [%#x-%#x] => %s%s%s  (flags include "RW")
Preserving fragments after permission change in VM region [%#x, %#x]
Flushing VM region [%#x, %#x] (size %d) with %zd fragments
Deleting VM region [%#x, %#x] with %zd fragments
```

**Flow**: Guest calls `mprotect` to make code writable → writes self-modifying code → Mproj detects VM region property change → flushes all fragments in that region.

### Self-Modifying Code Detection

Two mechanisms:
1. **VM region tracking** (primary): Permission changes on memory regions containing translated code trigger fragment flushing
2. **ARM_cacheflush syscall**: ARM-specific syscall (0xf0002) allows guest to explicitly flush I-cache after modification. Listed in the ARM syscall table at 0xeba10.

### Fragment Unlinking

When fragments are flushed, a cascade of cleanup occurs:
- `dbt_unlink_fragment_return_targets` — breaks all return-address links into flushed region
- `unlink_persist_futures` — removes persist-future stubs
- `fragment_relink_exits_after_signal` — re-establishes direct links after signal handling
- Dedicated trampolines: `ret_flushed_trampoline`, `unlinked_return_trampoline` catch stale returns

### W^X and Code Cache Memory

No explicit W^X dual-mapping found. Code cache sections can be unmapped:
- `"Failed to unmap persistent code cache code section: %s"`
- `"Failed to unmap persistent code cache image: %s"`
- `"Could not mprotect return address stack guard page: %s"` — stack guard, not code cache

### Fragment Truncation

Same as pretranslator: `"Fragment truncated because it exceeded MAX_INSTR_PER_FRAGMENT"` and `"size <= MAX_FRAGMENT_SIZE"` assertions.

### No LRU / Size-Based Eviction

Unlike typical JIT caches, there's no cache-full eviction policy found. The pretranslator's 120MB limit applies to .mproj files. At runtime, fragments are only removed by VM region flushing (code modification, munmap, mprotect).

---

## .mproj File Format & Runtime Integration

### File Naming Format

Two naming conventions (from `dbt_persist.c` at 0xf28f7, 0xf2959):
- **Per-fragment**: `{dir}/{id:x}_{field2:x}_{field3:x}_{timestamp:lu}_{hash:lx}.mproj`
- **Simple**: `{name}.mproj`

### Loading Mechanism: mmap-Based

.mproj files are **mmap'd directly into memory**, not read sequentially:
- `persist_load` (function in `dbt_persist.c`) calls `mmap` on the .mproj file
- `"Could not mmap %s: %s"` / `"Could not mmap code section of %s: %s"` — the code section may be mmap'd separately
- `"Loaded image %s for file %s at %08x [%p:%p]"` — successful load with base address + pointer range
- `"Unloading persistent cache for %s at %08x [%p:%p]"` — unload with address range
- `dbt_persist_unlink` — removes cache entries from hash tables
- `"Failed to unmap persistent code cache code section: %s"` / `"Failed to unmap persistent code cache image: %s"`

Header validation: `header->code_offset < st.st_size` — code must fit within the file.

### Full Validation Chain

The runtime validates .mproj files against three categories of metadata:

**A. Source Binary Validation** (detects if the ARM32 binary changed):
| Check | Error String |
|-------|-------------|
| Filesystem type | `"Wrong filesystem type %s for file %s"` |
| Filesystem ID | `"Wrong filesystem id %s for file %s"` |
| Inode number | `"Wrong inode number %s for file %s"` |
| File size | `"Wrong file size %s for file %s"` |
| Modification time | `"Wrong file modification time %s for file %s"` |
| CRC/signature | `"Signature mismatch for file %s"` |

**B. Guest VM Layout Validation** (detects if ASLR or memory layout changed):
| Check | Error String |
|-------|-------------|
| VM base address | `"Wrong VM base %s for file %s"` |
| VM size | `"Wrong VM size %s for file %s"` |
| VM offset | `"Wrong VM offset %s for file %s"` |
| VM section | `"Wrong VM section: %s"` |

**C. Cache File Validation**:
| Check | Error String |
|-------|-------------|
| Magic number | `"Invalid magic number %s for file %s"` |
| Version | `"Wrong version %s for file %s (found %d, expected %d)"` |
| Format | `"Invalid format %s for file %s"` |
| UID ownership | `"Persistent cache file %s can't be used because it is not owned by the right user"` |
| Fragment count | `"No fragments in persistent cache %s for file %s"` |
| Path length | `"File path \"%s\" exceeds PATH_MAX (%d)"` |

**Result**: On any mismatch → fallback to JIT (unless `--no-pretrans` already active). The `"No persistent cache found for %s"` message is a normal cache-miss, not an error.

### Load Summary

After loading, the runtime logs statistics:
```
  - Persistent cache with %d bytes of code
  - %zd fragments with %zd bytes of code
```

### Relocation at Load Time

- `fragment_relocate_future` (string at 0xf5874, 3 xrefs from ~0xcf868): Adjusts "future" stubs (indirect targets unresolved at pretranslation time) when target addresses are known at load
- `process_relocations`: Handles ELF-style relocations for dynamically loaded guest code

### Fragment Structure in .mproj

Runtime-side assertions reveal the in-memory layout:
- `persist_frag->prefix_len_instr != 0` — every persist fragment has a non-zero metadata prefix (instruction count)
- `is_aligned(addr, 8)` — fragment code/data is 8-byte aligned
- `result.frag || result.persist_frag` — dispatcher returns either JIT fragment or persist fragment; they share the same base structure
- `metadata_frag - result.persist_image->fragments >= (uint32_t)-metadata_frag->metadata_offset` — metadata offset validation
- `exit->target_persist == persist` — exit trampolines track their owning persist image for cleanup
- `thread->dbt->signal_unlinked_persist == result.persist_image` — signal handling tracks which persist image was unlinked

### Direct-Chained AOT Code + Hash Dispatcher Integration

The runtime uses a **tiered trampoline system** (18 total) to bridge pretranslated direct-chained code with the runtime hash dispatcher:

| Trampoline | String Addr | Purpose |
|-----------|-------------|---------|
| `indirect_branch_trampoline` | 0xefe82 | BX/BLX register → hash lookup |
| `indirect_call_trampoline` | 0xefe9d | BLX register → hash lookup |
| `ibl_miss_trampoline` | 0xefef8 | Hash lookup miss → trigger JIT |
| `persist_future_trampoline` | 0xeffe6 | .mproj future stub → runtime resolve |
| `gen_dispatcher_trampoline` | 0xf05eb | Generic dispatcher fallback |
| `ret_flushed_trampoline` | 0xeff25 | Return to flushed code → re-dispatch |
| `unlinked_return_trampoline` | 0xeffcb | Return to unlinked fragment |
| `ret_r14_trampoline` | 0xefeb6 | Return via LR (R14) |
| `ret_r15_trampoline` | 0xefec9 | Return via PC (POP {PC}) |
| `ret_r15_valid_lr_trampoline` | 0xefedc | Valid LR fast-path return |
| `return_stub_trampoline` | 0xeff99 | Return stub allocation |
| `ret_underflow_trampoline` | 0xeff0c | RAS underflow |
| `exit_branch_trampoline` | 0xeff3c | Exit from translated code |
| `svc_trampoline` | 0xeff53 | SVC syscall → ptrace intercept |
| `bkpt_trampoline` | 0xeff62 | BKPT → debugger trap |
| `undef_trampoline` | 0xeff72 | Undefined instruction |
| `neon_align_trampoline` | 0xeff83 | NEON alignment fault |
| `setend_indirect_trampoline` | 0xeffb0 | SETEND mode switch |

**Flow**: Direct chain hit → seamless jump (no hash). Direct chain miss (target evicted) → `ret_flushed_trampoline` → `gen_dispatcher_trampoline` → hash lookup → on miss, `ibl_miss_trampoline` → `CallSupervisor(0)` trap → Rust JIT. After signal handling, `fragment_relink_exits_after_signal` restores direct links.

---

## Kernel Module Details (Enhanced)

### Why /dev/mproj32 Cannot Be Replaced by prctl Alone

From `src/mproj/vm/kernel.rs` strings at 0xe5a00:

```
ioctl(MPROJ32_GET_VERSION)     → verify module compatibility
ioctl(MPROJ32_SET_MMAP_BASE)   → reserve 32-bit address space base
ioctl(MPROJ32_SET_MM)          → configure memory map
prctl(PR_SET_MM_MAP)           → set /proc/self/maps descriptor (used additionally)
```

The kernel module provides three capabilities that `prctl(PR_SET_MM_MAP)` cannot:

1. **32-bit address space isolation**: On a 64-bit process, the lower 4GB may already contain host mappings (stack, heap, libraries). `MPROJ32_SET_MMAP_BASE` + `"Failed to reserve 32-bit address space guard"` creates a guard region reserving the entire 32-bit range, then selectively munmaps parts for the guest. `prctl(PR_SET_MM_MAP)` only changes the `/proc/self/maps` *descriptor* — it cannot actually remap or reserve virtual addresses.

2. **munmap capability**: The kernel module can forcibly munmap host mappings within the 32-bit range (`"munmap failed"`).

3. **Segment lookup**: `"Could not find segment containing X in Y"` — kernel-side segment lookup for address validation.

### Android Kernel Compatibility

`src/sys/android.rs` exists for Android-specific integration. The pretranslator contains GKI (Generic Kernel Image) references. Mproj likely requires either a custom kernel with the module compiled in, or a GKI-compatible loadable kernel module.

---

## Virtual Memory System

### Three-Layer Architecture

The VM system spans Rust and C across 6 source modules:

```
┌─ Rust: mproj::vm::kernel  → /dev/mproj32 ioctls, address space isolation
├─ Rust: mproj::vm::mod     → VM manager singleton, /proc emulation, FD mapping
├─ Rust: mproj_sys::vm      → RLIMIT_AS management, region count limit
├─ Rust: sys::memmap         → guest mmap/munmap/mprotect interception
├─ C: dbt::vm (fragment.c)  → VM region tracking, fragment↔region mapping
└─ C: dbt_persist.c         → .mproj VM layout validation at load time
```

### Address Space Isolation

The kernel module creates an isolated 32-bit sandbox within the 64-bit host process:

1. **Guard region**: `MPROJ32_SET_MMAP_BASE` reserves the entire 32-bit address range (0–4GB) so the 64-bit host won't allocate there
2. **Selective munmap**: The kernel module unmaps specific ranges to make room for guest code, stack, heap
3. **Fixed-address mapping**: `"Failed to map FD at fixed address for /proc/self/map_files/"` — guest files are mapped at deterministic addresses via `/proc/self/map_files/`
4. **RLIMIT_AS**: `"Failed to raise RLIMIT_AS"` — the host's address space rlimit is raised to fit the 32-bit guest
5. **prctl fallback**: `prctl(PR_SET_MM_MAP)` is called additionally to set the `/proc/self/maps` descriptor

**Guest address bounds**:
- `end <= GUEST_MMAP_MAX_ADDR` — all guest mappings must be below this constant
- `new_region->end - new_region->start <= MAX_VM_REGION_SIZE` — per-region size cap
- `"too many VM regions"` — global region count limit enforced by `mproj_sys::vm`
- `"Invalid range .. for mapping"` — start/end overlap validation in `sys/memmap.rs`

### VM Region Data Structure

From assertions in `fragment.c` (strings at 0xf51e8–0xf5963):

```c
struct VmRegion {
    uint32_t start;            // guest address range start
    uint32_t end;              // guest address range end
    struct list_head entries;  // linked list of fragments in this region
    struct unit *unit;         // owning compilation unit (ELF object / .so)
    uint32_t flags;            // permission flags: %s%s%s → "RW" (3 flags tracked)
    // total size bounded by MAX_VM_REGION_SIZE
};
```

Regions are stored in a **mempool vector** (`mempool_vector_count(&trans->vm_regions, ...)`).

### Fragment ↔ VM Region Relationship

Each fragment is associated with **1 or 2 VM regions**:
- `num_vm_regions == 1 || num_vm_regions == 2` — assertion in fragment.c
- Single region: fragment lies entirely within one mapping
- Two regions: fragment straddles a region boundary (e.g., code at end of one .so and beginning of next)

Key functions:
- `fragment_set_vm_region_internal` — assigns a VM region to a newly translated fragment
- `fragment_find_vm_region_internal` — looks up which VM region contains a guest address
- `fragment_check_vm_regions` — validates region integrity
- `fragment_remove_vm_region_internal` — detaches a region (only when `list_empty(&region->entries)`)

### Unit System

Each VM region belongs to a **unit** — a loaded ELF object:
- `fragment_cache_pick_unit` — determines which unit a fragment belongs to
- `region->unit == unit` — assertion validating unit ownership
- Units correspond to: main executable, each shared library, dynamic linker, VDSO page at 0xffff0000

### Dynamic Map Hash Table

Separate from fragment/bindings/future hashes, the **dynamic map hash** tracks runtime guest memory mappings:

| Function | String Addr | Purpose |
|----------|-------------|---------|
| `dynamic_map_hash_init` | 0xf58fa | Initialize hash table |
| `dynamic_map_add` | 0xf565f | Add a new mapping after guest mmap |
| `dynamic_map_hash_insert_internal` | 0xf56c0 | Internal insert with collision resolution |
| `dynamic_map_hash_grow` | 0xf56aa | Grow + rehash on overflow |
| `dynamic_map_hash_delete` | 0xf5994 | Remove mapping after guest munmap |

Uses the same Robin Hood hash pattern as the other hash tables.

### Permission Change Handling

When the guest calls `mprotect` on a region containing translated code:

```
Setting VM region properties: [%#x-%#x] => %s%s%s
```

The three `%s` flags track at minimum Read and Write permissions. Based on the change:

| Outcome | Log Message |
|---------|------------|
| Compatible (e.g., +R on already-executable code) | `"Preserving fragments after permission change in VM region [%#x, %#x]"` |
| Incompatible (e.g., +W on code page → self-modifying code) | `"Flushing VM region [%#x, %#x] (size %d) with %zd fragments"` |
| Region unmapped (munmap) | `"Deleting VM region [%#x, %#x] with %zd fragments"` |

On flush, all fragments in the region's `entries` linked list are invalidated and unlinked via `dbt_unlink_fragment_return_targets` + `unlink_persist_futures`.

### .mproj VM Layout Validation

When loading a .mproj file, `persist_load` validates that the cached translation matches the current guest VM layout:

| Check | Error |
|-------|-------|
| VM base address | `"Wrong VM base %s for file %s"` |
| VM size | `"Wrong VM size %s for file %s"` |
| VM offset | `"Wrong VM offset %s for file %s"` |
| VM section | `"Wrong VM section: %s"` |

This means .mproj files are **ASLR-sensitive** — the same binary run with different address layouts requires re-translation.

### Return Address Stack (RAS)

The RAS is a per-thread shadow stack for return address prediction:

- Allocated via mmap: `"Could not mmap return address stack: %s"`
- Guard page: `"Could not mprotect return address stack guard page: %s"` — overflow detection
- Fixed entry count: `RETURN_ADDRESS_STACK_NUM_ENTRIES`
- Tracked in DBT context: `ctx->ras_pointer`, `ras_base`, `ras_entry_t`
- Bounds checked on every return:
  - `ctx->ras_pointer >= ctx->args->thread->dbt->return_address_stack`
  - `ctx->ras_pointer <= ctx->args->thread->dbt->return_address_stack_end`
  - `(uintptr_t)ctx->ras_pointer % sizeof(ras_entry_t) == 0`
- Full stack detected: `ctx->ras_pointer == ras_base + RETURN_ADDRESS_STACK_NUM_ENTRIES * sizeof(ras_entry_t)`
- Signal validation: `CONTEXT_REG(uc, 29) == (uintptr_t)ras_base + RETURN_ADDRESS_STACK...` — frame pointer (X29) must point into RAS on signal

When the RAS overflows (`ret_underflow_trampoline`) or entries are flushed (`ras_flush_push`), the system falls back to hash-table dispatch instead of the predicted return path.

### Load/Unload Lifecycle

**Loading a persistent cache**:
```
Loaded image %s for file %s at %08x [%p:%p]
  - Persistent cache with %d bytes of code
  - %zd fragments with %zd bytes of code
```

**Unloading** (when guest .so is dlclose'd or process exits):
```
Unloading persistent cache for %s at %08x [%p:%p]
```
Cleanup calls `dbt_persist_unlink` → removes from hash tables, unmaps code section, deletes VM regions.

### Guest Memory Access Model (Safemem)

Translated AArch64 code accesses guest memory via **native AArch64 load/store instructions**. There is **no software MMU** and no inline bounds checking. The guest's 32-bit address space is directly mapped into the host's 64-bit address space through the kernel module's address space isolation + `mmap` of guest ELF segments.

**How it works**:
1. Guest ELF segments are mmap'd at deterministic 32-bit addresses during loading
2. Translated code uses regular `LDR`/`STR` with the guest's 32-bit addresses
3. If the access is valid → succeeds at native speed (no overhead)
4. If the access faults (unmapped page) → SIGSEGV → signal handler

**Signal handler recovery** (`dbt_handle_signal` → `fcn.0009f4d0`):
1. Catches SIGSEGV in translated code
2. Binary-searches `safemem_trap_list` (14KB section at 0x11b050) for the faulting AArch64 PC
3. Finds matching `FAULT_POINT` metadata entry
4. Recovers original ARM32 PC + instruction from the metadata
5. Emulates the faulting memory access via Rust-side guest memory helpers
6. If the instruction was LDM/STM, adjusts the base register (`adjust_reg = R%d, adjust_offset = %d`) to reflect partial completion
7. Returns to the next ARM32 instruction (or restarts if it was a `RESTART_SEQUENCE`)

**Three metadata types per fragment**:
| Type | Format | Purpose |
|------|--------|---------|
| `FAULT_POINT` | `(adjust_reg = R%d, adjust_offset = %d)` | Maps faulting AArch64 PC → ARM32 PC + base reg adjustment for LDM/STM partial completion |
| `RESTART_SEQUENCE` | `(is_ras_pop = %d, length = %d)` | Marks non-atomic instruction sequences (LDM→LDP+STP, SWP→LDR+STR); if signal arrives mid-sequence, execution restarts from beginning |
| `RETURN_TARGET` | (address only) | Marks valid return targets so the dispatcher can distinguish legitimate returns from ROP attacks |

**Constraint**: `decode.adjust_reg <= 14` — the adjusted register can never be R15 (PC).

**Fatal case**: `"Fatal signal received inside code cache but not in a fragment"` — if a signal occurs in trampoline/glue code rather than inside a translated fragment, it's fatal because there's no safemap entry.

### Rust-Side Guest Pointer Validation

When handling guest syscalls, the Rust runtime validates guest pointers before dereferencing:
- `src/sys/user_ptr.rs`: `"Invalid 32-bit pointer value: "` — rejects pointers outside the 32-bit guest address space
- Referenced from 8 syscall handler functions (at 0x20114, 0x21fa8, 0x2206c, 0x221d8, 0x8cbf0, 0x9a8fc, 0x9aa78)
- Ensures the guest can't trick the runtime into reading/writing host memory

### ELF Loader Pipeline (3 Functions)

The loading process is split across three functions forming a pipeline:

```
0x668f0  — ELF Bootstrapper (top-level orchestrator)
  ├─ Calculates argc/envp lengths, sets AT_HWCAP
  ├─ Positions guest stack at 0x40000000
  ├─ Calls 0x63d14 to mmap segments
  └─ Returns execution parameters to the DBT engine

0x63d14  — ELF Segment Mapper
  ├─ Iterates ELF Program Headers (PT_LOAD, PT_INTERP, PT_GNU_STACK)
  ├─ mmaps segments at guest addresses
  ├─ Zero-fills .bss sections
  └─ Maps kernel helper page at 0xffff0000

0x8104c  — Low-Level ELF Parser
  ├─ Validates ARM32 ELF magic: "ELF\x02\x01\x01"
  ├─ Allocates 0x5c-byte execution context per ELF
  ├─ Maintains global linked list at 0x120e70
  └─ Protected by global DBT spinlock at 0x120e98
```

### Guest Address Space Layout

**Key discovery**: The guest stack is planted at **0x40000000**, not the standard
ARM32 Linux 0xbf000000. This creates an unusual split:

```
0x00000000 ─── NULL guard page (unmapped)
0x00010000 ─── ELF executable + interpreter + shared libraries
              ─── (code, .rodata, .data, .bss, heap)
0x3fffffff ─── End of code/library/heap region
═══════════════════════════════════════
0x40000000 ─── Guest stack (grows down from here)
              ─── Initial sp = 0x40000000 | (-size & 0xfffffff)
0xffff0000 ─── Kernel helper page (VDSO)
```

Stack positioning formula (from 0x668f0):
```c
sp = (-stack_size & sp & 0xfffffff) | 0x40000000;
```

Bounds enforced:
- Code/library/heap: constrained by `end <= GUEST_MMAP_MAX_ADDR` (likely 0x40000000)
- Stack: starts at 0x40000000, grows down
- `new_region->end - new_region->start <= MAX_VM_REGION_SIZE` per-region
- RLIMIT_AS raised to accommodate full 32-bit space
- `prctl(PR_SET_MM_MAP)` sets the process memory map descriptor

### AT_HWCAP / Guest CPU Features

**0x6529c** builds the HWCAP string from a bitmask (`0x1fb0d7` or `0x168097`):

| Bit | String | ARM HWCAP Constant |
|-----|--------|-------------------|
| 0 | (reserved) | — |
| 1 | "thumb" | HWCAP_THUMB |
| 2 | (26-bit) | HWCAP_26BIT |
| 3 | "fastmult" | HWCAP_FAST_MULT |
| 4 | "vfp" | HWCAP_VFP |
| 5 | "edsp" | HWCAP_EDSP |
| 6 | "java" | HWCAP_JAVA |
| 7 | (iwmmxt) | HWCAP_IWMMXT |
| 8 | (crunch) | HWCAP_CRUNCH |
| 9 | "thumbee" | HWCAP_THUMBEE |
| 10 | "neon" | HWCAP_NEON |
| 11 | "vfpv3" | HWCAP_VFPv3 |
| 12 | "vfpv4" | HWCAP_VFPv4 |
| 13 | (idiva) | HWCAP_IDIVA |
| 14 | (idivt) | HWCAP_IDIVT |
| 15 | "vfp" (d32) | HWCAP_VFPD32 |
| 16 | (lpae) | HWCAP_LPAE |
| 17 | (evtstrm) | HWCAP_EVTSTRM |
| — | — | — |
| 28 | "crc32" | HWCAP2_CRC32 |

The 0x1fb0d7 value = HWCAP_THUMB \| HWCAP_FAST_MULT \| HWCAP_VFP \| HWCAP_EDSP \|
HWCAP_NEON \| HWCAP_VFPv3 \| HWCAP_VFPv4 \| HWCAP_VFPD32 \| HWCAP_LPAE — a modern ARMv7-A profile.

### Loaded Module Registry (0x6dc38)

Uses a **hashbrown::RawTable** (Rust SwissTable) with `ahash` constants
(`0x243f6a8885a308d3`, `0x5851f42d4c957f2d`, `0x13198a2e03707344`) for fast
lookup of loaded ELF modules:

- **Key**: 32-bit guest virtual address (base address of mmap'd ELF)
- **Value**: 64-bit struct merging metadata with the parsed ELF pointer
- **Probing**: SWAR (SIMD Within A Register) byte-level scanning within 16-byte
  control groups; triangular probing (`iVar9 = iVar9 + 8; uVar10 = uVar10 + iVar9`)
  when groups are exhausted
- **Growth**: Dynamic, no hardcoded limit; reallocates when load factor exceeded
- **Purpose**: Enables `dlopen`/`dlsym` emulation — guest dynamic linker's `mmap`
  calls are intercepted by ptrace, the Rust runtime registers the module here,
  and symbol lookups query this table

### Translator Config Parser (0x7a970)

Parses the `--translator-config` key-value string passed on the CLI:
- Splits by comma (',')
- Recognizes `strict_neon_fpcr` (matched as 8-byte `"strict_n"` + 4-byte `"eon_fpcr"`)
- Protected by Rust `RwLock`/`Mutex` via `ExclusiveMonitorPass` on global 0x120e98
- Dispatches to logging/tracing framework based on parsed keys
- Config keys map to the `dbt::*` namespace: `dbt::signal`, `dbt::translate`,
  `dbt::disasm`, `dbt::vm`, `dbt::dispatcher`, `dbt::persist`

### DWARF CFI Stack Unwinder (0x8d424)

An AArch64 exception unwinder that walks call frames across **both translated
and native code**. Critical for cross-boundary exception handling when a Rust
panic or C++ exception must unwind through JIT-generated frames:

- Iterates 96 times (DWARF CFI row limit) evaluating Call Frame Information rules
- Restores AArch64 registers x0–x31 (0x100 bytes) from recovered frame context
- Handles DWARF register IDs: 0x1d (x29/FP), 0x1e (x30/LR), 0x1f (x31/SP)
- Called on-demand when an exception/panic crosses JIT↔native boundary
- References DWARF CFI rule evaluators at 0x8e5b4 and 0x8dd44
- Contains `unreachable!()` trap at `SoftwareBreakpoint(1, 0x8d8d4)` for
  invalid DWARF register IDs

This confirms Mproj can unwind through translated ARM32→AArch64 frames using
DWARF metadata, enabling proper exception propagation, `longjmp`, and Rust
`catch_unwind` across the JIT boundary.

---

## Android Runtime Environment

### Guest Binary Type

ARM32 EABI (ARMv7) Android binaries with **Bionic libc**. The ELF loader at 0x8104c checks `"ELF\x02\x01\x01"` / `"ELF\x01\x01\x01"` magic.

### Linker Handling

The runtime reads the ELF interpreter string from `.interp` section (`"Could not read ELF interpreter string"`). This is typically `/system/bin/linker` (Android's dynamic linker). The linker itself runs **translated** — Mproj loads it as a guest binary and the JIT translates it. The linker then resolves symbols in the 32-bit guest address space using translated code.

### Launch Process

```
[Host: 64-bit Android app process]
  └─ mproj runtime starts
       ├─ Open /dev/mproj32
       ├─ ioctl(SET_MMAP_BASE): create 32-bit sandbox
       ├─ Load ARM32 ELF + interpreter (linker)
       ├─ Set up initial stack: argc, argv, envp, auxv
       ├─ Map kernel helper page at 0xffff0000
       ├─ ptrace setup for syscall interception
       └─ Enter JIT dispatcher → translated code executes
```

### SELinux

No explicit SELinux strings found. Mproj runs in the app's SELinux domain (`untrusted_app`). The `/dev/mproj32` device requires SELinux policy allowing access.

### Seccomp

`src/mproj/syscall/seccomp.rs` handles seccomp BPF filter emulation — if the guest installs seccomp filters, Mproj must emulate them since actual seccomp would interfere with ptrace-based syscall interception.

### ARM32-Specific Syscalls

From the ARM syscall table at 0xeba10:
- `ARM_set_tls` / `ARM_get_tls` — ARM32 TLS register (cp15 thread ID)
- `ARM_usr32` / `ARM_usr26` — ARM processor mode management
- `ARM_cacheflush` — I-cache coherence after self-modifying code
- `ARM_breakpoint` — software breakpoints

### VDSO / Kernel Helpers

`src/sys/init.rs` sets up kernel helper page at `0xffff0000`:
- `__kernel_gettimeofday`
- `__kernel_clock_gettime`
- `__kernel_clock_getres`

### TLS Handling

ARM32 guest uses `tpidruro` (user read-only thread ID register, set via `ARM_set_tls`). Host AArch64 uses `tpidr_el0`. No conflict — the runtime manages the mapping: `ARM_set_tls` stores the guest TLS pointer in a context field, and translated code accesses it from `tpidr_el0`-based thread-local storage. On clone(), the child's JIT context (including TLS mapping) is duplicated into the new thread's `tpidr_el0` area.

---

## Ptrace Syscall Interception — Rationale & Mechanics

### Why Ptrace Instead of Direct Callout from JIT Code

The evidence from `parent.rs` and `child.rs` reveals four reasons:

1. **Syscall ABI translation complexity**: ARM32 EABI uses r7 for syscall number with a different `__NR_*` table from AArch64. Each syscall needs 32→64 bit struct translation (e.g., `timespec`, `sigaction`, `stat`). Inlining this in every fragment would bloat JIT code.

2. **Signal delivery precision**: `"ptrace_syscall_exit"` / `"Failed to inject SIGTRAP"` / `"Error re-injecting blocked signal"`. Signals must be delivered at ARM32 instruction boundaries with a 32-bit sigframe on the guest stack. Ptrace gives precise control over when signals arrive relative to syscall execution.

3. **Guest ptrace emulation**: The ARM32 guest may use ptrace itself (Zygote, debuggerd, etc.): `"ptrace() on non-translated process"` / `"Unsupported ptrace request"` / `"ptrace(PTRACE_KILL) on non-stopped process has no effect"`. Mproj must intercept and emulate guest ptrace.

4. **Crash isolation**: The two-process model isolates crashes — if translated code crashes, the Rust tracer survives to generate a core dump (`core_dump.rs`): `"Tracer died, resetting ptrace state"`.

### Performance

Overhead only at syscall boundaries. Between syscalls, translated code runs at full native AArch64 speed. Syscalls are already expensive (kernel context switch), so the additional ptrace overhead is proportionally small.

### Alternative: dbt::signal Config

The `dbt::signal` translator config option (parsed in `dynamic_translator_aarch64/lib.rs`) may select a faster in-process signal handling mode for deployments where full ptrace is unnecessary.

---

## Pretranslator vs Runtime: Detailed Comparison

### Safemem / Interrupt-Restart Metadata in .mproj

- **Fault points** (`metadata_encode_fault_point`): Emitted by both pretranslator AND runtime into .mproj
- **Restart sequences** (`metadata_encode_restart_sequence`, string at 0xf2841): **Runtime only**. Not found in pretranslator strings. The pretranslator doesn't emit interrupt restart tables.
- **Return targets** (`metadata_encode_return_target`, string at 0xf2875): **Runtime only**

This means .mproj files contain safemem fault recovery tables but interrupt restart tables are regenerated at runtime load.

### IR Layer

| Aspect | Pretranslator | Runtime |
|--------|--------------|---------|
| Pipeline | Decoder → common decoder → **direct AArch64 emit** | Decoder → **IR** → AArch64 emit |
| Emit functions | `emit_data_proc_reg`, `emit_ldm_stm`, etc. write machine code bytes | Same emit functions exist (string at 0xf3606), but consume IR instead of raw decode |
| Why IR? | Not needed — only produces correct final AArch64 | Needed for: state de-optimization, precise exceptions, rollback, unified persist/JIT path |

### Indirect Branches: Direct Chaining vs Hash Dispatcher

- **Pretranslator**: Emits direct B-chaining with fixed offsets. Unknown targets → "futures" (metadata stubs).
- **Runtime load**: `fragment_relocate_future` patches future stubs when target addresses become known.
- **At execution**: Direct chain hit → seamless jump. Miss → trampoline → hash lookup → JIT fallback.
- `PERSIST_FUTURE` / `persist_future_trampoline` / `fragment_link_persist_future` handle the .mproj→runtime transition.

### Cross-Fragment Optimizations

| Optimization | Pretranslator | Runtime JIT |
|-------------|--------------|-------------|
| Register binding dedup | ✅ Whole-program | ❌ Fragment-local only |
| CFG edge stitching | ✅ Direct B patching | ❌ Via hash dispatcher |
| Cold/hot splitting | ✅ `!trans->emit_cold_code` | ✅ Same flag used |
| Future hints | ✅ Emitted to .mproj | ✅ Consumed for prefetch |

### Translator Config Keys

All `dbt::*` keys (`dbt::signal`, `dbt::translate`, `dbt::disasm`, `dbt::vm`, `dbt::dispatcher`, `dbt::persist`) are **runtime-only**, parsed in `dynamic_translator_aarch64/lib.rs`. The pretranslator uses CLI flags (`-d`, `-j`, `-p`, `-f`, `--max-size`).

### Syscalls in Pretranslated Code

SVC instructions are **not patched** by the pretranslator. Both pretranslated and JIT code use the identical `svc_trampoline` → ptrace mechanism.

### Version Compatibility

Both binaries must agree on:
- Magic `"MX64"` (0x3436584D), version 15
- 32-byte pretranslator build ID
- Source ELF CRC-32 (polynomial 0xEDB88320)
- **Runtime additionally checks**: UID ownership, inode, device, file size, mtime

Mismatch → `"Signature mismatch"` → fallback to JIT.

### Thumb Vectorized Decoder

**Runtime-only**. The pretranslator uses traditional if-else chain decoders (`thumb32_decoder`: 12KB, 492 BBs; `arm_decoder`: 9.5KB, 421 BBs). The runtime's 0xd9f94 (8.5KB, only 9 BBs) uses NEON SIMD with TBL shuffle mask `0x0f0e0d040b0a0100` for parallel bit-field extraction. This is a performance optimization for online JIT — the pretranslator runs offline where decode speed is not critical.

---

## ARM Syscall Table

From the string table at 0xeba10, the runtime handles these ARM-specific syscalls:

```
unknown_syscall
ARM_get_tls
ARM_set_tls
ARM_usr32
ARM_usr26
ARM_cacheflush
ARM_breakpoint
fchmodat2
cachestat
set_mempolicy_home_node
futex_waitv
process_mrelease
utimensat_time64
process_vm_readv
sync_file_range2
inotify_rm_watch
pci_config_iobase
arm_fadvise64_64
timer_get...
```

Notable: `sync_file_range2` (ARM EABI-specific argument order), `utimensat_time64` (32-bit time_t transition), `process_vm_readv` (used by ptrace parent to read guest memory).

---

## Progress

- [x] Binary overview and section layout
- [x] Source module map (Rust + C + decoders)
- [x] Address space map (high-level)
- [x] CLI interface documentation
- [x] Architecture overview (two-layer design)
- [x] Runtime flow (startup, syscall, signal, dispatch)
- [x] Custom data structures (safemem_trap_list, interrupt_restart_list)
- [x] Kernel module interface + rationale (why not prctl alone)
- [x] Dependency crate list
- [x] Key function identification (orchestrator, dispatch, decoders, signal, syscall, clone, ELF loader)
- [x] Instruction dispatch switch case mapping (30+ of 442 cases)
- [x] NEON vectorized Thumb decoder (0xd9f94) — radix tree + TBL shuffle mask
- [x] Hash-table dispatcher algorithm + CallSupervisor convention (0xa1ebc)
- [x] LDM/STM base-register-in-list hazard handling (0x51e78)
- [x] LEB128 linear-scan exception recovery (0x9f4d0)
- [x] Syscall interceptor + clone/execve handler (0x5ad18 + 0x7b8d8)
- [x] ELF loader (0x8104c)
- [x] ARM A32 decoder — **confirmed fully inlined, no separate function** (130 arm.h DATA xrefs)
- [x] NEON register mapping — guest V16-V31 (caller-saved), host V8-V15 (callee-saved)
- [x] Semi-hosting/Yamaha DRM handler — emits trap, runtime emulates
- [x] IR struct layout — fixed 80+ bytes with 6+ identified fields
- [x] VM system — 3-layer architecture, region data structure, unit system, dynamic map hash, permission tracking, RAS
- [x] Guest memory access model (safemem) — native LDR/STR + fault recovery, 3 metadata types per fragment
- [x] Rust-side guest pointer validation (user_ptr.rs) — 8 handler sites
- [x] ELF loader pipeline — 3-function pipeline (0x668f0→0x63d14→0x8104c), segment mapper, parser
- [x] Guest address space layout — **stack at 0x40000000** (not 0xbf000000), code below, VDSO at 0xffff0000
- [x] Guest CPU features — HWCAP string builder (0x6529c), modern ARMv7-A profile (0x1fb0d7)
- [x] Loaded module registry — hashbrown::RawTable (0x6dc38), SWAR probing, dlopen/dlsym emulation
- [x] Translator config parser — strict_neon_fpcr, comma-split keys, RwLock-protected (0x7a970)
- [x] DWARF CFI stack unwinder — cross-boundary exceptions (0x8d424), restores x0-x31
- [x] JIT code cache management — VM region-based flushing, no LRU eviction
- [x] .mproj file format & runtime integration — naming, mmap loading, 3-tier validation, fragment structure
- [x] .mproj cache loading path — persist_load, mmap, validation chain, load/unload messages
- [x] Android runtime environment — Bionic, linker translation, SELinux/seccomp, ARM syscalls
- [x] Ptrace syscall interception rationale — ABI translation, signal precision, guest ptrace emulation
- [x] Pretranslator vs runtime detailed comparison — IR, safemem, chaining, config, versioning
- [x] ARM syscall table — full listing of ARM-specific handled syscalls
- [ ] Main syscall dispatcher (0x45bf8) — full switch table
- [ ] IR→AArch64 emission layer (emit functions) — detailed analysis
- [ ] FFI boundary decompilation (api.c trampolines at 0x98d70 / 0x990a4)
- [ ] .mproj cache loading path (dynamic_translator_aarch64/file.rs)
- [ ] Remaining 400+ switch cases mapped
- [ ] Rust-side main() deep analysis (0x6fb48)
- [ ] Ptrace state machine full analysis (parent.rs/child.rs)
- [ ] License validation algorithm
- [ ] Semi-hosting runtime trap handler (Rust side)
