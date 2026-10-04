# SR-C3 runtime core: implementation record and retained specification (2026-09-30)

> SR-C6 amendment (2026-09-30): runtime ABI v2 supersedes this document's
> single-table ABI details. Per-library registration, routing, initializer
> dependencies, versioned exports, link veneers, and the singleton guard are
> complete and recorded in FASTPATH.md and PROGRESS.md. The C3 semantic and
> register contracts retained below still apply.

This file retains the complete implementation specification for SR-C3 and the
design decisions the code depends on. Read it before touching
`native/sr_runtime/`.

## Status

**COMPLETE.** The runtime now links and implements every step below:

- the public/internal ABI, logging, window, heap, and thread-context core;
- dispatch/cache and both guest/host lookup directions;
- signal chaining, structured trap reports, frame-chain and EHABI backtraces;
- table validation, lifecycle, once-only initializers, host-to-guest calls,
  shadow records, resume, and SVC dispatch;
- the AArch64 entry stubs and compile-time layout checks;
- the Linux test builder and all synthetic runtime fixtures;
- the fixed NDK r23 AArch64 API-24 archive build.

The context registry also reserves its publication slot while a context is
being constructed. This closes the concurrent-creation race found by the
eight-thread gate, where two threads could otherwise choose the same not-yet-
published slot.

**Card gate (linux flavor, this container): PASS.** Unit tests cover:

- the window;
- the heap, including a randomized allocator stress test with registry
  validation;
- contexts across 8 threads;
- dispatch hits, misses, and ISA mismatch;
- trap reports.

The focused 17-test gate passes, including the 200,000-operation randomized
allocator registry test, eight threads with 25,000 heap operations each,
eight simultaneous contexts, dispatch/trap/resume/SVC/initializer cases, and
an EHABI unwind fixture. The repaired context gate also passed 100 consecutive
eight-thread runs. The Android archive was built without downloads in the
remote NDK r23 container and audited as ten AArch64 members, ARMv8.0-only,
with no `x18` use and a weak generated-table constructor reference. The final
artifacts and build record are in
`armport-workspace/runs/sr-c3-runtime-android-v2-20260930/`.

The detailed steps below are retained as the maintenance contract; they are
no longer a list of missing work.

## Cross-cutting rules (every step)

- **Register contract (SR contract v1).** The runtime reads guest state from
  these host registers:

  | Guest | Host |
  | --- | --- |
  | `r0`–`r3` | `w0`–`w3` |
  | `r4`–`r11` | `w19`–`w26` |
  | `r12` | `w9` |
  | `sp` | `w27` |
  | `lr` | `w10` |
  | window base `W` | `x28` |
  | thread context | `x15` |
  | `Q0`–`Q15` | `V0`–`V15` |
  | guest flags | NZCV |

  - Template scratch: `x4`–`x8`, `x11`–`x14`, `x16`, `x17`.
  - `x18` is never touched.
  - A runtime stub that calls C must first save every guest register that is
    caller-saved in AAPCS64: `x0`–`x3`, `x9`, `x10`, `x15`, `x16`, NZCV, FPSR,
    and **all of Q0–Q15**. AAPCS64 preserves only the low 64 bits of
    V8–V15, and guest Q4–Q7 live in V4–V7.
  - **`x15` is caller-saved** in AAPCS64. Reload it, or keep it in a
    callee-saved register, across every C call.
- **No NZCV clobber on transfer paths.** Guest flags are live across
  templates. Dispatch fast paths must compare flag-free: `sub w12, w14, w16;
  cbnz w12, …`, never `cmp`.
- **Trap encoding** (see `sr_template_core.trap_immediate` and
  `sr_function.trap_lines`). A trap is `brk #(registry index + 1)`, values
  1–12 as in the `SR_TRAP_*` macros, followed by one `.word`. In product
  (SR-B1) code that word is the **guest PC**; in the SR-A2 harness it is the
  instance id. `__builtin_trap` is `brk #0x3e8`, so a BRK immediate in 1..12
  identifies an SR trap.
- **Frame layout** (SR-B1 `FRAME_LINES`/`RETURN_CHECK`):
  - entry: `nop; stp x29, x30, [sp, #-32]!; mov x29, sp; str w10, [x29, #16]`;
  - return: the value part leaves the guest target in `w16`, then
    `ldr w17, [x29, #16]; eor w17, w17, w16; cbnz w17, <brk #5; .word pc>;
    ldp x29, x30, [sp], #32; ret`;
  - `[x29, #24]` is reserved for the shadow-stack link.
- **Dispatch convention.**
  - Calls use `bl sr_dispatch_call`, with `w16` holding the interworking
    target (bit 0 = Thumb) and `w10` already holding the guest return address.
  - Register jumps pop the frame (`ldp x29, x30, [sp], #32`), then
    `b sr_dispatch_jump`.
  - Both must leave `x30` intact and `br` to the target host entry.
- **FPSCR mirroring.** Match the `vmsr` template: on host-to-guest entry,
  write the context's `fpscr_image` to **both** FPCR and FPSR with `msr`.
  Restore the host FPCR and FPSR on exit.
- **Guest address translation** is `W + guest`. The window is never
  executable, and the runtime never writes a host pointer into guest memory.
- **Diagnostics in signal handlers:**
  - never call malloc or stdio;
  - format with `struct sr_text` and emit with `sr_emit_line` (stderr, plus
    logcat on Android);
  - read guest memory only through `sr_guest_read_u32`, which checks the
    granule bitmaps;
  - get the thread context from `x15` in the `ucontext` and validate it with
    `sr_thread_context_registered()`. Never read the `__thread` variable in
    a handler: in a dlopen'ed Android `.so`, dynamic TLS is not
    async-signal-safe on first access.

## Step 1 — `sr_dispatch.c`: dispatch table, cache, host→guest map

**Table access.**

- `sr_dispatch_find(guest)` binary-searches `tables->dispatch` for an exact
  `guest`. The key is bit-0-clear and the table is sorted and unique.
- `sr_dispatch_host(entry)` = `host_anchor + host_offset`.

**Cache.** `_Atomic uintptr_t sr_dispatch_cache[SR_DISPATCH_CACHE_ENTRIES]`:
hidden, 64-byte aligned, and named exactly that, because `sr_entry.S` uses
`adrp` on it. Each slot is null or points to an immutable, read-only
`sr_dispatch_cache_record` prepared when its owner registers.

- A record contains the full guest key **including bit 0** and the complete
  64-bit host address. ARM and Thumb records are independent even when a
  dispatch entry admits both ISAs.
- Index = `((w16 >> 1) ^ (w16 >> 13)) & SR_DISPATCH_CACHE_MASK`. C and the
  assembly must compute the same index.
- `sr_dispatch_initialize()` clears every slot. Resolution publishes a record
  pointer with one release store; the assembly reads it with `ldar`, validates
  the record key, and loads its host address. A collision therefore becomes a
  slow-path miss without pairing one target's key with another target's host.
- Host addresses are not encoded relative to the runtime DSO. Independently
  placed owner DSOs may be more than 2 GiB apart without changing dispatch.

**`uint64_t sr_dispatch_resolve(uint32_t target, uint64_t kind,
struct sr_guest_spill *spill)`** is called by the slow stub; `kind` is 0 for
call and 1 for jump.

- Look up `target & ~1`. On a miss, or when the kind is
  `SR_DISPATCH_LANDING`, call `sr_trap_fatal(SR_TRAP_INDIRECT_MISS, …)`.
  Landing pads are lookup-only: dispatching into one would run pad code
  under a foreign host frame.
- Required ISA = `target & 1 ? SR_ISA_THUMB : SR_ISA_ARM`. If `isa_mask`
  lacks it, report `SR_TRAP_ISA_MISMATCH`. SR-C5 must emit trampoline slots
  with `isa_mask = 3` (a slot has no ISA).
- For call kind, the guest PC comes from `spill->host_lr − 4` through the host
  map. For jump kind it is unknown, because the frame was popped; the report
  shows the target and the guest `lr`.
- Fill the cache, then return the host address.

**`sr_guest_to_host(g)`** (§14) does an exact ISA check against bit 0 of `g`.
It returns landing pads too (lookup only), and NULL on a miss.

**Host map.**

- `sr_host_map_find(pc)`:
  - `delta = (int64_t)pc − (int64_t)host_anchor`, NULL if outside the `int32`
    range;
  - binary-search the last entry with `host_offset ≤ delta`;
  - require `delta < host_offset + host_size`.
- `sr_host_to_guest(pc)` (§14) returns the even `guest_pc`, or 0 when not
  found.

**ABI addition, needed before tables are generated.** Add
`int32_t translated_text_offset; uint32_t translated_text_size;` to
`struct sr_runtime_tables`, replacing `reserved`.

- The host map covers only instruction bodies. Function trailers are
  translated code outside any mapped range: return-mismatch traps, trap
  stubs, and jump-table misses.
- Trap classification needs the whole translated text range. SR-C5 fills it.
  The tests fill it from label addresses.

## Step 2 — `sr_trap.c` and `sr_ehabi.c`: signals and §5.6 reports

**`sr_trap_install()`.**

- Install for SIGTRAP, SIGSEGV, SIGBUS, SIGILL, and SIGFPE, with
  `SA_SIGINFO | SA_ONSTACK`. `sr_thread.c` installs the per-thread 64 KiB
  sigaltstack.
- The mask blocks the other handled signals.
- Keep every previous `sigaction`.

**Classification.** A fault is SR's when one of these holds:

- pc is in `[host_anchor + translated_text_offset, +translated_text_size)`;
- pc is in `[sr_entry_text_begin, sr_entry_text_end)`;
- the signal is SIGTRAP and the instruction at pc is a BRK with immediate
  1..12. A BRK matches `(insn & 0xFFE0001F) == 0xD4200000`, with
  `imm = (insn >> 5) & 0xFFFF`.

Otherwise **chain**:

- call the previous `sa_sigaction` (if `SA_SIGINFO`) or `sa_handler`;
- if it was `SIG_DFL`, restore it and return, so the fault re-executes and
  kills with the right signal;
- this keeps Android debuggerd tombstones for host crashes.

**Snapshot from the `ucontext`.** Field names are identical in glibc and
bionic aarch64: `uc_mcontext.regs[31]`, `.sp`, `.pc`, `.pstate`,
`.__reserved`.

- r0–r3 = x0–x3; r4–r11 = x19–x26; r12 = x9; sp = x27; lr = x10.
- pc comes from the host map, or from the BRK data word, or is unknown. Report
  which source was used.
- NZCV = `pstate >> 28`.
- Q0–Q15 come from the fpsimd record in `__reserved`. Walk the `{u32 magic;
  u32 size}` records until magic 0; the fpsimd record has magic `0x46508001`,
  `fpsr` at +8, `fpcr` at +12, and `vregs[32][16]` at +16.
- FPSCR, Q, and GE come from `x15` only if `sr_thread_context_registered(x15)`.

**Codes.**

- **BRK 1..12:** that trap. Report the data word as "brk word".
- **SIGSEGV or SIGBUS:** `SR_FATAL_GUEST_FAULT`. If `si_addr` is inside the
  window, report the guest address (`si_addr − W`). High-guard addresses are
  above 2^32 and are reported as guard.
- **Anything else:** `SR_FATAL_RUNTIME` with the signal number.

**`sr_trap_fatal(code, reason, detail, snapshot)`** is also used outside
signal handlers: dispatch misses, invalid heap pointers (`snapshot == NULL`),
and resume failures. It prints the report, then restores SIGABRT to
`SIG_DFL` and calls `abort()`.

- A global `atomic_flag` lets only the first trapping thread report. The
  others loop on `pause()`.
- Report lines, one `sr_emit_line` each:
  1. header: code number and name (`sr_trap_name`, with the contract
     spellings `SR_RET_MISMATCH` etc.) and the reason and detail;
  2. thread ordinal and guest stack range;
  3. guest pc with ISA and the map source, and host pc as an offset from the
     anchor;
  4. `r0`–`r15`, four per line;
  5. N Z C V bits, Q, GE, and FPSCR;
  6. `q0`–`q15` as 32 hex digits each;
  7. the fault address, if any;
  8. the exidx backtrace;
  9. the frame-chain backtrace;
  10. shadow-stack records (kind, `guest_sp_high`, function range);
  11. a closing marker.

**Frame-chain backtrace.**

- Start at host `x29`. Each translated frame holds `[fp]` = the previous fp,
  `[fp+8]` = the host return address, and `[fp+16]` = the expected guest
  return address (the guest `lr` at entry).
- Continue while the saved host return address is translated text, fp
  strictly increases, fp is 16-aligned, `fp − host_sp < 8 MiB`, and there
  have been fewer than 32 frames.

**`sr_ehabi_backtrace(regs[16], frames, capacity)`.** Every read goes through
`sr_guest_read_u32`; the tables come from `sr_image_containing(pc)`
(`exidx`, `exidx_count`).

- **Lookup.** Binary-search the `exidx` entries `{prel31 fn, data}` for the
  last function start ≤ the lookup pc.
  - prel31 = `(int32_t)(word << 1) >> 1`, plus the address of that word.
  - For caller frames, look up `(pc & ~1) − 2`: return addresses can point
    just past the last instruction.
- **Entry forms.**
  - `data == 1`: EXIDX_CANTUNWIND, stop.
  - `data` bit 31 set: inline Su16, three opcode bytes in bits 23–0.
  - Otherwise `data` is prel31 to the `.ARM.extab` entry. If its first word
    has bit 31 set, it is compact with index bits 27–24:
    - 0: Su16, 3 bytes in bits 23–0;
    - 1 or 2: Lu16 or Lu32, additional word count in bits 23–16 and 2 bytes
      in bits 15–0, then N more words of 4 bytes.
  - Otherwise it is the generic model (GCC `__gxx_personality_v0`): skip the
    prel31 personality word. The next word has the count in bits 31–24 and
    3 bytes in bits 23–0, exactly as libgcc `__gnu_unwind_frame`.
- **Opcodes** (EHABI §10.3):

  | Opcode | Meaning |
  | --- | --- |
  | `00xxxxxx` | vsp += (x << 2) + 4 |
  | `01xxxxxx` | vsp −= (x << 2) + 4 |
  | `10000000 00000000` | refuse to unwind |
  | `1000iiii iiiiiiii` | pop r4–r15 by the 12-bit mask |
  | `1001nnnn` | vsp = r[n]; n = 13 or 15 is reserved |
  | `10100nnn` | pop r4–r[4+n] |
  | `10101nnn` | pop r4–r[4+n] and r14 |
  | `10110000` | finish |
  | `10110001 0000iiii` | pop r0–r3 by mask |
  | `10110010` + uleb128 | vsp += 0x204 + (v << 2) |
  | `10110011 sssscccc` | vsp += 8(c+1) + 4 (FSTMFDX) |
  | `10111nnn` | vsp += 8(n+1) + 4 |
  | `11000nnn` (n ≠ 6, 7) | vsp += 8(n+1) (WMMX) |
  | `11000110 sssscccc` | vsp += 8(c+1) |
  | `11000111 0000iiii` | vsp += 4 × popcount(mask) |
  | `11001000 sssscccc` | vsp += 8(c+1) (VPUSH D16+) |
  | `11001001 sssscccc` | vsp += 8(c+1) (VPUSH D16+) |
  | `11010nnn` | vsp += 8(n+1) |
  | anything else | spare: stop |

  VFP and WMMX pops only move vsp; the backtrace needs only the core
  registers.
- **Frame step.** After finishing, if pc was not popped, set pc = lr.
- **Stop** on refuse, CANTUNWIND, an unreadable address, no containing image,
  no progress (pc and sp both unchanged), or 32 frames.

## Step 3 — `sr_init.c`: tables, initialization, calls, resume, svc

**`sr_validate_tables`**. Everything is fail-closed with `EINVAL`.

- `abi_version == SR_RUNTIME_ABI_VERSION` and `host_anchor` is non-null.
- Images: every image is inside `[IMAGES_LO, IMAGES_HI)`, 64 KiB-aligned,
  `span > 0`, `byte_count ≤ span`, and pairwise non-overlapping. The table
  order is the **initialization order**, not address order. `init_array` and
  `exidx` ranges lie inside the span with 4- or 8-byte alignment.
- `boundary_size ≤ BOUNDARY_HI − BOUNDARY_LO`.
- Dispatch entries are strictly increasing and unique, `guest` has bit 0
  clear and is nonzero, `isa_mask ∈ {1, 2, 3}`, and `kind ∈ 1..4`.
- The host map is strictly increasing and non-overlapping (use 64-bit
  arithmetic), with `host_size > 0`, `isa ∈ {1, 2, 3}`, and
  `guest_size ∈ {2, 4}`.

**`sr_runtime_initialize(tables, options)`.**

1. Idempotent: the same tables return 0; different tables return `EBUSY`.
2. Apply defaults: `initial_fpscr == 0` becomes `SR_INITIAL_FPSCR`, and the
   log level is applied when it is ≥ 0.
3. Call `sr_window_reserve()`.
4. Set `sr_state.tables` and `host_anchor`.
5. Map the boundary blob, then the images in table order.
6. Call `sr_heap_initialize()`, `sr_thread_initialize()`, and
   `sr_dispatch_initialize()`.
7. Install signal handlers when `install_signal_handlers` is set.
8. Set `initialized = 1`, then log one summary line.

The product library's constructor does only this (§5.8: reserve and map
only). Guest code never runs under the loader lock. The constructor lives in
a separate `sr_runtime_ctor.c`, which calls it with a **weak**
`sr_runtime_generated_tables` symbol. SR-C5 links that file; the tests do
not.

**`sr_runtime_run_guest_initializers`.** A mutex and condition variable guard
this state machine: `NOT_STARTED → RUNNING(owner) → DONE(result)`.

- Re-entry from the owner thread (an initializer that calls back into an
  export) returns 0.
- Other threads wait for DONE.
- Run in table image order: `init_function` (DT_INIT) first, then every
  `init_array` word. Skip 0 and 0xFFFFFFFF, as bionic does.
- Call each with `r0 = 0` (argc) and `r1 = r2 = ` the guest address of
  16 zero bytes carved below `ctx->guest_sp` (argv and envp). Restore
  `guest_sp` afterwards.
- An unresolvable initializer is fatal `SR_TRAP_INDIRECT_MISS`, with the
  initializer address as detail.

**`sr_runtime_enter()`**, called by every export reverse thunk: require
initialized, then `sr_thread_context_current()`, then run the initializers.

**`sr_call_guest(call)`.**

1. Use the current context.
2. Resolve the target. Only `FUNCTION` and `CODE_POINTER` kinds are valid
   (`TRAMPOLINE` or `LANDING` return `SR_CALL_INDIRECT_MISS`), and the ISA is
   checked (`SR_CALL_ISA_MISMATCH`).
3. `new_sp = (ctx->guest_sp − 4 × n) & ~7`. Copy the stack arguments there.
   `new_sp ≥ stack_low`, otherwise return `SR_CALL_STACK_OVERFLOW`.
4. Push a `SR_SHADOW_BOUNDARY` record, a local on the host stack, with
   `guest_sp_high = new_sp`. Resume detects exception-across-host through it.
5. Increment `entry_depth`, then call
   `sr_enter_guest(ctx, host, regs[8], new_sp, W)`.
6. Pop the record, decrement `entry_depth`, and restore `ctx->guest_sp`.
7. Results are `regs[4..5]`. If the returned sp (`regs[6]`) differs from
   `new_sp`, return `SR_CALL_STACK_IMBALANCE`.

`ctx->guest_sp` semantics (SR-D2 contract): a G→H thunk stores `w27` there
before calling host code, so a nested entry continues below it.

**`sr_shadow_push` / `sr_shadow_pop`.**

- `link` is at offset 0; `ctx->shadow_stack_pointer` (context +48) is the
  head.
- Pop must match the head; a mismatch is fatal `SR_FATAL_RUNTIME`.
- SR-C4 emits the same two stores inline, so the layout is ABI.

**`sr_resume_prepare(ctx)`**, C half of `sr_resume`.

- `target = ctx->resume_target`; the guest sp is `resume_core[13]`.
- Walk the records from newest to oldest:
  - A `BOUNDARY` record met first is fatal `SR_TRAP_EH_ACROSS_HOST`.
  - A `CATCH` record matches when its function contains `target & ~1` and
    guest sp ≤ `guest_sp_high`.
- On a match, binary-search the pads for the exact interworking `guest_pc`.
  - Found: set `ctx->resume_host_sp` and `resume_host_fp` from the record, set
    `shadow_stack_pointer = record` (discarding newer records), and return
    the pad's host address.
  - No pad, or no record: fatal `SR_TRAP_INDIRECT_MISS`. Build the snapshot
    from the resume area.

**`sr_svc_dispatch(spill)`.** If a handler is registered, call it as
`handler(ctx = spill->x15, immediate = spill->x16, spill)`. With no handler,
or a nonzero result, the trap is fatal `SR_TRAP_SYSCALL_UNSUPPORTED`; report
r7 (`spill->x19_x28[3]`) as detail.

**`sr_snapshot_from_spill`.**

- r0–r3 = `x[0..3]`; r4–r11 = `x19_x28[0..7]`; r12 = `x9`;
  sp = `x19_x28[8]`; lr = `x10`.
- NZCV = `nzcv >> 28`.
- Q0–Q15 are copied from the spill.

**Layout self-check.** Add `sr_runtime_layout.c` with `_Static_assert`s:

- every `SR_CTX_*` offset against `offsetof(struct sr_thread_context, …)`;
- every `SR_SPILL_*` offset against `struct sr_guest_spill`;
- `sizeof(struct sr_thread_context) == SR_CTX_BYTES`;
- `sizeof(struct sr_guest_spill) == SR_SPILL_BYTES`;
- the sizes of the table records (dispatch 12, host map 16).

The assembly hard-codes these offsets.

## Step 4 — `sr_entry.S`: stubs referenced by translated code

Build with `.arch armv8-a` only (AD-8) and `#include "sr_runtime.h"`: `.S` is
preprocessed, and the header guards C with `__ASSEMBLER__`. Bracket every
stub with hidden `sr_entry_text_begin` / `sr_entry_text_end`.

**Fast path.** An assembler macro generates `sr_dispatch_call` (kind 0) and
`sr_dispatch_jump` (kind 1):

```
mov x11, #KIND
adrp x17, sr_dispatch_cache
add x17, x17, :lo12:sr_dispatch_cache
lsr w13, w16, #1
eor w13, w13, w16, lsr #13
and w13, w13, #SR_DISPATCH_CACHE_MASK
add x17, x17, x13, lsl #3
ldar x14, [x17]
cbz x14, sr_dispatch_slow
ldr w12, [x14, #SR_DISPATCH_CACHE_RECORD_GUEST]
sub w12, w12, w16
cbnz w12, sr_dispatch_slow        // flag-free
ldr x14, [x14, #SR_DISPATCH_CACHE_RECORD_HOST]
br x14
```

**`sr_dispatch_slow`** (hidden).

- `sub sp, sp, #SR_SPILL_BYTES`, then spill in `struct sr_guest_spill` order:
  - `x0`–`x3`, `x9`/`x10`, `x15`/`x16`, `x19`–`x28`;
  - NZCV and FPSR via `mrs`;
  - `x29`/`x30` at +160;
  - `q0`–`q15` with `stp q` at +176. Q offsets must be multiples of 16.
- Set `x29 = sp + 160`, a valid frame record for backtraces.
- `bl sr_dispatch_resolve(w0 = w16, x1 = x11, x2 = sp)`, then `mov x17, x0`.
- Restore everything: Q registers, NZCV and FPSR via `msr`, and every spilled
  general register. Leave `w16` = target.
- Restore `x29`/`x30`, `add sp, sp, #SR_SPILL_BYTES`, `br x17`.
- The host stack is 16-aligned at entry; 432 is a multiple of 16.

**`sr_enter_guest(x0 = ctx, x1 = host, x2 = regs, w3 = guest_sp, x4 = W)`.**

1. Build a 192-byte frame. Save `x19`–`x28` and `d8`–`d15`; guest code
   clobbers V8–V15 fully. Save the host FPCR and FPSR, and `x2`.
2. Set `x15` = ctx, `x28` = W, `w27` = guest_sp. Load the fpscr image and
   `msr` it to FPCR and FPSR.
3. Load `w0`–`w3` from `regs`. Zero `w19`–`w26`, `w9`, V0–V15
   (`movi vN.2d, #0`), and NZCV.
4. Set `w10 = SR_GUEST_RETURN_SENTINEL` (movz/movk). The callee's return
   check compares against this value, so a guest `bx lr` returns to the host
   through the frame's own `ret`.
5. `blr` the host entry.
6. Store `w0`, `w1`, and `w27` to `regs[4]`, `regs[5]`, and `regs[6]`.
7. Restore FPCR, FPSR, callee-saved registers, and the frame. `ret`.

**`sr_resume`.** It is entered by `b sr_resume`, with all guest state in its
pinned registers and `w16` = target.

1. Store `w0`–`w3`, `w19`–`w26`, `w9`, `w27`, `w10`, and `w16` as r15 into
   `ctx->resume_core` (`SR_CTX_RESUME_CORE`). Store `w16` into
   `resume_target`, NZCV into `resume_nzcv`, and Q0–Q15 into
   `SR_CTX_RESUME_VECTORS` (context +208, 16-aligned).
2. `mov x19, x15`. Guest r4 is already saved, and `x15` does not survive
   the C call.
3. `bl sr_resume_prepare(x0 = ctx)`, then `mov x17, x0` and `mov x15, x19`.
4. Set `sp = resume_host_sp` and `x29 = resume_host_fp`.
5. Reload the Q registers, NZCV, `w0`–`w3`, `w19`–`w26`, `w9`/`w27` and
   `w10` from the resume area, and set `w16` = target. `x28` is untouched,
   since it is callee-saved.
6. `br x17`.

`ldp w` offsets must stay ≤ 252. Resume core offsets 128–188 satisfy that.

**`sr_svc`.** It is entered by `bl sr_svc` with `w16` = the immediate.

- Use the same spill as the slow path, then call `sr_svc_dispatch(x0 = sp)`.
- Reload **all** spilled guest registers, including `x19`–`x28`, so a
  handler may update r4–r11. Then `ret`.

## Step 5 — tests (the SR-C3 gate) and the Python builder

**Builder.** Add `src/armport/sr_runtime.py` in the style of
`sr_target_exec.build_native_executor`.

- Compile with `gcc -std=c11 -D_GNU_SOURCE -march=armv8-a -O2 -Wall -Wextra
  -Werror -pthread`: all runtime `.c` files plus `sr_entry.S` plus
  `tests/runtime_tests.c` plus `tests/runtime_guest.S`, into one test
  binary.
- `tests/test_sr_runtime.py` builds once in `setUpClass` and runs
  **each case as its own subprocess** (`binary CASE`). Expect exit 0, or for
  trap cases a SIGABRT return code (−6) plus the expected report lines on
  stderr.

**Synthetic translated code** in `runtime_guest.S`.

- Follow the SR-B1 conventions **exactly**: the entry lines above; a return
  whose value part is `mov w16, w10` (the `bx lr` target) followed by the
  return check; trailer traps `brk #N; .word <guest pc>`.
- Build the test tables in C at run time from label addresses
  (`host_offset = label − anchor`). Include:
  - the host map for a few instructions;
  - `translated_text` covering the whole `.S` text;
  - a 64 KiB image blob at `0x10000000` whose `init_array` words the
    init test writes.

**Cases.** Every one of these is required by the gate.

1. `window`:
   - W is 64 KiB-aligned;
   - commit, release, and readable/writable bits, with rejection of the null
     guard, the high guard, and unaligned or empty ranges;
   - image bytes at their base, the boundary blob at `0x10000`, and read-only
     hardening leaving the range unwritable;
   - `sr_guest_base` and `sr_window_base`.
2. `heap_basic`:
   - `malloc(0)` unique and 16-byte aligned, with the address inside the heap
     range;
   - class usable sizes; `calloc` zeroing and overflow (0 with ENOMEM);
   - `realloc` with NULL, with 0, growth that copies, and a shrink that keeps
     the block;
   - `memalign` non-power-of-two rounding, and 4096 and 64 KiB alignment;
   - `posix_memalign` EINVAL for 0, 3, and 2 bytes (not a multiple of 4);
   - large blocks page-aligned; stats; `sr_heap_validate == 0`.
3. `heap_stress`, the card's randomized stress with registry validation:
   - ≥ 200k operations drawn from malloc, calloc, realloc, memalign, and
     free, with size mix 70% ≤ 8 KiB, 25% ≤ 256 KiB, and 5% ≤ 8 MiB;
   - a shadow registry fills each block with a per-allocation byte pattern
     and verifies it on realloc and free (detects overlap and corruption);
   - `sr_heap_validate` every 5k operations;
   - at checkpoints, `sr_heap_for_each` must equal the shadow registry
     exactly;
   - at the end, free everything: live allocations 0 and validate == 0.
4. `heap_threads`: 8 threads × ≥ 25k operations with private shadow
   registries, then validate.
5. `contexts`, across 8 threads, synchronized on a barrier:
   - distinct ordinals; disjoint stack slots inside the stacks region;
   - guard granule unreadable; stack writable;
   - TLS slot 0 = self and errno slot = TLS + 8; `tpidruro` set;
     `fpscr_image` = initial;
   - `sr_thread_validate() == 0` while all threads are alive;
   - after the threads exit, the destructors release the contexts, the live
     count returns to baseline, and the slots are reused;
   - an explicit `sr_thread_context_create(256 KiB)` works.
6. `dispatch`:
   - `sr_call_guest` to an ARM and a Thumb function (`target | 1`);
   - repeated calls hit the cache (inspect `sr_dispatch_cache`);
   - ARM-bit call of a Thumb entry returns `SR_CALL_ISA_MISMATCH`, and an
     unknown target returns `SR_CALL_INDIRECT_MISS`;
   - guest-side `bl sr_dispatch_call` (target in `w16`) with results
     checked, including a trampoline entry (`isa_mask 3`) routed to a host
     stub;
   - `sr_guest_to_host` (the wrong ISA bit returns NULL) and
     `sr_host_to_guest`.
7. **Trap subprocess cases.** Each must print the named report and abort.
   - dispatch miss (`SR_INDIRECT_MISS`);
   - dispatch ISA mismatch (`SR_ISA_MISMATCH`);
   - return mismatch: the guest code corrupts `w16` before the check.
     Expect `SR_RET_MISMATCH` and the guest pc from the BRK word or the map;
   - guest fault: a load through `x28` at guest `0x10`. Expect
     "guest memory fault" and the guest address `0x00000010`;
   - `svc` without a handler (`SR_SYSCALL_UNSUPPORTED`);
   - exception across a host frame (`SR_EH_ACROSS_HOST`). A guest function
     registers a catch point and calls a host stub, which stores `w27` into
     context +68 first. The stub calls `sr_call_guest`, whose callee does
     `b sr_resume` at the outer pad.
   - host crash chaining: a NULL write in plain C must **not** print an SR
     report and must die with SIGSEGV.
8. `resume`, success path:
   - a hand-written function A extends its frame by 48 bytes for a
     `struct sr_shadow_record` (kind CATCH, `guest_sp_high = w27`, a static
     `sr_eh_function` with one pad whose `host_address` = label P);
   - A links it inline (`ldr x17, [x15, #48]; str x17, [sp]; mov x17, sp;
     str x17, [x15, #48]`) and calls B;
   - B sets `w0 = 42` and `w16` = the pad's guest pc, then `b sr_resume`;
   - at P, A unlinks, adds 1, and returns through its return check, reloading
     `w16` from `[x29, #16]`;
   - expect 43, with `shadow_stack_pointer` restored to the call's boundary
     record.
9. `svc_handler`: a registered handler sets r0 = r7 + 1, and the guest
   function returns it.
10. `init`:
    - two images' `init_array` functions append their ids to a guest log
      word array;
    - the order is image order, then array order; 0 and 0xFFFFFFFF entries
      are skipped;
    - a second call does not rerun them;
    - 4 concurrent callers run them exactly once.

## Step 6 — `build-android.sh`: android flavor on the remote builder

- Use NDK r23 `aarch64-linux-android24-clang` (API 24, D-4) with
  `-march=armv8-a`: no LSE or FlagM (AD-8). Also `-fPIC -fvisibility=hidden
  -D_GNU_SOURCE -std=c11 -Wall -Wextra -Werror`.
- Produce `libsr_runtime.a` as a build-time-only archive for the SR-C5 final
  link, which adds `-llog`. SR-C5R must select the original-named owner ELF;
  this archive is never shipped as a separate runtime dependency.
- Clang reserves `x18` on Android by default; the stubs never use it.
- Also build `sr_runtime_ctor.c` separately, for the product link only.
- Record the NDK revision, clang version, and archive SHA-256 in one build
  record. Copy sources in by tar, as `deploy-build.sh` does. Never reuse a
  remote directory, and download nothing.
- Optional: compile the unit-test binary for Android as a smoke test. It can
  only run on the Genymotion arm64 image (E-3), which is not a gate for C3.

## Decisions to keep (record them in PROGRESS when C3 closes)

- **Heap.**
  - v1 uses one heap lock. Per-class locks and thread caches are SR-F2 work,
    only if a profile demands them.
  - Freed ranges ≥ 1 MiB are returned with `MADV_DONTNEED`. `calloc` always
    zeroes the full usable size.
  - Invalid or double frees are fatal reports (`SR_FATAL_HEAP_CORRUPTION`),
    as Scudo does. They are never silently ignored.
- **Contexts.** Only the owning thread releases its context (the key
  destructor runs in that thread). A released stack slot is replaced with
  fresh `PROT_NONE` zero pages.
- **Dispatch.** Landing pads are lookup-only. Trampoline slots accept both
  ISAs.
- **Traps.** BRK immediates 1..12 are SR traps even outside mapped ranges
  (function trailers). Host crashes always chain to the previous handler.
- **Resume.** The contract has no dedicated trap for these cases:
  - no matching catch point or pad is reported as `SR_INDIRECT_MISS`;
  - a host boundary crossed first is reported as `SR_EH_ACROSS_HOST`.
- **Initialization.** Guest initializers receive argc 0 and a NULL-terminated
  empty argv and envp on the guest stack. Real process arguments are never
  exposed.
