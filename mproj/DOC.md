# mproj-pretranslator - Reverse Engineering Documentation

## Binary Overview
- **Type**: ARM64 ELF shared object (.so)
- **Version**: v2.1.0 (same codebase as Linux v2.0.7; unified Linux+Android build)
- **Codebase**: **Pure C offline tool** — no Rust, no Android runtime modules. Unlike the companion translator binary which embeds `src/sys/android.rs` for on-device execution, the pretranslator is strictly an offline/BUILD-TIME tool. The same binary runs on Linux build servers and within Android's Soong build system.
- **Purpose**: State-of-the-art ARM32→AArch64 DBT. Features: custom ELF loader (Phantom OS), CFG-based static analysis with liveness tracking, JIT compilation pipeline with direct block chaining, persistent AOT code cache (120MB limit). This binary handles offline pre-translation only; runtime JIT is provided by the companion translator binary (see DOC2.md).
- **Base**: 0x400000
- **.text**: 0x400200, size 464,752 bytes (~454KB)
- **.rodata**: 0x471980, size 47,479 bytes
- **.data**: 0x498000, size 4,832 bytes
- **.bss**: 0x4992e0, size 134MB (actual usage far less; includes large JIT code cache)
- **.init_array**: 0x497f98 → [0x401568, 0x400A70] — early init functions
  - init_array[0]=0x401568: trampoline (`b 0x4014e0`) → `init_array_resolver` (checks BSS range, conditionally BR to GOT[0x497fc8])
  - init_array[1]=0x400A70: ⚠️ points 0x1C into `exit_abort` function body — likely a separate init function merged by the analyzer, or SIMD constant data misidentified as function entry
- **.fini_array**: 0x497fa8 → 8 bytes (1 entry)
- **.got**: 0x497fb0, 7 entries: [0x0, 0x0, 0x4001ec(.init), 0x0, 0x0, 0x400b50(main), 0x471970(.fini)]
- **.got.plt**: 0x497fe8 — all zeros in static analysis (resolved by dynamic linker at runtime)
- **Total functions**: 687 identified by static analyzer (many more via indirect BR)

---

## Architecture Overview (Eagle View)

### Source Modules (from .rodata debug strings)
| Source File | String Addr | Refs | Purpose |
|-------------|-------------|------|---------|
| `src/dbt_core.c` | 0x471b90 | 53 | Core DBT routines |
| `src/dbt_fpsimd.c` | 0x471bb0 | 54 | FP/SIMD instruction handling |
| `src/dbt_translate.c` | 0x471bd8 | 80 | Translation engine |
| `src/dbt_static.c` | 0x475f80 | 7 | Static analysis |
| `src/dbt_persist.c` | 0x4763e0 | 27 | Persistence/caching |
| `src/dbt_metadata.c` | 0x478160 | ? | Metadata handling |
| `src/dbt_analyze.c` | 0x478ab8 | 10 | CFG/analysis |
| Decoders: | | | |
| `decoder/thumb32.h` | 0x4743c8 | - | Thumb-32 instruction decode |
| `decoder/arm.h` | 0x475040 | - | ARM instruction decode |
| `decoder/aarch64.h` | 0x476558 | - | AArch64 instruction decode |
| `decoder/fp_simd.h` | 0x476d30 | - | FP/SIMD decode |
| `decoder/thumb16.h` | 0x478638 | - | Thumb-16 instruction decode |

### Address Map of Major Modules

```
0x400000 ─────────────────────────────────── Entry & Init
0x4001ec  .init section
0x400200  fcn.0040023c  Panic/fatal error handler (536B, 12 BBs, 76 callers)
0x400454  fcn.00400454  Error/assert wrapper (24B, 1 BB, ★609 callers)
0x400b50  main() ─── 2332B, 105 BBs, arg parsing, dispatch
0x40146c  entry0 ─── _start, 140B real
0x4043c0  rb_tree_util ─── Tree/graph manipulation (1444B, 85 BBs)
0x463018  __libc_init equivalent

0x408000 ─────────────────────────────────── I/O & Loading
0x408250  load_input ─── Load/process input file
0x408998  file_io ─── File I/O operations
0x407dc8  cleanup ─── Cleanup/finalize
0x400a54  exit_abort ─── Exit/abort, called from 15 places

0x40A000 ─────────────────────────────────── ★ INSTRUCTION DECODERS (4 massive functions)
0x40b368  thumb32_decoder  (12,152B, 492 BBs, 197 loops) ★ BIGGEST
0x40e5ac  common_decoder_1 (11,980B, 141 BBs, 62 loops)
0x40e9b4  common_decoder_2 (10,832B, 36 BBs, 18 loops)
0x412cd8  arm_decoder      (9,536B, 421 BBs, 199 loops)

0x416000 ─────────────────────────────────── dbt_static (Static Analysis)
0x416350  static_analyzer  (3,328B, 163 BBs, HEAVY VM JUNK)
0x41cfc8  static_helper    (480B, 20 BBs)

0x41D000 ─────────────────────────────────── ★ ORCHESTRATION
0x41daa0  translate_orchestrator (9,288B, 304 BBs, 80 loops) ★ Core DBT engine
          ─ Manages code cache, hash tables, fragment building
          ─ References: build_fragment_hash_*, build_future_hash_*
          ─ References: aarch64_decode_CBZ_CBNZ, dbt_translate
          ─ Called from 7 places
0x41fee8  cfg_processor (1,820B, 104 BBs, 27 loops)
          ─ "Processing CFG node: %08x, flags = 0x%x"
          ─ Iterates CFG nodes, links/unlinks translated blocks
          ─ Delegates to translate_orchestrator for caching

0x42A000 ─────────────────────────────────── translate_from_memory + FP/SIMD
0x42ad00  translate_from_memory (2,960B, 133 BBs)
0x42a400-0x4314f0  dbt_fpsimd references

0x430000 ─────────────────────────────────── translate_cfg
0x430170  translate_cfg (1,548B, 52 BBs, 17 loops)

0x431000 ─────────────────────────────────── translate_basic_block
0x431508  translate_basic_block (10,368B, 447 BBs, 133 loops) ★ BB HEART

0x435000 ─────────────────────────────────── translate_common
0x435d40  translate_common (8,656B, 342 BBs, 112 loops)

0x436000-0x437000 ─────────────────────────── Thumb-16 decoder area
          (references translate_thumb16_instr string, uses translate_common)

0x438000-0x446000 ─────────────────────────── dbt_analyze (CFG Analysis)
0x43ee78  cfg_analyzer (5,760B, 262 BBs, 103 loops)
0x4388c4-0x4469cc  Other analysis functions

0x462000 ─────────────────────────────────── libc init stubs
0x462e0c  env/auxv parser (408B)
0x463060  init function

0x471980 ─────────────────────────────────── .rodata (strings)
0x498000 ─────────────────────────────────── .data
0x4992e0 ─────────────────────────────────── .bss
```

---

## Detailed Module Breakdown

### 1. Entry & Initialization (0x400000-0x4016xx, 0x462xxx-0x463xxx)

| Function | Address | Size | Role |
|----------|---------|------|------|
| `entry0` | 0x40146c | 140B | `_start`: clears fp/lr, aligns stack with `AND sp, x0, ~0xF`, loads GOT entries (init=0x4001ec, fini=0x471970, main=0x400b50), jumps to `__libc_init` at 0x463018 |
| `__libc_init` | 0x463018 | ~48B | Standard Android libc init: stp frame, `bl fcn.00462e0c` (auxv parse), `br x16` tail-call to main wrapper at 0x462fe0 |
| `env_parser` | 0x462e0c | 408B | Parses aux vectors: scans `arg1` for null-terminated array, stores `AT_*` entries (type < 0x26) into BSS table at `arg1_00 + type*8`. Stores `argc`, `argv`, `envp` globals at 0x84d0ca0, 0x84d1060. Calls init function at 0x463060. |
| `main` | 0x400b50 | 2332B | CLI parsing via getopt-like loop (`fcn.004652d4`), option string `"+d:l:p:Vfj:e:i:o:"`. Detects ELF magic (0x464c457f), searches APK for embedded ELF, orchestrates translation pipeline. 105 BBs, 36 loops. |
| `init_array_resolver` | 0x4014e0 | 64B | **.init_array[0]** target. Loads BSS range at 0x4992e0, checks if start==end, if not: loads GOT[0x497fc8] and BR to it (dynamic resolver / ifunc resolver pattern). |
| `init_flag_check` | 0x401520 | 72B | Init guard: checks `*(0x4992e0)`, if 0: calls `fcn.004014b0` (init), sets flag to 1. Returns. Prevents double-init. |

**CLI Options decoded from main switch cases:**
| Flag | Case | Global Addr | Description |
|------|------|-------------|-------------|
| `-d` | 0 | 0x498048 | Debug level (parsed via `fcn.00401d18`) |
| `-e` | 1 | 0x498058 | Error level |
| `-i` | 2 | 0x498068 | Input file path |
| `-V` | 3 | 0x498085 | Verbose flag (bool) |
| `-f` | 4 | 0x498029 | Force flag (bool) |
| `-j` | 5 | 0x498020 | Thread count (parsed via `fcn.004670ec`) |
| `-p` | 6 | 0x4990b8 | Page size |
| `-o` | 0x64 | 0x498010 | Output file/dir |
| `-l` | 0x65 | 0x498070 | Log directory |
| `--debug` | 0x66 | 0x498028 | Debug mode |
| `--max-size`| 0x6a | 0x498090 | Max cache size (clamped to 8) |
| `--help` | 0x56 | - | Prints usage, exits |
| `--version`| 0x3f | - | Prints version, exits |
| `--input-fd` | — | — | **Android build-system**: input file descriptor (piped from subprocess) |
| `--input-file-name` | — | — | Original file name for cache path computation |
| `--output-fd` | — | — | **Android build-system**: output file descriptor |
| `--output-file-name` | — | — | Original output name for cache path computation |
| `--output-dir` | — | — | Output directory for .mproj cache placement |
| `--extra-symbols` | — | — | Debug symbols file to use for current ELF |
| `--apk` | — | — | **Input is an APK** — triggers APK→ELF extraction |

**Android Build-System Integration**: The `--input-fd`, `--output-fd`, and `--apk` flags form a pipe-based protocol. The build system (Soong/Make) spawns a subprocess to extract the uncompressed ELF from the APK ZIP, passes its FD to the pretranslator via `--input-fd`, and receives the .mproj cache via `--output-fd`. This avoids temporary files and supports the patched `installd` / `dexopt` on-device pretranslation pipeline.

### 2. Error Handling (0x400200-0x40047c)

| Function | Address | Size | Role |
|----------|---------|------|------|
| `panic_handler` | 0x40023c | 536B | **Fatal crash handler** — manually constructs "=== Mproj internal error ===" byte-by-byte on stack. Reads `tpidr_el0` (AArch64 thread ID register) to check `*(char *)(thread_ptr + 0x10)` — a re-entrancy guard preventing recursive panics. Outputs crash logs, attempts core/trace dump, halts. Called from 76 places. |
| `error_assert` | 0x400454 | 24B | **Tiny trampoline** — 6 instructions, 1 BB. Loads string "mproj_pretranslator" from 0x471b40, passes context + error line to panic_handler. Called from **609 places** — every module is instrumented. |

### 3. Utility: Tree/Graph Manipulation (0x4043c0)

| Function | Address | Size | Role |
|----------|---------|------|------|
| `rb_tree_util` | 0x4043c0 | 1444B | Intrusive tree/graph node manipulation (Red-Black Tree or balanced BST). Performs deep pointer manipulation on node structures: compares arg1 vs arg2, restructures child/parent pointers. Used by orchestrator at 0x41d478, 0x41d730, 0x41d87c, 0x420290 — all within `translate_orchestrator`. Used for CFG node tracking and fragment cache lookups. 85 BBs, 5 return points — the multiple returns suggest rebalancing branches (left rotate, right rotate, recolor, root update). |

### 4. File I/O & Loading (0x407xxx-0x408xxx)

| Function | Address | Size | Role |
|----------|---------|------|------|
| `load_input` | 0x408250 | ? | Loads/processes input ELF or APK file |
| `file_io` | 0x408998 | ? | Low-level file operations (open/read/write/mmap) |
| `cleanup` | 0x407dc8 | ? | Final cleanup, closes files, frees memory |
| `signal_handler` | 0x407a80 | 64B | **Signal handler** — catches SIGSEGV/SIGILL from translated code. Calls `fcn.00468248` then panics via `panic_handler`. References "Unexpected signal %d (si_code=%d, si_addr=%p): %s" |
| `exit_abort` | 0x400a54 | 28B (real) | Exit/abort: `bl fcn.00463168` (cleanup1), `bl fcn.0046316c` (cleanup2), `bl fcn.0046e1c0` (flush), `bl fcn.00469de4` (_exit). Called from 15 places. Note: init_array[1]=0x400A70 points 0x1C into this function (likely a separate init function that the analyzer merged — see Init Array note). |
| `jit_allocator` | 0x404b68 | 216B | **JIT memory allocator** — 173 call sites! Allocates executable memory chunks (typically 0x80000=512KB). Used across the entire translation pipeline. 7 BBs, 2 return points. |

### 5. ★ Instruction Decoders (0x40B000-0x416000)

Four massive decoder functions, collectively ~44KB of code. Each decodes one instruction set architecture:

| Function | Address | Size | BBs | Loops | Decodes |
|----------|---------|------|-----|-------|---------|
| `thumb32_decoder` | 0x40b368 | 12,152B | 492 | 197 | Thumb-32 instructions (biggest single function) |
| `common_decoder_1` | 0x40e5ac | 11,980B | 141 | 62 | Common/shared instruction patterns |
| `common_decoder_2` | 0x40e9b4 | 10,832B | 36 | 18 | More common patterns (fewer BBs, more code per BB) |
| `arm_decoder` | 0x412cd8 | 9,536B | 421 | 199 | ARM (A32) instructions |

All use indirect branching (BR) for dispatch — the static analyzer sees them as "leaf" but they have hundreds of indirect call targets. The Thumb-16 decoder is integrated into `translate_common` (0x435d40) and surrounding area (0x436xxx-0x437xxx). AArch64 decode helpers are referenced from the orchestrator (0x41daa0).

**Decoder Architecture Details:**

**ARM Decoder (0x412cd8)** — bitmask-driven state machine:
- Checks top 4 bits for condition codes: `uVar6 & 0xE0000000 == 0xE0000000` → unconditional (BLX/CPS)
- `uVar6 & 0xF0000000` check for PLD/PLI prefix
- Standard ALU ops fall through nested `if/else` on `(uVar13 >> 0x14 & 1)` and `(uVar13 & 0xFF000000)`
- Extracts operands: Rn (source1), Rm (source2), Rd (destination), shift/immediate values
- Passes decoded operands to emit functions (`emit_data_proc_reg`, `emit_ldm_stm`, etc.)

**Thumb-32 Decoder (0x40b368)** — 492 BBs (most complex):
- Checks Thumb-2 prefix bits: `0xE8000000`, `0xF0000000`, `0xFA000000`
- Same operand extraction pattern as ARM decoder but for 32-bit Thumb encoding
- Handles Thumb-2 specific features: IT block awareness, high register banking

**Common Decoders (0x40e5ac, 0x40e9b4)** — 0 direct callers (indirect BR dispatch only):
- Handle shared instruction patterns across ISA modes
- Fewer BBs but denser code: `common_decoder_2` averages 301 bytes/BB vs thumb32's 25 bytes/BB
- Likely handle the unified emit path after opcode-specific decoding

**Thumb-16 Decoder**: Integrated into `translate_common` (0x435d40) and surrounding area (0x436xxx-0x437xxx). References `translate_thumb16_instr` string (0x478d00). **Complete coverage** — 29 `thumb16_match_*` functions covering the full Thumb-16 ISA:
  - Data processing: `ADD_SUB_reg`, `ADD_SUB_immed3`, `ADD_SUB_immed8`, `MOV_immed`, `CMP_immed`, `data_proc`, `ADD_high`, `CMP_high`, `MOV_high`, `SXT_UXT`, `REV`
  - Load/Store: `LDR_lit`, `LDR_STR_reg`, `LDR_STR_immed`, `LDRB_STRB_immed`, `LDRH_STRH_immed`, `LDR_STR_sp_immed`, `LDM_STM`, `PUSH_POP`
  - Branches: `B_cond`, `BX_BLX_reg`, `CBZ_CBNZ`
  - Stack/Address: `ADR`, `ADR_sp`, `ADD_SUB_sp`
  - System: `IT`, `CPS`, `SETEND`, `HINT`

**FP/SIMD Decoder** (dbt_fpsimd.c, 54 refs across 0x42a400-0x4314f0):
  - Integrated into `translate_basic_block` area (refs at 0x431470-0x4314f0)
  - `emit_vldm_vstm` handles vector load/store multiple
  - No NEON/VFP brand names in strings — referred to as "fpsimd" internally
  - Register mapping: likely 1:1 for VFP/NEON (32 ARM NEON Q regs → 32 AArch64 V regs), but exact mapping not confirmed

**AArch64 Decode Helpers**: Referenced from `translate_orchestrator` (0x41daa0):
- `aarch64_decode_B_cond` (0x476cc8), `aarch64_decode_CBZ_CBNZ` (0x476ce0/0x478288)
- `aarch64_decode_ADR` (0x478258), `aarch64_decode_B_BL` (0x478270), `aarch64_decode_LDR_lit` (0x478528)
- These handle AArch64→host lowering in the orchestrator itself (not the ARM32→AArch64 pipeline)

### 6. Static Analysis — `dbt_static.c` (0x416000-0x41D000)

Pre-translation analysis of the input ARM binary:

| Function | Address | Size | BBs | Notes |
|----------|---------|------|-----|-------|
| `static_analyzer` | 0x416350 | 3,328B | 163 | **HEAVY VM JUNK** (10 junk instructions: stc/cmc/adc/bsf patterns). Main static analysis entry. Drives `translate_basic_block`. |
| `static_helper` | 0x41cfc8 | 480B | 20 | Smaller helper, references dbt_static.c |

The "HEAVY VM JUNK" flag on static_analyzer is notable — this function contains unusual x86-like instructions that look like obfuscation or anti-analysis. This is the only function in the entire binary flagged this way. Since this is an AArch64 binary, these instruction patterns are likely intentional obfuscation: dead stores, flag manipulations, or NOP-equivalent sequences designed to confuse static disassembly.

**Liveness Algorithm Details**:
1. Walks a pre-parsed intermediate list of instructions within a BB
2. For each instruction, extracts bitmasks: "Registers Read" and "Registers Written" (16 GPRs + 32 FPRs = 48 bits)
3. Uses parallel bitwise reduction (popcount): `(uVar66 & 0x55555555 | (uVar66 & 0x55555555) >> 1) & 0x33333333` — counts live registers in O(log N) instead of O(N)
4. XORs and ANDs masks backwards through the block → "Dead" if overwritten before read
5. Output: which AArch64 X0-X29 physical registers should "pin" which ARM32 R0-R15 for this block
6. Result feeds `calc_live_regs` → enables Dead Flag Elimination (skip `ADDS` when flags are unused)

### 7. ★ Orchestration Layer (0x41D000-0x420000)

#### translate_orchestrator (0x41daa0)
- **Size**: 9,288B, 304 BBs, 80 loops
- **Args**: 71 (!) — receives ELF header fields on the stack (arg_10h through arg_1378h). These are the parsed ELF header/segment/section fields from the custom ELF loader, passed by value on the stack due to the sheer number of fields (too many for registers).
- **Called from**: 7 places:
  - `main` at 0x400e8c, 0x40126c, 0x401290 (3 different code paths: APK mode, direct ELF mode, error recovery)
  - 0x40086c (early init path)
  - 0x40a060 (decoder-area callback)
  - 0x42021c (cfg_processor callback — cache miss → translate)
  - 0x432b94 (translate_basic_block callback — recursive translation of new fragments)
- **Responsibilities**:
  - **Code Cache Management**: Enforces 120MB persistent cache limit ("Persistent code cache file is too large (%zu MB, maximum is 120 MB)"). Manages temp files ("%s/tmp.XXXXXX"). If limit hit, wipes or refuses to grow cache, falls back to JIT-only.
  - **Hash Tables**: Two-tier hash for translated fragments:
    - `build_fragment_hash_init`/`insert`/`grow` — auto-rehashes on overflow (realloc + rehash all entries)
    - `build_future_hash_init`/`insert`/`grow` — tracks pending/to-be-translated fragments
  - **AArch64 Decoding**: References 5 specific AArch64 decode helpers (B_cond, CBZ_CBNZ, ADR, B_BL, LDR_lit) — directly handles AArch64→host instruction lowering
  - **Translation Dispatch**: References `dbt_translate` string — triggers the ARM32→AArch64 translation pipeline
  - **CFG Linking**: Reads CFG nodes, processes edges between translated blocks
  - **Concurrency**: Uses synchronization primitives for thread-safe multi-core JIT compilation
  - **Persist/Cache I/O**: Creates output images: "Created image %s for file %s"

#### cfg_processor (0x41fee8)
- **Size**: 1,820B, 104 BBs, 27 loops
- **Called from**: main only (0x400e88, 0x40128c) — 2 call sites
- **Logs**: "Processing CFG node: %08x, flags = 0x%x"
- **Algorithm**:
  1. **Worklist Pop**: Retrieves CFG node from queue/linked-list
  2. **ISA Check**: `(uVar2 & 1) == 0` → ARM, else → Thumb; strips LSB with `& 0xFFFFFFFFFFFFFFFE`
  3. **Cache Check**: Hash original ARM32 PC in `build_fragment_hash` — hit → skip to edge stitching
  4. **Translate**: Miss → calls `translate_cfg(node)` → AArch64 code buffer
  5. **Edge Stitching**: Modifies machine code of preceding blocks to insert direct `B`/`B.cond` → new block. CPU stays in JIT cache without returning to C++.
  6. **Trampoline Insertion**: Untranslated branch targets get a stub; when hit, stub traps back to cfg_processor, which translates the missing block and overwrites the stub.
  7. **AOT Serialization**: Periodically triggers `persist_fragment` via translate_orchestrator

### Hash Table / Fragment Management

Referenced heavily (92 refs) across the orchestrator and persistence layers:

| String | Addr | Refs | Purpose |
|--------|------|------|---------|
| `build_fragment_hash_init` | 0x476a20 | 92 | Initialize fragment hash table (capacity 63) |
| `build_fragment_hash_insert_internal` | 0x476a90 | — | Insert into fragment hash |
| `build_fragment_hash_grow` | 0x476c78 | — | Grow fragment hash table (rehash-double) |
| `build_future_hash_init` | 0x476c40 | — | Initialize "future" hash |
| `build_future_hash_insert_internal` | 0x476a68 | — | Insert into future hash |
| `build_future_hash_grow` | 0x476cb0 | — | Grow future hash table |
| `build_bindings_hash_init` | — | — | Initialize register bindings hash |
| `build_bindings_hash_insert_internal` | 0x476a40 | — | Insert into bindings hash |
| `build_bindings_hash_grow` | 0x476ad8 | — | Grow bindings hash |
| `calc_fragment_desc` | 0x476af8 | — | Compute fragment descriptor (id + bindings hash) |
| `calc_reg_bindings` | 0x475fe0 | — | Compute register bindings for a fragment |
| `get_reg_bindings` | 0x473118 | — | Retrieve register bindings by index |
| `adjust_bindings_live` | 0x476bd0 | — | Adjust bindings using liveness analysis |
| `fragment_register` | 0x4784d8 | 1 | Register fragment in cache (called at 0x433b68) |
| `dbt_mark_fragment_end` | 0x476be8 | 1 | Mark fragment boundary (called at 0x41d144) |
| `dbt_persist_create` | 0x476c98 | 27 | Create persistent cache entry (called across 0x41dcf4-0x41feac) |
| `persist_fragment` | 0x4765d0 | — | Serialize fragment to .mproj |
| `persist_future` | 0x476548 | — | Serialize future (indirect target) to .mproj |
| `verify_signature` | 0x4735c8 | — | Cache signature verification function |
| `check-signature` | 0x472ac0 | — | CLI option (in usage text) |
| `try_guestmem_load` | 0x478540 | — | Guest memory reader for constant pools |
| `process_relocations` | 0x478510 | — | ELF relocation processing |

Three hash tables: **fragment hash** (translated code by ARM32 PC), **future hash** (discovered but untranslated targets), **bindings hash** (register mapping deduplication). All use the same custom Robin Hood hash function (`hash_lookup` at 0x41ccf0).

### 9. Translation Pipeline (0x42A000-0x437000)

| Function | Address | Size | BBs | Role |
|----------|---------|------|-----|------|
| `translate_from_memory` | 0x42ad00 | 2,960B | 133 | Entry point for memory→translation. Allocates JIT buffer (512KB chunks via `fcn.00404b68(0x80000)`), calls `cfg_analyzer` for pre-scan, enters instruction fetch loop calling `translate_common` per instruction. Builds Exception Recovery Table. |
| `translate_cfg` | 0x430170 | 1,548B | 52 | Bridges CFG node → memory bytes. Inspects CFG metadata to determine ISA (ARM/Thumb16/Thumb32). "%s: @{thumb32:%x:%x:%x}" / "%s: @{thumb16:%x:%x:%x}" — debug logs show ISA + instruction bytes. Sets up decoding context, calls `translate_from_memory`. |
| `translate_basic_block` | 0x431508 | 10,368B | 447 | **★ THE HEART** — translates a single contiguous BB until branch or fault. Calls `calc_live_regs` (liveness), `metadata_encode_fault_point` (exception recovery), loops instruction-by-instruction. Stops at: branch (B/BL/BX), PC-modifying instruction (POP {PC}), IT block end, page boundary. Largest pipeline function. |
| `translate_common` | 0x435d40 | 8,656B | 342 | **ISA multiplexer + IT state machine**. Reads context struct at `arg1 + 0x628` for current ISA mode, dispatches to `thumb32_decoder` (0x4364ac), `arm_decoder` (0x436318), or handles Thumb-16 in-line. Maintains IT state: `*(uint8_t *)(arg1 + 0xF8)` = condition mask. Intercepts IT-block instructions with conditional branch emission. |

### 10. CFG Analysis — `dbt_analyze.c` (0x438000-0x446000)

| Function | Address | Size | BBs | Role |
|----------|---------|------|-----|------|
| `cfg_analyzer` | 0x43ee78 | 5,760B | 262 | Main CFG analysis entry point. 103 loops — heavy graph traversal. |
| Other analysis funcs | 0x4388c4-0x4469cc | various | | Additional analysis functions |

---

## High-Level Data Flow

```
entry0 (_start)
  └── __libc_init (0x463018)
       └── env_parser (0x462e0c): parse auxv → BSS globals
            └── main (0x400b50)
                 │
                 ├─ [1] Parse CLI args: debug, log-dir, max-size, verbose,
                 │      force, input, output, pretrans-debug, etc.
                 │
                 ├─ [2] Open input (ELF or APK)
                 │      └─ Detect ELF magic (0x464c457f)
                 │
                 ├─ [3] fcn.0041fee8: Parse ELF headers → CFG construction
                 │
                 ├─ [4] cfg_processor (0x41fee8):
                 │      "Processing CFG node: %08x"
                 │      └─ Iterate BBs, link CFG nodes
                 │
                 ├─ [5] translate_orchestrator (0x41daa0):
                 │      │
                 │      ├─ dbt_static: static_analyzer (0x416350)
                 │      │     └─ Pre-translation analysis of ARM binary
                 │      │
                 │      ├─ dbt_analyze: cfg_analyzer (0x43ee78)
                 │      │     └─ Build CFG from analyzed code
                 │      │
                 │      ├─ translate_cfg (0x430170)
                 │      │     └─ translate_basic_block (0x431508) ★
                 │      │           ├─ thumb32_decoder (0x40b368, 12KB)
                 │      │           ├─ common_decoder_1 (0x40e5ac, 12KB)
                 │      │           ├─ common_decoder_2 (0x40e9b4, 11KB)
                 │      │           ├─ arm_decoder (0x412cd8, 9.5KB)
                 │      │           └─ translate_common (0x435d40, 8.7KB)
                 │      │                 └─ Thumb-16 decoding
                 │      │
                 │      ├─ translate_from_memory (0x42ad00)
                 │      │     └─ On-demand lookup/translate by address
                 │      │
                 │      ├─ dbt_fpsimd: FP/SIMD lowering
                 │      │
                 │      ├─ Fragment hash: lookup cached translations
                 │      ├─ Future hash: track pending fragments
                 │      │
                 │      └─ dbt_persist: Write translated code cache to disk
                 │            └─ "Persistent code cache file is too large"
                 │
                 └─ [6] cleanup (0x407dc8): close files, free memory
```

---

## Key Functions Table

| Address | Name | Size | BBs | Loops | Description |
|---------|------|------|-----|-------|-------------|
| 0x40146c | entry0 | 140B | 1 | 0 | `_start` entry point |
| 0x400b50 | main | 2332B | 105 | 36 | CLI parsing, orchestration dispatch |
| 0x400454 | error_assert | 24B | 1 | 0 | Error trampoline, ★609 callers |
| 0x40023c | panic_handler | 536B | 12 | 2 | Fatal crash handler, 76 callers |
| 0x400a54 | exit_abort | 252B | 3 | 0 | Exit/abort, 15 callers |
| 0x4043c0 | rb_tree_util | 1444B | 85 | 16 | Red-Black tree / graph manipulation |
| 0x40b368 | thumb32_decoder | 12,152B | 492 | 197 | ★ Largest decoder (Thumb-32) |
| 0x40e5ac | common_decoder_1 | 11,980B | 141 | 62 | Common instruction decoder |
| 0x40e9b4 | common_decoder_2 | 10,832B | 36 | 18 | Common instruction decoder #2 |
| 0x412cd8 | arm_decoder | 9,536B | 421 | 199 | ARM (A32) instruction decoder |
| 0x416350 | static_analyzer | 3,328B | 163 | 52 | Static analysis (HEAVY VM JUNK) |
| 0x41cfc8 | static_helper | 480B | 20 | 3 | Static analysis helper |
| 0x41daa0 | translate_orchestrator | 9,288B | 304 | 80 | ★ Core DBT engine & cache manager |
| 0x41fee8 | cfg_processor | 1,820B | 104 | 27 | CFG node processor & dispatcher |
| 0x42ad00 | translate_from_memory | 2,960B | 133 | 47 | Memory-address-based translation |
| 0x430170 | translate_cfg | 1,548B | 52 | 17 | CFG-level translation |
| 0x431508 | translate_basic_block | 10,368B | 447 | 133 | ★ BB translation (THE HEART) |
| 0x435d40 | translate_common | 8,656B | 342 | 112 | Common translation + Thumb-16 |
| 0x43ee78 | cfg_analyzer | 5,760B | 262 | 103 | CFG analysis entry |
| 0x462e0c | env_parser | 408B | 26 | 4 | Env/auxv parser |
| 0x404b68 | jit_allocator | 216B | 7 | 1 | JIT memory allocator, ★173 callers |
| 0x407a80 | signal_handler | 64B | 1 | 0 | SIGSEGV/SIGILL handler for translated code |
| 0x4014e0 | init_array_resolver | 64B | 2 | 0 | .init_array[0] target — ifunc/dynamic resolver |
| 0x401520 | init_flag_check | 72B | 5 | 0 | One-shot init guard (prevents double-init) |
| 0x41ccf0 | hash_lookup | 144B | 8 | 1 | Fragment hash table lookup (Robin Hood), 5 callers |
| 0x4198f0 | thumb_dispatch_helper | ? | ? | ? | Thumb instruction class 2-5 dispatcher |
| 0x41c240 | persist_fragment_impl | 1368B | 72 | 22 | Fragment persistence to disk cache |

---

## Key Algorithms & Architectural Techniques

### ISA Detection: ARM vs Thumb vs Thumb-2

**Golden Rule: LSB of Address**
- LSB=0 → ARM mode, LSB=1 → Thumb mode
- CFG nodes encode this in their identifier: `(uVar2 & 1) == 0` check in cfg_processor
- Address always masked with `0xFFFFFFFFFFFFFFFE` before memory fetch

**ELF Symbol Seeding**: ELF loader parses `.dynsym`/`.symtab` — if a symbol was compiled in Thumb mode, the compiler sets LSB=1. Entry points like `JNI_OnLoad` get CFG root nodes with correct ISA.

**Thumb-16 vs Thumb-32 Delineation** (in translate_cfg):
- Read first 16-bit halfword, check top 5 bits
- `(uVar4 ^ 0xFFFFFFFF) & 0xE8000000) == 0` → 32-bit Thumb-2 (prefixes 11101/11110/11111)
- `(uVar4 & 0xF8000000) == 0xF0000000` → also 32-bit
- Otherwise → 16-bit Thumb, advance by 2 bytes

**Dynamic Interworking (BX/BLX)**: At runtime, can't statically determine target ISA. Emitted AArch64 code tests LSB at runtime: `TST W0, #1` → `B.NE thumb_lookup` → `B arm_lookup`.

### Orchestration: Direct Block Chaining

cfg_processor (0x41fee8) implements a **worklist algorithm**:
1. Pop CFG node from queue
2. Hash lookup in `build_fragment_hash` — if hit, skip translation
3. If miss → translate_cfg → wait for AArch64 code
4. **Edge Stitching**: Modify preceding blocks' machine code to insert direct `B`/`B.cond` → new block. CPU stays entirely in JIT cache.
5. **Trampolines**: Untranslated targets get a stub; on hit, stub traps back, orchestrator translates target, overwrites stub with direct jump.

### Persistent Code Cache

translate_orchestrator (0x41daa0) manages:
- **Fragment Hash**: `build_fragment_hash_init`/`insert`/`grow` — auto-rehashes on overflow
- **Future Hash**: `build_future_hash_init`/`insert`/`grow` — tracks pending fragments
- **AOT Serialization**: `persist_fragment` saves translated blocks to disk
- **120MB hard limit**: "Persistent code cache file is too large (%zu MB, maximum is 120 MB)" — when hit, **truncates and stops adding** ("Fragment cache full, truncating output file."). No LRU eviction — simply refuses to add more fragments once full.
- **Fragment truncation**: If a single fragment exceeds `MAX_INSTR_PER_FRAGMENT`, it is truncated ("Fragment truncated because it exceeded MAX_INSTR_PER_FRAGMENT")
- **Concurrency**: Synchronization primitives for multi-core JIT compilation

### .mproj Cache File Format

**Magic + Version Header** (first 216 bytes):
```
Offset  Size  Field
0x00    4     Magic: "MX64" (0x3436584D)
0x04    4     Version: 15 (0x0F)
0x08    20    Reserved / flags
0x1C    ...   Version-specific metadata
```

**Version 1 block**: 32-byte pretranslator build ID (compared against current binary)
**Version 2 block**: up to 2048 bytes of source file CRC data (table-driven CRC-32 at 0x402170, standard polynomial 0xEDB88320)

**Signature verification** (`verify_signature` at 0x407e80):
1. Read 216-byte header, check magic "MX64" and version 15
2. Check build ID: if pretranslator binary changed → "pretranslator build id mismatch. Will re-translate."
3. Check source CRC: if ELF/APK content changed → re-translate
4. `--force` flag skips all checks
5. "Signature matches. Source is unchanged. Will not re-trans..." → skip, use cached .mproj

**Fragment records in .mproj**:
```
[Fragment Header]
  ├─ id (u32): ARM32 start PC with ISA LSB
  ├─ bindings_index (u32): → register bindings table
  ├─ prefix_len (u32): metadata size in bytes
  ├─ code_offset (u32): byte offset to AArch64 code
  └─ ... more fields ...
[prefix_len bytes: register bindings + fault recovery table]
[AArch64 machine code]
```

**File footer/summary**: "Output file contains %zd fragments and %zd futures"
- **Fragments**: fully translated code blocks
- **Futures**: discovered but statically-untranslatable targets (indirect branches) — encoded as metadata for runtime JIT

### Pretranslator vs Runtime JIT (Second Binary)

This binary (`mproj-pretranslator`) is **purely offline**. There is no runtime JIT mode within this binary — no "JIT" or "runtime" strings, no `mprotect`, no `cacheflush`, no I-cache coherency barriers (DSB/ISB). The runtime translator is a separate second binary.

**What the pretranslator does:**
| Capability | Status |
|-----------|--------|
| Translate all statically-reachable ARM32 code → AArch64 | ✅ Full |
| Handle direct branches (B, BL, B.cond) | ✅ Resolved at translation time, patched as `0x14000000 \| offset` |
| Handle indirect branches (BX, BLX reg, LDR PC) | ⚠️ Futures only — target unknown statically, runtime must handle |
| Handle IT blocks (Thumb-2) | ✅ IT state machine in translate_common |
| Handle Thumb-16 | ✅ Complete — 29 match functions covering all instruction classes |
| Handle ARM (A32) | ✅ arm_decoder (9.5KB) |
| Handle Thumb-32 | ✅ thumb32_decoder (12KB) |
| Handle FP/SIMD (NEON/VFP) | ✅ dbt_fpsimd.c module, decoder/fp_simd.h |
| Execute guest code | ❌ No — only translates. init_array entries are translated as CFG entry points, not executed |
| Read guest memory | ✅ `try_guestmem_load` for constant pools / PC-relative data |
| Detect self-modifying code | ❌ No — no mprotect/page-protection tracking |
| Multi-threaded translation | ⚠️ Worker threads for static analysis only (-j flag) |

**What the runtime translator (second binary) must handle:**
- Execute translated code (actual AArch64 execution on CPU)
- Dynamic indirect branch resolution (futures → runtime JIT of undiscovered targets)
- Trampoline patching with I-cache coherency (DSB/ISB barriers)
- Self-modifying code detection (mprotect / page tracking)
- Guest memory management (mmap guest address space)
- Signal handling (SIGSEGV → ARM32 PC via Exception Recovery Table)
- Fallback to runtime JIT when pretranslated code not available

**init_array handling correction**: The pretranslator does NOT execute guest init_array functions. It discovers them via ELF parsing ("find function entry in .init_array/.fini_array/.preinit_array: virtual address = %x") and adds them as CFG root nodes so they get translated. The runtime binary later executes the translated AArch64 versions.

**Cache file relocation**: .mproj files contain absolute AArch64 PC offsets. For position-independent execution, the runtime must either:
- Load cache at the same base address (deterministic), OR
- Relocate branch offsets on load (add base delta to all `B`/`B.cond` immediates)

Given the deterministic nature, it's likely the runtime maps the .mproj code at a fixed address agreed with the pretranslator (deterministic output for cache sharing).

### Custom ELF Loader (Phantom OS) & APK Handling

fcn.00408998 + main (0x400b50) implement a full userspace ELF loader:

**Direct ELF loading:**
- Parses ELF headers (magic 0x464c457f)
- Reads Program Headers, Section Headers, Dynamic Table
- **Manual Relocation**: `.rel.dyn`, `.rel.plt`, `.relr.dyn` (Android RELR packed format)
- Executes `.init_array`/`.preinit_array` **via JIT** (cannot dlopen 32-bit .so in 64-bit process)

**APK extraction workflow** (`do_apk` string at 0x4738d0):
1. **Subprocess extraction**: When `--apk` flag is set, pretranslator spawns a subprocess to decompress the APK ZIP and locate the embedded ELF
   - "find ELF in APK: offset = %lx" — ARM ELF identified by architecture check inside the APK's ZIP entries
   - "wrong ELF architecture in APK" — rejects non-ARM32 ELFs
   - "apk subprocess did not return successfully" — subprocess error handling
2. **Uncompressed cache**: For frequently-accessed APK ELFs, the pretranslator may create an uncompressed cache: "create cache for uncompressed ELF in APK: input offset = %lx"
3. **FD-based I/O**: On Android build systems, input/output use file descriptors (`--input-fd`, `--output-fd`) piped from the build orchestrator (Soong/Make). This avoids temp files on the build server filesystem.
4. **Finish**: "finish reading APK" — cleanup and finalization

**Integration points** (see `integration-package/`):
- **Build-time**: Soong patches (`build/soong/0002-*.patch`, `0003-*.patch`) invoke pretranslator during APK compilation
- **On-device**: `installd` patch (`frameworks/native/0001-*.patch`) + `dexopt` invoke pretranslator post-install via the same FD protocol
- **Manual**: `--apk --input-fd=N --output-fd=M --output-dir=/path` for command-line use

### Static Liveness Analysis (static_analyzer, 0x416350)

Before translating a BB, analyzes register lifecycles to map ARM32 registers to AArch64 physical registers:
1. Walk instruction list, extract "Registers Read" and "Registers Written" bitmasks (16 GPRs + 32 FPRs)
2. **Popcount reduction**: `(uVar66 & 0x55555555 | (uVar66 & 0x55555555) >> 1) & 0x33333333` — counts live registers without looping
3. **Live-In/Live-Out**: XOR/AND masks backwards through block → "Dead" if overwritten before read
4. **Context Pinning**: Maps live ARM32 R0-R15 to AArch64 X0-X29 for this block

### JIT Memory Management (translate_from_memory, 0x42ad00)

- Checks JIT buffer against **0x7FFF0 limit** (~512KB chunks)
- On overflow: calls `jit_allocator` (0x404b68) with `0x80000` (512KB) for new chunk
- **173 call sites** for `jit_allocator` — used pervasively across the entire pipeline
- Writes branch at end of old chunk → new chunk for seamless execution
- Builds **Exception Recovery Table**: maps AArch64 PC → ARM32 PC for SIGSEGV handling

### Cold/Hot Code Splitting

The translator splits emitted code into "hot" and "cold" paths:
- `!trans->emit_cold_code` string (0x477f60) referenced from dbt_core (0x42f84c) and translate_cfg area (0x430aec)
- Hot path: frequently executed, fully optimized AArch64
- Cold path: rarely executed (exception handling, deoptimization exits), less optimized
- Emitters check this flag before generating code

### CPSR (Flags) Optimization

ARM32 frequently updates N/Z/C/V flags via `S` suffix (e.g., `ADDS`). AArch64 flags are expensive.
- **Dead Flag Elimination**: If flags are overwritten before any conditional branch reads them, emit standard AArch64 `ADD` instead of `ADDS`
- Uses `calc_live_regs` results from static analyzer

### Register Binding & Fragment Model

**Register Bindings** are a separate global data structure with their own hash table:
- `calc_reg_bindings` (0x475fe0): computes ARM32→AArch64 register mapping for a fragment
- `get_reg_bindings` (0x473118): retrieves bindings by index
- `adjust_bindings_live` (0x476bd0): refines bindings using liveness analysis — dead registers freed for temp use
- **Deduplication**: Multiple fragments with identical register needs share the same bindings entry
- **Bindings hash table**: `build_bindings_hash_init/insert/grow` — separate from fragment hash
- Each fragment stores `bindings_index` (u32) referencing its entry in the bindings table

**Fragment Structure** (on disk and in cache):
```c
struct Fragment {
    uint32_t id;              // ARM32 start PC (ISA bit in LSB)
    uint32_t bindings_index;  // references register bindings table
    uint32_t prefix_len;      // metadata size in bytes (bindings + recovery table)
    uint32_t code_offset;     // byte offset to AArch64 code start
    // ... more header fields ...
    // prefix_len bytes: register bindings data + fault recovery entries
    // AArch64 executable code
};
```
- `prefix_len >> 2` → `prefix_len_instr` (instruction count)
- `code_offset >> 2` → `code_offset_instr`
- Cache filename format: `{dir}/{id:x}_{size:x}_{bindings:x}_{timestamp:lu}_{hash1:lx}_{hash2:lx}.mproj`
- Output file header: "Output file contains %zd fragments and %zd futures"

### Hash Function: Custom Robin Hood Hashing

The fragment, future, and bindings hash tables all use the same custom hash with Robin Hood collision resolution:

**Hash function** (`fcn.0041ccf0`, 144B):
```c
uint32_t hash(uint32_t key) {
    uint32_t h = key * 0xFFFFFFC1;              // step 1: * -63
    h ^= h >> 17;                                // step 2: XOR with right-shifted self
    h = (h * 0xFFFFFE01) ^ (h * 0xFFFFE010);    // step 3: split multiply + XOR
    h = (h * 0xFFFFFFF9) ^ (h * 0xFFFFE400);    // step 4: split multiply + XOR (avalanche)
    return h;
}
```

**Probing** (Robin Hood style):
1. Primary slot: `slot = (hash ^ (hash >> 15)) & mask`
2. On collision: compare probe distances — entry that has traveled farther from its ideal slot stays
3. "Rich" key (longer probe distance) evicts "poor" key (shorter probe distance)
4. Evicted key continues probing from next slot
5. **O(1) expected lookup** with excellent cache locality

**Initial capacity**: 63 entries (0x3F), grows via rehash-doubling on overflow.

### Edge Stitching: B Instruction Offset Patching

When a successor block is translated, its predecessors' AArch64 branch instructions are patched in-place:

```c
// In translate_common (0x435d40):
*(uint32_t *)(output_buffer + branch_pc) = 
    (target_pc - branch_pc) >> 2 & 0x3FFFFFF | 0x14000000;
```

- `0x14000000` = AArch64 unconditional `B <imm26>` opcode
- 26-bit signed offset = `(target - branch) / 4`
- Single aligned 32-bit write — atomic on AArch64 for naturally-aligned stores
- CFG tree at 0x499938 (pairing heap with LSB marker bits) tracks which fragments have unresolved outgoing edges
- No NOP sled needed — branch targets are known at translation time for direct branches; indirect branches go through the fragment hash lookup trampoline

### ARM Condition Code Stripping (arm_decoder)

ARM32: almost every instruction has 4-bit condition prefix (EQ/NE/AL/etc). AArch64: only branches have conditions.
- arm_decoder strips top 4 bits
- If condition ≠ AL, emits AArch64 `B.cond` that jumps over the instruction if condition fails

### Thumb-2 IT Block State Machine (translate_common)

Thumb-2 uses `IT` instructions instead of condition prefixes:
- translate_common maintains IT state in context struct: `*(uint8_t *)(arg1 + 0xF8) = condition_mask`
- Parses IT instruction → stores mask (e.g., `ITT EQ`)
- For next 1-4 instructions, intercepts and emits `B.cond` evaluating IT condition → branches over if false
- Decrements counter until IT block ends

### Key Emitter Workarounds & IR Lowering

The decoders parse ARM32 into an intermediate representation which is then lowered through emit functions. Known emit functions (called indirectly from decoders):

**Register ALU Operations:**
- `emit_data_proc_reg` — Register-to-register ALU (ADD/SUB/AND/EOR/ORR etc.)
- `emit_shift_reg` — Variable shift by register value

**Memory Operations:**
- `emit_ldm_stm` — Load/Store Multiple expansion (LDM/STM → LDP/STP pairs + LDR/STR)
- `emit_ldr_str` — Single load/store

**Control Flow:**
- `emit_indirect_branch` — BX/BLX register → TST LSB + conditional lookup dispatch
- `emit_branch` — Direct branch (B/BL)

**LDM/STM → LDP/STP expansion** (detailed):
1. Decoder isolates 16-bit register mask from ARM32 instruction
2. Passes mask to `emit_ldm_stm`
3. Emitter uses popcount bit-loop to count set bits
4. For every 2 consecutive registers (e.g., R4,R5): emits single AArch64 `LDP W4, W5, [X_base]`
5. For odd register out (e.g., R6 alone): emits `LDR W6, [X_base]`

**Variable Shift → Explicit sequence**:
- ARM32: `ADD R0, R1, R2, LSL R3` (shift amount from register)
- AArch64 requires immediate shift → decomposed:
  1. `LSL W_tmp, W2, W3` (explicit variable shift)
  2. `ADD W0, W1, W_tmp` (standard ALU)

**Indirect Branch Interworking** (detailed):
- ARM32: `BX R0` — target ISA depends on LSB of R0
- Emitted AArch64:
  1. `AND W_tmp, W0, #1` (extract LSB)
  2. `CBNZ W_tmp, .L_thumb_dispatch`
  3. `B arm_dispatch_cache` (lookup in ARM fragment hash)
  4. `.L_thumb_dispatch:` → `B thumb_dispatch_cache` (lookup in Thumb fragment hash)
- If block not translated: trap to translate_orchestrator with original PC (LSB preserved)

### Complete Emit Function Catalog

All emit functions identified from strings in .rodata. These are called indirectly (BR) from the decoders to generate AArch64 machine code:

| Emit Function | String Addr | Refs | Module Area | Purpose |
|---------------|-------------|------|-------------|---------|
| `emit_data_proc_reg` | 0x474ad0 | 3 | Decoder (0x40ac1c-0x40b328) | Register-to-register ALU: ADD/SUB/AND/EOR/ORR/etc. |
| `emit_data_proc_immed` | 0x475ca0 | — | Decoder | ALU with immediate operand |
| `emit_ldr_str_immed` | 0x473100 | 1 | dbt_translate (0x4064e4) | Load/store with immediate offset |
| `emit_ldp_stp_immed` | 0x473188 | 1 | dbt_translate (0x407740) | Load/store pair with immediate offset |
| `emit_ldm_stm` | 0x475c90 | 4 | Decoder (0x411c3c-0x411ca8) | Load/Store Multiple → LDP/STP expansion |
| `emit_vldm_vstm` | 0x478430 | 4 | FP/SIMD (0x431470-0x4314ec) | Vector Load/Store Multiple (NEON) |
| `emit_shift_reg` | 0x476b80 | — | — | Variable shift by register value |
| `emit_shift_immed` | 0x476b90 | — | — | Shift by immediate constant |
| `emit_shift_constant` | 0x476b68 | — | — | Shift by constant (barrel shifter) |
| `emit_direct_branch` | 0x473130 | — | — | Direct B/BL branch |
| `emit_indirect_branch` | 0x476b28 | 6 | Orchestrator (0x419290-0x41935c) | BX/BLX register → TST LSB + dispatch |
| `emit_cbz_branch` | 0x476b40 | 1 | Orchestrator (0x4198d8) | CBZ/CBNZ lowering |
| `emit_branch_table` | 0x476b10 | 3 | dbt_translate (0x4180e8-0x418130) | Switch table / jump table lowering (TBB/TBH) |
| `emit_save_nzcv` | 0x476bc0 | — | — | Save NZCV flags to context struct |
| `emit_restore_nzcv` | 0x476ba8 | 1 | Orchestrator (0x41c774) | Restore NZCV flags from context struct |
| `!trans->emit_cold_code` | 0x477f60 | 2 | dbt_core (0x42f84c, 0x430aec) | **Cold/hot code split**: emit less-optimized "cold" path |

Some emit functions (shift_reg, shift_immed, shift_constant, direct_branch, save_nzcv) have no direct xrefs — called purely via indirect branch dispatch, same as common_decoder_1/2.

### Exception Handling & Fault Recovery

When translated AArch64 code causes a fault (SIGSEGV), the OS must deliver the exception to the app with the **original ARM32 PC**, not the JIT cache address. Mproj builds a mapping table:

**Exception Recovery Table** (built in translate_from_memory):
- Large structs initialized to zero: `puVar1[i].field0 = 0; puVar1[i].field8 = 0; ...`
- Maps: AArch64 instruction address → ARM32 instruction address
- One ARM32 instruction may become N AArch64 instructions; only the faulting AArch64 PC needs to map back
- `metadata_encode_fault_point` (called from translate_basic_block) records each mapping
- On fault, the signal handler looks up the AArch64 fault PC, retrieves the original ARM32 PC, and forwards the signal

**Page Boundary Detection**: translate_basic_block stops translating at page boundaries to prevent reading unmapped guest memory. This ensures the translator never faults while reading ARM32 instructions.

### Translation Context Struct Layout (`trans` / `arg1`)

The main translation context is a large struct (~2KB) passed as `arg1` to all pipeline functions. Fields reverse-engineered from translate_common (0x435d40) and translate_basic_block:

| Offset | Type | Purpose |
|--------|------|---------|
| +0x08 | ptr | Output buffer pointer (JIT code destination) |
| +0x10 | u32 | Current emit position (PC offset in JIT buffer) |
| +0x30 | u32 | Alternative emit position (cold path?) |
| +0x48 | u8 | Flag: cold/hot code mode selector |
| +0x90 | u64 | Guest memory range start |
| +0x98 | u64 | Guest memory range end |
| +0xb0 | u64 | Accumulated value (offset tracking) |
| +0xe0 | u64 | Flag: `-(*(arg1+200) < 0x22)` → boolean computed from field at +200 |
| +0xe8 | ptr | Pointer to instruction stream/metadata |
| +0xF0 | u32 | Current ARM32 instruction word |
| +0xF4 | u32 | Next instruction address (ARM32 PC) |
| +0xF8 | u8 | Current IT block condition mask (0x0E = AL, outside IT block) |
| +0xF9 | u8 | Previous instruction's condition code |
| +0x101 | u8 | CPSR-related flag (set when mode bit changes) |
| +0x102 | u8 | CPSR-related flag (bit 1 of stream byte) |
| +0x103 | u8 | Byte from instruction stream (+0x26) |
| +0x104 | u8 | Byte from instruction stream (+0x27) |
| +0x128 | arr[32] | **Register mapping table**: 32 entries × 5 bytes. Entry: `{type:5, flag:1, reserved:2, extra:32}`. Maps ARM32 R0-R15 + FP regs to AArch64 X0-X30 + V0-V31. Rebuilt per-instruction. |
| +0x200 | u32 | Used in condition: `*(arg1+0x200) < 0x22` |
| +0x628 | u8 | **ISA mode**: 0=ARM, 1=Thumb (stripped from address LSB) |
| +0x629 | u8 | ISA detail (from instruction stream at -3 offset) |
| +0x62b | u8 | ISA detail flag (checked for 0x50000000 Thumb2 patterns) |
| +0x6b0-0x6f8 | u64×9 | **Register value cache**: saved register state from instruction stream |
| +0x700 | u32 | Instruction stream position offset |
| +0x710 | ptr | JIT buffer: start of current output |
| +0x718 | ptr | JIT buffer: current write position |
| +0x720 | ptr | JIT buffer: end pointer |
| +0x728 | ptr | JIT buffer: chunk header pointer (for allocator) |
| +0x780 | u8 | CPSR state flag (toggled on mode switch) |

### Hash Table Configuration

The fragment hash table has a configuration structure at 0x476a00:
- Initial capacity: **63 entries** (0x3F)
- Secondary params: 92, 184
- `build_fragment_hash_init` is called to allocate and initialize
- On overflow, `build_fragment_hash_grow` reallocates (likely double → 127, 255, 511...)
- `fcn.0041ccf0` (144B, 8 BBs) is the **hash lookup function** — called from 5 places: orchestrator (2x), translate_from_memory, translate_common, dbt_analyze

### Decoder Dispatch Architecture

The two-stage dispatch pipeline resolved from translate_common:

```
translate_common (0x435d40)
  │
  ├─ reads ISA mode from ctx+0x628
  ├─ reads instruction class from ctx+0xF8 (0-13 range)
  │
  ├─ class 0-1 or 6-13 → arm_decoder  (0x412cd8)  [DIRECT CALL: 0x436318]
  ├─ class 2-5        → fcn.004198f0   (Thumb helper) [DIRECT CALL: 0x4362f8]
  │
  └─ then → common_decoder_1 (0x40e5ac) or common_decoder_2 (0x40e9b4)
       [INDIRECT ONLY — dispatched via BR from within arm_decoder/thumb32_decoder]
       then → emit functions [INDIRECT ONLY — via BR from common_decoders]
```

The instruction class byte at ctx+0xF8 distinguishes ARM (class ≥6 or class 0-1) from Thumb (class 2-5). The common decoders + 5 emit functions (shift_reg, shift_immed, shift_constant, direct_branch, save_nzcv) are the terminal layer: they have no direct callers because they're the leaf of a BR dispatch chain.

---

## Call Graph

```
main (0x400b50)
  ├─ custom ELF loader (0x408998)
  ├─ cfg_processor (0x41fee8) ─── called 2x from main
  │    ├─ translate_cfg (0x430170) ─── called 1x from cfg_processor
  │    │    └─ translate_from_memory (0x42ad00)
  │    │         ├─ cfg_analyzer (0x43ee78) ─── called 3x
  │    │         └─ translate_common (0x435d40)
  │    │              ├─ thumb32_decoder (0x40b368) ─── called 1x
  │    │              ├─ arm_decoder (0x412cd8) ─── called 1x
  │    │              ├─ common_decoder_1 (0x40e5ac) ─── INDIRECT ONLY
  │    │              └─ common_decoder_2 (0x40e9b4) ─── INDIRECT ONLY
  │    └─ Edge stitching + trampolines
  │
  └─ translate_orchestrator (0x41daa0) ─── called 7x
       ├─ Fragment hash (build/lookup/grow)
       ├─ Future hash (build/lookup/grow)
       ├─ AArch64 decode helpers
       ├─ Persistent cache (persist_fragment, 120MB limit)
       └─ Concurrency control

static_analyzer (0x416350) ─── called 4x from cfg_processor + self
  └─ translate_basic_block (0x431508) ─── called 3x
       └─ translate_from_memory (0x42ad00)
```

---

## Q&amp;A

### Translation Pipeline

**Q: Is there an intermediate IR between decode and emit?**
✅ **No**. Pipeline: ISA-specific decode → common decode → direct AArch64 emit. `common_decoder_1/2` handle shared patterns (e.g., ALU ops common to both ARM and Thumb-32) — they are a decode stage, not IR optimization.

**Q: How are decoders dispatched?**
✅ Two-stage cascade. `translate_common` reads ISA mode from `ctx+0x628` and instruction class from `ctx+0xF8` (0-13). Classes 0-1/6-13 → `arm_decoder` (0x412cd8, direct call). Classes 2-5 → `fcn.004198f0` (Thumb helper, direct call). These BR-dispatch to `common_decoder_1/2`, which BR-dispatch to emit functions. The 5 emit funcs with 0 direct xrefs (`shift_reg`, `shift_immed`, `shift_constant`, `direct_branch`, `save_nzcv`) are terminal leaf layer of this chain.

**Q: How does edge stitching modify AArch64 machine code?**
✅ **Direct B instruction offset patching**. 32-bit aligned write: `*(u32*)(buf + branch_pc) = 0x14000000 | ((target - branch) >> 2 & 0x3FFFFFF)`. Single instruction update, no rewriting. CFG tree at 0x499938 (pairing heap with LSB marker bits) tracks unresolved outgoing edges.

### Register Model

**Q: Is ARM32→AArch64 register mapping fixed or dynamic?**
✅ **Dynamic per-fragment via bindings hash table**. `calc_reg_bindings` (0x475fe0) computes mapping per fragment. Each fragment stores `bindings_index` referencing a global bindings hash table entry. Multiple fragments with identical needs share bindings (deduplication). `adjust_bindings_live` (0x476bd0) frees dead registers for temporaries based on liveness analysis (`calc_live_regs` with 170 refs).

**Q: How do register bindings work at fragment boundaries?**
❓ Runtime JIT must reconcile bindings when fragments join — offline pretranslator has whole-program view and can optimize globally; runtime is incremental. How the second binary handles this is unknown.

### Cache File (.mproj)

**Q: What is the .mproj cache file format?**
✅ Magic: `"MX64"` (0x3436584D), Version: 15. 216-byte header followed by version-specific metadata blocks. Version 1: 32-byte pretranslator build ID. Version 2: up to 2048-byte source file CRC-32 data. Then fragment records: `{id, bindings_index, prefix_len, code_offset}` + bindings metadata + recovery table + AArch64 code. Footer: "Output file contains %zd fragments and %zd futures".

**Q: What hash function is used for fragment lookup?**
✅ Custom 32-bit multiplicative: `h = key * -63; h ^= h >> 17; h = (h*-511)^(h*-8176); h = (h*-7)^(h*-7168)`. Robin Hood probing: `slot = (hash2(key) + probe_count) & mask`, collision resolves by probe distance. Initial capacity: 63.

**Q: How does signature verification work?**
✅ `verify_signature` (0x407e80) reads header → checks magic + version → compares pretranslator build ID (version 1) → computes source file CRC-32 via `fcn.00402170` (table at 0x499330, polynomial 0xEDB88320) and compares (version 2). `--force` flag skips all checks. "Signature matches. Source is unchanged. Will not re-trans..." on match.

**Q: What happens at 120MB cache limit?**
✅ Hard truncation — "Fragment cache full, truncating output file." No LRU, no eviction. Also per-fragment `MAX_INSTR_PER_FRAGMENT` limit.

**Q: Is pretranslator output deterministic?**
✅ **Yes, with caveats**. No random seeds — hash function uses fixed constants (no `srand`/`random`/`getrandom`). CFG insertion order depends on static analyzer which produces deterministic output from same ELF. Pairing heap operations are deterministic given same insertion order. Same ELF + same pretranslator build → byte-identical .mproj. The CRC-32 signature + build ID mechanism enables cache sharing across devices.

**Q: Are .mproj files position-independent?**
✅ **No — they are a contiguous code image**. All internal branches use `(target - branch) / 4` offsets within the output buffer. The entire .mproj file is meant to be mmap'd as one contiguous region. Runtime must map at the agreed base address (determined at pretranslation time). No relocation table — cross-fragment references are resolved at pretranslation time within the single output image.

### Thumb-16 / FP-SIMD Coverage

**Q: How complete is Thumb-16 coverage?**
✅ **Complete** — 29 `thumb16_match_*` functions: ADD_SUB_reg/immed3/immed8, data_proc, MOV/CMP/ADD high/low, BX_BLX, LDR_lit, LDR_STR_reg/immed/sp, LDRB/H immed, ADR/ADR_sp, ADD_SUB_sp, CBZ_CBNZ, SXT_UXT, PUSH_POP, LDM_STM, SETEND, HINT, REV, B_cond, CPS, IT.

**Q: How does FP/SIMD (NEON/VFP) work?**
✅ `dbt_fpsimd.c` module (54 refs across 0x42a400-0x4314f0), integrated into `translate_basic_block`. `emit_vldm_vstm` handles vector load/store multiple. 32 NEON Q regs → 32 AArch64 V regs (mapping likely 1:1 within bindings table). Not branded as NEON/VFP in strings.

### Concurrency

**Q: Is translation multi-threaded?**
✅ **No — only static analysis is threaded**. Worker threads for static analysis only (`-j` flag). Translation is single-threaded. No pthread/mutex symbols — likely raw `clone` syscall.

### Hot/Cold Code Splitting

**Q: What drives hot/cold code splitting decisions?**
✅ Partially: `fcn.0042f858` dispatches on `w2` (1=hot, 2-3=cold tiers). It checks ARM32 instruction bit patterns for specific opcode classes (e.g., 0xe8d0f000 mask — conditional LDM/STM). Cold code uses less optimized emission. The `!trans->emit_cold_code` assertion at 0x430aec guards against incorrect mode. ❓ Exact heuristics (loop depth? function entry? branch probability?) not fully reverse-engineered.

### Pretranslator vs Runtime

**Q: Does pretranslator execute guest code?**
✅ **No**. init_array entries are discovered via ELF parsing ("find function entry in .init_array/.fini_array/.preinit_array: virtual address = %x") and translated as CFG entry points — NOT executed. `try_guestmem_load` (0x478540) only reads guest constant pools for PC-relative data during translation.

**Q: Does pretranslator detect self-modifying code?**
✅ **No** — no `mprotect`, no `cacheflush`, no DSB/ISB barriers. Runtime translator (second binary) must handle.

**Q: Is this binary dual-mode (offline + runtime JIT)?**
✅ **No** — purely offline pretranslator. No "JIT" or "runtime" strings. The runtime JIT is a separate second binary. The usage says "pretranslator" only.

**Q: What are futures and how do they relate to runtime?**
✅ Futures are statically-undiscoverable indirect branch targets. They have their own hash table (`build_future_hash_*`) and persistence (`persist_future` at 0x476548). Encoded in .mproj as metadata records with `{id, bindings_index, code_offset}`. Runtime JIT uses them as pre-discovered hints for targets that will only be resolved dynamically.

### ELF Loading

**Q: Why is page size configurable (`--page-size`)?**
✅ Default 4096, configurable via `-p`. Supports 16KB page Android devices (newer SoCs). JIT buffer chunks are 512KB = 128×4KB pages = 32×16KB pages. `translate_basic_block` stops at page boundaries — this parameter controls where boundary detection triggers. May also affect fragment alignment in .mproj output.

**Q: What does `--extra-symbols=<file>` do?**
✅ External debug symbol file that augments CFG construction. Provides function names and entry points not present in the ELF's own symbol table (e.g., stripped binaries, dynamically-resolved symbols). Parsed by the ELF loader in main and added as additional CFG root nodes. ❓ Exact format (ELF symbols? custom format?) not reverse-engineered.

### Anomalies

**Q: Why does init_array[1] = 0x400A70 point into exit_abort?**
✅ The bytes at 0x400a70 decode as SIMD instructions (`movi v6.4s, 4`; `movi v3.4s, 1`; `ldr q2, [...]`). This is vector literal data embedded in .text (SIMD constants for NEON), not executable code. The static analyzer incorrectly merged this data into `exit_abort`'s function boundary. init_array[1] pointing here is either: (a) a misread of .init_array bytes, or (b) a genuine but unusual init function entry that happens to overlap with SIMD constant data. ❓ Unresolved without runtime validation.

---

### Future Research (requires second binary or deeper analysis)

| # | Topic | Blocks |
|---|-------|--------|
| 2 | **Second Binary ABI**: mmap/relocate .mproj, DSB/ISB trampoline patching, I-cache coherency | Second binary |
| 7 | **Emit dispatch graph**: BR target tracing through decoder BBs (1000+ BBs) | Needs tooling |
| 20 | **Register bindings at join points**: Runtime incremental reconciliation vs offline whole-program | Second binary |
| 21 | **Hot/cold heuristics details**: Exact static analysis rules for `emit_cold_code` tiers 2-3 | Deep analysis of static_analyzer |
| 22 | **Page size 16KB impact**: Fragment alignment, boundary detection on 16KB Android | Configuration testing |
| 23 | **Extra symbols format**: ELF symtab, custom text, or DWARF? | Code tracing |
| — | **init_array[1] resolution**: Is 0x400A70 a real init function or data misread? | Runtime verification |
| — | **Cache relocation mechanism**: How runtime maps .mproj at correct base address | Second binary |

---

## Glossary of Key Strings & Their Locations

| String | Addr | Context |
|--------|------|---------|
| `"mproj_pretranslator"` | 0x471c30 | Error context (passed to panic_handler) |
| `"=== Mproj internal error ==="` | 0x472c80 | Panic message, constructed byte-by-byte |
| `"+d:l:p:Vfj:e:i:o:"` | — | getopt option string in main |
| `"Processing CFG node: %08x, flags = 0x%x"` | 0x4769a0 | cfg_processor log |
| `"%s: @{thumb32:%x:%x:%x}"` | — | translate_cfg debug |
| `"%s: @{thumb16:%x:%x:%x}"` | — | translate_cfg debug |
| `"Pretranslating %s ..."` | 0x472840 | Progress log |
| `"Signature matches. Source is unchanged. Will not re-trans..."` | 0x4728b0 | Cache hit log |
| `"Persistent code cache file is too large (%zu MB, maximum is 120 MB)"` | 0x4765f8 | Cache limit error |
| `"Created image %s for file %s"` | — | Cache write success |
| `"find ELF in APK: offset = %lx"` | 0x472970 | APK parser log |
| `"Error reading ELF program headers"` | — | ELF loader error |
| `"Error reading ELF section headers"` | — | ELF loader error |
| `"Error reading ELF (dynamic) symbol table"` | — | ELF loader error |
| `"invalid .relr item: index = %lx, offset = %x, address = %x"` | — | RELR relocation error |
| `"%s/mproj-pretranslator-%d-%s.log"` | 0x471f68 | Log file path template |
| `"%s/%lx_%x_%x_%lu_%lx_%lx.mproj"` | 0x476980 | Cache file naming (hash-based) |
| `build_fragment_hash_init` | 0x476a20 | Hash table init (92 refs) |
| `build_future_hash_init` | 0x476c40 | Future hash init |
| `dbt_translate` | 0x476cf8 | Translation entry point string |
| `dbt_mark_fragment_end` | 0x476be8 | Fragment boundary marker |
| `dbt_persist_create` | 0x476c98 | Persist cache creation |
| `calc_fragment_desc` | 0x476af8 | Compute fragment descriptor |
| `calc_reg_bindings` | 0x475fe0 | Compute register bindings for a fragment |
| `get_reg_bindings` | 0x473118 | Retrieve register bindings by index |
| `adjust_bindings_live` | 0x476bd0 | Adjust bindings using liveness analysis |
| `fragment_register` | 0x4784d8 | Register fragment in cache |
| `"fragment.id == i->desc.id"` | 0x476720 | Assert: fragment descriptor ID match |
| `"fragment.bindings_index == i->bindings_index"` | 0x476740 | Assert: register bindings match |
| `"fragment.prefix_len_instr == i->frag->prefix_len >> 2"` | 0x476770 | Assert: prefix length matches |
| `"fragment.code_offset_instr == i->code_offset >> 2"` | 0x4767a8 | Assert: code offset matches |
| `"Output file contains %zd fragments and %zd futures"` | 0x4768b8 | Cache file summary |
| `"Restarting current fragment due to self-loop"` | 0x478038 | Fragment self-loop detection |
| `"Eliminating fragment with no valid instructions"` | 0x478068 | Dead fragment elimination |
| `"Register bindings"` | 0x476938 | Cache file section header |
| `"Fragment cache full, truncating output file."` | 0x473c10 | Cache limit hit |
| `"Fragment truncated because it exceeded MAX_INSTR_PER_FRAGMENT"` | 0x477c60 | Per-fragment limit |
| `"Signature: pretranslator build id mismatch. Will re-translate."` | 0x471e60 | Build ID validation |
| `"Signature: signature size(%d) is too large"` | 0x471ea8 | Signature size error |
| `"Signature: pread - %s"` | 0x471ed8 | pread syscall error |
| `"Signature: crc block size(%d) is too large"` | 0x471f20 | CRC size error |
| `"find function entry in .init_array/.fini_array/.preinit_array"` | 0x473e90 | ELF init/fini discovery |
| `"Could not create CFG fragment memory pool"` | 0x473be0 | CFG pool error |
| `persist_future` | 0x476548 | Future persistence function |
| `verify_signature` | 0x4735c8 | Signature verification function |
| `try_guestmem_load` | 0x478540 | Guest memory reader |
| `process_relocations` | 0x478510 | ELF relocation processor |


