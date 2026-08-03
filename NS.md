# Next Stage: MVP to Pre-release

## Objective

Turn the current source-free MVP into a pre-release that can take an eligible
ARMv7 Android shared library, translate it without manual stage execution, emit
a structurally complete AArch64 shared library, and demonstrate that result
through repeatable loading and behavioral tests.

The pre-release is not defined by accepting every `.so`. It is defined by:

- correctly translating an explicit, useful eligibility class;
- rejecting everything outside that class with actionable evidence;
- producing an Android-loadable module rather than only a collection of linked
  functions;
- keeping layout decisions consistent across the module;
- making every accepted result reproducible and mechanically auditable.

Source, headers, debug information, and a matching AArch64 binary must remain
optional. The ARMv7 ELF is the production source of truth. Paired sample
libraries are test oracles only.

## Current baseline

The MVP already provides:

- one-command `armport run`;
- strict ELF32 ARM/Thumb extraction;
- relocation and PLT-backed call naming;
- deterministic translation lanes;
- lightweight argument-pointer origin tracing;
- shared layout planning with consistency checks;
- command and HTTP model adapters;
- content-addressed translation checkpoints;
- AArch64 assembly, ABI, structural, and layout checks;
- at most one semantic repair;
- normal shared-library linking;
- optional differential validation;
- constructed, CLI-level, and paired-sample oracle tests.

The supplied ARMv7 samples currently produce:

- 73 strictly extracted functions;
- 145 strict decode rejections;
- 24 direct-lane functions;
- 4 context-sensitive functions;
- 45 deliberately unsupported functions.

These numbers are a measurement baseline, not a target to inflate by accepting
ambiguous bytes.

## Pre-release definition

A pre-release run succeeds only when all of the following are true:

1. The input passes a source-free module eligibility scan.
2. Every required code region is decoded with exact boundaries.
3. Every required function is translated and verified.
4. Every pointer-bearing object used by translated code has a frozen outcome:
   `native_lp64`, `legacy_layout`, or `opaque`.
5. Required data, relocations, imports, exports, TLS, and initialization metadata
   are either reconstructed or proven absent.
6. Android Clang assembles and links the output.
7. ELF and dynamic-loader checks pass.
8. Configured exported-path or differential tests pass.
9. The run manifest contains enough information to reproduce the output.

`--allow-partial` remains a development facility and can never produce
pre-release status.

## Guiding decisions

- Remain source-free by default.
- Keep Capstone instruction details as the decode authority.
- Do not introduce a general-purpose decompiler or machine-semantics IR.
- Use small evidence records and dataflow facts instead of reconstructed C.
- Separate code translation from module/data reconstruction.
- Retry transport failures safely, but allow only one semantic repair.
- Prefer false rejection over silent layout or control-flow corruption.
- Keep whole-function translation as the normal path.
- Add region translation only for functions that have one frozen function-wide
  plan and safe region boundaries.
- Preserve the current provider-neutral JSON contract.

## Workstream 1: module inventory and eligibility

This is the first implementation task because it determines whether a translated
function set can become a real shared library.

Add an inventory pass before extraction that records:

- ELF type, EABI flags, and ARM attributes;
- executable, read-only, writable, BSS, TLS, init/fini, unwind, and dynamic
  sections;
- imported and exported symbols, binding, visibility, aliases, and versions;
- `DT_NEEDED`, SONAME, RPATH/RUNPATH, and Android-specific notes;
- all relocation types grouped by target section;
- PLT/GOT organization;
- constructors and destructors;
- presence of JNI exports or registration tables;
- architecture-specific data relocations;
- exception/unwind dependencies;
- whether writable globals contain pointer relocations;
- whether any required symbol has an uncertain definition.

Produce `module_inventory.json` and one eligibility result:

- `eligible_native`
- `eligible_with_legacy_data`
- `unsupported_module`

Initial `eligible_native` requirements:

- no C++ exception translation;
- no unresolved executable regions;
- no unsupported TLS model;
- no unresolved init/fini target;
- all required data relocations can be recreated symbolically;
- all exported entry points are translated;
- all internal calls resolve to translated code or imports.

The eligibility report must list exact blocking sections, relocations, and
symbols. It must not reduce a module-level blocker to a generic function
failure.

## Workstream 2: evidence-backed decode coverage

The largest measured coverage loss comes from stripped functions whose symbol
ranges include literal pools, alignment bytes, or other non-code tails.
Linear disassembly correctly rejects them, but it is not the final extraction
strategy.

Implement conservative recursive traversal:

1. Seed entry points from non-empty function symbols and `.ARM.exidx`.
2. Decode reachable instructions from each seed.
3. Follow direct branches and fallthroughs.
4. Respect Thumb state, IT sequences, and instruction boundaries.
5. Record PC-relative literal references before classifying referenced bytes as
   data.
6. Recognize only documented ARM/Thumb alignment and padding encodings.
7. Require all remaining bytes in a function range to be explained as reachable
   code, referenced data, or proven padding.
8. Reject any unexplained hole or overlapping interpretation.

Add stable internal function identities for symbol-less but exact `.ARM.exidx`
or direct-call targets. Keep raw virtual addresses out of model packets.

Still reject:

- unresolved computed branches;
- unresolved jump tables;
- mixed interpretations of the same bytes;
- branches into literal data;
- Thumb state that cannot be established;
- function ranges inferred only from a “next plausible prologue.”

Coverage goal for the supplied corpus:

- materially improve strict extraction from the current 73 functions;
- explain every newly accepted byte range in extraction evidence;
- keep all malformed/truncated decode fixtures rejected;
- introduce no disagreement between repeated scans.

The exact percentage is secondary to zero ambiguous acceptances.

## Workstream 3: source-free module context

Expand the current lightweight analysis without reconstructing source types.

### Calls and signatures

- Build a complete direct call graph from functions, PLT slots, and exact hidden
  targets.
- Add a small built-in Android/Bionic import prototype registry.
- Parse conventional JNI export names.
- Recover `JNINativeMethod` registration entries when relocations make them
  exact.
- Allow user prototype JSON to override built-in evidence.
- Record signature provenance and confidence.

Unknown indirect calls remain unsupported unless a known table contract, such
as an exact JNI interface slot, resolves the prototype and target behavior.

### Pointer and size facts

Extend the current register-origin trace with bounded, explicit facts:

- allocator-return provenance;
- pointer copies and constant pointer adjustments;
- pointer values stored into or loaded from fixed offsets;
- size values passed to allocation and copy calls;
- pointer-array indexing;
- `size_t` and pointer-difference propagation;
- values truncated from a pointer-bearing register;
- allocation site to object-user relationships.

This is a small fact engine, not SSA or a semantics IR. Unsupported operations
kill a fact rather than invite a guess.

### Object-family clustering

Build an evidence graph using:

- shared allocation sites;
- common argument origins;
- shared globals;
- overlapping offset sets;
- call-graph proximity;
- values passed between functions;
- common copy/allocation sizes.

Each proposed family must retain its evidence edges. Layout planning should
receive related functions as a cluster and return one frozen family result.

## Workstream 4: layout migration hardening

Move from offset suggestions to a module-level layout ledger.

For every family, record:

- outcome: `native_lp64`, `legacy_layout`, or `opaque`;
- ARMv7 and AArch64 sizes and alignments;
- every observed field offset and access width;
- role, confidence, and evidence provenance;
- allocation and copy sites that must change;
- functions that consume each fact;
- unresolved contradictions.

Add deterministic checks for:

- pointer and `size_t` widening;
- pointer-array stride changing from four to eight;
- allocation multiplication and total-size changes;
- `memcpy`/`memmove` sizes involving migrated structures;
- field-order preservation and non-overlap;
- alignment and tail-padding changes;
- legacy-layout objects escaping a configured low-address arena;
- serialized or protocol fields being widened without evidence.

Automatic layout planning may freeze a fact only when the evidence contract is
complete. Otherwise, all dependent functions become `unsupported_layout`.

No pre-release run may combine contradictory layouts by selecting whichever
function translated first.

## Workstream 5: translation orchestration

Keep one primary whole-function call, then add production controls:

- prompt/contract version recorded per function;
- provider request and response archive;
- bounded request sizes and model timeouts;
- transport retries with idempotency keys;
- no automatic semantic retries beyond the existing repair;
- durable per-function state: pending, running, translated, verified, failed;
- bounded parallelism and clean interruption/resume;
- provider health and rate-limit diagnostics;
- optional retrieved examples through a narrow adapter;
- token and instruction-size estimates before submission.

### Large-function fallback

Implement only after whole-function paths are stable:

1. Request one function-wide control/data/layout plan.
2. Freeze the plan.
3. Split only at safe CFG boundaries.
4. Translate regions using shared entry/exit register and flag contracts.
5. Assemble the complete function and verify cross-region edges.

Never split inside:

- Thumb IT sequences;
- flag producer/consumer chains;
- exclusive-access loops;
- stack setup or restoration;
- jump-table dispatch;
- exception cleanup.

Functions that cannot be split safely remain unsupported.

## Workstream 6: post-assembly verification

The pre-release verifier should inspect the assembled object, not rely primarily
on assembly text.

Use AArch64 disassembly and ELF relocations to build a small post-assembly CFG
and verify:

- every branch target and return path;
- stack delta at every instruction merge;
- 16-byte alignment at every call;
- callee-saved registers saved and restored on every relevant path;
- link register preservation;
- Android-reserved `x18` avoidance;
- pointer returns through `x0`;
- 32-bit scalar returns through `w0`;
- known floating-point return registers;
- pointer-bearing values not truncated before address use;
- direct call and relocation symbol sets;
- global and TLS reference sets;
- frozen field offsets and pointer-array strides;
- allocation and copy sizes tied to layout facts;
- no fixed source addresses;
- no unexpected writable/executable sections.

Warnings must be separated from release-blocking errors. Every release-blocking
checker needs:

- a stable diagnostic code;
- a focused passing test;
- a focused failing test;
- evidence that its false-positive boundary is understood.

The one-repair policy remains unchanged. Repair input receives only structured
diagnostics and frozen facts.

## Workstream 7: ELF data and dynamic-module reconstruction

This is the main step from “verified functions” to “loadable port.”

Create a deterministic module builder that:

- emits translated code objects;
- carries architecture-neutral constants safely;
- recreates writable globals and BSS;
- rebuilds supported pointer-bearing data using AArch64 relocations;
- rebuilds GOT/PLT references symbolically;
- preserves required imports and `DT_NEEDED`;
- preserves export binding and visibility;
- preserves or deliberately regenerates symbol versions;
- preserves SONAME where appropriate;
- recreates supported init/fini arrays;
- emits supported TLS objects and relocations;
- preserves required alignment;
- generates a linker version script or equivalent export policy;
- rejects any data relocation it cannot migrate.

Do not byte-copy ARMv7 data containing pointers or code addresses into the
AArch64 module. Architecture-neutral byte arrays, strings, serialized constants,
and numeric tables may be copied only after relocation and reference analysis.

Add post-link audits with `readelf`/ELF parsing:

- ELF64 AArch64 identity;
- expected exports and imports;
- no missing required internal symbol;
- no accidental exports;
- expected SONAME and dependencies;
- supported relocation types only;
- no text relocations;
- no executable stack;
- load segments have expected permissions;
- constructors and TLS metadata match the inventory plan.

## Workstream 8: validation ladder

Validation should be automatic whenever a suite is configured.

### Level 1: loader checks

- `dlopen` or Android loader-equivalent succeeds;
- every required export resolves;
- constructors complete without unexpected calls;
- dependencies resolve from the configured sysroot/runtime.

### Level 2: function differential tests

Use the existing runner contract to compare:

- return values;
- buffers;
- global writes;
- recorded external calls;
- stable error states.

Run the ARMv7 original under an emulator/device environment and the AArch64
output under an equivalent environment.

### Level 3: exported-path tests

Test stateful code through public entry points. Add fixtures for setup, repeated
calls, error paths, and teardown.

### Level 4: application integration

Load the translated library in one controlled sample application. Record loader
logs, resolved dependencies, and the first failing exported path.

The AArch64 sample pairs should continue to serve as oracles for:

- export/import set comparisons;
- known-good function-body ingestion;
- structural comparison;
- selected behavioral cases.

They must not be used as hidden production input.

## Workstream 9: release engineering

- Add a checked configuration file format for provider, toolchain, concurrency,
  prototypes, validation, and compatibility-arena settings.
- Record ARMport version, prompt contract version, dependency versions, Android
  NDK version, target API, input hash, and configuration hash.
- Make exit codes stable and document them.
- Add structured stage timings and counts.
- Add cancellation-safe atomic checkpoints.
- Add CI using Android NDK Clang, not only GNU AArch64 tools.
- Add dependency lock information.
- Add corpus regression summaries to CI.
- Add provider fault-injection tests: timeout, malformed JSON, duplicate reply,
  decline, and partial response.
- Add malformed ELF and decoder fuzz tests around symbol sizes, mapping symbols,
  literal pools, and relocations.
- Ensure logs and artifacts never contain provider secrets.

## Implementation order for the next session

### Progress recorded 2026-07-29

Milestone A is implemented:

- [x] `module_inventory.json` is emitted before model work.
- [x] Module eligibility uses stable, evidence-bearing blockers.
- [x] Imports, exports, aliases, versions, relocations, constructors, TLS,
  dynamic metadata, ARM attributes, JNI evidence, and unwind state are
  inventoried source-free.
- [x] Code coverage and required direct targets participate in the module gate.
- [x] Normal runs stop before analysis/model inference for unsupported modules.
- [x] `--allow-partial` is explicitly reported as `partial_linked` and never as
  pre-release output.
- [x] Focused constructed ELF fixtures and the supplied sample corpus validate
  the gate.

Milestone B is implemented:

- [x] `.ARM.exidx` entries, PREL31 relocations, compact/cantunwind/extab forms,
  cross-section executable targets, and exact sentinel handling are parsed.
- [x] Recursive traversal follows direct branches, calls, and fallthrough while
  preserving ARM/Thumb state and Thumb IT ownership.
- [x] Every accepted range has a non-overlapping ledger of reachable code,
  PC-relative or mapping-backed data, and recognized padding.
- [x] Exact symbol-less exidx/direct-call targets receive stable opaque
  identities without virtual addresses in model packets.
- [x] Malformed, truncated, unexplained-hole, and code/data-overlap fixtures
  remain rejected.
- [x] The supplied corpus was scanned twice with identical packet and rejection
  digests; `corpus-regression.json` stores the result.

The evidence-backed census accepts 777 functions: 182 named and 595 hidden.
This materially improves the former 73-function linear baseline. There are
1,402 rejected candidates, chiefly unwind-discovered entries whose Thumb state
cannot be proven. That count is intentionally larger and is not comparable to
the former 145 symbol-only rejections.

Milestone C is implemented:

- [x] A bounded Android/Bionic prototype registry is merged with conventional
  JNI export signatures, exact relocation-backed `JNINativeMethod` tables, and
  user overrides. Every signature retains provenance and confidence.
- [x] Register-origin analysis tracks arguments, allocator returns, fixed
  pointer adjustments, field loads/stores, pointer differences, allocation and
  copy sizes, indexed strides, direct-call argument transfer, and truncations.
  Unsupported operations kill facts and control-flow merges retain only
  identical facts.
- [x] Object candidates retain their evidence graph. Exact value transfer links
  families; equal offsets, shared globals, call proximity, and common sizes are
  retained as non-linking evidence rather than treated as types.
- [x] Layout ledger version 2 freezes fields, sizes, alignments, allocation
  sites, copy sites, strides, consumers, and contradictions together.
- [x] A deterministic cluster cannot be split across layouts or partly frozen.
  Native LP64 ledgers cannot omit dependent size/stride facts, contradict
  high-confidence roles, retain pointer truncations, or disagree with object
  size and alignment.
- [x] Every translated context-sensitive function must acknowledge the exact
  shared family ledger in its manifest; repair requests receive the same facts.
- [x] The complete automatic pipeline passes 76 tests, including source-free
  JNI registration recovery from the supplied graphics sample and the paired
  sample oracle path.

A full implementation audit after Milestone C also closed several cross-stage
fail-open cases:

- [x] Translation and layout caches now include prototype/JNI and module-planning
  context, while scan cache identity includes the input path.
- [x] Allocation-only, reallocation, copy-only, and proven truncation origins
  cannot bypass the shared ledger.
- [x] Interior-pointer transfers no longer merge unshifted layouts, and one
  shared allocation/copy site cannot receive contradictory target sizes.
- [x] Conditional calls, shifted register moves, comparisons, and stores follow
  conservative register-origin rules.
- [x] Bounded all-return-path summaries propagate proven internal pointer
  returns from factory functions to their callers without guessing scalar
  returns.
- [x] Legacy pointer layouts remain blocked until a real low-address arena
  exists.
- [x] ARM PLT and JNI relocation evidence is accepted only for recognized exact
  forms; duplicate local function names receive distinct packet identities and
  block normal module output until symbol rebuilding supports them.
- [x] Internal generated functions are global hidden, linked output replacement
  is atomic, and failed reruns remove the current stale output path.
- [x] `summary.json` exposes each release gate explicitly and cannot infer
  loader acceptance from a successful link.
- [x] Repeated supplied-corpus scans remain deterministic at 777 accepted and
  1,402 rejected candidates; the extraction digests were refreshed after
  preserving register-shift details.

Milestone D core implementation is now present:

- [x] Every assembled function is re-read as AArch64 ET_REL, disassembled with
  Capstone, and checked against its ELF relocations and exact function extent.
- [x] Object CFG checks enforce path-consistent stack depth, call alignment,
  callee-save/link-register restoration, restored tail-call state, Android x18
  avoidance, symbolic calls/globals, and absence of numeric memory addresses or
  extra allocated sections.
- [x] The module planner copies relocation-free constants/globals and BSS,
  widens exact relocated pointer tables, regenerates exact initializer arrays,
  preserves supported dynamic policy and dependency order, emits an exact
  export map, and rejects mixed or unresolved data.
- [x] Bounded ARM EABI memory/atexit and 32-bit C++ allocation imports have
  deterministic AAPCS64 shims and native symbol mappings.
- [x] Post-link auditing checks AArch64 identity, translated definitions,
  exports/imports, SONAME/dependencies/search paths, dynamic flags,
  relocations, constructors, TLS, W^X, text relocations, load alignment, and
  executable-stack policy.
- [x] A configured loader runner is invoked automatically and must prove
  loading, constructor completion, and export resolution.
- [x] The Milestone D exit gate passed on 2026-07-29. A source-free ARMv7
  Android ET_DYN with one exported function and one hidden init-array function
  was translated by one `armport run`, assembled and linked with Android NDK
  r29 Clang 21, passed object and post-link ELF audits, then was loaded by the
  real AOSP AArch64 Bionic `linker64`. The NDK-built native probe observed
  `dlopen` completion and resolved `add_one` with `dlsym`.
- [x] The gate exposed and fixed two bounded real-linker cases:
  symbol-less ARM `R_ARM_RELATIVE` initializer slots now resolve their exact
  addend target, and AArch64 `R_AARCH64_RELATIVE` initializer relocations are
  audited by their RELA addend.
- [x] Reproducible hashes, tool/runtime identities, and gate outcomes are stored
  in `milestone-d-exit-gate.json`. The ignored live run artifacts remain under
  `armport-out/milestone-d-gate/run3/`; an independent second run produced the
  identical output SHA-256.

Milestone E pre-release validation is now implemented:

- [x] Validation suites accept single exported calls or ordered stateful steps,
  reject non-exported symbols, and repeat complete cases on each architecture
  before cross-architecture comparison.
- [x] Loader, differential, and application runners must bind execution
  evidence to the requested architecture and exact library SHA-256; equal
  unproven JSON observations cannot satisfy a release gate.
- [x] A real ARMv7/AArch64 differential gate runs the source library through
  Android API-24 ARM Bionic under QEMU and the output through the AOSP AArch64
  Bionic linker. Two cases, each repeated twice, matched return values exactly.
- [x] The controlled AArch64 native application loads the translated module,
  completes its constructor, invokes a checked multi-call exported path,
  records dependency and runtime logs, and reports the first failing export.
- [x] The pipeline automatically relinks after the complete runtime ladder and
  requires identical output hashes. A configuration digest and all replay
  hashes are stored in `reproducibility.json`.
- [x] Every run publishes `compatibility-report.json` with the supported and
  rejected capability boundary, observed features, failure evidence, and
  validation ladder.
- [x] The ARM API-24 linker calls `personality()` during startup, which the
  container sandbox denies. The gate uses the audited
  `tools/patch_android24_linker.py` two-byte branch change to skip only that
  process-personality tuning path; the Bionic loader and shared libraries
  otherwise remain the official system-image binaries.
- [x] The Milestone E exit gate passed on 2026-07-29. One `armport run` reports
  `pre_release: true`, all eleven release gates pass, there are no failures,
  and the complete evidence is recorded in `milestone-e-exit-gate.json`.

Milestone F release operation hardening is now implemented:

- [x] `armport run INPUT --config PROFILE` loads one strict schema-versioned
  profile covering provider, analysis, translation, NDK toolchain, loader,
  differential, application, and reproducibility policy.
- [x] Profile paths resolve relative to the profile, unknown fields and wrong
  types fail closed, and HTTP credentials are referenced only by environment
  variable name.
- [x] Material CLI overrides remain available for development but explicitly
  fail the `release_profile` gate. Output location and forced cache refresh are
  the only non-material exceptions.
- [x] Every terminal pipeline result publishes `run-manifest.json`, binding
  input, output, effective configuration, generated artifacts, model adapter,
  Clang, companion linker, runtime runners/directories, dependency versions,
  contract versions, gates, and stage timings without copying provider command
  strings or endpoints.
- [x] Stable exit codes distinguish incomplete or partial results, invalid
  input/configuration, provider failures, toolchain/dependency failures, and
  filesystem failures. A diagnostic `partial_linked` result exits nonzero.
- [x] The complete regression suite passes 82 tests, including focused profile,
  secret-field, provenance, material-override, and exit-category cases.
- [x] The Milestone F exit gate passed on 2026-07-29 using only the ARMv7 input
  and one release profile on the command line. The real E validation ladder
  passed again, all thirteen release gates are true, and the output SHA-256 is
  unchanged.

Milestones A through F are complete for the explicit pre-release eligibility
fixture. Wider application/JNI coverage remains future compatibility expansion,
not a condition retroactively hidden inside these gates.

### Milestone A: establish the true module boundary

1. Add `module_inventory.json`.
2. Implement explicit module eligibility and blocking diagnostics.
3. Add export/import/version/relocation/constructor/TLS fixtures.
4. Make `armport run` stop before translation when the module cannot currently
   be reconstructed.

Exit gate: no run can report success for a function-only output that omits
required module state.

### Milestone B: recover safe stripped functions

1. Add `.ARM.exidx` entry parsing.
2. Implement recursive reachable-code traversal.
3. Add referenced literal-pool and proven-padding classification.
4. Add stable hidden-function identities.
5. Re-run the supplied sample census and store the regression report.

Exit gate: coverage improves with an explanation for every accepted byte and no
malformed fixture regresses.

### Milestone C: source-free context and layout ledger

1. Add Android import prototypes and JNI metadata.
2. Extend bounded pointer/size provenance.
3. Build evidence-based object-family clusters.
4. Freeze allocation, copy-size, stride, and field facts together.

Exit gate: related functions cannot disagree about an object layout or its
allocation size.

### Milestone D: object-level verification and module building

1. Inspect assembled AArch64 objects with Capstone and ELF relocations.
2. Harden path-sensitive ABI checks.
3. Rebuild supported constants, globals, imports, exports, and dynamic metadata;
   include deterministic lowering for ARM-only EABI helpers and 32-bit C++
   allocation symbols before import reconstruction.
4. Add post-link ELF audits.

Exit gate: one eligible sample output passes Android Clang, ELF audits, and
loader checks.

### Milestone E: pre-release validation

1. [x] Add repeatable exported-path cases.
2. [x] Run ARMv7/AArch64 differential validation.
3. [x] Run one controlled application integration.
4. [x] Publish a compatibility report containing supported and rejected features.

Exit gate: the same input and configuration reproduce the same verified output
and pass the complete validation ladder.

### Milestone F: reproducible release operation

1. [x] Add one strict release-profile format for all automatic pipeline inputs.
2. [x] Reject unknown profile state and expose material CLI overrides as a
   failed release gate.
3. [x] Publish secret-safe, hash-bound tool/runtime/artifact provenance and
   ordered stage timings.
4. [x] Define stable CLI exit semantics, including nonzero partial output.

Exit gate: the Milestone E fixture passes the complete real runtime ladder from
one config-only invocation and publishes a manifest that binds the exact output
to the exact profile, tools, runtimes, dependencies, and generated artifacts.

## Thought-experiment checks

Before accepting each implementation, test these competing explanations:

### A decoder stops before the symbol end

- The tail may be a literal pool.
- It may be alignment padding.
- The symbol size may include a neighboring fragment.
- Thumb state may be wrong.
- The bytes may be genuinely truncated.

Accept only when reachability, references, or documented padding prove one
interpretation. Do not label all undecodable tails as data.

### Several functions use offset 12

- They may share one object type.
- They may use unrelated objects with coincidentally equal offsets.
- One access may be a serialized field.
- One base may point into the middle of an object.

Cluster only when multiple evidence edges agree. Equal offsets alone are not a
type system.

### A four-byte field is used as an address

- It may be a pointer that must widen.
- It may be a serialized offset added to a base.
- It may be a handle or ID passed to a lookup.
- It may be a legacy low-address pointer.

Record how the value becomes an address before assigning `pointer`.

### Copying an original data section appears to work

- It may contain no relocations and be architecture-neutral.
- It may contain resolved ARMv7 pointers that happen to be low.
- It may contain function pointers.
- It may contain layout-dependent object templates.

Copy only after classifying all relocations and consumers.

### A generated function assembles

- It may still violate AAPCS64 on one return path.
- It may call the correct symbol with the wrong prototype.
- It may use an old field offset that happens to be valid.
- It may truncate a pointer and pass small-address tests.
- It may refer to module data that was never rebuilt.

Assembly success is only the first verification gate.

### The paired AArch64 sample differs from model output

- Both may be semantically valid optimizations.
- The model may be wrong.
- The samples may use different compiler flags.
- Their layouts or public ABI may differ.

Use the pair as behavioral and structural evidence, not an instruction-for-
instruction golden answer.

## Explicit non-goals for pre-release

- Universal C++ exception translation.
- Unresolved computed jumps or arbitrary jump tables.
- Full C/C++ type reconstruction.
- General source/library identification.
- Formal equivalence proofs.
- Dynamic binary translation.
- Arbitrary handwritten architecture-specific assembly.
- Neural ELF construction.
- Neural register allocation.
- Automatic acceptance of every sample function.

## Final pre-release acceptance checklist

- [x] Source-free module inventory and eligibility are complete.
- [x] No required code, data, symbol, or initialization state is silently omitted.
- [x] Strict extraction coverage improved with evidence.
- [x] Required direct and hidden calls resolve consistently.
- [x] Layout families, allocation sizes, copy sizes, and strides are frozen.
- [x] Every required function is translated or the module is rejected.
- [x] Android Clang assembles and links the module.
- [x] Object-level ABI and layout checks pass.
- [x] ELF dynamic metadata audits pass.
- [x] The library loads in the target environment.
- [x] Differential or exported-path tests pass.
- [x] One application integration path passes.
- [x] Re-running from the same inputs reproduces the result.
- [x] `--allow-partial` was not used.
- [x] One complete release profile drives the run without material CLI overrides.
- [x] Tool, runtime, dependency, artifact, contract, and timing provenance is
  published without copying configured provider credentials, commands, or
  endpoints.
