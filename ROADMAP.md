# ARMport roadmap

## The direction

The pre-release proved that the full journey can work: inspect an ARMv7 Android
library, translate it, rebuild the module, link it, load it, test it, and keep a
reproducible record.

The next job is breadth. ARMport needs more than one way to translate code, a
cleaner answer for difficult runtime behavior, reliable target-library
selection, and a visual home for long-running projects.

The near-term compatibility path is Mproj-first. A validated cache is a required
translation input for this path, and runtime-dependent fragments are handled by
an explicit compatibility runtime instead of being discarded merely because
they are not standalone AAPCS64 functions. The same normalized execution
contract will later accept a Mproj-free ARM lifter as another producer.

This is the revised shape we are building toward:

```mermaid
flowchart LR
    A[ARMv7 library] --> B[Validate source and cache identity]
    M[Mproj cache] --> B
    B --> G[Normalize fragment graph and Mproj state]
    G --> C{Evidence tier}
    C --> N[Direct cached AArch64 execution]
    C --> R[Runtime-assisted fragment execution]
    C --> E[Differential emulation and guarded fallback]
    N --> D[Dynamic dispatcher and Future resolver]
    R --> D
    E --> D
    D --> V[Behavior, fault, and device validation]
    F[Future Mproj-free ARM lifter] -. same fragment contract .-> G
```

No execution method gets a private shortcut to release. Cached native code,
runtime-assisted code, emulation, future Mproj-free lifting, rules, and LLM
recovery all remain attributable and pass the checks appropriate to their
declared execution profile.

## A target, not a quota

The compatibility objective for large real APKs is now:

| Lane | Target | Near-term role |
| --- | ---: | --- |
| Mproj-backed executable coverage | at least 95% of required source instructions | Validated cached AArch64 fragments, dynamic Future resolution, runtime services, and guarded fallback |
| High-certainty standalone extraction | improve continuously, no near-term quota | Cache fragments that can be normalized into ordinary AAPCS64 code |
| Mproj-free execution | future path through the same normalized contract | Generic ARM lifting plus the same dispatcher, verifier, and behavioral gates |

The main measurement is **required ARMv7 source instructions with an executable
Mproj-backed path**, not parsed fragment count, source-PC attribution, number of
functions, or emitted AArch64 bytes. The current 99.0353% cache attribution is
valuable location evidence but does not satisfy this metric. The first target
is at least 95% executable coverage on the real corpus and paired APK; remaining
code stays visible and must have a declared fallback or exact failure.

Certainty and popularity are separate axes:

| Evidence tier | Meaning |
| --- | --- |
| E0 — rejected | Cache/source identity, bounds, state, decode, or runtime contract is inconsistent |
| E1 — structurally interpreted | Fragment, bindings, effects, exits, fault metadata, and source span are normalized generically |
| E2 — statically closed | Entry/exit and dependencies are complete enough for direct execution or standalone reuse |
| E3 — differentially validated | ARM source and cached AArch64 agree under boundary-state differential emulation across required paths |
| E4 — device validated | The cache-backed path passes controlled Android behavior, fault, lifecycle, and performance scenarios |

Popularity records static instruction mass, controlled-workload execution
frequency, fan-in/fan-out, and affected-library count. It determines engineering
order, never correctness or the stopping threshold. Work continues until the
95% executable target and release scenarios pass.

A user will be able to choose:

- automatic routing;
- any preferred order, such as rules → LLM → edge solver;
- a single method for the whole run;
- a selected set of methods; or
- a route override for one function or region.

Each method fills uncovered work. Verified work remains reusable unless the
input, facts, method version, target profile, or user choice changes.

## The shared handoff

Mixing methods inside one function is harder than placing their assembly next
to each other. They must agree about registers, flags, stack space, labels,
calls, and object layouts.

ARMport will introduce a small **function plan** before any method emits code.
It is a practical handoff sheet, not a general virtual machine or a large
decompiler IR.

```text
Function plan
  entry and return contract
  stack and saved-register plan
  basic blocks and safe region borders
  live registers and flags at each border
  symbolic calls and global references
  approved object-layout facts
  source instruction coverage map
```

Every translation method will return one or more region fragments with:

- the source range it covered;
- its entry and exit state;
- symbolic branch, call, and data references;
- the layout facts it used;
- generated assembly and source mapping; and
- assumptions or reasons it declined the work.

The composer will reject overlaps, gaps, stale facts, unsafe borders, and
conflicting state. Verification still happens on the complete assembled
function, because locally correct pieces can fail when joined.

## Milestones

Milestones A–F are complete for the current pre-release eligibility fixture.
The letters below continue that history. Dates will be added after the first
corpus measurement; coverage, not calendar guesses, should drive the order.

### G — Translation engine contract and honest measurements

Build the common track before adding more engines.

Progress recorded 2026-07-31:

- [x] A provider-neutral engine contract accepts a function plan and named
  region, then returns `translated`, `declined`, or `failed`.
- [x] The existing whole-function LLM path now runs as the first engine without
  changing its assembly payload.
- [x] Each function receives stable plan, region, and source-instruction IDs.
- [x] Ordered routes can continue after a decline. Release profiles and the CLI
  accept a route while old profiles keep the `llm` default.
- [x] Translation cache identity now includes the function plan, route, engine
  versions, target triple/style, layouts, prototypes, and related module facts.
- [x] Plans, per-instruction coverage, append-only events, engine totals, input
  and output digests, timing, reported usage/cost, and verification outcomes are
  published by normal pipeline runs.
- [x] Focused tests cover fallback routing, full instruction attribution,
  target-sensitive cache invalidation, append-only event IDs, and resume without
  repeating verified work.
- [x] The complete suite passes 106 tests after I completed and the focused
  edge solver in J landed.

Milestones G through J are complete. The default route remains `llm` for
compatibility; `rules`, safe mixed-region composition, and the focused `edge`
route are available when requested.

Work:

- Define one engine interface for rules, normal LLM, edge solver, and imported
  cache fragments.
- Let an engine accept a full function or a safe region and decline without
  turning that into a run failure.
- Add the function plan and a per-instruction coverage map.
- Record method, version, prompt/rule set, inputs, output digest, time, cost,
  and verification result for every attempt.
- Add route configuration without breaking existing release profiles.
- Key checkpoints by source bytes, analysis facts, target profile, engine
  version, and region contract.
- Publish append-only progress events as well as the current JSON snapshots.
  The later Web UI will consume these same events.

New artifacts:

```text
translation-plan.json
translation-coverage.jsonl
translation-events.jsonl
engine-summary.json
```

Done when:

- the current LLM path runs through the new interface with identical output;
- an interrupted mixed-method run resumes without repeating verified work;
- every accepted source instruction points to one engine result; and
- old configs still behave as before.

### H — The first deterministic rule engine

Start with the boring instructions. Boring is good: it is fast, cheap, and easy
to test.

Progress recorded 2026-07-31:

- [x] A built-in `rules` engine handles complete direct-lane functions through
  the same plan, cache, manifest, coverage, and verification path as `llm`.
- [x] Exact scalar rules now cover moves and constants, arithmetic,
  multiply/divide, bit operations and fields, shifts, common extensions and
  byte-order helpers, no-op, and ordinary returns.
- [x] Compare/test, local conditional/unconditional branches, CBZ/CBNZ, and
  simple loads/stores through unchanged prototype-proven pointers are covered.
- [x] `rules-only` works without a model provider when no shared-layout planning
  is needed; `rules,llm` falls through cleanly on a near match.
- [x] Declines publish stable `RULE_*` reason codes and per-rule instruction
  attribution. Known wide signatures decline instead of truncating AAPCS64
  values.
- [x] Tests prove byte-identical reruns, real AArch64 object acceptance, fallback
  behavior, local-control behavior, pointer-load behavior, and native execution
  in this AArch64 container.
- [x] A reusable coverage script measured five real ARMv7 samples: 12 of 777
  extracted functions are currently object-verified rules-only, while 94.02% of
  direct-lane instructions have an implemented mnemonic. The latter is an upper
  bound, not safe mixed-region coverage.
- [x] Add proven stack, direct-call, global-reference, and compiler-helper
  families. These deliberately require balanced regenerated frames, complete
  scalar call signatures, relocation-backed address pairs, or an approved ABI
  helper lowering.
- [x] Improve whole-function coverage and add region composition before calling
  H complete; the baseline is documented in `RULE_ENGINE_COVERAGE.md`.

Milestone H is complete. The measured whole-function count rose from 9 to 12
without relaxing verification. The first composition slice is implemented
under I and tested independently from pipeline routing.

First rule families:

- register moves and constant loads;
- integer add, subtract, compare, bit operations, and simple shifts;
- stack setup, stack cleanup, saved registers, and ordinary returns;
- simple loads and stores whose width and address are already known;
- direct branches and small conditional blocks;
- direct calls with a proven signature and symbolic target;
- common compiler helpers that already have an approved AArch64 mapping; and
- ARM/Thumb condition handling when the complete flag behavior is known.

Rules will be exact pattern matches. A near match is a decline, not a guess.
Every rule gets a positive test, a near-miss test, an object-level check, and a
behavior test. Generated code uses the same function plan and layout ledger as
the LLM path.

Growth order:

1. Translate complete easy functions.
2. Translate complete easy basic blocks.
3. Cover safe runs of instructions inside mixed blocks only after border-state
   checks are proven.
4. Add multi-instruction idioms one family at a time.

Done when:

- a useful corpus slice translates with `rules-only`;
- repeated runs produce byte-identical output;
- unsupported patterns carry clear reason codes; and
- the coverage report shows real rule share without lowering any release gate.

The 70% figure is a long-term stretch goal, not this milestone's exit gate.

### I — Safe mixing and flexible routing

Join translation methods without turning the function into a patchwork of
unspoken assumptions.

First slice recorded 2026-07-31:

- [x] Function plans contain stable, ordered composition-region IDs in addition
  to the safe whole-function fallback.
- [x] The initial planner finds canonical basic-block borders and excludes IT
  state, exclusive accesses, switch dispatch, and indirect control flow.
- [x] The rule engine can return an attributed region body under the same fixed
  register, stack, and NZCV boundary contract.
- [x] A strict composer rejects gaps, overlaps, reordered IDs, boundary-state
  drift, empty fragments, and function-level directives inside fragments.
- [x] A native AArch64 test composes one function from `rules` and a second
  fixture method, then assembles, object-checks, links, and executes it.
- [x] Let the pipeline attempt route engines per region and fall back to a whole
  function when composition is incomplete or less safe.
- [x] Persist region attempts and verified fragments so an interrupted mixed run
  resumes without repeating completed regions.
- [x] Extend shared boundary planning to proven frames, calls, pointer state,
  layout facts, and the remaining route methods.

Production-routing slice recorded 2026-07-31:

- Each proven region walks the configured route in order. A decline moves to
  the next method; an uncovered or rejected composition returns to the existing
  whole-function route.
- Region artifacts are keyed by the complete packet, plan, boundary contract,
  engine identity, module facts, target, and layouts. Corrupt, stale, failed,
  or superseded fragments are not reused.
- Final object verification marks every selected fragment `passed`, `failed`,
  or `superseded`. Coverage records the actual method and result for each source
  instruction in a mixed function.
- The integration test interrupts after its first saved region, resumes from
  that fragment, mixes `fixture` and `rules`, verifies the object, and produces
  a byte-identical shared library to a clean run.
- Boundary state v2 records a balanced frame ID, direct-call epoch, live
  pointer-register mapping, frozen-layout digest, and dead-NZCV guarantee.
  `rules`, `llm`, and `edge` all use the same region request and composer.

Work:

- Split only at proven control-flow borders with known live state.
- Give all methods the same labels, stack plan, symbol names, and layout facts.
- Let later methods fill gaps left by earlier methods.
- Support route orders such as `llm,rules`, `rules,edge`, or `mproj,rules,llm`.
- Support `rules-only`, `llm-only`, and other intentionally limited runs.
- Allow a whole-function result to replace a mixed plan when that is safer.
- Resolve competing results by explicit policy and verification evidence, never
  by completion time.
- Cache each region separately, then verify and cache the composed function.

Safe borders initially exclude:

- Thumb IT interiors;
- flag producer/consumer pairs;
- exclusive-access loops;
- unproven frames and any source stack data without an explicit slot plan;
- unresolved jump-table dispatch;
- fault-sensitive multi-access instructions; and
- exception cleanup.

Done when one test library uses at least two methods inside the same function,
resumes midway, and produces the same verified final library as a clean run.

Milestone I is complete. Its interrupted-run fixture meets that exit test.

### J — Focused edge-case solver

Add a separate, more capable LLM path for the small group of cases that remain
after ordinary translation.

The solver receives a compact case file:

- the whole function and the exact uncovered region;
- failed attempts and structured verifier messages;
- call signatures, control flow, layouts, imports, and target profile;
- behavior-test differences when available; and
- optional Mproj evidence when a matching cache was imported.

It may propose a region replacement, a whole-function replacement, a helper,
or a clear `unsupported` result. It may not relax a verifier, invent a library
symbol, or silently change a frozen layout.

Budgets stay bounded. One solver decision can receive one structured repair
round; anything still uncertain becomes a named compatibility gap and a future
regression fixture.

Implemented 2026-07-31:

- [x] Register `edge` as a normal full-function and region route engine.
- [x] Build a stable compact case file with the whole function, exact region,
  failed route attempts, prior verifier diagnostics, prototypes, control flow,
  layouts, imports, target, behavior differences, and optional Mproj evidence.
- [x] Accept only explicit region, function, helper, or `unsupported` decisions.
- [x] Allow one policy-repair round, then return a named failure or decline.
- [x] Reject invented external branch targets before assembly and keep normal
  assembly, ABI, object, link, loader, and behavior gates unchanged.
- [x] Record stable case IDs/digests, proposal kind, engine result, region
  attribution, verification status, timing, usage, and cost in normal artifacts.
- [x] Verify mixed `rules` + `edge` output and exercise repair and unsupported
  paths in the test suite.

Done when solver output is fully attributable, reproducible at the artifact
level, and subject to exactly the same release gates as rule and normal-LLM
output.

Milestone J is complete. The focused solver is intentionally a bounded route,
not a second chance to bypass a failed gate.

### K — Optional Mproj cache bridge

Mproj is a valuable reference, and it is also a different kind of system. Its
`.mproj` files hold a fragment hash index, translated fragments with binding
profile IDs, future edges, fault metadata, source identity, build identity, and
guest-memory assumptions.
Some fragments expect Mproj trampolines or runtime JIT help. They are not raw
drop-in function bodies.

The bridge will therefore be an adapter at the edge of ARMport:

```mermaid
flowchart LR
    S[ARMv7 input] --> P[Mproj pretranslator]
    P --> C[.mproj cache]
    C --> R[Read and validate]
    R --> N[Normalize fragments]
    N --> Q{Native and self-contained?}
    Q -- yes --> E[Engine fragment]
    Q -- no --> X[Evidence for another engine]
    E --> V[ARMport verification]
    X --> V
```

Work:

Milestone K completed 2026-07-31:

- [x] Run the bundled Linux AArch64 pretranslator natively on all five sample
  libraries and validate caches ranging from 11 to 7,146 fragments.
- [x] Add a bounds-checked MX64/v15 parser for identity, tables, fragments,
  futures, metadata links, code ranges, and build IDs.
- [x] Register the optional `mproj` full-function engine and expose rejected
  fragments as scoped evidence to later engines.
- [x] Check pretranslator ELF machine before launch and record source, cache,
  binary, version, parser, and fixed command-policy identity.
- [x] Disassemble every cache fragment and report runtime-state markers and exit
  shapes without treating parsed code as native-safe code.
- [x] Prove the narrow native path with corrupt-cache tests, normal object
  verification, a linked AArch64 `.so`, and native execution without Mproj.
- [x] Add a reusable corpus report in `tools/mproj_coverage.py`; the first real
  baseline is documented in `MPROJ_CACHE_COVERAGE.md`.
- [x] Audit generated cache structure against all five inputs: header offset
  `0x60` is the fragment hash table rather than a binding table; negative
  metadata offsets resolve to owning fragments; binding profile 0 uses the
  observed direct guest-register layout.
- [x] Add stable per-source-instruction attribution to independent validated
  binding-profile fragment spans, with named skip results for Futures and
  missing or invalid entries.
- [x] Audit cache/source pairs without assuming one-to-one representation: all
  2,739 in-function fragments land on decoded instruction boundaries, Futures
  remain opaque, and admitted leaves require a canonical semantic match.
- [x] Normalize the observed binding-0 PC, return, and NZCV bookkeeping only for
  straight self-contained leaves, leaving stack, call, dispatcher, and complex
  exit cases closed.
- [x] Classify every reachable exit and fixed-address dependency before
  admission: exact fragment/Future/runtime targets, indirect edges, calls,
  native versus guest stack/RAS state, cache-relative data, guest ELF ranges,
  helper-page addresses, and undecodable fragments all have fail-closed
  outcomes. Multi-fragment, stack-using, and calling bodies remain ineligible
  until Milestone L supplies a native AAPCS64 plan.

The initial attribution goal was met at 33,015 of 33,982 source instructions
(**97.1544%**) on five libraries. The expanded 15-library audit now attributes
226,258 of 228,462 (**99.0353%**) after fixing per-binding state tracking;
Futures remain skipped. Mproj may fuse, expand, reorder, or remove operations, so this
is cache-location evidence rather than instruction equivalence or a
native-safety claim. The deliberately narrow standalone path admits 25
instructions in 13 functions, of which 17
instructions in 10 functions currently pass object verification and linking
(**0.0500%** linked native coverage). The classifier covers all 7,636 fully
decoded fragment ranges; the other four are named undecodable blockers. This
closes Milestone K without widening native admission. Broader normalization is
Milestone L work.

- Accept an existing cache or optionally run the checked-in pretranslator that
  matches the host. The current AArch64 container uses the AArch64 build;
  x86_64 hosts use the x86_64 build.
- Check the binary's ELF machine before launch and never depend on transparent
  cross-architecture emulation.
- Record the exact Mproj binary hash, reported version, command policy, source
  hash, cache hash, and parser version.
- Begin with the documented `MX64` version 15 format, while treating the three
  reverse-engineering documents as leads that must be checked against generated
  files.
- Validate bounds, counts, alignment, source identity, and cache identity before
  reading fragment data.
- Recover source ranges, ARM/Thumb state, bindings, exits, futures, code, and
  metadata where the file proves them.
- Disassemble every AArch64 fragment and find Mproj-only trampolines, register
  conventions, fixed guest addresses, and unresolved future edges.
- Normalize only fragments whose entry/exit state can be expressed by the
  shared function plan.
- Feed non-portable fragments to other engines as reference evidence rather
  than linking them.
- Keep the Mproj dependency explicit and hash-bound. Mproj-backed compatibility
  profiles require a matching cache; a later Mproj-free profile will use the
  same engine contract without silently changing execution semantics.

This historical K gate remains satisfied by the narrow standalone fixture,
which proves that self-contained cache leaves can run without Mproj. It is not
the exit gate for the new compatibility path; Q-S below own general cached-body
execution, runtime state, and dynamic Futures.

Mproj-specific fields will stay inside the adapter. If Mproj is removed later,
the engine contract, checkpoints, reports, and UI will continue to work.

### L — Native answers to runtime edge cases

Mproj runs a 32-bit guest inside a managed 64-bit process. ARMport has a simpler
destination: a normal AArch64 shared library loaded by the normal AArch64
loader. We should use that difference instead of rebuilding a virtual machine.

| ARMv7 edge | Native ARMport approach |
| --- | --- |
| Indirect branch or call | Prove a target set or callback signature, emit native dispatch, otherwise ask the edge solver or stop |
| Jump table | Recognize bounded table shapes, rebuild a symbolic AArch64 table, verify every target |
| 32-bit pointer in data | Migrate the object to LP64 or place an explicit adapter at the boundary |
| Raw syscall | Lower a known call to Bionic/libc or a small reviewed helper; reject unknown calls |
| ARM kernel helper page | Replace a known helper with its native library/compiler equivalent |
| TLS access | Rebuild AArch64 TLS and translate the access against the new symbol |
| Exclusive/atomic sequence | Emit an AArch64 sequence with the same width and memory-order promise |
| Fault-sensitive multi-access instruction | Use a deterministic helper when partial effects matter, otherwise keep it outside eligibility |
| Signal or unwind behavior | Generate native unwind/signal-facing metadata for the supported case; do not fake an ARM32 program counter |
| Self-modifying or generated ARM code | Keep unsupported in the native AOT path |

Milestone L progress on 2026-07-31:

- [x] Stop misclassifying direct conditional branches as indirect PC writes.
- [x] Compose adjacent binding-0 fragments only when every intermediate edge
  is exact fallthrough to the next same-function entry.
- [x] Import paired 32-bit `LDREX`/`STREX` retry loops as native
  `LDXR`/`STXR` with the observed `DMB ISH` ordering, then assemble and run it.
- [x] Report a named native/helper/relocation/unsupported outcome for every L
  family without treating classification as admission.
- [x] Prove and emit bounded indirect calls, jump tables, TLS, reviewed
  syscall/helpers, selected fault-sensitive cases, and native unwind metadata.
  The admitted set is deliberately narrow: exact decoded source shapes plus an
  explicit target-profile signature/adapter approval. Generated call frames
  carry DWARF CFI, and object verification permits `BR`/`BLR` only for the
  recorded approved plan.

This completes Milestone L's bounded supported set. It does not approve the
unprofiled occurrences in the corpus: unproved variants, non-linear joins,
guest-stack/RAS state, and unknown syscall/helper contracts remain fail-closed
and move to compatibility expansion.

We do **not** plan to add a guest address space, instruction dispatcher, ptrace
supervisor, synthetic `/proc`, kernel compatibility module, or runtime JIT to
the normal output.

The difficult cases will move through three doors:

1. turn the behavior into ordinary native code;
2. add a small, reviewed native helper with a narrow contract; or
3. reject the library with exact evidence.

Done when the supported set includes tested indirect calls, jump tables, TLS,
atomics, and selected fault-sensitive instructions while the output remains a
standalone AArch64 library.

### M — Target-aware library and ABI resolution

An ARMv7 dependency is evidence of what the original library needed. It is not
a file we can pass to the AArch64 linker. OpenGL/EGL makes this especially
visible: names, paths, available symbols, loader behavior, and vendor libraries
can differ across architecture and Android versions.

Add a target profile with:

```text
source ABI            armeabi-v7a
target ABI            arm64-v8a
Android API level
NDK/sysroot identity
link-time library roots
runtime library roots
SONAME and symbol aliases
approved adapter shims
device/runtime validation identity
```

Resolution order:

1. exact AArch64 symbol in an approved target library;
2. reviewed SONAME or symbol alias;
3. generated or hand-written ABI adapter with a checked signature;
4. a clear unresolved-import blocker.

Work:

- [x] Define a strict target-profile schema covering both ABIs, Android API,
  library roots, aliases, approved adapter signatures, and validation identity.
- [x] Inspect every candidate library and reject the wrong ELF class or machine.
- [x] Resolve exact SONAMEs and reviewed aliases to one AArch64 candidate while
  recording target symbols, file hashes, and named unresolved results.
- [x] Wire target profiles and `dependency-resolution.json` through the complete
  release pipeline and configuration digest.
- [x] Build a logical dependency graph before choosing target files.
- [x] Add resolvers for Android system/NDK libraries, then EGL/OpenGL ES as the
  first architecture-sensitive family.
- [x] Link against the selected target stubs and test against the selected target
  runtime.
- [x] Keep source dependency, chosen target, reason, ABI notes, and file hash in
  `dependency-resolution.json`.
- [x] Make user overrides explicit, reviewable, and part of reproducibility.
- [x] Detect symbols whose name matches but whose calling contract does not.

Milestone M completed on 2026-07-31. Resolution now walks the logical direct
and transitive dependency graph, inspects both link-time and runtime candidates,
and accepts only little-endian ELF64 AArch64 files with the requested SONAME.
The selected paths and hashes feed linking, loader evidence, the configuration
digest, and the run manifest. Profile aliases and adapters enter the shared
import-lowering contract; explicit source/target signatures fail closed on a
calling-contract mismatch. The real ARMv7 `libjetcarstunts.so` EGL/GLES graph
is exercised against two profiles: the complete profile resolves only AArch64
libraries, while the incomplete profile stops at `libEGL.so` by name. A paired
AArch64 consumer audit now confirms that both `libjetcarstunts.so` and
`libtensorflowlite_jni_gms_client.so` retain exact `libEGL.so -> libEGL.so`
dependencies across ABIs. That corroborating consumer is never substituted for
the actual AArch64 EGL link stub or runtime provider. Stable NDK system
libraries now carry explicit family/link-name/minimum-API classification, with
EGL/GLES 1/2/3 symbol-provider fixtures and fail-closed API gating. The paired
SDL 1.2 libraries add a corpus-backed GLES 1 case: all 30 shared `gl*` imports
map only to the selected AArch64 `libGLESv1_CM.so` stub.

Done when the same ARMv7 graphics fixture can be planned against at least two
target profiles, chooses only AArch64 libraries, and either loads successfully
or stops at the exact missing dependency.

### N — Compatibility expansion and corpus feedback

Use real results to decide what deserves the next rule or helper.

Work:

- [x] Grow a rights-labeled local corpus across C, JNI, graphics, media, math,
  callbacks, stripped code, and compiler versions. The 24 paired binaries are
  hash-bound and target peers are corroboration only. Redistribution remains
  review-required. A generated TLS regression exists, while the manifest
  explicitly declares that a real TLS sample is still missing.
- [x] Store coverage by instruction family, engine, failure reason, source ABI,
  target profile, and validation level in normal compatibility reports and the
  strict multi-run corpus aggregate.
- [x] Admit SIMD/NEON, more jump-table forms, JNI tables/callbacks, variadic
  wrappers, unwind metadata, and C++ features only when each has a clear native
  plan. Existing bounded jump-table, callback, TLS, JNI-registration, and CFI
  cases retain positive/near-miss fixtures; observed 73-397 instruction NEON
  bodies, open variadics, and exception runtimes remain closed.
- [x] Turn every fixed edge case into a small regression fixture. Milestone N
  adds exact-decode reuse, bounded provenance propagation, checkpoint resume,
  dimension aggregation, route comparison, corpus rights/ABI auditing, and
  identity-mismatch regressions.
- [x] Compare cost, time, output size, verified attribution, and behavior across
  routing orders, but only for identical input hashes and target profiles.
- [x] Revisit the original 70/29/1 target after each corpus release. The
  expanded rules-only baseline is 351 of 21,231 functions and 672 of 850,761
  decoded instructions (0.0790%). This historical target was superseded on
  2026-08-01 by the 95% deterministic / at-most-5% LLM compatibility objective
  above; the measured baseline remains valid evidence of the starting point.

Milestone N completed on 2026-07-31. The expanded 24-pair corpus spans GCC 4.9
through Clang 18 and records both its labels and its legal uncertainty instead
of asserting redistribution rights. Corpus measurement now resumes atomically
per library and no longer repeats stable candidate decoding or unrelated
provenance traces. `compatibility-report.json` schema 2 carries all required
dimensions, while `tools/compatibility_corpus.py` derives route comparisons and
the then-current 70/29/1 mix from ordinary run directories. New reports will
also publish progress toward the 95/5 objective. No feature was admitted to
improve a rejection number: the newly observed NEON cases stay closed
because the real functions do not yet provide a small behavior-proof envelope.

Done when compatibility growth can be explained by passing behavior cases, not
just by a lower rejection count.

### O — Project service and Vue single-page dashboard

Progress recorded 2026-07-31:

- [x] Add `armport ui --workspace ...` with a loopback-only HTTP service and
  safe controls over workspace-contained jobs.
- [x] Reconstruct projects and stable run IDs directly from existing run
  artifacts without a persistent service database.
- [x] Expose versioned workspace, run, function, dependency, event, and
  allowlisted artifact APIs with workspace containment, path normalization,
  secret-shaped-field redaction, CSP, and no-store responses.
- [x] Replay append-only events as JSON and server-sent events. SSE honors both
  `after` and `Last-Event-ID`, emits original monotonic IDs, and follows new
  events without inventing state.
- [x] Ship an initial local Vue 3.5.40 dashboard and TypeScript source covering
  the run picker, pipeline, method mix, gates, function/instruction detail,
  dependencies, events, and artifact downloads. The Vue runtime is vendored
  with its MIT license, so the dashboard has no network dependency.
- [x] Add artifact-backed job lifecycle, process-group cancellation, and a safe
  resume action. Start accepts only workspace-relative input/config/output
  paths and constructs a fixed command; resume rechecks the recorded hashes.
- [x] Keep the application localhost-only. Remote access, authentication, and
  TLS were removed from scope on 2026-08-01; the normal local workflow has no
  login or certificate setup.
- [x] Add focused reconnect/reopen coverage: SSE cursor replay, event
  de-duplication, remembered run selection that is checked against disk, API
  reconstruction, and lifecycle/hash-change fixtures.
- [x] Make progress and problems first-class UI concepts. The expanded view
  includes live stage completion/timings, run controls, function/engine
  filters, reason aggregation, exact problematic instruction spans, declined
  attempts, annotated coverage lines, dependency choices, gates, events, and
  safe artifacts.
- [x] Replace raw path entry with content-addressed APK/SO and JSON uploads,
  automatic `runs/` allocation, and fixed `inputs/`, `configs/`, `runs/`, and
  `keys/` workspace directories.

Milestone O completed on 2026-08-01 as a localhost-first project surface. Run
directories remain authoritative: the service adds only `armport-job.json` and
append-only `project-events.jsonl` control artifacts beside the normal pipeline
artifacts. Browser storage remembers a selection but cannot invent a run.

Milestone G produced the translation event stream now consumed by the
dashboard. The files in the run directory remain the source of truth; browser
storage is never the only copy of project state.

Planned shape:

```mermaid
flowchart TB
    UI[Vue 3 + TypeScript single-page UI]
    API[Local ARMport project API]
    JOB[Pipeline worker]
    EVT[Append-only run events]
    ART[JSON reports and build artifacts]
    UI <-- REST + event stream --> API
    API --> JOB
    JOB --> EVT
    JOB --> ART
    API --> EVT
    API --> ART
```

The UI began read-only, then gained run controls after state recovery and
process-group cancellation became artifact-backed and testable.

One-page layout:

```text
┌─ Project / run picker ─ target ─ status ─ resume action ─┐
│ Scan ─ Plan ─ Rules ─ LLM ─ Edge ─ Link ─ Test   │
├─ actual method mix ─┬─ compatibility and blockers ─┤
│ >=95 deterministic    │ dependency + ABI graph          │
│ <=5 LLM recovery      │                                 │
├─ functions and regions ─┴─ selected item details ─┤
│ filters, attempts, diagnostics, source map, artifacts       │
├─ milestones ─ recent events ─ timings ─ provenance ─┤
└─ logs and safe actions                                      ┘
```

Architecture decisions to preserve now:

- Stable run, function, region, attempt, engine, target, and artifact IDs.
- Schema versions on snapshots and events.
- Append-only events plus rebuildable snapshots.
- Atomic checkpoints and explicit terminal states.
- Paths represented relative to the project root where possible.
- Secret values excluded from events, logs, manifests, and browser responses.
- The API reads existing run directories; it does not create a second state
  database that can disagree with them. A disposable search index is fine.
- Live updates use a simple server-sent event stream; reconnecting clients
  continue from the last event ID.
- `armport ui --workspace ...` serves the built Vue app and a versioned,
  localhost-only JSON API.

Dashboard views:

- pipeline progress and resume point;
- actual rules/LLM/edge/Mproj coverage beside the target mix;
- function and region status with exact failure reasons;
- dependency graph with ARMv7 source and AArch64 target choices;
- release gates, behavior results, timings, and reproducibility;
- roadmap progress linked to the fixtures that prove each item; and
- artifact download and comparison, with secrets and unsafe paths filtered.

Done when the browser can reopen an old workspace, reconstruct every run from
disk, follow a live run after reconnecting, and resume an interrupted run
without losing or inventing state. The focused implementation and fixtures now
cover those local guarantees.

### P — End-to-end APK workflow

Turn the per-library pipeline into an Android package workflow without treating
a ZIP rewrite as a release result.

Progress recorded 2026-08-01:

- [x] Add `armport apk INPUT.apk --config ... -o OUTPUT.apk` and the same path
  to localhost UI jobs when the selected input ends in `.apk`.
- [x] Inventory ZIP entries with duplicate, traversal, symlink, encryption,
  compression-method, expansion-ratio, entry-count, and total-size checks.
- [x] Inventory package/version/SDK/signing metadata with Androguard when the
  `armport[apk]` extra is installed. Keep strict ZIP handling independent of
  Androguard and report when the optional parser is absent.
- [x] Validate every source library as ELF32 ARM, preserve an existing valid
  ELF64 AArch64 peer by default, and run the normal release pipeline for each
  missing `arm64-v8a` peer in dependency order.
- [x] Require each translated library to be a normal pre-release ARMport result
  before it can enter the APK. A failed library produces an incomplete APK
  report and no requested output.
- [x] Rebuild the APK with its non-native contents intact, remove invalidated
  v1 signature records, add `lib/arm64-v8a/*.so`, then re-inventory every target
  library and verify its ELF architecture.
- [x] Discover `zipalign` and `apksigner` from `PATH`, `ANDROID_SDK_ROOT`,
  `ANDROID_HOME`, or standard SDK locations. Explicit command options remain
  overrides, not normal requirements.
- [x] Align before signing, verify the final signature with `apksigner`, check
  alignment again, never place passwords in reports, and support an explicitly
  diagnostic-only unsigned mode.
- [x] Emit `apk-inventory.json`, `apk-plan.json`, per-library run directories,
  `apk-report.json`, live job stages, and a dashboard-downloadable output APK.
- [x] Let fixed-command dashboard jobs read hash-bound APK signing/validation
  policy from the release config without sending password values through the
  browser or persisting them in job events.
- [x] Provision the pinned, SHA-256-verified public AOSP testkey pair as the
  default development identity unless config selects a keystore or PKCS#8/X.509
  pair. Testkey output is explicitly barred from the release-ready gate.
- [ ] Exercise the signed path with a real APK, SDK build-tools, signing key,
  and ARM64 device runner. Release readiness remains false until the runner
  returns complete install/launch evidence.

Milestone P is implemented but its real signed-device exit gate is still open.
The structural unsigned fixture is intentionally not counted as a release
result.

Done when a v7-only APK is rebuilt, aligned, signed, verified, installed on an
ARM64 Android target, and launched through a controlled scenario. The report
must state whether it used the Mproj-backed compatibility profile or the future
Mproj-free profile and bind every cache/runtime/kernel dependency by identity.

### Q — Generic Mproj fragment semantics and evidence tiers

Interpret Mproj output as a fragment execution system, not a collection of
manually approved ARM instruction idioms. Futures remain typed runtime edges,
while ordinary fragments, bindings, exits, fault metadata, and state transitions
enter one normalized graph.

Work:

- [x] Define a versioned `MprojFragmentIR` containing guest-PC/source spans,
  binding profile, generic AArch64 register/flag/memory effects, CFG exits,
  cache/runtime references, fault recovery, stack/RAS state, and Future edges.
- [x] Use a general AArch64 decoding/semantics backend to populate effects and
  control flow. Do not add one ARM-source instruction whitelist or one
  Mproj-emitted opcode subcase at a time; backend gaps are explicit semantic
  coverage defects with corpus-wide counts.
- [x] Normalize all fragment and Future records into the graph or one exact E0
  rejection. Preserve multiple binding profiles and shared-code aliases without
  assuming one-to-one source/cache instruction correspondence.
- [ ] Publish E0-E4 certainty, static source-instruction mass, controlled-run
  frequency, graph fan-in/fan-out, and library prevalence independently for
  every fragment and source span.
- [x] Count an instruction toward the 95% goal only when the graph provides an
  executable direct, runtime-assisted, or guarded fallback path. Parsing and
  attribution alone do not count.

Initial graph slice recorded 2026-08-09:

- All 16,889 FMOD and 49,453 MBExp fragment/Future records have versioned,
  producer-neutral records. The generic Capstone structural backend leaves 287
  and 1,621 records at E0 with exact defect counts; the rest are E1.
- Static source mass and graph fan-in/fan-out are separate frequency overlays.
  Controlled-run frequency remains explicitly unmeasured, so the fourth item
  stays open.
- E1 runtime-assisted path coverage is 43,399 / 44,191 (98.207780%) for FMOD
  and 508,405 / 521,461 (97.496265%) for MBExp. E0 spans and unresolved Futures
  are named gaps and are not credited. E3 and E4 remain zero.

Done when all observed fragment/Future records are normalized generically or
rejected for one exact structural reason, and the report gives an honest
executable-coverage denominator without per-idiom admission code.

### R — Mproj-backed dispatcher and dynamic Future resolution

Execute the validated cache as Mproj intended: cached AArch64 is the fast path,
and unresolved dynamic edges go through an explicit state-preserving resolver.

Work:

- [x] Establish the functional baseline with the pinned shipped Mproj runtime
  and matching caches on an ARM64 target. Treat it as the initial compatibility
  backend and behavioral oracle where its deployment terms permit; record its
  binary, kernel module, cache, configuration, and device identities.
- [x] Implement a dispatcher keyed by guest PC, ARM/Thumb state, and binding
  profile, using validated fragment/Future hash metadata rather than static
  compare/branch veneers for every observed target.
- [ ] Reproduce the Mproj entry/exit register convention, guest stack, RAS,
  flags, fault restart, helper/runtime prefix, callbacks, signals, and thread
  state as explicit runtime contracts. Hash-bind the runtime and any required
  kernel integration in release evidence.
- [x] Resolve a Future dynamically to an existing cached fragment when present;
  otherwise route it through a declared translator or emulator fallback and
  cache the resulting target under the same identity policy. Never jump to an
  unvalidated cache address.
- [x] Add boundary-state differential testing: run the original ARM block in an
  ARM emulator and the cached AArch64 fragment in an AArch64 emulator from the
  same guest registers, flags, and bounded memory, then compare architecturally
  observable state at every matched exit. Use generated states, recorded traces,
  path exploration, and negative mutations.
- [ ] Exercise syscalls, fault recovery, indirect calls, returns, nonzero
  bindings, multi-fragment joins, and Futures in signed Android scenarios.

Initial runtime slice recorded 2026-08-09:

- The pinned AArch64 v2.1.0 runtime loaded its identity-matched cache and ran a
  deterministic static ARM32 write/exit oracle twice with byte-identical
  evidence. The limited oracle does not validate compatibility ioctls or an
  Android lifecycle; those remain in the last R item.
- Exact dispatch tables cover 16,782 FMOD and 48,358 MBExp active fragments,
  with 107 and 1,095 typed Futures. Targets are artifact-relative and
  hash-bound; the API never returns an unchecked native address.
- The entry/exit state schema now covers r0-r14, CPSR/FPSCR/vector state,
  bounded memory, guest stack, RAS, TLS/signals/callbacks, and fault restart.
  Native register materialization, binding-bit decoding, signal frames, and
  fault-metadata decoding remain open, so the runtime-contract item is not
  checked off.
- A replayable differential case/comparison contract and negative mutation
  test exist. Both emulator runners, generated-state campaigns, trace replay,
  and path exploration remain open; no fragment is promoted to E3 yet.

Identity-bound E3 checkpoint recorded 2026-08-11:

- Real ARM32 and cached AArch64 Unicorn runners now compare exact matched exits
  under replayable generated states. Boundary projection owns integer NZCV,
  path-aware FPSCR.NZCV, FPCR/FPSR, and live vector state without record-specific
  exceptions. Decoded protection-transition scenarios exercise exact fault
  sites and restore permissions between cases.
- All 68 prior promotions were re-established under the frozen v6 suite. The
  three projection canaries pass 135/135, FMOD 11,765 visits all nine fault
  sites, and MBExp 486 visits all six while remaining lower tier for unvisited
  static paths.
- Identity-compatible merged evidence promotes 48 FMOD and 67 MBExp records.
  E3 is 3,557 / 44,191 (8.049150%) and 59,089 / 521,461 (11.331432%), or
  62,646 / 565,652 combined (11.075007%). E2 is 100%; E4 remains unclaimed.
- Six original/replay pairs, 66 artifacts, deterministic coverage regeneration,
  and 44,793 indexed campaign records validate. The largest next strata are
  runtime-private entry state and typed runtime/dynamic exits; those remain in
  the unchecked runtime-contract and Android work rather than being weakened.

NS3 expansion checkpoint recorded 2026-08-11:

- Runtime RAS and typed boundary contracts, exact marginal selection,
  progress/ETA reporting, engine-reuse cleanup, directed path states, and
  writable-ELF global initialization are implemented. Ordinary-250 v8 evidence
  is byte-identical and raises the exact planning result to 100,093 / 565,652
  E3 PCs (17.695155%).
- Latest lower-tier v12/v8 replay promotes 69/69 MBExp and 53/54 FMOD records.
  The only residual is FMOD 11,532's genuine CPSR carry-semantics disagreement;
  no missing lower-tier paths remain. Typed helper/RAS/prefix canaries are
  preserved as measured blockers, not ignored.
- The 100,093 result remains a planning checkpoint until ordinary/Future
  evidence is migrated to v12 and the final identity-compatible merge and full
  publication gates pass. The next architecture phase targets verification
  units, independent paired exits, directed state synthesis, runtime ABI
  contracts, and general semantic repair to cross 50% exact E3.

Done when the paired APK reaches at least 95% executable source-instruction
coverage through the Mproj-backed path, every remaining instruction has an
exact reason/fallback, and controlled device scenarios validate the dispatcher
and runtime rather than merely the cache parser.

### S — Confidence-scaled validation and the Mproj-free seam

Raise certainty across the complete 95% path and keep Mproj-specific decoding
behind an interface that a future source lifter can replace.

Work:

- [ ] Collect multiple identity-compatible caches and controlled execution
  traces to expand path coverage and frequency evidence. Observation raises
  testing priority and confidence but never overrides identity/state conflicts.
- [ ] Promote fragments from E1 through E4 only with explicit static,
  differential, and device evidence. Sample continuously from both popular and
  rare strata so high-frequency optimization cannot hide long-tail failures.
- [ ] Make differential emulation reproducible and scalable: deterministic
  seeds, state minimization on mismatch, source/cache/runtime hashes, bounded
  memory models, and replayable counterexamples in CI.
- [ ] Define a producer-neutral fragment-execution contract. The Mproj adapter
  supplies it now; a later Mproj-free ARM decoder/lifter must be able to supply
  the same guest effects, CFG, dynamic edges, and runtime calls without changing
  verification, reporting, or the dispatcher.
- [ ] Publish coverage by executable path and certainty tier, including the
  cumulative percentage at E2, E3, and E4, plus exact gaps to 95% and 100%.

Done when at least 95% of required source instructions have an E3 or stronger
Mproj-backed executable path, required device scenarios reach E4, and a
Mproj-free producer can be introduced behind the common contract without
redesigning the rest of ARMport.

### T — Exact stripped-code recovery and useful partial translation

Make the front end recover all code that has exact evidence, and stop treating
one module-level blocker as a reason not to translate independent safe work.
This milestone owns the indexed-PC/GOT fix, missing return forms,
relocation/initializer seeds, unique ARM/Thumb proof, bounded A32 jump tables,
and the partial-translation workflow as one coherent extraction-closure change.

Measured trigger from the 2026-08-01 APK run:

- `libfmodex.so` stopped before every translation engine with 873 accepted
  functions, 384 decode rejections, and 1,511 deduplicated module blockers.
- 691,156 bytes of its 767,320-byte `.text` remained outside accepted exact
  function ranges. The missing-export and unresolved-call totals are largely
  consequences of that incomplete code census, not independent root causes.
- 142 rejections come from treating indexed GOT accesses such as
  `LDR r3, [pc, r3]` as PC-relative literal loads. A read-only corrected scan
  raised accepted functions from 873 to 1,022 and reduced blockers to 1,262,
  proving that the fix is material but not sufficient.
- Of the original 154 indirect-control-flow decode failures, 12 are the return
  idiom `LDR pc, [sp], #imm`, six are A32 inline jump tables, and 133 are real
  table or vtable dispatches that must flow into U rather than being guessed.
- A read-only scan of the second APK library, `libMBExpMobile.so`, accepted
  3,497 functions and rejected 1,638; 1,257 of those lacked a unique ARM/Thumb
  entry-state proof. The APK workflow currently hides this evidence because it
  stops after the first required library.

Implementation checkpoint at the 2026-08-01 session boundary:

- Indexed-PC literal classification and the exact post-indexed stack-return
  form are implemented with positive and near-miss tests. The real
  `libfmodex.so` scan now accepts 1,034 functions, rejects 293, and records all
  12 stack-return proofs. Complete relocation-backed GOT lowering remains open.
- Translation, complete-module link, and APK release admission are separate.
  Partial runs publish verified assemblies/objects and
  `partial-translation-report.json`, but cannot emit a shared library. Layout
  candidates with no provider are frozen as unresolved so only their consumers
  decline.
- One real APK diagnostic reached both engines without repacking anything.
  `libfmodex.so` verified 14 of 24,586 recovered source instructions in eight
  objects; `libMBExpMobile.so` verified 27 of 495,643 in 13 objects. These low
  deterministic counts are now visible evidence for W rather than a hidden
  module-level failure.
- The same run exposed a scalability blocker. `libMBExpMobile.so` produced a
  153 MB function stream and 33.5 MB layout-candidate document; scan took 61 s,
  analysis took 285 s, and observed peak process RSS was about 3.3 GiB. This is
  too expensive for routine APK-wide convergence even though it completed.

Implementation checkpoint after the Milestone T scalability slice:

- Canonical function streams now have content-addressed indexes with per-record
  offsets and hashes. JSONL publication streams atomically, analyzed packets are
  read lazily by later stages, verification uses indexed lookup, and parallel
  translation keeps a bounded packet window instead of submitting the entire
  corpus at once. Corrupt or stale packet/index pairs fail their digest checks.
- Layout relation construction now uses deterministic global, call, allocation,
  and copy-size inverted indexes instead of unconditional candidate-pair scans.
  Full provenance event trees are released once their compact summary and
  layout-relevant subset have been fixed.
- `analysis-checkpoint.json` is hash-bound to the packet stream, inventory,
  prototypes, analysis settings, and every resulting artifact. An identical or
  interrupted run can reuse completed analysis; a changed or damaged artifact
  is recomputed. `pipeline-scalability.json` records stage CPU/wall time, process
  high-water RSS, artifact sizes and hashes, packet/index identities, worker
  count, and cache reuse.
- A cold real `libMBExpMobile.so` run preserved the prior semantic result of
  3,497 extracted functions and 27 verified source instructions. Analysis fell
  from 285 s to 19.8 s; the complete cold diagnostic took about 142 s. A warm
  checkpointed run took about 65 s and peaked at 948 MB. Cold peak RSS remained
  3.61 GiB because the fast discovery cache retains Capstone decode objects;
  memory reduction is not worth a second full decode while iteration speed is
  acceptable. Keep measuring it and revisit only for OOM or nonlinear growth.
- Exact rule lowering now consumes the extraction proof for the paired
  pre-indexed LR store and post-indexed `LDR pc, [sp], #imm` return envelope,
  regenerates a 16-byte AAPCS64 frame, and declines when the proof is missing or
  inconsistent. Broader conditional/equivalent stack-return families remain
  open.
- The scalability work is useful but not complete: stable function-ID shards,
  per-shard scan/translation checkpoints, canonical shard merge, and the doubled
  corpus/one-versus-four-worker equivalence benchmark still remain.

Implementation checkpoint after the relocation and entry-seed slice:

- Extraction now retains a typed address-space relocation catalog instead of
  discarding symbol-less dynamic relocations. The exact A32 literal-offset plus
  indexed-PC load pair is admitted only across an uninterrupted fall-through
  path, with the architectural PC rule, owned four-byte literal, GOT section,
  relocation type, and final symbol all proved. On the expanded real
  `libfmodex.so` scan, 141 pairs are canonical symbolic references; raw ARM
  addresses and GOT displacements do not enter generated AArch64.
- Rule engine v5 consumes that proof as one composite operation, drops the ARM
  offset literal, and emits `ADRP` plus symbolic `:lo12:` address formation.
  It independently checks the instruction/evidence shape and declines when the
  relocation fact is missing or changed. On the original 1,034-function
  candidate set, 105 functions moved past the generic embedded-data rejection
  into their true next blocker even before any additional entry was seeded.
- `.preinit_array`, `.init_array`, `.fini_array`, GOT, and relocated data slots
  now seed an internal code entry only when an exact supported relocation
  resolves into a non-PLT executable section. Every seed records its source and
  confidence class. `entry-evidence.jsonl` publishes accepted and rejected
  entry proofs in canonical order, and the pipeline scan-state version was
  advanced so older packet caches cannot mask the new census.
- The real library has 1,425 relocated code-pointer slots resolving to 870
  unique executable targets. The final read-only scan gives all 870 stable
  entry records: 585 accepted and 285 locally rejected with their exact reason.
  Accepted functions rose from 1,034 to 1,374, recovered instructions from
  24,586 to 33,785, and unowned `.text` fell from 691,156 to 630,380 bytes.
  Rejections rose from 293 to 496 because previously invisible candidates are
  now counted; 304 terminate in unresolved indirect control flow and 183 still
  have an unexplained range. This is denominator growth, not a compatibility
  regression.
- A production-shaped partial run over the expanded census completed in about
  14.0 seconds at a 403 MB process high-water mark. It verified 112 source
  instructions in 61 objects, up from 14 instructions in eight objects, while
  complete-module admission remained blocked and no `.so` was emitted. The
  module blocker total also rose from 1,219 to 1,517 because the newly exposed
  rejected entries and coverage gaps are now reported rather than hidden.
- Remaining T front-end work at that checkpoint was narrower and measurable:
  anonymous relocation targets that lack a rebuildable symbol, unique
  ARM/Thumb dual decode, global executable ownership/shared tails, bounded A32
  jump tables, and conditional/equivalent stack-return families. Relocated
  targets inside a sized function remain rejected multi-entry evidence until
  the multi-entry ownership contract is implemented.

Retired checkpoint: decoder-selected entry state and A32 table recovery:

- This checkpoint previously admitted a genuinely unknown entry when exactly
  one complete ARM/Thumb decode succeeded. That policy is superseded: Capstone
  confirms a mode only after independent state evidence exists. Linked EHABI
  PREL31 entries prove boundaries but do not carry ARM/Thumb state; both-valid,
  one-valid, and both-invalid decoder outcomes now contribute no state proof or
  discovered targets. Conflicting exact sources still quarantine the candidate.
- On `libfmodex.so`, unique mode proof admits two ARM entries and recovers 319
  additional instructions. One residual unknown entry fails both modes. On
  `libMBExpMobile.so`, 423 roots have a unique proof (414 ARM and nine Thumb),
  and their newly visible direct-call graph raises the census from 3,497 to
  4,564 accepted functions and from 495,643 to 523,251 instructions. Another
  392 entries fail both modes; no ambiguous dual decode is admitted.
- The exact A32 `CMP index,#max` plus adjacent
  `ADDls pc,pc,index,LSL #2` family is now recovered only when every fixed-width
  table entry is an unconditional in-range A32 branch veneer and no alternate
  edge enters the compare, dispatcher, default path, or veneer range. An
  out-of-range veneer and an alternate-entry shape remain local rejections.
- The combined real `libfmodex.so` scan now accepts 1,416 functions and 43,336
  instructions while rejecting 481 candidates. It proves 19 A32 tables across
  14 functions with 166 bounded entries; three lookalikes remain rejected for
  alternate entry edges. Unresolved-indirect rejections fall from 304 to 281.
  All other computed branches remain unsupported.
- Rule engine v6 consumes the exact table composite, preserves the source CMP
  flags, and emits a symbolic AArch64 direct-branch veneer table selected by one
  `BR`. Default and case destinations remain local symbolic labels; no source
  address enters the output. Object verification permits that `BR` only for the
  built-in rules engine and only when its recorded source-proof digest exactly
  matches the packet's extraction evidence. Changing one bound or target fact
  makes verification fail closed.
- A production-shaped rules-only FMOD run completed in about 16.6 seconds at a
  504 MB high-water mark. It kept the honest partial result: 1,416 extracted
  functions, 43,336 source instructions, 481 rejected candidates, 1,495 module
  blockers, no linked `.so`, and no pre-release result. Verified output remains
  112 source instructions in 61 objects because the 14 newly recovered table
  functions encounter later signature, stack, layout, or scalar-rule blockers.
  The table work therefore expands exact recovery and removes one translation
  barrier without claiming a verified-coverage increase that did not occur.
- Scan cache schema 8 prevents pre-proof packets from being reused, and entry
  evidence schema 2 carries the selected dual-mode proof or the exact ambiguity
  record. Forty focused extraction/rule tests pass, including one-mode-only,
  both-modes-valid, conflicting-state, bounded-table, out-of-range-table,
  verified AArch64 lowering, and proof-digest tampering cases.

Remaining T work is ordered by coverage leverage and proof dependency:

1. Recover quarantined ARM/Thumb states only from independent evidence: symbol
   or mapping state, relocated pointers, incoming interworking edges, or a
   hash-bound Mproj guest-PC record. Never restore the retired successful-decode
   heuristic. Publish the new complete denominator before U.
2. Finish stable function-ID scan/translation shards and canonical shard merge
   where they improve iteration time, but do not delay semantic ownership work
   while the current two-library runtime remains operationally acceptable.

Measurement discipline for the rest of T:

- After every substantial compatibility slice, rerun both `libfmodex.so` and
  `libMBExpMobile.so` through extraction, ownership census, and rules-only
  object verification. Report accepted functions/instructions, rejected
  candidates, exact/rejected/unowned executable bytes, and verified
  objects/instructions with deltas from the preceding checkpoint. A slice is
  not recorded as a coverage improvement when it only changes the denominator
  or exposes a later blocker.

Milestone T completion checklist:

- [x] Separate per-function translation, complete-module link, and APK release
  admission. Partial runs publish verified `.S`/`.o` evidence but cannot emit a
  shared library, pre-release result, or repacked APK.
- [x] Publish the complete executable-ownership denominator, canonical entry
  evidence, exact PIC/GOT references, initializer/relocated-pointer seeds,
  bounded A32 tables, and independent ARM/Thumb decoder contracts.
- [x] Lower exact shared suffixes, multi-entry groups, stateful internal joins,
  and same-address aliases once, with plan-bound native symbols and object
  verification.
- [x] Prove and lower ordinary `POP`, post-indexed `LDR pc`, conditional return,
  and single-slot `LDMIA sp!, {pc}` families. Multi-register unwind/context
  restores are explicitly not ordinary returns and move to V.
- [x] Give every anonymous direct target one rebuildable section/offset/mode
  identity. Bind accepted interior targets to a typed ownership entry or
  stateful join; an emitted `sub_*`, `hidden_*`, call target, entry record, and
  module symbol must never disagree about the same source address. Proved clean
  entries and all 215 MBExp legacy-helper references are normalized; unproved
  tails remain typed `stateful_code_fragment` evidence. The paired scan has no
  `sub_*` calls and no fragment without a stable identity.
- [x] Add the optional hash-bound Mproj guest-PC ISA-state bridge. It may admit
  a quarantined entry only when source library identity, section/offset,
  instruction boundary, ARM/Thumb bit, and cache evidence all agree; absence or
  disagreement leaves the entry rejected without changing the decoder policy.
  The bridge consumes only indexed fragment IDs at an existing extraction
  boundary, never Futures or cache-code decode, and publishes its complete
  source/cache/entry digest chain in `mproj-isa-state.json` and entry evidence.
- [x] Implement stable function-ID scan/analysis/translation shards,
  per-shard checkpoints, interrupted-run resume, and canonical merge. One and
  four workers must produce identical packet, ownership, entry, plan, coverage,
  and blocker digests.
  The fixed 16-shard contract, checkpoints, early scan state, canonical-order
  streams, merge manifests, and interrupted fixture are implemented. Stable
  structural Capstone operand records removed the WMMX process-address leak.
  The final real current-contract j1/j4 semantic identities, blocker digests,
  and complete shard/generated/manifest/object trees match for both libraries.
- [x] Pass the doubled-corpus scalability check (no more than 2.3x CPU and no
  nonlinear memory growth) and the warm two-library memory bound. Record cold
  peak RSS without allowing cache speedups to hide semantic drift.
  The 2,048/4,096-function check is 1.961892x CPU and 1.843757x RSS with an
  identical semantic prefix. The final warm pair peaks at 1,435,578,368 bytes;
  original cold j4 peaks of 601,870,336 and 4,341,690,368 bytes remain recorded.
- [x] Run the final paired rules-only FMOD/MBExp checkpoint and publish all
  accepted/physical/unique/rejected, exact/rejected/unowned byte, verified
  object/instruction, blocker, timing, and peak-memory deltas. Confirm again
  that partial output contains no `.so`.
  `PROGRESS.md` records the paired cache/no-cache table and timing/memory data.
  Both retained partial artifact trees contain no shared object.
- [x] Re-run every T positive and one-fact-missing near miss, two identical
  scans, and the interrupted-resume test. When all boxes above pass, freeze the
  T schemas and hand remaining vtables/data to U, runtime context transfer to V,
  and deterministic instruction-family coverage to W.
  All 216 Python tests, the browser-state test, compile checks, and whitespace
  checks pass. T freezes scan schema 20, decoder contract 3, analysis contract
  2, and function-shard contract 1.

Implementation checkpoint after direct-tail, old-A32 call, and return closure:

- External direct branches now publish typed entry-compatible versus
  shared/cold evidence. Canonical balanced epilogues record their saved-register
  and local-stack proof; interior destinations cannot split an existing exact
  owner. Genuine ownership gaps retain deterministic anonymous identities.
- The bounded A32 `MOV lr, pc; B` call family requires a proved continuation.
  Inline helper data and owner-boundary pairs are explicit near misses, avoiding
  the 111-function MBExp regression seen during development.
- Rule engine v16 adds exact predication, labelled-compare and observed
  `ADDS`/`SUBS` flag provenance, multiple matching frame exits, conditional
  `POP {...,pc}` / `BX lr`, and predicated `MOVW`/`MOVT`.
- The paired v16 checkpoint is 1,452 functions / 44,451 instructions / 62
  verified objects for FMOD and 4,579 / 531,159 / 48 for MBExp. Full byte and
  verified-instruction figures are recorded in `PROGRESS.md`; neither partial
  run linked a library.

Implementation checkpoint after ownership-group native lowering:

- A hash-bound native ownership plan now consumes the global ledger. Exact
  wrapper prefixes branch to one canonical shared-suffix object, and their
  overlapped instructions are removed from duplicate translation attribution.
- Rule v17 emits exact internal `STT_FUNC` entries and object verification seeds
  an independent clean ABI path at each entry. Changed plan/entry evidence fails
  before object admission.
- FMOD lowers all four multi-entry groups and four of five shared-tail groups.
  This verifies four additional wrapper objects and 13 instructions, removes
  eight module blockers, and reduces its unique translation denominator by 281
  duplicate instruction records. MBExp has no overlap groups and is unchanged.
- The remaining `__aeabi_ul2f` / `__aeabi_l2f` group branches into a stateful
  internal join. It remains unresolved until the group can be emitted and
  verified as one object with an explicit incoming register-state contract.
  Full paired figures are in `PROGRESS.md`.

Implementation checkpoint after decoder trust-boundary hardening:

- ARM32 Capstone calls now require an independently proved ARM/Thumb state,
  little-endian ELF, an executable section, ISA-specific entry alignment, and
  exact mapping-symbol boundaries. AEABI architecture/profile features and the
  recursive-reachability/code-ownership policy are recorded in each accepted
  decoder contract; analysis rejects tampering.
- Mproj and generated-object A64 decoders require aligned extents and contiguous
  four-byte instructions before interpreting bytes. A successful decode is not
  treated as code, reachability, entry-state, or function-boundary evidence.
- The paired rules-only census deliberately retracts the old heuristic: FMOD is
  1,451 functions / 44,143 unique planned instructions / 66 verified objects;
  MBExpMobile is 4,149 / 520,977 / 45. Exact byte and verified-instruction
  figures and deltas are in `PROGRESS.md`. The 430 MBExp functions now
  quarantined need an independent state source, with hash-bound Mproj guest IDs
  the most promising optional evidence path.

Implementation checkpoint after stateful joins and exact aliases:

- Native ownership-plan schema 2 represents a stateful shared join with exact
  CFG-derived live-in registers and flag state. Rule v18 emits it as a hidden
  interior `STT_NOTYPE` label, and verification checks the typed incoming edge
  without inventing an ABI-clean function entry.
- Same-address function aliases share the primary body and exact ELF extent.
  FMOD plans 30 of 37 alias groups; its seven unresolved groups have no accepted
  primary body. MBExp plans all 64 body-backed groups, while two export-policy
  cases remain explicit module diagnostics.
- ARM register-controlled shifts retain architectural register identities and
  lower with exact A32 count saturation and observed carry semantics. Scratch
  registers do not collide with mapped `ip` or Android's reserved `x18`.
- Paired rule-v18 measurement verifies 70 objects / 179 instructions for FMOD
  and 45 / 84 for MBExp, with no verified loss. Module blockers fall to 1,161
  and 5,738. Full byte and denominator deltas are recorded in `PROGRESS.md`;
  neither partial run linked a library.

Implementation checkpoint after exact LDM return proof:

- Rule v19 adds a proof-bound `LDMIA sp!, {pc}` return equivalent and rejects a
  missing-writeback near miss. Arbitrary multi-register LDM-to-PC transfers no
  longer inherit return semantics from a successful decode.
- FMOD therefore quarantines `restore_core_regs`: -1 accepted function, -5
  instructions, and 20 exact-owned bytes, with no verified loss. MBExp is
  unchanged. Full paired figures and the explicit T completion checklist are
  in `PROGRESS.md` and this milestone section.

Implementation checkpoint after rebuildable entry and fragment identities:

- Proved legacy-call and transparent-tail targets can become typed entries
  inside sized owners. Entries in a shared wrapper suffix map to their exact
  canonical-owner instruction boundary and are emitted only once.
- FMOD recovers two functions / 57 instructions / 228 exact-owned bytes with no
  verified loss. MBExp normalizes 215 orphan `sub_text_337200` references to one
  deterministic rejected `hidden_*` entry and exact reason. All non-transparent
  tails carry typed fragment identities without becoming ABI entries.
- Full paired figures and artifact locations are recorded in `PROGRESS.md`;
  neither partial run linked a library.

Work:

- Split the current all-or-nothing module gate into three explicit gates:
  per-function/region translation admission, complete-module link admission,
  and APK release admission. A failed later gate may not erase work accepted by
  an earlier gate.
- Continue planning and translating every independently safe function or
  region when module data, another function, target dependencies, or release
  metadata remain unresolved. An unresolved import stays symbolic until the
  link gate; a function that consumes an unproved layout or target set declines
  locally with that exact reason.
- Give partial runs an explicit `partial_translation` status and publish real
  `.S`, `.o`, source maps, attempts, and verification results for accepted
  work. Never name a partial object set as a shared library, set `pre_release`,
  or place it in an APK.
- In APK diagnostic runs, scan and attempt all planned libraries even after an
  earlier library blocks release. Preserve dependency order in the report, but
  collect per-library instruction coverage and blockers instead of hiding later
  evidence behind the first failure.
- Make APK-wide recovery scale linearly enough for repeated convergence runs.
  Replace whole-corpus in-memory packet duplication with a content-addressed
  JSONL packet index and lazy per-function reads; keep compact instruction and
  relation summaries in memory. Build layout/call/global relationships through
  deterministic inverted indexes and sparse adjacency lists rather than
  all-function comparisons. Shard scan, analysis, and translation by stable
  function ID, checkpoint each shard, merge in canonical order, and resume only
  missing shards. Record stage CPU time, wall time, peak RSS, artifact bytes,
  packet counts, and cache/reuse counts so speedups cannot hide lost coverage.
  A doubled synthetic corpus must take no more than 2.3x CPU time without
  nonlinear memory growth. A warm real two-library diagnostic should stay below
  1.5 GiB peak RSS; a cold scan may retain its fast decode cache while it remains
  within the recorded development-host capacity. Both paths must produce
  byte-identical semantic artifacts at one and four workers.
- Fix literal recognition so `[pc, #imm]` and `[pc, Rm, shift]` are distinct.
  Recognize the complete A32/Thumb PIC and GOT idiom, compute its slot from the
  architectural pipeline PC, require relocation-backed target evidence, and
  canonicalize it as a symbolic global reference. A raw source address or GOT
  displacement may not survive into generated AArch64.
- Add exact return families including post-indexed `LDR pc, [sp], #imm`,
  conditional variants, and equivalent stack-restoring loads. Prove the stack
  delta and return ownership in the function plan; a general memory-to-PC load
  remains indirect control flow.
- Seed code discovery from sized and zero-sized symbols, direct calls,
  relocation-backed direct tail edges, `.ARM.exidx`, `.init_array`,
  `.fini_array`, relocated function-pointer slots, JNI registrations, callback
  tables, and proved vtable entries. Record the source and confidence class of
  every seed.
- Treat an external direct branch as a function entry only when AAPCS tail-call
  evidence is complete. Otherwise model it as a shared/cold fragment with its
  incoming register, flag, and stack state instead of inventing a function
  boundary.
- Replace `next entry point owns every intervening byte` with a global
  executable-ownership ledger. Recover reachable basic blocks, literal pools,
  jump-table data, alignment, shared tails, cold fragments, and multi-entry
  groups separately; reject only the ranges that remain genuinely unowned.
- Establish ARM/Thumb state from the symbol low bit, mapping symbols,
  interworking instruction semantics, relocation addends, incoming direct
  edges, and compatible EHABI evidence. When state is still unknown, decode
  both modes and accept only if exactly one produces a complete, nonoverlapping
  CFG consistent with every incoming edge and relocation. Ambiguous dual
  decodes remain rejected.
- Recognize bounded A32 jump-table families such as guarded
  `ADDls pc, pc, Rm, LSL #2` and relocation-backed
  `LDR pc, [pc, Rm, LSL #2]`. Require an exact dominating bound, entry width,
  table extent, default edge, target instruction boundaries, and ARM/Thumb
  state. Rebuild symbolic AArch64 dispatch and test one out-of-range target.
- Preserve multiple public entry names and internal entry labels without
  translating overlapping bytes twice. Publish aliases, thunks, and true
  multi-entry regions as different contracts.
- Count the complete denominator: proved instructions, proved embedded data,
  linker-owned code, ambiguous bytes, and rejected bytes. Unknown bytes may not
  disappear from the reported coverage percentage.

New or expanded artifacts:

```text
executable-ownership.json
entry-evidence.jsonl
partial-translation-report.json
apk-report.json: diagnostic_library_results[]
pipeline-scalability.json
```

Done when:

- the indexed-PC/GOT, stack-return, initializer, relocated-pointer,
  dual-mode-state, A32-table, shared-tail, and multi-entry fixtures each have a
  positive case and a one-fact-missing near miss;
- `libfmodex.so` has no false indexed-PC embedded-data rejection and every
  initializer/code-pointer target has a stable evidence record;
- both APK libraries reach translation engines in one diagnostic APK run and
  publish accepted instruction/object counts despite remaining module blockers;
- the scalability benchmark meets its relative-growth and real-APK memory
  bounds, interrupted runs resume at shard granularity, and changing worker
  count does not change packet, ownership, coverage, or blocker digests;
- two identical scans produce byte-identical ownership and entry-evidence
  artifacts; and
- every substantial T checkpoint publishes the paired `libfmodex.so` and
  `libMBExpMobile.so` recovery/ownership/native-coverage table described above;
  and
- a partial run still cannot produce a `.so`, a pre-release result, or a
  repacked APK.

### U — Typed object graph, vtables, and mixed relocated data

Use T's exact code and relocation census to migrate the module's pointer-bearing
state instead of requiring every data section to be either raw bytes or a pure
pointer array. This is the main native route for the real vtable dispatches in
`libfmodex.so`.

Work:

- Build one cross-library object-contract ledger for all libraries translated
  together. A structure shared by `libMBExpMobile.so` and `libfmodex.so` gets
  one source layout, one target layout, and one ABI boundary contract rather
  than two independent guesses.
- Derive layout constraints from relocation slots, load/store widths,
  constructor stores, address arithmetic, array strides, exported/imported
  signatures, RTTI/vtable symbols, callback registrations, and paired access
  patterns. Every fact keeps provenance and every contradiction blocks the
  affected object graph.
- Classify each allocated-data range as scalar bytes, strings, padding,
  relocated pointers, function pointers, vtable/RTTI records, arrays, or an
  explicitly opaque range. Allow mixed records and emit `.byte`, `.word`, and
  `.quad` fields with per-slot relocations rather than widening an entire
  section uniformly.
- Solve source-offset to target-offset maps under LP64. Widen proved pointers,
  preserve fixed-width scalars, recompute alignment and array strides, and
  rewrite every translated access and relocation addend through the frozen
  map. Reject a layout when more than one target arrangement satisfies the
  observed facts and the choice affects behavior.
- Recover vtable groups, address points, offset-to-top fields, RTTI links,
  virtual bases, method slots, covariant/adjustor thunks, and aliases from exact
  relocation and code-use evidence. Rebuild them with AArch64 function
  addresses and target pointer widths.
- Lower a virtual call or tail dispatch only when the receiver layout, vptr
  field, slot, target signature, this-adjustment, and closed native target set
  are proved. Emit ordinary `BLR`/`BR`; do not introduce a guest dispatcher.
- Apply the same typed graph to function-pointer registries, JNI method tables,
  audio callbacks, thread entry points, and plugin tables. Mutable or externally
  extensible target sets route to Q/R/X or remain unsupported.
- Reconstruct init/fini arrays after their targets translate, preserve order,
  and verify that every constructor observes the migrated layouts it was
  planned against.
- Add cross-DSO ABI checks for every imported function: integer width, enum
  width, floating arguments, aggregates, return convention, ownership, callback
  lifetime, and exception boundary.

Done when:

- `.data` and `.data.rel.ro` from `libfmodex.so` are represented by a complete
  mixed-data plan with no unexplained relocated slot;
- every table/vtable PC write observed by T has `native_direct`,
  `bounded_dispatch`, or a precise unresolved target-set/layout reason;
- positive and near-miss fixtures cover pointer widening, array stride changes,
  multiple inheritance adjustments, vtable aliases, callbacks, and a mutable
  open target set; and
- translated consumer/provider fixtures pass across a rebuilt AArch64 DSO
  boundary without a low-address guest arena.

### V — Native unwind, exceptions, compiler runtimes, and old Android ABI

Replace architecture-specific runtime machinery with native AArch64 contracts.
Do not spend translation coverage on carrying an ARM unwinder into the output.

Work:

- Classify `.ARM.exidx`/`.ARM.extab` entries as boundary evidence, cant-unwind,
  cleanup-only, or language-exception behavior. Keep the source tables as
  evidence; never copy them into the AArch64 ELF.
- Generate DWARF CFI from each translated frame plan and regenerate native
  cleanup/landing-pad metadata only when the source action, type, destructor,
  and resume edges are proved. Functions whose exception behavior is not
  reconstructed remain locally blocked.
- Substitute reviewed AArch64 compiler/runtime operations for ARM EABI helpers
  and the statically linked ARM `_Unwind_*` implementation. Preserve public
  aliases only when the target contract is actually compatible; ARM-private
  entry points are adapted at translated call sites rather than exported as
  fake native implementations.
- Add exact lowerings for `__aeabi_atexit`, destructor registration, stack
  canaries, division/conversion helpers, and other measured compiler families.
  Resolve old Bionic-private surfaces such as `__sF` by rewriting their proved
  uses to supported target APIs, not by inventing target symbols.
- Emit weak/global binding, visibility, SONAME, aliases, symbol versions, and
  constructor/destructor policy deliberately. Multiple names for one native
  body must remain one implementation with explicit ELF alias metadata.
- Build native exception behavior tests covering throw, catch, cleanup,
  rethrow, destructor ordering, unwinding through mixed translated functions,
  callbacks, and thread entry/exit. Include a near miss with an unknown landing
  pad or type record that still stops.

Done when the FMOD pair has a complete native plan for its initializer,
compiler-helper, alias, and unwind records; ordinary AArch64 unwinding crosses
translated frames in behavior tests; and no ARM EHABI runtime or table is
present in the output.

### W — Future Mproj-free deterministic convergence to at least 95%

Replace Mproj as the fragment producer without replacing the execution system.
The Mproj-free path must use a general ARM semantics/lifting backend to emit the
same producer-neutral graph used by Q-S. A mnemonic listed in a rule table is
not coverage; an instruction counts only when its execution path reaches the
declared evidence tier.

Work:

- Select a mature ARM semantics/lifting backend by measured A32, Thumb-1,
  Thumb-2, VFP, and NEON semantic coverage, licensing, determinism, and ability
  to expose flags, faults, memory effects, and indirect control flow. Do not
  recreate those semantics as ARMport opcode/subcase handlers.
- Emit the producer-neutral fragment contract from ARM source, including GPR,
  SIMD, NZCV, FPCR/FPSR, stack, pointer-layout, call, exception, fault, and
  dynamic-edge state. Backend-unsupported operations remain exact graph gaps.
- Reuse Q-S's dispatcher, runtime services, differential emulation, confidence
  promotion, reporting, and device scenarios. A Mproj-free mismatch must replay
  through the same minimized boundary-state case as a Mproj-backed mismatch.
- Use rules and reviewed helpers only as proved optimizations or precise repairs
  around the generic backend, with before/after coverage and semantic evidence;
  they are not the primary decoder or semantics implementation.
- Continuously compare Mproj-produced and Mproj-free graphs for the same source
  spans. Agreement is corroboration, not permission to merge conflicting state.
- Keep separate numbers for decoded, planned, generated, object-verified,
  E2, E3, E4, module-linked, and device-executed instructions. Only the
  appropriate evidence tier may be used in a release claim.

Done when the Mproj-free producer supplies E3-or-stronger execution for at least
95% of all required source instructions in each APK library, required device
scenarios reach E4, and the remaining graph gaps have replayable cases ready
for X or an explicit runtime fallback.

### X — Bounded LLM recovery of the residual five percent

Use normal LLM and the edge solver only after W exhausts deterministic work.
The five percent is a maximum routing budget, not permission for unsupported
code in a release result.

Work:

- Give the model T-V's exact function/region plan, CFG, typed object graph,
  symbolic globals, target sets, prototypes, unwind contract, failed
  deterministic attempts, and verifier diagnostics. Do not ask it to infer
  facts already missing from the evidence ledger.
- Prefer region replacements; permit a whole-function replacement only when it
  preserves all planned regions and is easier to verify. Keep one bounded
  policy-repair round and stable unsupported outcomes.
- Reject invented addresses, symbols, layouts, target-set members, exception
  behavior, helper contracts, and changes to frozen cross-DSO ABI state before
  assembly.
- Differentially execute recoverable functions against the ARMv7 original with
  boundary, randomized, callback, and failure-path inputs. A result without an
  adequate behavioral oracle stays diagnostic even if it assembles and links.
- Feed recurring accepted solutions back into W as candidate deterministic
  regressions, reducing rather than normalizing long-term dependence on the
  model.
- Report normal-LLM and edge-solver shares separately while enforcing their
  combined at-most-5% target.

Done when the combined LLM lanes cover the residual required instructions,
total instruction coverage is complete for module linking, every accepted
result passes the unchanged object/module/runtime gates, and an intentionally
unsupported case still prevents pre-release output.

### Y — Full module and APK convergence

Turn complete execution coverage into a signed APK under a named profile. The
near-term Mproj-backed profile may include its declared cache/runtime/kernel
dependencies; the future Mproj-free profile produces ordinary AArch64 shared
libraries. Their evidence and packaging must never be conflated.

Work:

- Require 100% ownership of required executable bytes, 100% required source
  instruction attribution, complete exports/imports/data/relocations/init/
  unwind metadata, and zero unresolved internal edge before linking.
- Resolve all dependencies against a pinned API-level AArch64 NDK/runtime
  profile. Keep architecture-specific source imports behind reviewed lowering
  records and verify exact target symbol contracts.
- For the Mproj-backed profile, package or provision the validated caches,
  dispatcher, translator/emulator fallback, and required kernel/runtime pieces;
  audit their hashes and execute both guest libraries in dependency order.
- For the Mproj-free profile, link `libfmodex.so`, then `libMBExpMobile.so` as
  ordinary AArch64 DSOs and audit/load them in dependency order.
- In both profiles, exercise exported, audio, callback, thread, file, network,
  pause/resume, shutdown, fault, and error paths.
- Preserve diagnostic partial translation for future unsupported APKs, but keep
  the release transition atomic: no output APK until every required library is
  a normal pre-release result.
- Align, sign, verify, install, and launch on the pinned ARM64 target. Record
  device identity, scenario inputs, native crashes, logs, audio outcomes, and
  reproducibility evidence.

The Mproj-backed profile is done when it passes the signed ARM64 install/launch
scenario with at least 95% E3 instruction coverage, E4 evidence for required
behaviors, explicit handling for every remaining path, and reproducible cache/
runtime identities. The Mproj-free profile is done when the same scenarios pass
with ordinary AArch64 libraries and no Mproj cache or runtime. Both still fail
closed when a required identity, state contract, or module fact is deliberately
removed.

## Rules that apply to every milestone

- A new translation method may improve coverage; it may not weaken a check.
- Source addresses never become unexplained constants in generated code.
- A target library must match the target architecture and chosen Android
  profile.
- Every fallback and override appears in the final report.
- Mixed-method output is verified as one complete function and one complete
  module.
- A cache hit is useful only when its inputs and environment still match.
- Mproj is the required near-term compatibility producer; its cache, runtime,
  and target dependencies are always explicit and hash-bound. The normalized
  execution contract must remain replaceable by a future Mproj-free producer.
- Partial output remains a diagnostic result, never a release result.
- A feature is complete when a real behavior test passes and a near-miss test
  still stops safely.

## The next three concrete moves

1. Start Q by defining `MprojFragmentIR`, the E0-E4 evidence tiers, and the
   independent frequency/coverage fields. Normalize all cached fragments,
   bindings, exits, fault metadata, and Futures through a generic AArch64
   semantics backend; do not grow another per-idiom source-instruction parser.
2. Start R by running the pinned shipped Mproj runtime as the functional oracle
   and initial compatibility backend on ARM64, then build the cache-backed
   dispatcher and dynamic Future resolver around the normalized contract. Add
   reproducible ARM-versus-AArch64 boundary-state differential emulation before
   broad independent admission. Cached execution is the fast path; runtime
   translation or guarded emulation handles missing dynamic targets explicitly.
3. Drive Q-S to at least 95% actual executable source-instruction coverage,
   reported separately at E2/E3/E4. Use static mass and controlled-run frequency
   to schedule work, while continuously sampling the rare tail. Preserve a
   producer-neutral seam so W can later replace Mproj with a generic ARM lifter
   without replacing the dispatcher, validator, reports, or release gates.

Milestone T's conclusion is architectural: Mproj cache parsing/accounting is
essentially complete for the observed pair, but the standalone importer uses
only a tiny semantic subset and adds zero verified instructions. Native
rules-only coverage remains 0.405% for FMOD and 0.016% for MBExp (0.0465%
combined). The next goal is not a smaller residual list; it is at least 95%
Mproj-backed executable coverage with stated certainty, differential-emulation
evidence, dynamic Future resolution, and a later Mproj-free producer path.
