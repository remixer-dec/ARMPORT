# ARMport

> Prefer the short, friendly tour? Start with
> [README.lite.md](README.lite.md).

ARMport is a strict orchestration harness for ARMv7-to-AArch64 native
recompilation. It can try exact deterministic rules before its whole-function
model translator, while keeping ELF decoding, shared layout decisions, assembly
checks, retry policy, and linking deterministic.

The primary interface runs the complete pipeline:

```text
ARMv7 ELF
  -> module inventory and eligibility gate
  -> evidence-backed recursive extraction
  -> deterministic lane classification
  -> automatic shared layout planning
  -> ordered rule and/or whole-function model translation
  -> assembly plus object-level CFG/ABI/relocation checks
  -> at most one repair
  -> deterministic supported module-state reconstruction
  -> AArch64 shared-library link
  -> post-link ELF audit
  -> configured loader and behavioral validation
  -> deterministic relink and release provenance
```

No manual stage execution is required. Individual commands remain available for
debugging and inspecting checkpoints.

## Source-free baseline

Production input is the ARMv7 `.so` itself. ARMport does not require source,
headers, debug information, or a matching AArch64 build. It derives its normal
context from ELF symbols and visibility, relocations, PLT imports, ARM/Thumb
mapping symbols, call relationships, global references, instruction details,
and fixed-offset access agreement across functions.

ARMport supplies a bounded Android/Bionic prototype registry, parses
conventional JNI export names, and recovers `JNINativeMethod` triples only when
three supported absolute/relative pointer relocations prove the name, descriptor,
and code target. PLT names are accepted only for a recognized ARM GNU or LLVM
layout. Optional user prototypes override this evidence.

## Install

Python 3.11 or newer is required.

```sh
python3 -m pip install -e .
```

Runtime dependencies are deliberately small: Capstone and pyelftools. Production
verification and linking use Android NDK Clang. Point ARMport at it with
`ARMPORT_CLANG` or `--assembler`/`--linker`.

## Run the complete pipeline

Connect either a long-running HTTP inference adapter:

```sh
export ARMPORT_API_KEY=...
armport run libfoo.so \
  --provider-url http://127.0.0.1:8080/armport \
  --output-dir out/libfoo
```

or a command adapter that reads one JSON request from standard input and writes
one JSON response to standard output:

```sh
armport run libfoo.so \
  --provider-command "python3 model_adapter.py" \
  --output-dir out/libfoo
```

`armport run` performs every stage, checkpoints deterministic artifacts, resumes
unchanged translations, invokes layout planning only when needed, gives a failed
translation one constrained repair, and links only accepted functions.

The default route remains `llm`. A mixed route can use rules, the normal model,
and the focused edge solver in order:

```sh
armport run libfoo.so --translation-route rules --output-dir out/rules
armport run libfoo.so \
  --translation-route rules,llm,edge \
  --provider-command "python3 model_adapter.py" \
  --output-dir out/mixed
```

The current rules cover register moves, 32-bit constants, arithmetic,
multiply/divide, bit operations and fields, compare/test, local branches,
ordinary returns, and simple loads/stores through an unchanged prototype-proven
pointer, narrow balanced frames and direct calls, relocation-backed globals,
and several compiler helpers. Unproven stack data, ARM predication, and
uncertain widths decline with a reason code.

Run [`tools/rule_coverage.py`](tools/rule_coverage.py) against files or
directories to measure whole-function and instruction coverage. Measurements
checkpoint atomically per input and reuse only an exact source/engine/limit/
assembler identity; use `--force` to discard those checkpoints.

Milestone N adds two corpus-facing reports. A corpus
manifest declares labels,
local-use provenance, redistribution-review policy, and known corpus gaps;
`tools/corpus_audit.py` validates both ELF architectures and binds every member
by hash. `compatibility-report.json` schema 2 now stores instruction-family and
engine attribution, exact failure-reason groups, source ABI, target profile,
and the highest validation level reached. Aggregate any set of ordinary run
directories without creating a second state database:

```sh
python3 tools/corpus_audit.py MANIFEST.json \
  --output corpus-audit.json
python3 tools/compatibility_corpus.py out/corpus-runs \
  --output compatibility-corpus.json
```

The aggregate report compares time, provider-reported cost, output size,
verified attribution, and behavior/application outcomes only for runs with the
same input hash and target-profile identity. It also reports the measured
rules/LLM/edge mix against 70/29/1; missing cost remains missing and rejection
counts never stand in for behavior evidence.

Start the completed localhost dashboard with:

```sh
armport ui
```

The server binds only to loopback and defaults to `./armport-workspace`, with
managed `inputs/`, `configs/`, `runs/`, and `keys/` directories. The browser
uploads APK/SO inputs and JSON configs; run destinations are allocated
automatically. A rules-only local analysis profile is seeded as the initial
config and can be replaced by an uploaded release profile. The service reconstructs state directly from existing run
directories, supports event replay through `Last-Event-ID`, and exposes only
contained, allowlisted artifacts. Its Vue 3 runtime is vendored locally.
Start/resume/cancel controls construct fixed commands. The dashboard highlights exact problematic instruction spans, decline
codes, attempts, stage progress, attribution, dependencies, and release gates.

Translate all missing ARM64 native libraries in an APK and rebuild it with:

```sh
python3 -m pip install -e '.[apk]'
armport apk app.apk --config armport-release.json -o app-arm64.apk \
  --keystore release.jks --key-alias release --ks-pass-env APK_KEYSTORE_PASS
```

The same signing and device-runner settings can be stored under the release
config's `apk` object. This is the normal path for localhost dashboard jobs;
the config records only password environment-variable names, never values.
When no identity is configured, the managed workspace uses a hash-verified
copy of AOSP's public `testkey.pk8` and `testkey.x509.pem`. That identity is for
development installs only and is excluded from the release-ready gate.

Androguard adds package/manifest/SDK/certificate metadata. Android SDK
`zipalign` and `apksigner` are discovered automatically. Existing valid ARM64
peers are preserved; missing peers must pass the ordinary per-library release
pipeline. The APK is then rebuilt, aligned, signed, signature-verified, and
re-inventoried. `--allow-unsigned` is diagnostic-only. APK release readiness
also requires a configured device validation runner with complete install and
launch evidence.

For a release-candidate run, put the complete operational setup in one strict
profile and invoke only the input plus that profile:

```sh
armport run libfoo.so --config armport-release.json
```

A release config uses schema
version 1 and selects a separate strict
target profile. Profile paths
are resolved relative to the profile file; command
strings are passed through unchanged. Unknown fields and wrong types are
rejected, and HTTP provider credentials are represented only by an
environment-variable name. Explicit CLI values still override a profile for
development, but any material override makes the `release_profile` gate false.
`--output-dir` and `--force` are operational exceptions because they do not
change release policy.

Useful production options:

```text
--prototypes prototypes.json
--target-profile target-profile.json
--target-reference-elf paired-arm64-v8a/libfoo.so
--target-style debug|speed|size|unknown_production
--translation-route rules,llm,edge
--jobs N
--layouts reviewed_layouts.json
--sysroot /path/to/android/sysroot
-L /path/to/dependencies
-l dependency
--loader-command "python3 android_loader_runner.py"
--validation-suite exported-paths.json
--validation-command "python3 differential_runner.py"
--application-suite controlled-application.json
--application-command "python3 application_runner.py"
--reproducibility-runs 2
```

By default, any decode, classification, layout, translation, assembly, ABI, or
link failure makes the run incomplete and prevents linking. `--allow-partial`
exists for diagnostics; its output is explicitly marked partial and should not
be shipped. A diagnostic link reports `partial_linked`, never normal `linked`
or pre-release status.

`summary.json` reports fourteen release gates separately, including target
dependency resolution, object verification, module reconstruction, post-link ELF audit, loader,
Android-toolchain, behavioral and application validation, reproducibility,
compatibility reporting, the release profile, and the release manifest.
`pre_release` becomes true only when every gate passes on a complete,
non-partial run.

The module gate runs before analysis and model inference. It inventories
sections, symbols and aliases, versions, relocations, dependencies, PLT/GOT
state, constructors, TLS, ARM attributes, JNI evidence, and unwind/exception
dependencies. If required module state cannot be reconstructed, a normal run
stops with `unsupported_module` and stable, evidence-bearing blockers. This
prevents a function-only library from being mistaken for a port.

When a target profile is selected, ARMport builds `dependency-resolution.json`
before translation. It resolves direct and transitive SONAMEs through explicit
Android runtime roots and the selected NDK API directory, rejects every
non-AArch64 candidate, checks imported symbols and reviewed calling contracts,
and feeds only the selected link roots to the linker. Missing, ambiguous, or
wrong-contract dependencies block linking even in a diagnostic partial run.
SONAME/symbol aliases and adapter approvals are recorded as reproducibility
inputs rather than applied implicitly.

When a paired AArch64 build of the input consumer is available,
`--target-reference-elf` adds a hash-bound corroboration audit. The report
compares source/target `DT_NEEDED` entries and undefined symbols and annotates
each dependency mapping. For the included graphics pairs this confirms
`libEGL.so -> libEGL.so`: both ABIs retain the same SONAME. The paired app
library is evidence only and is never accepted as the EGL provider; a real
AArch64 NDK link stub and selected runtime `libEGL.so` are still required.

The resolver has explicit contracts for stable Android NDK shared libraries,
including Bionic (`libc`, `libm`, `libdl`), logging, zlib, `libandroid`, bitmap
access, EGL, GLES 1/2/3, OpenSL ES, OpenMAX AL, media, Vulkan, camera, AAudio,
native window, sync, neural networks, and Binder NDK. Each dependency records
its family, linker name, minimum library API, and compatibility with the target
profile. A library that is newer than the profile fails with
`TARGET_NDK_LIBRARY_UNAVAILABLE_AT_API` even if a misplaced candidate exists.
The minimum applies to the library itself; exact symbol availability is still
proved from the selected API-specific NDK stub.

The paired SDL 1.2 fixture exercises this with real imports: ARMv7 and AArch64
both retain `libGLESv1_CM.so`, and all 30 observed `gl*` imports resolve only to
the selected AArch64 GLES 1 provider. Constructed fixtures additionally verify
EGL, GLES 2, and GLES 3 symbol providers and API-level failure behavior.

When a function-test runner is available, differential validation is part of
the same automatic run:

```sh
armport run libfoo.so \
  --provider-url http://127.0.0.1:8080/armport \
  --validation-suite validation-cases.json \
  --validation-command "python3 android_test_runner.py"
```

The runner receives each case as a `run_exported_path` request on standard
input: once with the original ARMv7 library and once with the linked AArch64
library. A case can contain one call or a stateful sequence of exported calls.
`repeat` runs the complete case up to ten times on both architectures; ARMport
checks within-architecture repeatability before comparing architectures. The
runner returns normalized return values, buffers, global writes, and external
calls under `observations`. Its execution evidence must bind the architecture
and exact library SHA-256. ARMport writes the complete comparison to
`validation.json`.

Controlled application integration is configured on the same `armport run`:

```sh
armport run libfoo.so \
  --provider-url http://127.0.0.1:8080/armport \
  --application-suite application-paths.json \
  --application-command "python3 android_application_runner.py"
```

The suite contains named paths made of exported-call steps and expected
observations. The application runner must report loader and constructor
completion, dependency resolution, every path result, logs, the first failing
export, and hash-bound AArch64 execution evidence. ARMport writes
`application-validation.json`.

`--loader-command` configures a separate real loader gate. The runner receives
one `load_library` JSON request and must confirm `loaded: true`, constructor
completion, resolution of every expected export, and execution evidence bound
to the requested AArch64 library hash. With a target profile, that evidence
also names the exact profile ID and every selected runtime dependency hash.
Static ELF shape is never treated as
proof that Android's loader accepted the module.

In the Milestone D exit gate, a source-free
ARMv7 ET_DYN entered the normal one-command pipeline, was assembled and linked
with Android NDK r29 Clang, and was loaded by the real AOSP AArch64 Bionic
`linker64`. The NDK-built probe in `tools/android_loader_probe.c` performs
`dlopen` and `dlsym`; `tools/android_bionic_runner.py` adapts that native result
to the loader JSON contract. The fixture retains a hidden `.init_array`
function, so constructor reconstruction is covered as well as export
resolution.

In the completed Milestone E exit gate, the same source-free
input passed the entire one-command ladder. `tools/android_differential_runner.py`
executes the original under ARMv7 Bionic/QEMU and the output under AArch64
Bionic; `tools/android_exported_path_probe.c` makes calls through explicit
scalar ABI signatures. `tools/android_application_runner.py` is a controlled
native Android/Bionic consumer that executes and checks a multi-call exported
path. This proves native application consumption for the current eligibility
fixture; it does not claim Java/ART, arbitrary JNI, or full APK coverage.

The completed Milestone F exit gate reruns the same
real Android validation ladder through one config-only command, passes all
thirteen gates, and publishes tool-, runtime-, configuration-, and
artifact-bound provenance without material CLI overrides.

After the runtime ladder passes, ARMport automatically links the same verified
objects again. `reproducibility.json` records the effective configuration
digest and requires every output SHA-256 to match. A run also always publishes
`compatibility-report.json`, including supported and rejected feature
boundaries and features observed for that input.

Every run also publishes `run-manifest.json`. It binds the input, output,
profile, effective configuration, generated artifacts, provider adapter,
compiler, companion linker, runner scripts, runtime directories, Python
dependencies, contract versions, release gates, and ordered stage timings by
SHA-256 where applicable. Provider commands and HTTP endpoints are represented
by digests, so bearer tokens and command contents are not copied into that
manifest.

Stable CLI exit codes are:

```text
0  complete linked output
1  uncategorized ARMport error
2  incomplete, rejected, failed-gate, or diagnostic partial output
3  invalid input or configuration
4  provider failure
5  dependency or toolchain failure
6  filesystem or operating-system failure
```

Argument-parser usage errors also use 2. In particular, `partial_linked` is a
diagnostic artifact and deliberately does not exit successfully.

`tools/http_zip.py` can list or extract selected members from large remote ZIPs
with HTTP ranges. Sparse extraction can skip zero-filled disk-image chunks. It
was used to keep the gate setup bounded to the NDK compiler/linker and Bionic
runtime files instead of retaining complete SDK or system images.

GNU AArch64 tools can exercise the harness on a non-Android host:

```sh
armport run input.o \
  --provider-command "python3 model_adapter.py" \
  --assembler aarch64-linux-gnu-as \
  --linker aarch64-linux-gnu-ld \
  --allow-non-android-toolchain
```

This flag is intentionally required because GNU-host success is not evidence of
Android ABI compatibility.

## Model adapter contract

The adapter receives one of three tasks:

- `plan_layouts`
- `translate_function`
- `repair_translation`

Every request includes `contract_version`, explicit instructions, and a
`response_schema`. The adapter should pass that structured request to the model
and return only the model's parsed JSON object.

A successful translation response has this shape:

```json
{
  "status": "translated",
  "analysis": {
    "function_kind": "buffer_processing",
    "argument_roles": {
      "r0": "pointer",
      "r1": "size"
    },
    "control_flow_changes": [],
    "layout_facts_used": [],
    "assumptions": []
  },
  "assembly": ".text\n.global function_name\n...",
  "model_metadata": {}
}
```

The assembly must define the requested symbol, follow AAPCS64, use symbolic
references, and contain no include files, macros, fixed control-flow addresses,
or Markdown.

Layout planning must assign every candidate to one object family or explicitly
leave it unresolved. Each family records one of:

- `native_lp64`
- `legacy_layout`
- `opaque`

Functions depending on unresolved layout candidates are not sent for
translation. A frozen ledger includes observed fields, ARMv7/AArch64 sizes and
alignments where consumed, allocation sites, copy sites, array strides,
consumers, evidence, and contradictions. Candidates linked by exact value flow
must freeze as one family. Matching offsets alone never merge families.
An `opaque` family also blocks functions that directly inspect it; it is useful
only behind a native replacement or a wrapper that does not expose its layout.
A `legacy_layout` family containing pointers or pointer-array strides also
remains blocked until a low-address compatibility arena is configured; the
current pipeline does not pretend that such an arena exists.

For a context-sensitive function, `analysis.layout_facts_used` must name every
frozen family supplied to the translation. The same ledger is included in a
repair request.

## Prototype metadata

ARMport automatically supplies common allocator, memory, string, formatting,
ARM EABI memory-helper, operator-new, and Android logging signatures. Prototype
metadata remains available for exact application-specific overrides:

```json
{
  "functions": {
    "parse_record": {
      "arguments": [
        {"role": "pointer"},
        {"role": "size"}
      ],
      "return_role": "signed_integer",
      "variadic": false
    },
    "lookup_object": {
      "return_role": "pointer",
      "variadic": false
    }
  }
}
```

Known variadics are rejected. Pointer return metadata enables an additional
`x0` versus `w0` truncation check. `module_context.json` records whether each
signature came from the built-in registry, JNI naming, an exact registration
table, or a user override.

## Artifacts and resumability

A run directory contains:

```text
functions.jsonl
rejected_decode.jsonl
module_inventory.json
module_plan.json
dependency-resolution.json
analyzed_functions.jsonl
module_context.json
layout_candidates.json
approved_layouts.json
translation-plan.json
translation-coverage.jsonl
translation-events.jsonl
engine-summary.json
generated/*.S
manifests/*.json
objects/*.o
object-reports/*.json
module-support.S
module-support.o
exports.map
elf-audit.json
loader-validation.json
validation.json
application-validation.json
reproducibility.json
compatibility-report.json
run-manifest.json
failures.jsonl
summary.json
run-state.json
```

Every function packet carries an `extraction_evidence` ledger. It records the
stable identity source, section-relative boundary, established ARM/Thumb mode,
unwind evidence, and complete byte regions classified as reachable code,
referenced or mapping-backed data, or proven padding. Virtual addresses are not
part of the model packet.

Function translations are keyed by a digest of the canonical packet, relevant
prototype/JNI context, frozen layout facts, style, and contract version. Layout
plans are keyed by both candidates and module context. Re-running the same input
identity reuses matching work. `--force` invalidates those checkpoints.

## Current strict boundary

The scanner accepts ELF32 little-endian ARM files when it can prove each
candidate boundary and account for every byte. Entry points come from non-empty
and recoverable zero-sized function symbols, validated `.ARM.exidx` entries,
and exact direct calls. Symbol-less functions receive deterministic opaque
identities. ARM/Thumb mapping symbols and state-preserving or state-changing
direct calls are honored when present. Capstone details, not textual operand
parsing, determine instruction boundaries, control flow, memory operands,
calls, and register access.

The scanner rejects rather than guesses when:

- ARM/Thumb state cannot be established;
- reachable decoding stops or falls through a boundary;
- any byte is neither reachable code, referenced or mapping-backed data, nor a
  recognized linker/architectural padding encoding;
- a branch targets data, an instruction interior, or a Thumb IT interior;
- code and literal interpretations overlap;
- a computed branch or jump table remains unresolved.

The historical corpus regression records two
identical scans of the original five ARMv7 samples. Evidence-backed recovery
accepts 777 functions: 182 named functions and 595 exact hidden functions, compared with
the previous 73-function strict-linear baseline. The larger rejection count is
not directly comparable to the old 145 symbol failures because `.ARM.exidx`
now exposes more than a thousand additional candidates; entries with unknown
ISA state remain rejected.

The module builder copies only relocation-free allocated constants/globals and
BSS, widens exact all-pointer tables from four-byte to eight-byte slots, emits
exact initializer arrays, preserves supported SONAME/dependency/search-path and
bind-now policy, generates an exact export map, and supplies a bounded set of
ARM EABI/C++ allocation shims. Mixed pointer/scalar relocated data, unresolved
pointer targets, TLS, symbol versions, exception metadata, and unsupported
dynamic policy remain explicit module blockers.

Classification currently rejects unresolved indirect control flow, unresolved
switches, known variadics, C++ exception machinery, SIMD functions, and
over-limit functions. This is deliberate: there is no fallback decoder,
decompiler, or unconstrained retry loop.

The source-free fact engine is deliberately bounded. At CFG joins it preserves
only identical register origins, and unsupported writes kill facts. It tracks
allocator and reallocator returns, constant pointer adjustments, field flows,
pointer differences, allocation/copy sizes, indexed strides, direct-call
argument transfer, and possible pointer truncations. Allocation-only and
copy-only origins still enter the ledger. Exact zero-bias value transfer can
merge object candidates; interior-pointer transfer is retained as non-linking
evidence. Shared offsets, globals, nearby calls, and common sizes are likewise
supporting evidence rather than types.

Internal generated functions must be globally linkable but hidden. After
assembly, the verifier disassembles the actual ET_REL function with Capstone,
reads its AArch64 relocations, rebuilds its CFG, and checks path-specific stack,
callee-save, link-register, tail-call, x18, call/global-set, fixed-address, and
section policy. Post-link auditing then checks exports/imports, dynamic policy,
relocations, constructors, segment permissions, text relocations, TLS, and
executable-stack state. These checks are deliberately fail-closed but are not a
formal equivalence proof.

## Development

```sh
python3 tools/run_tests.py
```

The tests include constructed ARM ELFs for literal pools, proven linker
padding, `.ARM.exidx`, direct-call hidden discovery, unexplained holes, and
code/data overlap. They also exercise a real one-call flow through scan,
classification, translation, GNU AArch64 assembly, ABI checking, and ELF64
linking. When the paired sample libraries are present, an oracle-backed test
extracts one reloc-free function from an existing AArch64 sample and drives the
real ARMv7 sample through the complete CLI pipeline. This isolates the
orchestration and verification layers from model quality.
