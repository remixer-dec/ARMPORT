# ARM32 fixture: implementation and acceptance plan

## Current status

The C arithmetic model has been replaced by an ARM-mode trampoline and actual
signal-context capture for the exact `add r0, r0, #1; bx lr` span. A fresh
exec helper verifies and loads the installed fixture by file descriptor, runs a
capture self-test before the capability snapshot can advertise execution, and
executes one admitted job before exiting. Kotlin admission is restricted to the
matching direct-rule source image and full architectural projection.

Status: **the advertised ARM32 scalar return-only fixture profile is qualified
on an Android 11, 32-bit `armeabi-v7a`, 4-KiB-page device**. The reinstalled
APK reported `READY`; six fresh source cases matched the independent reference
with zero disagreements, and a control-process restart preserved all six
complete-result identities. The reserved sentinel matched in a newer
generation. See `qualification/cd3-0922-01/`, the earlier CD1/CD2 evidence
files, and `CD_TODO.md` for the completed Task 7CD evidence. The profile does not advertise
memory before/after, fault, FP/vector state, or general ARM32 execution.
Capability readiness remains fail-closed on the on-device binding/capture
probe and is not user-configurable.

The CD1 cancellation gate passed on the ARM32 device using the authenticated
remote checker and aggregate execution-child lifecycle counts. The fresh
`cd1-remote-20260921-04` cohort recorded nine queued cancellations with no child
start, two running cancellations, ten starts and ten reaps overall, seven burst
completions plus one dedicated completion, and zero partial results across 15
nonterminal/cancelled checks. Both running children terminated naturally before
the cancellation poll needed to send `SIGKILL`; terminal `CANCELLED` was not
committed until after their reaps. See
`qualification/cd1-cancellation-20260921-04.json`.

The CD1 timeout/crash recovery gate also passed remotely on the ARM32 device.
The debug-only reserved qualification modes use the same bounded launcher and
trusted helper, without adding a route or an advertised execution capability.
The `cd1-failure-20260921-01` cohort recorded one `EXECUTION_TIMEOUT` failure
after its child was reaped, one `WORKER_EXECUTION_FAILURE` crash after its child
was reaped, and a distinct validated completion after each failure. Across the
four jobs, all four started children were reaped, none remained active, and no
failed or nonterminal job published a partial result. See
`qualification/cd1-failure-recovery-20260921-01.json`.

The CD1 nonterminal restart-recovery gate passed on the same ARM32 device with
the fresh `cd1-nonterminal-20260921-02` cohort. Two manual control-process
restarts recovered `RUNNING`, `QUEUED`, and `CANCEL_REQUESTED` as
`FAILED/CONTROL_PROCESS_RESTARTED`; request lookup remained bound for all
three, altered-byte conflicts were rejected for all three, and no recovered
job started a duplicate child or published a partial result. A post-restart
sentinel completed, and the final readiness observation was `READY` with zero
active children. See
`qualification/cd1-nonterminal-restart-20260921-02.json`.

The remaining CD1 lifecycle gate passed with the fresh
`cd1-life-20260922-04` cohort. The host observed endpoint loss and recovery
around a real force-stop/relaunch, then verified one durable retention expiry
with no implicit rerun, four strictly monotonic job IDs with no reuse, 20
queued and 20 terminal read-only polling rounds with no mutation, and two
preserved post-restart duplicate/conflict bindings. The sentinel completed and
final readiness was `READY` with zero active children. The ledger now retains
expired request identities as bounded durable tombstones and loads the prior
ledger shape compatibly. See
`qualification/cd1-lifecycle-remaining-20260922-04.json`.

The CD2 isolation implementation now makes fresh-process state a fail-closed
native precondition for every successful execution. The helper records its
constructor count and verifies fixed initial globals, TLS, private memory, and
the descriptor set both before and after loading the fixture. The fixture entry
independently requires constructor-clean global/TLS/private-memory state, then
deliberately dirties it; a repeated same-process entry must be rejected. Debug-
only qualification modes can additionally dirty helper state and leak a
descriptor before A succeeds, fails, hangs for cancellation, or crashes. The
host checker freezes forward and reverse A/B matrices and requires each B raw
observation to match its fresh-child baseline while native audit counters advance
without a rejection. The fresh `cd2-0922-01` device cohort passed eight A cases
and eight B-after-A comparisons in both directions: 18 child starts and reaps,
zero active children, 12 native audits, zero audit rejections, and zero partial
results. See `qualification/cd2-isolation-20260922-01.json`.

The final CD3 source qualification used the fresh predeclared
`cd3-0922-01` cohort. Six cases matched the independent ARM32 reference with
zero disagreements; eight protocol probes, artifact binding, duplicate
submission, result immutability, and terminal lifecycle checks passed. After a
manual control-process restart, all six completed results recovered unchanged,
duplicate submissions remained bound to the same jobs, and the reserved
sentinel matched in a newer generation. See
`qualification/cd3-0922-01/source-qualification.json` and
`qualification/cd3-0922-01/source-recovery.json`.

For Task 7CD, the frozen scope is the currently advertised scalar return-only
profile. General named-memory read/write observation is not part of this card:
the capability keeps `memory_before_after=false`, admission rejects named data
regions, and this fixture has no declared memory accesses or completed memory
effects. Stack bytes remain captured architectural state. General memory support
requires a separate capability expansion with dedicated fixtures and evidence.

## Initial implementation checkpoint — 2026-09-19

The first CD0/CD2 implementation pass is present in the working tree. At this
initial checkpoint, the following construction evidence had passed, before
the later on-device qualification:

- `armport_fixture.h` now defines one size-checked, little-endian v1 process ABI
  with explicit input/output magic, versions, sizes, limits, status values,
  native entry/exit capture fields, instruction count, and empty-memory/effect
  counts for the first scalar fixture.
- `fixture_trampoline.S` contains the exact frozen ARM instruction span
  `010080e21eff2fe1`. Its launch trampoline installs r0-r12, NZCV, SP, LR, and
  PC together; its fixed `udf` return sentinel is intended to transfer the
  untouched architectural state to an alternate-stack signal capture.
- `fixture.c` no longer models `r0 + 1` in C. It creates guarded private stack
  storage, installs an alternate signal stack, invokes the assembly span, and
  copies captured r0-r12/NZCV/SP and actual stack bytes into the fixed output.
- `worker_child.cpp` and `sha256.cpp` add a fresh exec helper. The helper is
  intended to verify one whole-library SHA-256 identity, fixed entry/source/
  sentinel offsets, exact source/sentinel bytes, and RX/non-W load permissions
  before invoking the fixture. This is one identity at the installed-library
  trust boundary; no per-field identities were added.
- `build-native.sh` now builds the fixture first, generates its private build
  manifest, then builds the helper and JNI adapter. The helper is a new process
  image, so the control process's `fork` path performs only descriptor setup and
  `execve`; loading, constructors, mappings, signals, and execution occur after
  exec in the fresh helper.
- `native_worker.cpp` has been replaced with the helper launcher and raw
  observation converter. It retains bounded timeout/cancellation, exact output
  framing, reaping, logical entry/return normalization, and fail-closed status
  mapping.
- Kotlin now probes the installed fixture once while constructing the immutable
  capability snapshot, binds the fixture build identity into `engine_build`,
  carries instruction/wall-time/response/retention limits, and rejects cases
  outside the exact source bytes, ARM ranges, projection, empty memory/effect
  shape, and aligned non-overlapping 4-KB stack contract.
- The provisioned remote AArch64 container completed the ARM32 native build and
  `assembleDebug` offline. The resulting APK preserved the exact fixture and
  helper bytes; the fixture had one dynamic entry export, the helper was an
  Android ARM32 PIE, and all three native binaries had non-executable stacks.
- The final integrated build reran those checks as mandatory build steps and
  passed for both debug and minified/lint-checked release APKs. Its
  dependency-free CD0 contract check admitted one positive fixture and rejected
  semantic near-misses covering source bytes, executor, entry, mode/coverage,
  target binding, observations/projection, register bounds, stack
  alignment/overlap, named memory, and instruction limits. The later 99%
  checkpoint below expands this set to 27 admission near-misses.
- A host-side contract construction check produced the admitted codec shape:
  architecture `elf32-arm-arm-little`, region `source-function`, two contiguous
  four-byte ARM instruction ranges, and a `full_function` translation region.

This checkpoint is **not a complete acceptance-gate result**. The focused host
execution-provider suite now passes 36 tests, and the fixture SHA-256
implementation passes a known vector. CD0 still needs on-device altered-library/
entry/ABI binding evidence. CD1 still needs real Android HTTP/ledger race and
restart evidence. CD2 needs the varied-state and isolation cohort on an actual
ARM32 Android process. CD3 needs that same cohort compared against the actual
endpoint. The provisioned remote container is build-only CI and has no ADB
device or emulator; device runtime evidence therefore requires a separately
configured ARM32 Android endpoint and remains **UNAVAILABLE**, not passed.

## Implementation checkpoint — 2026-09-19 (99% fixture; endpoint-ready)

All safe device-independent fixture work is now complete:

- `tools/armport_android_fixture_cases.py` freezes six deterministic requests
  against one fetched capability snapshot without submitting work. It first
  executes and validates the complete cohort with the independent local ARM32
  reference. The cases cover varied r0-r12 values, NZCV patterns, arithmetic
  wraparound, patterned 4-KB stacks, baseline-after-varied state, and a reverse
  sequence; every request identity is distinct.
- The endpoint checker accepts the generated manifest, rejects stale provider/
  capability/side bindings and duplicate request identities, and preflights all
  local cases before any endpoint operation. Source comparison now explicitly
  checks typed exit, memory effects, runtime effects, and every declared state
  component. The report records local reference readiness separately.
- Manifest v2 reserves a seventh, independently preflighted request exclusively
  for post-restart proof. `--recovery-report` verifies that all six prior
  completed jobs retain their original IDs and bound results, duplicate submits
  still resolve to those jobs, and the unused sentinel completes in a strictly
  newer worker generation.
- Manifest qualification now runs eight bounded raw HTTP probes for missing and
  invalid authentication, unsupported paths and methods, malformed and
  noncanonical JSON, and oversized framing. Every completed case is then
  re-polled, re-submitted, cancelled twice, and re-read to prove terminal state
  and result immutability.
- The canonical fake HTTP endpoint qualifies all six generated cases. Evidence
  includes duplicate-submit job reuse, corrupted source-artifact rejection,
  result/executor validation, bounded per-case timing, unique sequential jobs,
  and zero independent-reference disagreements.
- Native readiness now surrounds controlled helper failure, abnormal process
  death, and deadline termination with fresh successful load/binding/capture
  probes. The endpoint cannot advertise execution unless every recovery probe
  succeeds; at this checkpoint these probes had not yet run on an ARM32 device.
- Production Android lifecycle decisions are centralized in
  `WorkerLifecycleRules.kt` and shared by ledger recovery, scheduling,
  completion, failure, and cancellation. Repeated cancellation of a terminal
  job no longer changes counters or rewrites the ledger.
- Result publication now uses the same production lifecycle rules and permits
  bytes only for a complete `COMPLETED` record. Native execution maintains
  aggregate started/active/reaped and cancellation/timeout/crash-classified
  reap counts for the authenticated on-device lifecycle gates.
- Build-time Android vectors now pass one positive plus 27 semantic admission
  near-misses, 16 lifecycle transitions plus two invalid transitions, and one
  positive plus five strict canonical-JSON near-misses. They cover source
  architecture/bytes/permissions, mode/span/boundary proof, executor/entry/
  target binding, all advertised state and observation categories, stack/map
  bounds, and requested memory/instruction limits.
- The updated debug and minified/lint-checked release APKs pass the mandatory
  native ELF/export/stack checks, all dependency-free contract vectors, exact
  packaged-native byte checks, and offline assembly in build-only CI.

At this pre-device checkpoint, endpoint qualification preparation was
**99%+ complete**. The host
freezer/comparator, authenticated protocol probes, terminal lifecycle checks,
durable completed-job restart checker, reserved newer-generation sentinel,
native abnormal-process recovery probes, and bounded reports are implemented.
The remaining preparation margin was device-specific orchestration and timing
that could not be validated in build-only CI. At that point, installed-fixture
binding, nonterminal restart/cancellation races, native capture/isolation,
endpoint loss, and independent comparison were **UNVERIFIED**. Subsequent
on-device evidence is summarized in Current status and `CD_TODO.md`.

## Endpoint attempt checkpoint — 2026-09-19

The configured endpoint `192.168.173.103:49321` was contacted with the supplied
authentication token. Authentication and capability retrieval passed, but the
capability snapshot reported `execution=false` with no executable observation
shapes. The freezer stopped before artifact upload or job submission with
`UNSUPPORTED_CAPABILITY: execution-readiness`. This is recorded as **UNVERIFIED**;
it is not an authentication failure and no endpoint qualification gate was
advanced. The trailing `%` seen after `adb shell ... cat files/auth-token` is a
shell end-of-line marker, not part of the hex token; the app would reject `%`
as a malformed token.

## Native readiness diagnosis checkpoint — 2026-09-19

The endpoint was rechecked after the capability failure. Its process
architecture is the expected 32-bit little-endian ARM form and its installed
fixture binding matches the current remote build, but the existing APK has no
stage-level readiness endpoint. An authenticated request to `/v1/readiness`
returned `REQUEST_NOT_FOUND`, proving that this running APK predates the
diagnostic build; the native failure cannot be identified from the old boolean
capability snapshot alone.

The native adapter now returns a bounded readiness code for the first failing
stage: baseline helper load/capture, controlled failure/crash/timeout
isolation, or the fresh capture probe after each abnormal process. The worker
exposes that code through authenticated `GET /v1/readiness` and shows it in
the launcher status text. This does not loosen the fail-closed gate or alter
the capability schema. The instrumented debug and release APKs both passed
the native packaging and Android contract builds on the remote AArch64
build-only worker.

After installing the instrumented APK on the ARM32 endpoint, run:

```text
set -a; . .env; set +a
curl -H "Authorization: Bearer $ARMPORT_TOKEN" \
  http://192.168.173.103:49321/v1/readiness
```

The returned `readiness_code` is the first native gate that failed. At this
earlier checkpoint the instrumented APK had not yet been installed; the
subsequent diagnosis, repair, and qualified on-device run are recorded above
and in `CD_TODO.md`.

The objective is to complete the native boundary while preserving the existing
six-operation server, canonical protocol, artifact identities, job ledger,
scheduler, host comparison path, and future ARM64 integration boundary.

## What a replacement must execute

The first fixture is the exact little-endian ARM-mode instruction sequence
`010080e21eff2fe1`, representing `add r0, r0, #1; bx lr`. A compiled C function
with the same numerical result is not a substitute.

Freeze the installed fixture library, fixed entry ABI, and the offset and bytes
of its source instruction span in one manifest. The current intended logical
source base is `0x100000` and return sentinel is `0x300000`; these are reference
addresses, not observed native addresses. The implementation must derive their
relationship to actual execution from a checked map.

No uploaded artifact may become a loadable library. The protocol's source image
is a typed `SourceImage` record. Requests cannot choose library paths, symbols,
commands, environment variables, or loader search locations.

## Implementation sequence

1. **Freeze the entry contract and installed artifact binding.** Keep the
   versioned fixed entry, with explicit input/output sizes, byte order, status
   codes, bounds, and ownership. An ABI change needs an explicit new version.
   Specify GPR, NZCV, stack, callee-saved, memory snapshots, completed effects,
   typed exit, and instruction-count representation. Verify the installed
   library and its source span before invocation. Reuse existing request and
   artifact identities. If an installed-library identity is needed, use one at
   that immutable artifact boundary, not hashes for individual fields.

2. **Complete static admission.** Decode the existing direct-rule case and
   cross-check every redundant envelope binding against it: source and target
   artifacts, source region, entry, initial state and projection, runtime
   bindings, validation identity, required observations, and executor identity.
   Validate artifacts using their existing typed identity contracts. The target
   remains bound data and is never executed. Enforce both provider and requested
   limits. Reject unsupported modes, ABI forms, faults, FP/vector state,
   runtime effects, ambiguous addresses, and undeclared observation obligations
   before starting the child. Do not infer support from projection names alone.

3. **Establish a fresh execution process.** Loading the library can run
   constructors; complete loading and validation before sealing initial guest
   state. The implemented fork child performs only async-safe descriptor setup,
   parent-death setup, and `execve`; loader work, constructors, mappings, and
   execution happen in the fresh helper image. Keep capability, authentication,
   scheduling, and ledger ownership in the control process. Ensure
   control-process loss cannot leave an unowned invocation.

4. **Build one checked address map.** Map source code, stack, and each admitted
   named data region. Check arithmetic overflow, overlap, permissions,
   alignment, stack range, and logical 4-KB validity boundaries independently of
   the actual OS page size. Reject mappings the host cannot enforce. Capture
   memory-before from the initialized child mappings. Account explicitly for
   ASLR and the real return trampoline. Normalize captured addresses only when
   the frozen mapping identifies them unambiguously; do not reinterpret every
   integer that happens to resemble a pointer.

5. **Implement an ARM trampoline.** Load the admitted r0–r12, NZCV, SP, and the
   controlled return address. Execute the verified instruction span in ARM
   mode. Capture final registers, NZCV, SP, and return information before C/ABI
   cleanup changes them. Preserve all capture scratch state outside the guest
   state being observed. Read final stack and memory from child mappings.
   Caller values and expected arithmetic results must not substitute for
   captures. Callee-saved before/after state must describe this invocation.

6. **Produce complete observations.** Feed captured state through the existing
   `DirectRuleRawObservation` codec and validator. Keep the converter, but
   replace hard-coded native addresses with checked normalization. A count of
   two is acceptable only with an exact straight-line proof tied to the
   verified span and observed successful return. Empty memory/effect lists are
   valid only for a case whose declared contract has no corresponding accesses.
   Advertising memory read/write support requires additional frozen fixtures
   and actual bounded snapshots and ordered completed effects.

7. **Complete cancellation and termination guarantees.** Apply one monotonic
   deadline to startup, execution, pipe reads, and exit observation. A readiness
   notification on the pipe does not prove a complete output record. Handle
   interruptions, truncation, excess output, and malformed results explicitly.
   Associate cancellation with the exact invocation. Stop and reap the child
   before committing `CANCELLED`; a previously committed completion remains
   completed. Distinguish timeout, crash, loader failure, and invalid output.
   Never publish partial output. Do not release ledger ownership or replace the
   server while old workers can still commit state.

8. **Enable capabilities only with evidence.** Report actual process
   architecture/bitness, OS page size, installed native build, and tested
   observation shapes. Native readiness must follow the implemented binding
   and capture guarantees. Keep unsupported capabilities false. Do not claim
   qualification merely because the APK builds, a C model produces the expected
   number, or a protocol fake accepts the result.

## Acceptance gates

Stop at the first failed gate. Passing a later check cannot compensate for an
earlier binding, admission, execution, or observation failure.

| Gate | Required evidence |
| --- | --- |
| CD0: binding | Frozen request and fixture manifest round-trip. Changed installed library, instruction bytes, entry, ABI version, executor, or envelope binding is rejected before invocation. A generic library with a similarly named symbol is unsupported. |
| CD0: admission | Positive declared cases and unsupported near-misses cover mode, every state category, address bounds, permissions, requested limits, and undeclared effects. Rules describe supported semantics, not particular request identities. |
| CD1: protocol | Shared Python/Android vectors agree on canonical bytes, strict decoding, reason codes, authentication, fixed routes, and bounded request/response handling. Duplicate and conflicting submissions behave consistently before and after restart. |
| CD1: lifecycle | Durable queued acknowledgement, read-only polling, completion/cancel races, timeout, crash, endpoint loss, and restart from each nonterminal state are covered. Completed results recover unchanged. Retention and job IDs survive restart without duplicate execution. |
| CD2: actual capture | Captured GPR/NZCV, typed return, SP/stack, callee-saved state, declared memory/effects, and instruction count match the bound instruction span. Varied register values, arithmetic wraparound, flags, stack contents, and valid mappings generalize beyond one input. |
| CD2: isolation | In forward and reverse order, B after A succeeds, fails, is cancelled, or crashes matches B's fresh-process baseline, including globals, TLS, constructors, memory, and descriptors relevant to execution. |
| CD3: independent comparison | Pre-frozen cases run through the independent local ARM32 reference and actual configured ARM32 endpoint. Correctly bound converters and boundary validation precede host comparison of typed exit, effects, and declared state. Every advertised shape is covered. |

CD3 must also cover corrupted source artifacts, duplicate submission,
result/executor binding, per-case timing, and second-job isolation. Keep source
qualification separate from the existing AArch64 target checker. A localhost
fake is protocol evidence only. ARM32 qualification does not qualify produced
AArch64 libraries or actual 16-KB Android behavior.

## Build and validation constraints

- Do not install Android dependencies in the local AArch64 container.
- When build validation is authorized, use the provisioned remote container
  through `ssh -i ~/.ssh/id_dropbear -p 2222 root@172.17.0.3` and work only in
  `/workspace/armport-android-remote-worker`. Preserve other remote projects.
- Use the configured, already installed toolchain with offline dependency
  resolution. Keep SDK/NDK selection configurable; do not trigger downloads to
  satisfy missing prerequisites.
- Run focused protocol/native checks before an actual endpoint qualification.
  Record unavailable tooling or runtime as `UNVERIFIED` or `UNAVAILABLE`.
- Do not launch Mproj campaigns or change shared caches, accepted evidence,
  exact-PC promotion, or coverage for this work.

## Completion record

When implementation resumes, record the exact fixture/build contract, admitted
shapes, gate results, actual device/process/page-size facts, and remaining
limitations. Keep diagnostics compact and omit full hashes by default. Preserve
failed artifacts and rejected ledger bytes; do not erase them to obtain a clean
qualification result.
