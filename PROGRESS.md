## 2026-09-29: FASTPATH SR-A7 full campaign passes

The cache-reuse campaign namespace
`armport-workspace/runs/sr-a7-fp-campaign-20260929-v9/` passes the complete
SR-A7 qualification: 94,462/94,462 exact PCs, 26,118/26,118 instances, and
60/60 deterministic shards, with zero mismatches. It reused 59 complete cache
records and executed one remaining shard after the repaired host templates
passed replay. Wall time was 366.713 seconds, including 6.747 accumulated
oracle seconds and 276.924 host-replay seconds. The final artifacts are the
qualification plan, form ledger, mismatch stream (empty), and summary; no
acceptance ledger was written because SR-A7 uses the canonical form ledger
directly.

SR-A7 is complete. The worker remained at the same qualified readiness and no
APK change was needed for the host-only repairs. The next card is SR-A8,
covering the statically held-out control-flow/control-transfer families.

## 2026-09-29: FASTPATH SR-A7 reuse campaign stops at NEON conversion mode

Campaign namespace
`armport-workspace/runs/sr-a7-fp-campaign-20260929-v8/` reused 58 complete
shard records and stopped before the final two shards with 2,851 mismatches at
93,630/94,462 exact PCs. All mismatches belonged to `vcvt.f32.s32 q4,q4` and
were vector-result differences caused by the NEON conversion template omitting
the standard FPCR wrapper. It inherited guest rounding modes instead of the
architectural NEON round-to-nearest/FZ/DN mode.

The conversion now enters and restores the standard NEON FPCR mode around
`scvtf`/`ucvtf`. Replaying all 2,851 preserved device mismatches against the
repaired host produces exact matches 2,851/2,851. Thirteen focused FP tests and
`git diff --check` pass. Campaign v8 remains stopped; the next attempt uses a
new namespace with cache reuse.

## 2026-09-29: FASTPATH SR-A7 reuse campaign stops at VST2 transfer width

The cache-reuse campaign namespace
`armport-workspace/runs/sr-a7-fp-campaign-20260929-v7/` reused 52 complete
shard records and reached 58/60 shards before stopping at 93,624/94,462 exact
PCs. The 70 mismatch records all belong to one A32 `vst2.32` writeback form,
`{d2,d3,d4,d5}`, and compare only `memory_delta`. The host lowering used
`st2 {v16.2s,v17.2s}`, which writes 16 bytes, while this four-D-register ARM
form transfers 32 bytes.

The paired structure lowering now uses `.4s` for both `ld2` and `st2` in the
four-D-register form. Replaying all 70 preserved device mismatches against the
repaired host produces exact matches 70/70. The campaign stopped before the
remaining two shards and is not resumed; the next attempt uses a new namespace
with cache reuse. No APK change is required.

## 2026-09-29: FASTPATH SR-A7 retry infrastructure stop consolidated

Three retry namespaces stopped on worker-side infrastructure: a `POST /v1/artifacts`
transport timeout, a bounded `WORKER_EXECUTION_FAILURE`, and a
post-restart `POST /v1/sr-oracle/jobs` transport timeout. They contained only
predeclared plans and no merged evidence, campaign summary, or acceptance
ledger, so those unusable run artifacts were removed. The shared SR cache was
inspected: all 410 records are complete and protocol-valid (297 base records
and 113 recovery records), so every reusable cache record was retained. The
worker restart did not restore the endpoint; another fresh campaign requires a
successful worker readiness check first.

## 2026-09-29: FASTPATH SR-A7 campaign stops at negative-accumulate rounding

The fresh full campaign namespace
`armport-workspace/runs/sr-a7-fp-campaign-20260929-v2/` passed 50 shard
boundaries and stopped at the first semantic mismatch in shard 51. It reached
22,025/26,118 instances and 87,478/94,462 planned exact PCs, with zero cache
hits and 43 mismatch records. No later shard, deterministic merge, or
acceptance step ran. The mismatch is one `vnmls.f32` instance
(`s14, s20, s16`), and every record has identical FPSCR/NZCV/outcome with only
the result vector differing by one or three bytes. Eight concurrent forms were
left at `needs_full_observations` when the gate stopped.

The host template had implemented negative non-fused accumulates as
`fsub` followed by `fneg`. ARM's established expanded sequence uses a sign
adjustment before the second rounded operation: negate the destination first,
use `fnmul` for `vmls`/`vnmla` or `fmul` for `vnmls`, then `fadd`. The same
general repair now applies to scalar and NEON vector forms. `vfms` also emits
the direct fused `fmsub` operation rather than `fnmadd`. Replaying all 43
recorded failing vectors with the repaired host template matches the preserved
device references 43/43 exactly. Twenty-nine focused SR tests, compilation,
and `git diff --check` pass.

Campaign v2 remains failed and is not resumed. The next action is a new fresh
full SR-A7 campaign namespace; no APK reinstall is required because this is a
host-template semantic repair.

## 2026-09-29: FASTPATH SR-A7 full campaign stops at client alignment admission

The fresh full SR-A7 campaign namespace
`armport-workspace/runs/sr-a7-fp-campaign-20260929-v1/` stopped at its first
local admission failure and published no merged qualification summary or
promotion ledger. The deterministic plan was written, but an oracle-instance
constructor rejected a 16-byte structure-memory alignment before that shard
could be submitted. No later gate or acceptance step ran; any complete cache
records produced by already in-flight work remain preserved under the stable
cache contract.

The static cohort contains 14 such instances covering 16 exact PCs. The vector
profile, native generator, Android worker, and wire representation already
admit 16-byte alignment; only the Python `SrOracleInstance` validation set had
remained at `{1,2,4,8}`. It now admits `{1,2,4,8,16}` while continuing to
reject 32. The device-oracle, FP qualification, and vector tests pass 18/18,
and `git diff --check` passes. This is host-only validation, so no APK reinstall
is required. Campaign v1 remains failed and must not be resumed; the next
action is a new fresh full SR-A7 campaign namespace using the same stable
result-cache path.

## 2026-09-28: FASTPATH SR-A7 repaired canary passes without Capstone lane metadata

The repaired fresh SR-A7 canary passes 563/563 planned exact PCs across all
26/26 instances and 3/3 shards, with zero cache hits and zero mismatches. Wall
time was 54.507 seconds; accumulated physical-oracle time was 27.514 seconds
and host replay was 8.253 seconds. Evidence is in
`armport-workspace/runs/sr-a7-fp-canary-20260928-v2/`. No full A7 campaign has
run yet.

All FP/NEON lane selection is now decoded from the exact A32 instruction bits.
The template layer contains no use of Capstone `vector_index` metadata.
Encoding-level decoders cover structure-element `vld1/vld2/vst1/vst2`,
scalar-by-element NEON FP arithmetic, core/element `vmov`, and element-source
`vdup`, with fail-closed class, datatype, register, lane, and alignment checks.
The original `vld1.32 {d19[0]}, [lr:0x20]` now performs a four-byte lane load
and preserves the sibling lane. The audit also found that vector f32
`vadd/vsub/vmul` had selected integer AArch64 opcodes; they now emit
`fadd/fsub/fmul`, which clears the earlier pending `vadd` digest mismatch.

Positive tests cover each encoding family, including a two-register `vld2`
lane generalization, and an invalid structure alignment is rejected as an
unsupported near miss. The complete admission and assembly gates still cover
94,462/94,462 exact PCs and all 31,443 emitted instances; 61 focused tests and
`git diff --check` pass. This is a host-template repair, so no Android APK
change or reinstall is required. The next gate is the fresh full SR-A7
campaign over 26,118 instances, 3,065,328 vectors, and 60 shards.

## 2026-09-28: FASTPATH SR-A7 canary stops at structure-lane translation

The reinstalled worker passes readiness with zero active children and advertises
two isolated oracle children, vector-generator revision 6, and execution-semantics
revision 10. The ARM32 environment probe reports all 7,423 required regions
fully mappable. A cache-bypassing million-index AArch64/ARMv7 cross-build run
passes with identical output and zero cache hits.

The fresh SR-A7 canary then stopped at its first semantic gate. It promoted
559/563 planned exact PCs and 24/26 reached instances across two of three
deterministically ordered shards, with zero cache hits. Twenty-two reached
instances qualified, one remained at `needs_full_observations`, and one produced
3,584 bounded mismatch records. No full campaign ran.

The first proven failure is the one-PC A32 instruction
`vld1.32 {d19[0]}, [lr:0x20]`. Capstone reports `vector_index=-1` for this
lane-form encoding even though its decoded operand text names lane zero. The
current general structure-memory emitter therefore treats the operand as a
whole D-register transfer, loads eight bytes, and overwrites the untouched
sibling 32-bit lane. Every recorded difference is confined to those four
sibling-lane bytes. A separate one-PC `vadd` instance reached
`needs_full_observations`, but campaign discipline leaves it undiagnosed until
the first structure-lane defect is repaired and a new predeclared canary is
run. The next repair must derive the lane semantically from the instruction
encoding, preserve the other D-register elements, and include both a positive
generalization test and an unsupported near-miss test before rerunning A7.

## 2026-09-28: FASTPATH SR-A7 construction passes; qualification APK awaits install

SR-A7 now emits, lints, and assembles the complete predeclared VFP/NEON
cohort: 31,443 emitted instances cover 94,462/94,462 accepted exact PCs. Seven
fallback-only instances trap and 12,059 fallback PCs remain outside the
accepted denominator. The device plan contains 26,118 accepted instances,
3,065,328 vectors, and 60 deterministic shards. Its representative canary
covers 27 semantic strata with 26 instances, 563 exact PCs, and three shards,
including scalar f32/f64, FP special-value vectors, all observed FPSCR modes,
non-fused accumulate, compare/status transfer, conversions, core/vector
moves, NEON vector/lane/integer shapes, scalar/literal/multiple/structure
memory, alignment, writeback, and predication.

The existing revision-6 vector generator already supplies the mandatory FP
special values and FPSCR modes. Its memory-profile input validation now also
accepts a 16-byte minimum alignment, without changing any previously admitted
profile output, so the explicitly aligned VLD/VST structure forms receive
legal mapped vectors rather than an implicit waiver. Fifty-four focused SR
tests, the Android fixture contracts, the ARMv8.0 assembly gate, and the debug
APK build pass. The APK at
`/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug/app-debug.apk`
awaits installation. After installation, the next required gates are worker
readiness/environment, the million-index cross-build check, then the fresh
three-shard A7 canary. No A7 device evidence has been promoted yet.

## 2026-09-28: FASTPATH SR-A6 passes; isolated-oracle concurrency validated

SR-A6 is complete. Local construction emits, lints, and assembles all 56,111
accepted non-control memory/system instances at 291,131/291,131 exact PCs, and
the 100,000,000-operation exclusive stress gate has zero lost updates. The
fresh revision-6-vector/revision-10-semantics canary passes 1,020/1,020 exact
PCs across 19/19 instances and 2/2 shards with zero mismatches and zero cache
hits. The fresh full campaign passes 291,129/291,129 exact PCs across all
56,110 instances and 84/84 shards. It qualifies 56,086 instances and applies
the fail-closed `misaligned_multi_register` waiver to the remaining 24; all
19,959 diagnostic mismatch records belong to that statically declared class.
The two SVC PCs remain HLE-native, 7,678 control-transfer PCs remain routed to
SR-A8, and 27,350 fallback PCs remain held out.

The completed campaign took 3,452.3 seconds with fresh cache reads. Its timing
split was 2,386.5 accumulated oracle seconds, 711.3 host-replay seconds, and
354.4 seconds of planning, assembly, transfer, cache publication, and report
overhead. The shared worker and qualifier now allow two independent fresh
oracle children while preserving sequential vectors and instances inside each
child, serialized host signal capture, and deterministic shard-order merge.
Live post-install validation passes the 7,423-region environment gate, the
million-index cross-build gate, and a fresh 1,020/1,020 canary. Its post-plan
window fell from 32.9 to 21.2 seconds (1.55x), while host replay fell from 13.0
to 6.3 seconds. End-to-end canary time fell from 101.3 to 86.3 seconds because
the unchanged full-census planning scan dominates this deliberately small run.

Concurrency is bound to one endpoint, provider, semantic capability, and
worker restart generation. Job IDs are generation-scoped, and submission,
status, and result responses must reproduce the request identity. A restart
therefore stops the run instead of allowing cross-session evidence to merge;
the session generation remains outside stable result-cache identity. Host
memory-change storage now starts at the architectural one-instruction bound
and retries from pristine pages on `ENOSPC`, reducing the typical allocation
from about 40 MiB to 40 KiB without truncating evidence. Fifty-five focused
tests, the Android contract vectors and debug APK build, `py_compile`, and
`git diff --check` pass.

## 2026-09-28: FASTPATH SR-A6 canary stops at isolated STREX monitor semantics

The installed vector-generator revision-5 worker passed readiness, the
7,423-region environment gate, and the million-index cross-build gate on a
cache miss. Fresh A6 canary v6 executed all 19 cases and both shards, promoting
1,014/1,020 exact PCs with 18 qualified cases. The only failure is the 6-PC
A32 `strex` canary. On 512 explicit unmapped-fault vectors, physical ARMv7
faulted before reporting monitor failure while the host CAS path returned
failure without touching memory. On three mapped vectors whose logical monitor
was valid, the host CAS succeeded but isolated physical `strex` failed because
the oracle harness had not established a hardware monitor. No full campaign
ran.

The host template now probes the guest address before its logical-monitor
fast-fail, preserving physical fault ordering. Execution-semantics revision 5
adds a fail-closed device-only `ldrex` prelude immediately before admitted A32
`strex` instances when the deterministic state names a valid monitor. The
prelude uses the `strex` status register as scratch, verifies the exact encoding
class, and is attached statically to all 53 admitted `strex` instances and the
single canary representative. Generic instructions and vector revision 5 are
unchanged. Forty-nine focused tests, the complete 291,129-PC planning audit,
the offline ARMv7 build, Kotlin contract vectors, APK assembly, and packaged-
native checks pass. The corrected APK awaits installation at
`/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug/app-debug.apk`.
SR-A6 remains unpassed.

## 2026-09-28: FASTPATH SR-A6 revision-5 alignment repair awaits install

The revision-4 worker passed readiness, the 7,423-region environment gate, and
a fresh million-index AArch64/ARMv7 vector cross-build gate with zero
differences. Corrected A6 canary v3 stopped at 631/1,020 exact PCs on the
physical ARMv7 alignment behavior of an A32 `ldrd` whose base aliases its first
destination. AArch64 ordinary loads accept the mapped misaligned addresses
where the device raises `SIGBUS`. The existing `misaligned_multi_register`
waiver is now fail-closed: every mismatch must be in an approved form and be a
physical-device `SIGBUS` at a word-misaligned guest address. Bounded full
records are retrieved one at a time, continuing after a valid waiver and
stopping at the first real mismatch.

Fresh canary v5 executed all 19 cases and both shards. Six multi-register cases
were validly waived and 11 cases qualified. It stopped at 1,011/1,020 exact PCs:
one `ldrex` case covering 3 PCs mismatched and one `strex` case covering 6 PCs
remained pending. Their shared cause is the vector profile injecting scalar-
legal misalignment into exclusive instructions, which require natural
alignment. No full campaign ran.

Vector-generator revision 5 carries a minimum legal alignment in each memory
profile. Doubleword, multi-register, and exclusive forms now receive aligned
mapped addresses plus explicit unmapped-fault vectors; scalar forms retain
legal misalignment coverage. Generic integer vectors remain unchanged. The
focused checkpoint passes 49 tests, and the offline ARMv7 native build, Kotlin
contract vectors, APK build, and packaged-native byte checks pass. The new APK
awaits installation at
`/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug/app-debug.apk`.
After installation, rerun readiness/environment, the mandatory million-index
cross-build gate, and a fresh A6 canary. SR-A6 remains unpassed.

## 2026-09-28: FASTPATH SR-A6 canary stops at cross-process memory-vector determinism

SR-A6 local construction now emits, lints, and assembles 56,111 accepted
non-control memory/system instances at 291,131/291,131 exact PCs. The
predeclared executable qualification cohort contains 56,110 instances and
291,129 exact PCs; another 7,678 exact PCs route statically to SR-A8, 2 SVC
PCs remain HLE-native, and 27,350 fallback PCs stay held out. The mandatory
host exclusive stress gate passes 100,000,000 operations with zero lost
updates.

The reinstalled revision-3-vector/revision-4-semantics worker passed readiness
and the post-install environment gate with all 7,423 regions mappable. Fresh
memory canary v1 stopped when several 4,096-vector mismatch records exceeded
the worker's bounded JSON/hex result transport. The host now requests only the
first complete mismatch record, caps native full evidence below the transport
limit, and gives that changed immutable artifact its own cache identity while
preserving all established identities. Fresh canary v2 then stopped at the
required evidence-integrity gate: an A32 `ldrd` base/destination-alias case
covering 125 exact PCs differed between digest-only and standalone full device
processes. A narrowly scoped second full replay reproduced six fault-versus-
nonfault changes beginning at vector 472, proving cross-process address-space
nondeterminism from unconstrained random memory bases rather than a digest
encoding defect. No canary evidence was promoted and the second shard and full
campaign did not run.

The reusable repair adds an explicit memory-vector profile at the existing
oracle artifact boundary. The shared C transform constrains decoded base and
index registers to the three declared data pages, schedules explicit unmapped
fault vectors, handles aliased base/index shapes fail-closed through the null
area, and handles PC-plus-register addressing without changing generic integer
vectors. The all-census admission audit assigns profiles to all 46,940
nonliteral memory instances in the executable cohort. Forty-seven focused
tests pass, and the offline ARMv7 native build, Kotlin contract vectors, APK
assembly, and packaged-native byte checks pass with vector-generator revision
4. The corrected APK awaits installation at
`/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug/app-debug.apk`.
After installation, repeat readiness/environment and the million-index
cross-build gate before rerunning the same predeclared A6 canary in a fresh
namespace. SR-A6 remains unpassed.

## 2026-09-28: FASTPATH SR-A5 passes complete physical-device qualification

The cache-bypassing revision-4 post-repair canary passes 172/172 exact PCs
across 19 instances and three shards with zero mismatches. Full campaign v3
then passes all 68 predeclared shards: 52,666/52,666 instances and
401,714/401,714 exact PCs qualify with zero mismatch records. It validated and
reused 34 preserved cache records, executed the remaining 34 shards against
the corrected physical ARMv7 worker, and appended only complete results under
the stable cache contract. The canonical ledger contains 501 qualified forms;
host execution took 209.555 seconds, device execution 814.233 seconds, and
wall time 1,160.000 seconds.

SR-A5 is passed. Evidence is in
`armport-workspace/runs/sr-a5-integer-canary-20260928-v6/` and
`armport-workspace/runs/sr-a5-integer-campaign-20260928-v3/`. SR-A6 is the
next instruction-family card. Only its local census inventory has begun; no
SR-A6 remote canary or campaign exists yet, so it is not expected to appear in
the remote progress tracker.

## 2026-09-28: FASTPATH SR-A5 revision-4 campaign stops at worker pipe transport

The revision-4 worker passed a fresh 172/172 exact-PC canary. The full
predeclared campaign then completed 34 of 68 contiguous shards, qualifying
32,120 instances and 3,144,320 vectors at 324,856/401,714 exact PCs. All 34
digest records parse and remain in the stable cache; there were no full-
observation requests. Shard 35 stopped with `NATIVE_OUTPUT_INCOMPLETE` and
published no reusable record, so no later shard ran and SR-A6 remains
unstarted.

The failure is in the worker pipe transport, not semantic evidence. The oracle
reserves guest ranges before reading stdin, so an address-busy child can emit a
complete status header and close while the parent is still writing a large
batch. The parent previously classified that early input close as incomplete
before the bounded reservation retry could inspect the status. The pipe pump
now drains and validates the child response and admits only an exact,
header-only `SR_ORACLE_ADDRESS_BUSY` result in this condition. Other early
closes still fail closed. A fresh worker build and post-install canary are
required before resuming SR-A5 in a new campaign namespace. The corrected
ARMv7 native binaries, offline contract vectors, APK assembly, and packaged-
native byte checks pass in the dedicated remote build container. The APK
remains there for installation at
`/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug/app-debug.apk`.

## 2026-09-28: FASTPATH SR-A5 revision-3 canary stops at address reservation

The preserved revision-2 evidence proves that the standalone 4,096-vector full
record is internally valid and matches the AArch64 result for every vector,
while the original large digest-only batch differs for exactly that instance.
The child had repeated only vector zero and silently accepted a missing VFP
signal frame as zero architectural state. Revision 3 now fails closed when the
VFP frame is absent and executes every vector twice, comparing the complete
observation before hashing it. The client requires the doubled replay count,
and the capability revision prevents all revision-2 cache records from being
admitted. Forty-two focused tests and the complete offline Android build and
contract vectors pass.

After installation, the physical worker advertises execution-semantics
revision 3, vector-generator revision 2, both census bindings, native readiness,
and job submission. Fresh canary v4 stopped on its first shard before any
semantic execution because the child returned `SR_ORACLE_ADDRESS_BUSY`; no
cache record or qualification ledger was published. The independent
fresh-process environment probe reports `fully_mappable` across all 7,423
regions with zero unmappable regions, so the readiness and job reservation
paths currently disagree. The canary gate is 0/172 exact PCs, later shards did
not run, and SR-A6 remains unstarted. The next SR-A5 action is to make whole-
range reservation readiness and bounded infrastructure retry consistent, then
use another fresh canary namespace.

## 2026-09-28: FASTPATH SR-A5 repaired canary passes; campaign stops at evidence integrity

SR-A5 now derives the architectural flag-write behavior for every supported
A32 data-processing, shift-alias, and multiply form from encoding bit 20 rather
than Capstone's lossy `update_flags` field. Future census form keys apply the
same exact-byte rule without changing or rewriting either frozen input census.
Positive ADC/SBC S and non-S checks, malformed-width rejection, and the owning
census/template/qualification suites pass. The repeated static gate remains
401,714/401,714 exact PCs with all 60,214 accepted non-PC-destination instances
assembled.

Fresh canary v3 passes 172/172 exact PCs across all 19 cases and three shards
with zero mismatches. The full 68-shard campaign then stopped at its first
required evidence-integrity gate. Shard 1 qualified 149,438 exact PCs across
1,030 instances. In shard 2, digest-only evidence selected one ordinary non-S
A32 `add` case for full observations, but the full replay's device digest did
not equal the digest-only result for that same immutable case. Both cache
records are preserved. Shard 2 does not promote, so the stopped campaign gate
is 149,438/401,714 exact PCs; no full-family ledger was published. No later
shard ran and SR-A6 was not started. The next action remains in SR-A5: isolate
the device digest/full determinism defect without weakening the evidence gate,
then rerun a fresh predeclared campaign namespace.

## 2026-09-28: FASTPATH SR-A5 stops at integer device canary

The ARMv7 worker admission contract now advertises and exact-matches both the
canonical MBExp structural census and the existing fmodex accepted-only class.
The fmodex fallback class remains held out. The rebuilt APK passes its offline
native packaging and Kotlin contract vectors and the updated physical worker
advertises the two bindings.

The deterministic SR-A5 plan contains 52,666 accepted non-PC-destination
integer instances covering 401,714 exact PCs. It assigns 64 vectors to every
instance and 4,096 to one representative of every form, routes the 111
PC-destination instances and their 418 exact PCs to SR-A8, and partitions the
campaign into 68 library-bound shards. The predeclared canary covers 21
semantic failure strata with 19 distinct instances.

The first canary namespace stopped on a report-publication defect after
execution; it is preserved. The repaired v2 namespace reused that unchanged
device evidence and reached the semantic gate. Sixteen of the first seventeen
executed instances qualified, promoting 155/172 planned canary exact PCs. One
`adc` instance produced 3,843 NZCV-only mismatches. Its A32 encoding has S=0,
but Capstone reports `update_flags=True`, causing the generator to emit `adcs`
and overwrite NZCV that physical ARMv7 preserves. The first mismatch is vector
zero and every observed difference is confined to NZCV.

SR-A5 remains failed with full promotion at 0/401,714. Per the first-failed-gate
rule, the remaining two canary shards, the 68-shard campaign, and SR-A6 were not
run. The next action is a byte-derived, fail-closed A32 S-bit decoder with a
positive flag-writing case and this non-S near miss, followed by a fresh
predeclared SR-A5 canary namespace.

## 2026-09-28: FASTPATH SR-A5 integer construction started

SR-A5 now has exact-byte integer decoding and AArch64 templates for every
integer mnemonic present in the canonical MBExp and fmodex censuses. The
implementation covers the sixteen data-processing opcodes and operand shifts,
`movw`/`movt`, multiply and multiply-accumulate forms, bitfield operations,
reversals, and extending operations. It preserves the frozen guest register,
PC-read, NZCV, Q, predication, and fail-closed PC-destination contracts.

The reusable construction gate scanned all 60,326 integer instances. The
SR-A5-owned accepted cohort emits, lints, and assembles at 401,714/401,714
exact PCs across 60,214 instances. Another 418 accepted exact PCs in 111
PC-destination instances are routed to SR-A8 as required. One malformed
fallback-only word remains an explicit unsupported trap and is excluded from
the accepted denominator. The focused SR suite passes 82 tests, including
native AArch64 semantic checks for flags, predication, PC folding, shift edge
amounts, bitfields, aliased long multiply, and sticky Q behavior.

SR-A5 is not passed. The physical ARM32 oracle endpoint was unavailable at the
first construction checkpoint, so device differential qualification and
F-tier promotion remain 0/401,714. Per the card gate, the next action stays in
SR-A5: predeclare the representative integer canary, run it against the real
ARM32 worker, stop on its first mismatch, and only then launch the remaining
integer qualification cohort.

## 2026-09-28: FASTPATH SR-A4 passes corrected live gates

The corrected physical worker reports `READY`, native ARM32 execution, vector
generator revision 2, and execution-semantics revision 2. Its post-install
environment probe again found all 7,423 regions mappable with zero unmappable
regions, and a fresh capability-bound replay of the six A3 cases qualified 6/6
with zero disagreements.

The repaired million-index cross-build gate passes on a cache miss: the AArch64
and ARMv7 semantic streams are identical and the device's first-vector replay is
deterministic. Device oracle time was 44.292 seconds. The frozen A4 pilot then
passed 20 forms × 1,000 vectors. All 20 forms remained fail-closed traps, with
zero mismatch records, exact-PC promotion 0/28, and fallback held-out denominator
zero. Its replay reused one stable-cache result and produced a byte-identical
`form-ledger.json`; combined pilot oracle time was 3.150 seconds and host template
execution time was zero because no A5 generator exists yet.

SR-A4 is passed. Evidence is in
`armport-workspace/runs/sr-a4-vector-cross-build-20260928-v3/`,
`armport-workspace/runs/sr-a4-device-recheck-20260928-v2/`, and
`armport-workspace/runs/sr-a4-pilot-20260928-v1/`. SR-A5 was not started.

## 2026-09-28: SR-A4 live failure isolated and fixed; corrected APK needs install

The first live failure was a host polling defect: the oracle request admits a
300-second job and the client enforces a 330-second deadline, but one 20-second
connection timeout escaped the polling loop. The submitted job completed within
the overall deadline. Idempotent status/result reads now retry transport loss
without extending that deadline; HTTP and protocol failures remain terminal.

The repaired client then consumed the retained million-vector result and found
a real semantic mismatch. A bounded 64-vector full-observation reduction found
64/64 GE-only differences: expected GE 0 for 32 vectors and GE 1 for 32 vectors,
while the device returned inherited GE 4 for all 64. The reversible EOR canary
does not modify GE. The ARM32 launch trampoline used `msr cpsr_f`, which does
not restore APSR GE[3:0]. It now uses `APSR_nzcvqg`; the assembled instruction
is checked semantically and the packaged oracle contains the full flag write.
Worker capabilities now bind execution-semantics revision 2, preventing the
stable cache from reusing results produced by the faulty executor.

The owning SR tests pass (25 tests), the offline ARM32 worker build and contract
vectors pass, and the corrected APK matches the remote build artifact. APKs
remain in the remote build container under
`/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug/`;
the redundant local mirror was removed.
SR-A4 remains unpassed pending installation and rerun of the million-index gate;
the 20-form pilot and SR-A5 were not started.

## 2026-09-28: FASTPATH SR-A4 stops at million-index transport gate

The installed revision-2 worker reports `READY`, native ARM32 execution through
the A32 instance-batch profile, and a 4,096-byte page. The post-install device
environment check passes with all 7,423 probed regions mappable and zero
unmappable regions. A fresh capability-bound replay of the existing six-case
A3 fixture cohort is `QUALIFIED`: 6/6 cases match with zero disagreements.

The required million-index AArch64/ARMv7 cross-build run submitted one physical
device job with no cache hit, then stopped after about 52 seconds when the
client timed out polling that job. A bounded diagnostic query immediately
afterward found the job completed and the worker responsive, but the gate run
did not consume or compare its result and did not perform the required
first-vector deterministic replay. The gate is therefore failed with reason
`SR_ORACLE_CLIENT_POLL_TIMEOUT`, not treated as a semantic mismatch or a pass.
Per campaign discipline it was not retried, the frozen 20-form × 1,000-vector
pilot was not started, and SR-A4 remains unpassed. Its exact-PC result remains
0/28 accepted PCs promoted (fallback denominator 0). No SR-A5 work started.
Evidence is in `armport-workspace/runs/sr-a4-device-recheck-20260928-v1/` and
`armport-workspace/runs/sr-a4-vector-cross-build-20260928-v1/`.

## 2026-09-28: FASTPATH SR-A4 construction complete; live gate blocked on APK install

SR-A4 now provides the shared revision-2 deterministic vector generator, its
native AArch64 binding, the complete architectural observation comparator, and
the digest-first qualification orchestrator. The vector profiles cover the
integer and shift edges, all NZCV states, FP32/FP64 special values and ties,
FPSCR rounding/FZ/DN modes, aligned and legal-misaligned addresses,
page-crossing addresses, and an unmapped fault address. The qualifier keeps
the fmodex fallback-only class held out, uses an append-only recovery cache,
fetches full device records only after a digest mismatch, emits narrow
mismatch records, and publishes a deterministic form ledger. `armport sr
qualify-pilot` runs and replays the frozen 20-form A3 cohort; its predeclared
accepted exact-PC denominator is 28 and its fallback denominator is zero.
Because all current A-tier generators are fail-closed traps until SR-A5, this
A4 pilot does not itself promote an exact PC.

ARM32 and AArch64 control/fall-through capture now normalize signal scaffolding
identically while retaining real fault kind/address/PC data. The oracle
capability binds the vector-generator revision, and the Android build verifies
that the exact instance-oracle child is packaged. The focused SR checkpoint
passes 69 tests. The full A2 identity/trap regression again passes 100,000
vectors per template with zero differences and byte-identical reruns. The
offline ARM32 worker build and all Kotlin/native contract vectors pass.

The rebuilt debug APK is staged at
`armport-workspace/runs/sr-a4-worker-build-20260928/armport-worker-debug.apk`.
It could not be installed from the build-only remote container: its AArch64
ADB daemon aborts during startup, while its alternate ADB binary requires an
unavailable x86-64 loader. The live endpoint therefore still advertises the
A3 capability without a vector-generator revision. Per the fail-closed gate,
the million-index AArch64/ARMv7 cross-build check and the live A4 pilot were not
run, no form ledger was accepted, and SR-A4 is not marked passed. Install the
staged APK on the existing physical ARM32 device, then run
`tools/sr_vector_cross_build_selftest.py` followed by `armport sr
qualify-pilot`; stop on either failure.

The repository-wide test runner reached 930/955 before stopping at a non-SR
paired-sample pipeline expectation: its fixture provider selected no verified
function and returned `incomplete` rather than `partial_translation`. The
isolated failure is outside the SR files changed here; no later FASTPATH family
was started.

## 2026-09-28: FASTPATH SR-A3 device gate passes

The rebuilt ARM32 worker is live and reports native readiness `READY`; the
SR-0.1 environment probe again found a fully mappable device range with zero
unmappable regions. The current APK reproduced all six predeclared scalar
fixture cases with zero disagreements.

The accepted-only fmodex pilot ran 20 forms × 1,000 vectors. Both executions
returned successful oracle output, their semantic records were byte-identical
after excluding the intentionally measured elapsed-time field, and the first
end-to-end run measured 430,345 vectors/minute. The pilot admitted zero
fallback PCs. The 100,000-vectors/minute gate therefore passes. Evidence is in
`armport-workspace/runs/sr-a3-pilot-20260928-v1/` and the current-build six-case
qualification is in `armport-workspace/runs/sr-a3-six-case-20260928-v1/`.

SR-A4 is next; the fallback-only class remains held out of the accepted exact-
PC numerator and denominator until it has its own execution evidence.

## 2026-09-27: FASTPATH SR-A1 and SR-A2 pass; SR-A3 device work started

SR-A1 now provides the pure instruction-template interface, deterministic
registry and fail-closed fallback, inverse-condition and CSEL wrappers,
live-NZCV preservation, FP lane insert/extract helpers, and guest-window
address formation. The universal trap uses the frozen trap-registry ordinal in
`brk` and a plain trailing 32-bit instance number; it does not create a new
identity per instance. Its lint rejects x18, host-frame/stack use, wrong-width
guest or dedicated registers, scratch live across a host call, and target
instructions rejected by GNU `as -march=armv8-a`. The canonical MBExp and
fmodex censuses pass the gate: all 1,821 form records lint and batch-assemble,
with zero lint or assembly failures.

SR-A2 now has the Linux/AArch64 native form executor and the versioned,
fixed-width state/observation ABI intended for the ARM32 child as well. It
reserves the 4 GiB plus high-guard window once per batch, maps only declared
guest pages inside that reservation, loads the complete pinned core/vector and
thread-context state, executes the exact once-assembled bytes, captures
fall-through, trap, fault, and named control landing outcomes, emits complete
byte-level memory deltas, and restores mapped pages before every next vector.
The memory regression proves two vectors see the same initial page. The
control regression proves a direct-call landing reports its kind and guest
target. The required identity and trap gate passes at 100,000 vectors apiece:
zero differences and byte-identical independent reruns.

SR-A3 implementation was active at its shared device boundary. The portable counter-based
vector generator is C source shared byte-for-byte with the executor ABI, binds
output to ISA, exact encoding, IT condition, seed, and index, and covers the
integer edge table plus all sixteen NZCV states without vector transfer. The
fixed-width batch ABI and host encoder/parser reject malformed extents,
overlapping or out-of-range pages, duplicate instance IDs, incomplete Thumb IT
context, non-control landing kinds, and failed child outputs that try to carry
reusable evidence.

The canonical fmodex census loads into the oracle with 21,662 accepted-only
instances, 8,237 instances shared by accepted and fallback PCs, and 25,911
fallback-only instances. All remain available for qualification, but their
accounting stays split at 98,016 accepted PCs and 91,262 held-out fallback PCs;
fallback results cannot enter the accepted numerator or denominator.

The ARM32 exec child now cross-builds with NDK r23 on the corrected remote
builder endpoint. It reserves both device-reproducible segments with the
SR-0.1 verified-hint fallback, admits only exact locally assembled ARM/Thumb
load-state trampoline bytes carried in the batch, places instance and IT bytes
at original guest addresses, installs fall-through/control UDF landings, loads
r0-r14, NZCVQ/GE, FPSCR, and d0-d31, captures core/VFP/fault state from the
signal context, reports complete byte deltas, restores pages between vectors,
and repeats every first vector to detect oracle nondeterminism. Its JNI launcher
uses the existing bounded fork, timeout, cancellation, and reap boundary. New
authenticated SR-oracle capability/readiness endpoints are separate from the
qualified scalar capability, so that capability identity and its caches remain
unchanged; the separate oracle job route now admits only the canonical
fmodex accepted class and keeps fallback-lookup words held out. The rebuilt
debug APK is ready; the live endpoint still needs that APK installed before
the SR-oracle pilot and throughput gates can be recorded.

The remote debug APK build and its Kotlin/native contract checks pass. At this
checkpoint the endpoint was not yet available, so the live execution gates
were deferred to the 2026-09-28 continuation above.

## 2026-09-27: FASTPATH SR-0.3 and fmodex SR-0.4 complete

SR-0.3 now passes through final reconciliation. The reconciler consumes and
validates the complete executable-ownership partition, canonicalizes duplicate
instruction PCs only inside `proved_shared_tail`, and still rejects every
other duplicate. The 408 shared-tail PCs reduce 567 additional owner claims
deterministically to the lowest inventory ordinal. The independent Rizin
symbol reference now uses positive ELF `STT_FUNC` sizes as its boundary fact;
Rizin-only starts without such a bound remain zero-size corroborating markers
rather than invented analysis bounds. The final reconciliation has 2,071
accepted functions, zero rejected functions, zero conflicts, and 189,278
unique exact PCs. Its explicitly classified non-denominator residual remains
308 deferred-trap bytes plus 1,692 `SR_UNOWNED` A32 bytes.

Fresh decoder consensus at
`armport-workspace/runs/decoder-consensus-fmodex-v1-20260927/` qualifies all
189,278 exact PCs with zero failures: libVEX supplies 188,969 records and GNU
ARM objdump supplies 309 fail-closed fallbacks. The canonical final
reconciliation is
`armport-workspace/runs/static-inventory-reconciliation-fmodex-v2-20260927/`;
its decoder-bound denominator is complete and it publishes the SR structural
scope used by the census.

The canonical fmodex SR-0.4 census is
`armport-workspace/runs/sr-0.4-census-fmodex-v2-20260927/`. It passes all gates:
189,845 packet claims map one-to-one, the 567 shared-tail duplicate claims
canonicalize to 189,278 structural PCs, and unknown or undecodable instances
are zero. There are 55,810 instances, 953 forms, and only A32 PCs. Per the
lead's policy, 91,262 aligned fallback-lookup words are qualified and counted
as their own `fallback_lookup_qualified` class but excluded from the accepted
exact-PC gate. The accepted gate is therefore 98,016/98,016, not
189,278/189,278. Instance ownership totals reconcile exactly to the structural
scope: 98,016 accepted plus 91,262 fallback-lookup PCs.

The focused SR extraction, ownership, reconciliation, census, and config
checkpoint passes 87 tests. Existing caches, accepted ledgers, historical run
namespaces, and their identities were not rewritten. No download was used.

## 2026-09-27: FASTPATH SR-0.3 ownership passes; reconciliation stops on shared PCs (superseded)

The narrow fmodex repair is complete. The extractor now recognizes the exact
unconditional ARMv4T `mov lr,pc` plus register/immediate `ldr pc` call pair,
including AAPCS register aliases, and the one observed `movw` constant-index
variant. Non-adjacent, predicated, writeback, dynamic-index, and changed-shape
near misses remain rejected. The existing bounded A32 `cmp`/`addls pc,pc`
branch-veneer proof already covered the GCC table family and retains its
complete-entry and out-of-range near-miss checks. The exact five-instruction
libgcc register restore is classified as `sr_resume`; a changed context layout
remains unsupported.

Because the v4 residual remained above the card's 2% threshold, the approved
fixed-width fallback was applied only inside proved ARM-mode function extents.
Every aligned word that independently decodes as one A32 instruction receives
an exact per-function lookup entry; unsupported words retain an explicit trap.
Ownerless gaps bracketed on both sides by accepted A32 extents are classified
`sr_unowned_a32_bytes` without inventing a function owner. Independently
reachable code takes precedence over another coarse extent's deferred claim,
while genuine code/data and mixed-state conflicts still fail closed.

Fresh scan v6 at
`armport-workspace/runs/static-discovery-fmodex-scan-v6-20260927/` passes the
SR-0.3 ownership gate: 2,071 accepted functions, zero rejected functions, zero
unknown ISA candidates, zero ambiguous bytes, and zero unclassified bytes.
The complete executable partition is 755,480 proved instruction, 8,172 proved
embedded-data, 36 alignment, 1,632 shared-tail, 6,020 linker-owned PLT, 308
deferred trap, and 1,692 explicitly SR_UNOWNED A32 bytes. Residual is 2,000 of
767,320 `.text` bytes (0.260647%), below the 2% escalation threshold. The
focused extractor/ownership checkpoint passes 65/65 tests.

The first preliminary reconciliation then stopped before artifact publication.
Its exact-PC builder found 408 duplicated PCs with 567 extra claims. All 408
are exactly the 1,632-byte `proved_shared_tail` ownership region: 392 are
pre-existing reachable shared-tail PCs and 16 add one fallback claim beside a
reachable owner. There are no fallback-only duplicate PCs. The current
reconciler does not consume the ownership ledger and therefore cannot prove
that these duplicates represent one canonical native body.

Per the first-failed-gate rule, independent decoder consensus did not start and
no final reconciliation artifact was published. The next bounded repair is to
bind reconciliation to `executable-ownership.json`, deduplicate an exact PC
only when that ledger classifies it `proved_shared_tail`, and retain the
canonical record deterministically. Any duplicate outside that class must
still fail. Then rerun preliminary reconciliation in a new namespace before
generating decoder evidence.

## 2026-09-27: FASTPATH SR-0.3 canonical ownership gate stops

The runtime-reference binding blocker is resolved without weakening its
validation. An fmodex-bound pre-reference scan proved that the retained Mproj
sidecar already closes ISA state for this source, so no runtime correspondence
index is needed. The canonical fresh scan is retained at
`armport-workspace/runs/static-discovery-fmodex-scan-v1-20260927/`; it is
byte-identical to the pre-reference scan for functions, rejections, and the
ownership ledger.

The zero-unknown-ISA gate passes. The scan accepts 1,727 functions and rejects
312, all with proved ARM state and the reason `unresolved indirect control flow
is not supported`. The `.text` byte partition is 239,732 proved instruction,
6,376 embedded data, 36 alignment, 1,568 shared tail, 369,132 deferred
unreachable, 148,616 rejected, 1,796 unowned, and 64 ambiguous bytes. The five
unowned ranges and seven ambiguous ranges are explicitly retained in the
ownership ledger. The separate `.plt` has 6,020 linker-owned bytes.

The required executable-byte classification gate fails on the 1,796 unowned
and 64 ambiguous bytes. Rejected plus deferred residual is 517,748 of 767,320
`.text` bytes (67.474848%), far above SR-0.3's 2% escalation threshold. Per the
first-failed-gate rule, decoder consensus and reconciliation did not run, and
SR-0.4 fmodex remains gated. No cache, accepted ledger, or historical run was
rewritten.

The next bounded repair remains in SR-0.3: classify the five unowned ranges,
resolve the seven code/deferred ownership overlaps with general fail-closed
rules, and rerun in a new namespace. The much larger indirect-control residual
then requires the lead's explicit disposition because per-function repair is
outside the current card and the residual exceeds its escalation threshold.

## 2026-09-27: FASTPATH SR-0.3 stopped at runtime-reference binding

SR-0.3 started with the required fresh `libfmodex.so` static-discovery
invocation. All inputs were existing offline artifacts: the canonical source
library, its retained Mproj ISA-state sidecar, and the local GCC 4.8 runtime
archive. The scanner stopped before extraction with
`runtime reference state/range mismatch` because the selected correspondence
index was generated against MBExp section coordinates, not fmodex. The
fail-closed validator correctly refused to reuse those rows for another ELF.

No scan artifact or output namespace was published, and no decoder-consensus,
reconciliation, SR-0.4 fmodex census, or later SR family ran. Existing caches
and historical run artifacts were not changed. Per the first-failed-gate rule,
SR-0.3 stops at this construction input gate.

The next bounded step is an fmodex pre-reference scan using the bound ISA-state
sidecar but no foreign runtime correspondence index. If it retains an
unknown-state residual, generate an fmodex-specific correspondence index from
that exact scan with the existing offline runtime archive, then rerun the
canonical `static-discovery-fmodex-scan-v1-20260927` namespace. Only a scan
that passes this binding may proceed to decoder consensus and reconciliation.

## 2026-09-27: FASTPATH SR-0.4 full-scope MBExp census passes

The lead selected full canonical structural coverage rather than lowering the
instance-count gate to the accepted-packet subset. SR-0.4 now consumes both
the accepted function packets and the identity-bound v43 exact-PC scope. The
additional structural PCs are labeled `sr_unowned` in instance and form
ownership counts; census inclusion cannot grant function ownership or native
translation admission, so the two Curl regions still lower to `SR_UNOWNED` at
module emission.

The fresh v3 MBExp census passes every configured gate: 840,289/840,289
canonical structural PCs, 838,886/838,886 accepted packet PCs, 167,002 base
instances, zero unknown or undecodable instances, and 1,403 explicitly
unowned PCs. Its ISA totals are ARM 797,469, T16 40,387, and T32 2,433. The P3
join covers all 838,886 packet PCs; its absence on the 1,403 supplemental PCs
is reported separately and creates no evidence. The census has 868 forms.

An independent v4 run passed the same gates. `instances.jsonl.gz`,
`forms.jsonl`, and `census-summary.json` are byte-identical between v3 and v4.
The focused SR-0.1/SR-0.2/SR-0.4 component checkpoint passes 32/32 tests, the
CLI/config checkpoint passes 7/7, and syntax plus whitespace checks pass. An
aggregate artifact audit independently sums to 840,289 PCs: 838,886 owned and
1,403 unowned.
No existing cache, ledger, contract identity, or failed v1/v2 namespace was
rewritten. The fmodex portion of SR-0.4 remains gated by SR-0.3 ownership
closure, and Phase A has not started.

## 2026-09-27: FASTPATH SR-0.4 stopped at inconsistent instance-count gate

Implemented the SR-0.4 packet census in `src/armport/sr_forms.py` and exposed
it as `armport sr census`. The new producer reads every encoding from the
source ELF, reconstructs Thumb IT state from the ordered packet stream, builds
the frozen form key including effective condition/S behavior, operand kinds,
register aliasing, writeback, width/signedness, FP datatype, and PC/SP roles,
and writes deterministic `instances.jsonl.gz`, `forms.jsonl`, and
`census-summary.json` artifacts. It can also join the non-evidentiary P3 IR
records into per-form opcode sets. One identity covers the census artifact
boundary; instances and forms do not receive recursive identities.

The first MBExp run in `sr-0.4-census-mbexp-v1-20260927` stopped at source
decode admission because Capstone exposes legacy internal names for valid VFP
architectural spellings. The rule now compares the packet mnemonic with the
source-byte decoder's exact architectural spelling and derives the base
mnemonic without those internal aliases. A VFP generalization regression was
added; the failed v1 namespace was preserved.

The repaired fresh run in `sr-0.4-census-mbexp-v2-20260927` maps exactly
838,886/838,886 accepted packet PCs, with zero unknown or undecodable
instances. The optional P3 join also matches all 838,886 packet PCs. The run
nevertheless fails the required historical instance-count gate: the accepted
packet corpus has 166,798 unique `(ISA, source bytes)` instances, not 167,002.

The difference is explained exactly. The v43 whole-library structural scope
has 840,289 PCs and 167,002 unique instances. Its additional 1,403 PCs are the
two quarantined Curl owners, and they contribute 204 encodings not present in
the accepted packets. Those regions have no accepted function packets and are
explicitly `SR_UNOWNED`. Thus the current SR-0.4 text combines a packet-only
838,886-PC coverage gate with the 167,002 count measured over the larger
whole-library structural scope. No expected count was lowered and unowned code
was not admitted implicitly. Per the first-failed-gate rule, SR-0.4 stops here
pending the lead's choice: use the measured accepted-packet baseline of
166,798, or explicitly expand the census input contract to the 840,289-PC
structural scope while retaining its 1,403 PCs as unowned. Fmodex census and
Phase A did not start.

The focused SR-0.4 suite passes 6/6, including IT splitting/effective S-bit,
alias and PC/SP form roles, fail-closed packet/source disagreement, VFP alias
normalization, optional P3 joining, CLI routing, and byte-deterministic output.

## 2026-09-27: FASTPATH SR-0.2 contract v1 frozen

Added `src/armport/sr_contract.py` as the single identity-bound, deterministic
SR contract artifact for all of FASTPATH §5. It freezes the core/vector
register map and scratch sets, x18 prohibition, flag and FP policies, the
segmented 32-bit window and safe reservation fallback, fixed guest-image bases
and measured MBExp/fmodex spans, host frame, control and non-local transfer
rules, trap registry and report shape, boundary classes, and APK output layout.
The contract binds the SR-0.1 device result: initial FPSCR `0x60000000` and all
7,423 required 64 KiB regions, accepting either proven `MAP_FIXED_NOREPLACE`
or exact-address `verified_hint` mode. The support image keeps its fixed
reservation but remains explicitly unmeasured until SR-C1 builds it.

The contract uses one `sr_contract_id` over canonical content and no nested
identities. Validation fails closed on register aliasing, any x18 assignment,
unaligned or incomplete windows, overlapping measured image spans, incomplete
trap/boundary registries, invalid frame slots, changed frozen-v1 content, and
partial SR-0.1 evidence. The focused SR-0.2 suite passes 15/15, the combined
SR-0.1/SR-0.2 suite passes 24/24, the execution-provider regression suite
passes 39/39, actual SR-0.1 evidence binds successfully, and independent
process serialization is byte-identical.

The repository-wide compact suite stopped at 874/900 with two failures in the
older pipeline suite. Per the first-failure rule only the first was inspected:
it expects the obsolete exact stderr substring `"stage": "complete"`, while
the pipeline now reports `"stage": "complete [16/16]"`. No pipeline code or
tests were changed in this SR card, and the unrelated failure was not repaired
or used to weaken the SR-0.2 gate.

## 2026-09-27: FASTPATH SR-0.1 ready; unpacked game data is authoritative

SR-0.1 now closes with `READY_FOR_SR_0_2`: the container, remote NDK r23
builder, Genymotion arm64 runtime, and real 32-bit worker process are ready,
with zero environment gaps. The ARM32 process records CPU part `0x805`, initial
FPSCR `0x60000000`, and simultaneous reservation of all 7,423 required 64 KiB
regions. This device's older kernel ignores `MAP_FIXED_NOREPLACE`; the probe
detects that behavior with an occupied-page check and uses a non-destructive
address hint that must return the exact requested start. The guest-required
segments are `[0x00010000,0x01000000)` and `[0x10000000,0x2c000000)`. The
unused interval between them remains available to the ARM32 host PIE.

The original Warband OBB is not a dependency. Its contents were unpacked long
ago into the project's existing offline inputs, and later milestones consume
those unpacked data roots directly. OBB presence is not probed, is not an
environment gap, and is not a milestone gate; legacy `obb_present` fields in
the SR evidence schema are informational only. The focused SR suite passes
9/9 tests, the execution-provider suite passes 39/39, the remote debug APK and
fixture contract build pass, and whitespace/syntax checks pass.

## 2026-09-27: P2 closed at the static marginal-PC gate

The added-function P2 funnel is complete in
`armport-workspace/runs/v43-added-funnel-20260927/proposal-v1/`. Its frozen
eligible scope contains 1,404 functions and 317,425 exact PCs. Static
accounting measured 249,663 owner-attributed marginal PCs, 28,133 constructed
PCs, and 6,215 statically executable PCs, with zero units left in an unknown
plan or dependency state. The predeclared minimum was 10,000 marginal exact
PCs, so the terminal decision is `NO_GO_LOW_MARGINAL` at 6,215/10,000. No
cohort, canary, full campaign, or acceptance was run, and canonical accepted
Mproj coverage remains 184,660/840,289.

The dominant residuals are construction not yet diagnosed (218,017 PCs),
pre-helper pairing-method rejection (16,527), directed-recipe admission
rejection (2,751), incomplete execution-plan path recipes (2,485), and memory
contract requirements (1,361). These are recorded as static residual classes,
not as a post-execution success filter or an implied unlock estimate.

The prior 16 GiB report OOM is resolved without changing cache formats or
identities. Baseline evidence workers now finish before ownership is loaded;
the ownership index is released at its true last use; graph, closure, parsed
cache, packet-sort scratch, and unreferenced anchors are released before
admission; overlapping owners share equal PC tuples; and exact classification
uses counts instead of retaining redundant PC buckets. Admission still accepts
four general workers but reduces only its copy-heavy validation concurrency
from live cgroup headroom. Both `report-v4` and the final proposal completed;
the focused funnel suite passes 32/32 tests, with syntax and whitespace checks
also passing.

## 2026-09-27: P2 ownership RAM blocker cleared by shared-effect indexing

Ownership construction now stores canonical candidate tuples, interns complete
semantic effect variants across overlapping graph owners, and releases mutable
owner maps as each immutable result tuple is finalized. This removes the prior
per-owner deep-copy multiplier while preserving candidate/effect identities and
fail-closed conflict handling. The packet fallback, raw fallback,
materialization, and cache-write loops now publish bounded progress phases.

The same 2,042-owner shard that previously died at the 16 GiB limit completed
ownership materialization, wrote its scoped cache, and constructed all 2,042
owners. Ownership completed at 340.183 seconds and the run reached the end of
owner construction at 642.664 seconds, with no OOM or resource retry. The
focused ownership/construction/funnel suite passes 37/37 tests, including an
overlapping-owner effect-sharing regression.

P2 is no longer blocked by ownership memory. The shard then stopped at the
next independent fail-closed gate,
`MPROJ_BOUNDARY_EXIT: external typed exit is not a contracted code entry`;
no units, funnel decision, campaign, or acceptance were published. That
boundary contract is the current P2 checkpoint and was not weakened as part of
this memory optimization.

## 2026-09-27: P3 Dynarmic IR census gates pass; CFG grouping remains

Added the isolated `census_a32` operation without changing the admitted
`translate_a32` contract or its accepted artifacts. The full v43 result is at
`armport-workspace/runs/dynarmic-ir-census-v43-v3-20260927/`: all
838,886/838,886 packet PCs have an `ok` or classified-failure record, with
zero protocol errors and zero unclassified failures. All 10,679 accepted
scalar-f32 PCs reproduce the frozen operation-graph shape with zero
mismatches. The only census failure class is 7,889 fail-closed
`IT_CONTEXT_MISMATCH` records. The bounded eight-worker run took 35.110
seconds.

The helper now exports unoptimized IR opcode/type/argument data, per-PC
operation ranges, conditions, exception kinds, end locations, and complete
terminal trees for ARM and Thumb input. This remains a static triage inventory:
it executes no guest code, creates no evidence, adds no translation route, and
changes no accepted coverage. The native lock file is unchanged; the existing
bridge/translation suites and the new census protocol tests pass.

One deliverable remains open: v3 uses bounded one-instruction blocks. This is
a safe over-partition for exact-PC census accounting, but it is not the
requested v43 CFG-leader grouping. The function packets expose the number of
basic blocks but not their leader list, so closing P3 requires deterministic
leader reconstruction (including alternate entries, local branch targets, and
conditional fallthroughs) plus a fresh census namespace. Do not treat the
passing census gates alone as completion of that structural requirement.

## 2026-09-27: Earlier P2 ownership resource checkpoint (superseded)

The fresh P2 namespace is
`armport-workspace/runs/v43-added-funnel-20260927/`, with ownership output
restricted to `armport-workspace/cache/v43-ownership/`. Graph, current-runtime
resolver/fault metadata, and closure artifacts were regenerated successfully;
closure accounts for 49,453 records with 49,414 at E2 and 39 declared resolver
blockers. The v43 unit builder then repeatedly reached the container's 16 GiB
memory ceiling while constructing the ownership index, including with the
predeclared helper scope split to 8 deterministic owner shards. The smallest
attempted shard contained 2,042 of 16,340 helper owners and still exited 137
before producing a cache or units.

Two general fail-closed scaling defects were corrected and covered by 37
focused passing tests: scoped construction now retains only selected graph
owners and binds that scope into new cache identities, and packet ownership is
consumed as a projected single-pass stream with fallback indexing restricted
to selected spans. These changes lowered retained unrelated state but did not
clear the resource gate. At this checkpoint P2 was stopped at step 2 with
`BLOCKED_OWNERSHIP_MEMORY`; the newer shared-effect implementation above has
since cleared that blocker. No freeze, proposal, campaign, acceptance, or
`NO_GO_LOW_MARGINAL` claim was made. Historical `ns4-*`, accepted v43, and
coverage-scope artifacts were not written.

## 2026-09-27: P1 cross-backend scoreboard and function census complete

Published the identity-bound cross-backend union report at
`armport-workspace/runs/coverage-union-v43-20260927/cross-backend-coverage.json`
and the per-function census at
`armport-workspace/runs/coverage-union-v43-20260927/function-completeness-v3/`.
The MBExp union is 195,423/840,289 exact PCs; with FMOD it is
209,591/884,480 (23.696522%). No backend key falls outside its structural set.
The Mproj/Dynarmic function view has zero fully covered functions; four are at
least 90% complete with 112 PCs uncovered. All acceptance fixtures, input
identity checks, duplicate/conflict gates, and focused tests pass. Independent
reruns are byte-identical and each tool completes in under one minute. Backend
ledgers remain separate and no historical artifact was changed.

## 2026-09-26: project symbol index regenerated

Regenerated `project-symbol-index.txt` with
`tools/generate_symbol_index.py` after the v43 acceptance checkpoint. The
index covers 377 Python files. The generator completed successfully; it only
reported existing invalid-escape `SyntaxWarning`s from the bundled Dynarmic
`docopt.py` source.

## 2026-09-26: v43 campaign accepted and exact coverage regenerated

The passed v43 full campaign was accepted through
`tools/mproj_unit_campaign_accept.py` into the new namespace
`armport-workspace/runs/mbexp-static-v43-qualification-accepted-20260926/`.
The prior v17 accepted ledger remains unchanged. The protected acceptance
validated 2,871/2,871 units and 7,064/7,064 promoted exact PCs; those PCs were
already present in the prior ledger, so the marginal gain is 0 and accepted
Mproj coverage remains 184,660/840,289 (21.975773%) under the corrected v43
denominator. The regenerated Mproj-backend-only combined view is
198,828/884,480 (22.479649%),
with 99,004 accepted unit and evidence records. No product-frontier
translation or linking was started.

## 2026-09-26: v43 full qualification campaign passed

The validated v43 namespace was resumed through the full campaign with the
remote progress logger. The final `full-campaign` stage passed in 513.551
seconds with eight workers, zero retries, zero resource failures, and no cache
misses or rejected entries.

The canonical campaign state reports 2,871/2,871 units and 7,064/7,064 exact
PCs promoted, 100% forward coverage, byte-identical reverse artifacts, and
byte-identical deterministic merged artifacts. The namespace is therefore a
passed qualification campaign, not merely a canary result. No acceptance-ledger
append or product-frontier translation was started.

## 2026-09-26: v43 fresh qualification canary passed

The fresh namespace
`armport-workspace/runs/mbexp-static-v43-qualification-integration-v3-20260926/`
completed through canary with `LOG_SERVER=http://<reporter-host>:8765`.
All eight stages passed: plan, freeze, prioritize, static-plan, state-delta,
semantic-preflight, canary-freeze, and canary-campaign. The canary covered
3,000 units with no infrastructure retries or resource failures.

The optimized semantic-preflight stage completed in 672.350 seconds, down from
the previous 2,713.642 seconds. It used the eight-worker ceiling and completed
both production forward/reverse plus cached-order with 2,729 cache hits and no
cache misses or rejected entries. The complete canary qualification took
approximately 43 minutes and ended with status `passed`.

The full-cohort campaign was not launched automatically after canary; the
validated namespace is ready for the separate `--through campaign` resume.

## 2026-09-26: incremental semantic-preflight memory reset

One additional optimization was completed in the dominant production
forward/reverse path; no qualification run or remote-device work was started.
Historical production-shape metrics attribute about 3,195 aggregate CPU-seconds
across forward and reverse to shared-memory reset, more than either ARM32 or
AArch64 execution alone. The reset previously rebuilt the large writable-ELF
logical baseline and revisited every materialized ELF page for every concrete
case.

The Unicorn owner now tracks content-dirty and permission-changed pages. A
same-layout reset visits only those pages plus concrete-state overlay pages,
while preserving full restoration for changed inputs, sparse ELF pages,
fault-protected pages, patches, and non-owned engines. The large writable-ELF
baseline is reused while the exact patch overlay is unchanged and rebuilt when
that overlay changes. Aggregate counters report candidate/skipped reset pages
and logical-baseline rebuild/reuse without changing cache identities or
canonical evidence.

The focused memory-mapping, memory-fault, exit-contract, review-boundary, and
Unicorn-overhead suites pass: 36 tests run, 34 passed and two optional tests
skipped. Compilation and whitespace checks pass. Fresh end-to-end timing remains
deliberately deferred to the already documented validation run.

## 2026-09-26: ARM32 remote-offload feasibility checkpoint

`AUTO_T5.md` was applied to the proposed semantic-preflight offload. The
result is recorded in the bounded, identity-free
`reports/auto-t5-decision.json`; no remote-device benchmark or campaign run was
started in this pass.

The current Android worker cannot execute the v43 campaign workload. It exposes
only the qualified fixed scalar ARM32 fixture, while every production unit in
the frozen cohort uses FP/vector state and almost all also require memory and
fault observations. Consequently, the current endpoint can offload zero
production campaign units without a new executor contract.

The smaller directed-recipe preflight is not a useful first integration target.
The historical 316-case check completes locally in about 15.966 seconds, and
the current v43 qualification path skips it entirely. Even making that older
check free could save at most 0.829% of the historical 1,926.487-second
semantic-preflight stage, well below AUTO_T5's 20% promotion threshold. The
decision is therefore `NO_GO_LOW_IMPACT`, not a claim that remote acceleration
is impossible.

A meaningful remote speedup would require a general ARM32 source executor that
loads bounded game code, restores GPR/FP/vector/FPSCR and memory state, enforces
instruction boundaries, and returns branch, memory, exit, and fault
observations in batches. That is a separate architectural project and remains
unimplemented. The already completed local semantic-preflight simplification
(two campaign runs, write-only cache population, and an eight-worker ceiling)
remains the near-term optimization awaiting a fresh timed validation with the
mandatory remote progress logger.

## 2026-09-26: semantic-preflight optimization pause checkpoint

The first heavy-stage optimization pass is implemented but not yet timed on a
fresh integration namespace. The previous v2 qualification remains the latest
published run: its semantic preflight took 2,713.642 seconds and passed. No new
campaign or acceptance run was launched at this checkpoint.

The old preflight executed four large passes over essentially the same frozen
cohort: direct-selector forward, production forward/reverse, cache-warm
forward, and cached-order forward. The new path retains the required fresh
exact-PC and deterministic replay gates while reducing that to two campaign
runs:

- Production forward/reverse is the fresh proof. Its cohort is a statically
  checked superset of the direct repair closure, and the executor resets all
  mutable state at every unit boundary, so the same canonical result supplies
  the direct-selector proof without re-executing 2,725 units.
- A new explicit write-only result-cache mode disables every cache read while
  allowing only complete freshly computed records to be appended under the
  existing cache identity contract. Production can therefore populate the
  cache, and cached-order can prove exact hits and byte-equivalent evidence
  without a separate cache-warm execution.
- The v43 qualification configuration now permits at most eight workers
  instead of four. This is a conservative ceiling, not an assumption that all
  eight will fit: the generic scheduler still caps by effective CPUs and
  memory, and its existing confirmed-OOM retry remains active. The prior run
  measured about 0.99 GiB peak per fresh shard; this container exposes 10 CPUs
  and 16 GiB, while the frozen policy retains a 2 GiB reserve and 15% headroom.
- Semantic-preflight progress now describes the actual seven logical phases
  (four setup/static phases, production forward/reverse, and cached-order
  forward) instead of reserving progress slots for four obsolete runs.

The prior timing artifacts show why this is the correct first optimization.
Direct-selector and cache-warm cost 589.962 and 587.723 seconds respectively,
while production forward/reverse cost 1,163.026 seconds and cached-order cost
36.661 seconds. Removing the two duplicate passes saves about 1,178 seconds at
the old four-worker setting before parallel scaling. The fresh-pass aggregate
also attributes about half of paired execution time to ARM32 source execution,
but the available Android endpoint currently advertises only the qualified
fixed scalar fixture, not the general memory/control/fault observation profile
needed by this cohort. The endpoint at `<worker-host>:49321` is healthy and
`READY`; no device benchmark was run because its present profile would not be
representative.

The write-only cache path has a positive execution test that fails if any read
is attempted, and cold/warm integration tests now require exactly production
plus cached-order. Campaign contracts, result-cache contracts, semantic-cache
reuse, integration orchestration, integration scheduling/reporting, and the
focused Unicorn execution test all pass. Compilation, CLI parsing, and
`git diff --check` pass.

Remaining work is bounded: run one fresh semantic-preflight validation in a
new namespace with `LOG_SERVER=http://<reporter-host>:8765`, confirm the
eight-worker ceiling fits without retry/OOM, require the same 100% exact-PC, reverse replay,
deterministic merge, and cached-order gates, then compare actual wall time with
2,713.642 seconds. Do not use the Android worker for this workload until its
general source-executor profile and observation contract are implemented and
independently qualified; notify the user before any device benchmark.

## 2026-09-26: v43 post-discovery evidence, remap, and product-frontier checkpoint

The non-mutating post-discovery stages are now recorded under
`armport-workspace/runs/static-inventory-reconciliation-mbexp-v43-20260926/`.
The corrected structural floor contains 840,289 exact PCs: 838,886 from
accepted packets and 1,403 from established code regions of the two retained
rejected owners. Independent decoder evidence is complete for all 840,289
records; libvex supplies 834,612 and GNU binutils supplies 5,677 fallback
records. The consensus stream has no emitted disagreement records and is bound
to the byte-identical source/reference ELF. A separate pairwise diagnostic
found 1,412 libvex/GNU overlap nonmatches; these are represented by the
fail-closed fallback/selection policy, not claimed as strict dual-decoder
agreement. If the next campaign requires that stronger interpretation, resolve
that diagnostic before treating the decoder gate as closed.

Inventory reconciliation itself remains incomplete, as intended by the v43
ownership policy. It retains 5,570 structural records (5,568 accepted and two
rejected), with conflict codes
`EXECUTABLE_FUNCTION_RANGE_OWNERSHIP_INCOMPLETE` and
`UNTRUSTED_ARMPORT_ADDITIONAL_START`. This is a static-ownership stop, not a
decoder stop; no accepted ledger was rewritten.

The backend remap in `coverage-remap-v43.json` uses `(RVA, ISA state, size)`:
Mproj 184,660, Dynarmic 10,679, verified rules 84, and union 195,423 / 840,289
(23.258%). All retained backend PCs are inside the corrected set; outside-set
records are zero. The historical Mproj denominator and accepted artifacts
remain immutable.

The existing official v15 integration configuration was not reused: it is
bound to the historical 521,461-PC scope and 2,871-unit cohort. Its prior v17
namespace remains a passed historical canary/forward/reverse/deterministic
campaign, but no new v43 canary was claimed. A fresh v43 predeclared cohort and
coverage scope are required before any campaign gate can run.

The v43 scope and a fresh namespace copy of the historical canary cohort are
now materialized under the same reconciliation run. The cohort contains 2,871
units and 7,064 exact PCs, with zero outside-scope, mixed-scope, or dependency
rejections and 2,620 required anchors. This is a scoped canary input only; no
integration configuration was created and no translation or execution run was
started.

The retained ordinary product frontier is also a historical partial result:
4,164 functions entered production, 162 objects were assembled and validated,
and the run stopped at module eligibility with 5,736 blockers; module
reconstruction was unsupported and linking was not attempted. Re-running that
frontier against the scoped v43 ownership model would require a new
code/data-boundary decision, so it is deliberately deferred. The next session
can resume at fresh v43 cohort definition and official canary preparation,
then return to translate/assemble/object/module/link once the static policy is
explicitly accepted for that cohort.

## 2026-09-26: MBExp static-ownership v43 scoped-closure checkpoint

The v43 scan in
`armport-workspace/runs/static-discovery-mbexp-scan-v43-20260926/` is the new
authoritative result. It emits 5,568 functions, gains 83 from v41, and has zero
accepted-entry regressions. All unknown-state and non-Curl unexplained
candidates are gone. The focused extraction/runtime/discovery/ownership suites
pass 117/117; compilation and whitespace checks are clean.

The common cause was not 83 independent decoder defects. Stripped discovery
had assigned multiple cold fragments to coarse `next_entry_point` extents, so
one entry-less unreachable range rejected an otherwise exact reachable packet.
The final rule admits only the recursively reachable portion of a hidden
discovery extent or an entry independently observed by the retained Mproj
guest-PC evidence. It refuses a gap containing an ARM/Thumb mapping symbol or
an independently proved alternate entry. Ordinary sized ELF symbols, literal
near misses, unresolved control flow, and reachable code/data conflicts retain
their previous fail-closed behavior.

The 83 accepted packets explicitly quarantine 11,216 bytes as
`deferred_unreachable_bytes`. This class is reported separately, remains an
ownership/module-reconstruction blocker, and is not represented as code, data,
padding, or complete static ownership. It therefore permits safe partial
translation of the reachable packets without weakening the whole-module gate.
The scan summary now reports deferred and rejected executable byte totals
directly.

Only two rejected owners remain, both Curl: `Curl_ssl_config_matches` has 92
unexplained bytes and no retained Mproj guest-PC evidence;
`Curl_http_readwrite_headers` has a 3,272-byte reachable-code/embedded-data
conflict and does have retained Mproj entry evidence. Together they account for
3,364 rejected executable bytes. The latter is an explicit unsupported direct
path, not silently skipped. Per the current priority, stop case-by-case static
work here and use the statically admitted function set as the predeclared
partial-translation cohort; retain the exact-PC campaign gate before claiming
game compatibility. Full module reconstruction remains closed.

## 2026-09-26: MBExp static-ownership v40 pause checkpoint

The v40 scan is the latest authoritative static-discovery result in
`armport-workspace/runs/static-discovery-mbexp-scan-v40-20260926/`. It accepts
5,444 functions with zero accepted-entry regressions from v39. Static
ownership remains incomplete, so reconstruction, decoder-evidence generation,
and reconciliation remain closed.

The remaining frontier is 95 unexplained candidates covering 24,228 candidate
bytes, three unknown-state candidates covering 296 bytes, and one deeper Curl
reachable-code/embedded-data conflict covering 3,272 bytes. The ownership
denominator contains 3,264,654 proved instruction bytes, 179,318 proved
embedded-data bytes, 504 alignment bytes, 4,484 linker-owned bytes, and 27,796
rejected bytes. The Curl case is not the next priority.

The accepted progression from v34 was 5,403 -> 5,418 in v37 -> 5,428 in v39
-> 5,444 in v40, always with zero accepted-entry regressions. V37 fixed an
evidence-precedence defect: a validated runtime boundary may relax discovery
to one control hit, but it cannot replace a satisfied two-hit control-target
consensus. V39 added exact A32 state proofs for one-word branch veneers and
compact-EHABI save/restore correspondence. V40 extended the latter to discover
post-exit functions recursively within the same EHABI interval. These rules
are semantic and fail closed; their unsupported near misses are covered.
V38 was a no-change research scan produced before provisional runtime state
could be upgraded and is superseded.

One further bounded rule is implemented and locally tested but has not been
scanned: an empty compact-EHABI interval may prove only a linear,
SP-preserving A32 leaf ending in `BX LR`, or a state-preserving branch to an
independently known ARM entry. SP-changing, calling, conditional, unresolved,
and unwind-mismatch shapes remain unsupported. The focused extraction,
runtime, and discovery-evidence checkpoint passes 106/106; compilation and
whitespace checks pass. No scan process remains running.

### Next session

Run this exact tree as v41 and compare it to v40. Stop unless all 5,444 v40
accepted entries remain accepted. If the gate passes, measure whether the
three empty-frame state cases and small post-exit leaf tails close as expected,
then continue the dominant unexplained family by aggregate shape. Keep the
single Curl conflict deferred unless it becomes the final blocker. V35, v36,
and v38 remain research artifacts only.

## 2026-09-26: MBExp static-ownership v34 pause checkpoint

The v34 scan is the latest authoritative static-discovery result in
`armport-workspace/runs/static-discovery-mbexp-scan-v34-20260926/`. It accepts
5,403 functions: three more than v33, with zero accepted-entry regressions.
Static ownership remains incomplete, so no later reconstruction, decoder-
evidence, or reconciliation stage was started.

The remaining frontier is 113 unexplained candidates covering 25,972 candidate
bytes and three reachable-code/embedded-data conflicts covering 12,104
candidate bytes. The boundary frontier is zero. The ownership denominator
contains 3,255,096 proved instruction bytes, 178,596 proved embedded-data
bytes, 504 alignment bytes, 4,484 linker-owned code bytes, and 38,076 rejected
bytes. The remaining data conflicts are the three deeper Curl cases; do not
spend time treating them as isolated PC-specific exceptions.

This checkpoint adds two general, fail-closed evidence rules. An architectural
no-op entry veneer may fall through to an exact adjacent same-mode entry; a
flag-setting near miss remains unsupported. Old-GCC Thumb shared-frame exits
are recognized only when the outer entry canonically saves LR, the internal
target path does not save LR again, and every return consumes the saved PC.
The latter runs to a monotonic fixed point and removed the only boundary case
plus two of the five Curl conflicts. Positive and unsupported-near-miss tests
are included. The focused extraction, discovery-evidence, runtime, and
inventory suites pass 102/102.

V35 explored bounded runtime-layout prefixes and runtime-object-end plus
direct-control entry evidence. It gained 15 accepted entries but regressed
seven previously accepted entries, all associated with
`pc_relative_control_target_consensus`, so it failed the accepted-entry gate
and is not an accepted result. V36 was started with an additional split-
stability guard, then interrupted at this pause before completion. Its
namespace, `armport-workspace/runs/static-discovery-mbexp-scan-v36-20260926/`,
is incomplete and must not be used as a result. No scan process remains
running.

### Next session

Resume this static-ownership family from v34. Diagnose the seven exact v35
interior-split sources before launching another full scan. The likely general
fix is to retain a direct target inside an existing owner as an alternate entry
when splitting would invalidate the incumbent's independent ISA-state proof;
the rule must be semantic, fail closed, and have a near-miss test. Revalidate
the runtime-boundary work in a fresh namespace with zero accepted-entry
regressions, then continue the 113 unexplained ranges. V35 and v36 are research
artifacts only.

## 2026-09-26: MBExp static-ownership v33 checkpoint

The fresh v33 scan is the authoritative static-discovery result in
`armport-workspace/runs/static-discovery-mbexp-scan-v33-20260926/`. It accepts
5,400 functions: 329 more than v29, with zero accepted-entry regressions. The
Mission alternate-entry case is accepted. Static ownership remains incomplete,
so decoder-evidence regeneration and reconciliation did not run.

The remaining decode frontier is 113 unexplained candidates covering 25,972
candidate bytes, 5 reachable-code/embedded-data conflicts covering 24,780
candidate bytes, and one 2-byte boundary fallthrough. The ownership denominator
contains 3,243,258 proved instruction bytes, 177,756 proved embedded-data bytes,
504 alignment bytes, 4,484 linker-owned code bytes, and 50,754 rejected bytes.

This checkpoint adds three fail-closed evidence families: exact compiler
mapping-symbol layout transferred through validated GCC runtime-object
correspondence; a two-sided PC-relative literal-island proof; and repeated A32
raw-control-target consensus for post-return hidden entries. Runtime layouts are
retained only when they cover the exact assigned candidate range. That last
guard corrected the nine accepted-entry regressions exposed by v32. Positive
and unsupported-near-miss coverage is included.

Scan progress now reports continuous candidate-decoding progress rather than
appearing stuck at a discovery-round percentage. Remote progress delivery is
coalesced on a background worker, and fixed-point discovery uses a per-run
reverse dependency index: new no-return facts invalidate only exact callers,
while new boundaries invalidate only relevant boundary failures. On v33,
later discovery rounds reused thousands of cached decodes instead of clearing
the whole module. Focused extraction, discovery-evidence, runtime, and inventory
tests pass 100/100; compilation and whitespace checks pass.

The v30 and v31 namespaces were interrupted during performance diagnosis and
are incomplete. V32 completed but failed the accepted-entry regression gate;
it is superseded by v33 and must not be used as an accepted checkpoint.

### Next session

Continue the same static-ownership family from v33. Resolve the single 2-byte
boundary case, the five data conflicts, and then the 113 unexplained ranges
with general semantic evidence and near-miss tests. An in-item heartbeat for a
single unusually expensive decode remains a useful progress refinement. Require
zero rejected, unowned, and ambiguous executable bytes before starting decoder
evidence regeneration or static reconciliation.

## 2026-09-24: Mission frontier audit pause checkpoint

The v28 static-ownership result remains the authoritative published result;
this pause added no decoder or ownership changes and did not publish a new
scan. The remaining frontier is unchanged: 415 unexplained ranges, 83
reachable-code/embedded-data conflicts, 37 boundary fallthrough cases, and
one Mission alternate-entry rejection.

The first targeted audit narrowed the Mission case to
`_ZNK7Mission11check_parryERKiS1_PK7MissileRK7rglVec3S7_RK10Attack_recRfSB_`
at ARM entry `0xff188`, section 7 offset `709336`, sized range `6908` bytes.
Its evidence has six bounded A32 relative tables, a proved register-relative
literal region at offset `5780` of size `16`, and two adjacent unexplained
8-byte holes at offsets `5548` and `5572`. The rejection is specifically
`register-relative literal proof has an alternate control-flow entry`; this
is not yet classified as data or padding. The surrounding bytes include
already-proved PC-relative literals and a dispatch target, so a generic pool
waiver would be unsafe.

The exact producer/consumer/target trace was started and stopped at the pause
request before any edit. The next session should resume that narrow trace,
prove whether the dispatch target rebuilds the literal base and whether the
two holes are compiler-emitted data, then add a general positive and
unsupported-near-miss test before regeneration. After that, continue with
the 37 boundary, 83 data-conflict, and 415 unexplained families. Decoder
evidence regeneration and static reconciliation remain later steps.

## 2026-09-24: MBExp static-ownership v28 remote-progress checkpoint

The fresh scan completed in
`armport-workspace/runs/static-discovery-mbexp-scan-v28-20260924/` using the
documented Mproj ISA evidence and GCC 4.8 runtime correspondence inputs. The
scan ran with `LOG_SERVER=http://<reporter-host>:8765`; the endpoint passed the
health probe and accepted scan progress through completion.

The result is an exact accepted-entry and ownership match to v21: 4,949
accepted functions, 536 rejected candidates, zero unknown-state candidates,
and zero accepted-entry regressions. The ownership ledger reports 4,484
linker-owned bytes, 524 alignment bytes, 146,726 embedded-data bytes,
2,813,622 instruction bytes, 511,400 rejected bytes, zero unowned bytes, and
zero ambiguous bytes. Step 3 remains incomplete because rejected executable
bytes are nonzero.

The audit also added bounded scan progress reporting to `scan_elf`, the CLI
scan path, and the pipeline scan stage. It reports candidate-discovery rounds
and final function decoding through the existing best-effort `LOG_SERVER`
contract; callback or remote failures cannot change scan results. The focused
extraction, discovery-evidence, and inventory tests pass 87/87, with compile
and whitespace checks clean.

One audit experiment tightened no-return cold-tail ownership and caused 69
accepted-entry regressions in v27. It was backtracked before v28; the
published no-return rule remains the v21 rule. The guarded equivalent-entry,
literal-address, shared-tail state, and register-metadata fixes remain.

### Next session

Resume from v28. Inspect the remaining Mission literal-chain alternate-entry
case first, then repair the 37 boundary cases, 83 data conflicts, and 415
unexplained ranges with explicit semantic evidence. Require zero rejected,
unowned, and ambiguous executable bytes before changing this checkpoint to
complete. Decoder-evidence regeneration and static reconciliation remain
steps 4 and 5 and must not start before that gate.

## 2026-09-24: MBExp static-ownership v21 pause checkpoint

Decision: pause before decoder-evidence regeneration and static
reconciliation. Step 3 is **not complete**: the last fully published scan is
`armport-workspace/runs/static-discovery-mbexp-scan-v21-20260924/` with 4,949
accepted functions and 536 rejected candidates. Unknown ISA-state candidates
remain zero. The ownership ledger reports 4,484 linker-owned bytes, 524
alignment bytes, 146,726 embedded-data bytes, 2,813,622 instruction bytes,
511,400 rejected bytes, zero unowned bytes, and zero ambiguous bytes.

Completed since v16:

- v17 retained all 4,860 v16 accepted IDs and promoted both targeted A32
  tables plus the 91-entry table in `hidden_554a81143a76`.
- Equivalent Thumb guard revalidation promoted `curl_easy_escape` using an
  exact same-index, same-bound, same-dispatch proof; no bypass waiver was
  added.
- Exact ABI no-return propagation and bounded cold-tail ownership reduced the
  data-conflict/unexplained frontier substantially.
- Exact known-call/next-entry fallthrough handling reduced boundary cases from
  76 to 37. The remaining Mission literal-chain alternate is still rejected.
- Focused extraction, discovery-evidence, and inventory tests pass: 82/82;
  compilation and whitespace checks pass.

The v23 scan was started after a fail-closed literal-path repair but was
interrupted at the user's pause request before publishing. Its namespace is
incomplete and must not be treated as a result.

### Next session

1. Resume from v21 and inspect the remaining Mission literal-chain alternate;
   preserve the exact incoming-definition rule and add/retain its positive and
   direct-at-consumer near-miss coverage.
2. Resolve the remaining 37 boundary cases, then the 83 data conflicts and
   415 unexplained ranges with explicit semantic instruction/data/padding
   evidence. Do not use a generic inaccessible-byte waiver.
3. Regenerate once into a fresh namespace after the next coherent repair set;
   require zero rejected, unowned, and ambiguous executable bytes before
   changing this checkpoint to complete.
4. Only after step 3 is complete, update this file with the final ledger and
   pause. Decoder evidence regeneration and static reconciliation remain later
   steps 4 and 5.

## 2026-09-24: MBExp static-ownership v16 checkpoint — pause before v17

Decision: pause at a tested static-discovery checkpoint. Step 3 is **not yet
complete**, so decoder-evidence regeneration and static reconciliation did not
run. No execution campaign, accepted-ledger write, cache rewrite, or cache
identity change was made.

The latest published scan is
`armport-workspace/runs/static-discovery-mbexp-scan-v16-20260924/`. It retained
the zero-unknown-state result and completed with 4,860 accepted functions and
625 known-state rejections. Relative to v14, the guarded relative-table work
has promoted 21 whole functions: nine Thumb functions in v15 and twelve A32
or Thumb functions in v16. V16's remaining rejection classes are:

- 437 unexplained-range candidates;
- 107 reachable-code/embedded-data conflicts;
- 76 function-boundary fallthroughs;
- 3 unresolved indirect-control-flow candidates;
- 2 alternate-entry proof failures.

The v16 ownership artifact itself contains 2,766,236 proved instruction bytes,
144,396 proved embedded-data bytes, 298 proved alignment bytes, 561,100
rejected bytes, 242 unowned bytes, and zero ambiguous bytes. It remains
`complete=false`.

### Implemented and verified after v16 (not regenerated)

`src/armport/extract_switch.py` now proves both compiler families instead of
matching PCs:

- Thumb PIC relative-word tables in allocated read-only data, including exact
  PC-literal base recovery, low/high-register base aliases, callee-saved bases
  across calls, unsigned guards, remote accepted guard edges, and target-range
  validation. This promoted the nine v15 functions and then the cookie/form
  variants in v16.
- A32 relative-word tables now use comparison-start suffixes, exact unchanged
  stack-word reload aliases, conditional-return guards, repeated conditional
  comparisons, and the GCC 64-bit `SUBS/SBC` booleanized range guard. This
  promoted Agent, Operation, Android input, Notes, terrain/UI, and the other
  v16 switch owners.
- A bounded known-ISA fallback now reconstructs only the guard/dispatch slice
  when incremental worklist order separates the two. Targeted checks recover
  the remaining 29-entry Client table at `0xc657c` and Mission table at
  `0xe9244`; these changes still need v17 regeneration. Suffix revalidation
  disables that fallback so it cannot manufacture a guard for an alternate
  entry.

`src/armport/ownership.py` now accepts source image bytes and classifies only
short exact linker fill between two already bounded candidate ranges. It
recognizes repeated A32 NOP, legacy/modern Thumb NOP, and zero linker fill,
with a 15-byte maximum. A read-only rebuild of the v16 ledger with this rule
accounted for all 79 old gaps / 242 bytes: proved alignment rises from 298 to
540 and `unowned_bytes` disappears. The CLI and pipeline pass the source image
without changing cache identities. This must still be published by v17.

A proposed generic "inaccessible bytes" admission was tested and rejected: it
masked unsupported literal proofs and alternate switch entries in focused
near-miss tests. That change was fully reverted. Remaining rejected bytes must
therefore be resolved by concrete control-flow, no-return, boundary/alias, or
data/padding evidence rather than relabeling them.

Validation at this checkpoint is clean: 79/79 tests across
`tests.test_extract`, `tests.test_extract_discovery_evidence`, and
`tests.test_inventory` pass; `py_compile` and `git diff --check` pass for all
touched files.

### Exact continuation path

1. Regenerate once into a fresh v17 namespace. Confirm the two targeted A32
   tables and the first remaining table in `hidden_554a81143a76` are promoted,
   all 4,860 v16 accepted IDs are retained, unknown state remains zero,
   unowned bytes are zero, and ambiguous bytes remain zero.
2. Resolve any residual indirect/alternate-entry case before changing class.
   `curl_easy_escape` has a second loop guard that re-enters its proved dispatch
   at `0x348be2`; it needs equivalent-guard revalidation, not a bypass waiver.
3. Repair the remaining rejection families in this order: structural
   no-return propagation for the 107 code/data conflicts, exact shared-tail or
   alias handling for the 76 boundary fallthroughs, then explicit
   instruction/data/padding classification of the 437 unreachable ranges.
   Keep positive and unsupported-near-miss tests for each rule.
4. Stop only when the published ownership ledger reports zero rejected,
   unowned, and ambiguous executable bytes. Then update this file and pause.
   Decoder-evidence regeneration and static reconciliation are steps 4 and 5
   for the following session; do not start them as part of this checkpoint.

## 2026-09-23: MBExp scan-only discovery v4 ownership stop

Decision: stop at the first failed static-discovery gate. The fresh scan-only
qualification now matches the documented discovery expectations, but 100%
discovery has not been reached: ISA-state recovery and executable-byte
ownership are still incomplete. No semantic campaign, accepted-ledger write,
coverage publication, or exact-PC denominator regeneration ran. Existing
Mproj cache bytes, cache identities, and historical run namespaces remain
unchanged.

The authoritative fresh scan is
`armport-workspace/runs/static-discovery-mbexp-scan-v4-20260923/`. It used the
source-bound validated ISA-state sidecar retained by the completed product
frontier and wrote a first-class `executable-ownership.json` in the same new
namespace. The command was:

```sh
PYTHONPATH=src python3 -m armport.cli scan \
  armport-workspace/runs/mnb_noobb_3-1-5ec62d1760c8-20260801-073731/source-libraries/armeabi-v7a/libMBExpMobile.so \
  --isa-state-evidence armport-workspace/runs/product-frontier-mbexp-v1-20260923/mproj-isa-state.json \
  -o armport-workspace/runs/static-discovery-mbexp-scan-v4-20260923
```

### What passed

The fresh scan contains 4,272 accepted and 1,203 rejected candidates, for
5,475 unique starts. All 4,164 functions accepted by the prior product-frontier
scan remain accepted: there are zero accepted-function regressions. Three new
exact Thumb starts are accepted. They are the two expected missed functions at
RVAs `0x33df44` and `0x33df80`, plus a second independently materialized
callback at RVA `0x33f2ac`. The candidate-range audit has zero overlap. The old
80 gaps / 302 bytes became 79 gaps / 242 bytes: the named 18-byte leaf plus its
two-byte NOP and the 40-byte callback account for the exact 60-byte reduction.

The prior PC-relative Thumb-pointer rule incorrectly required physical
instruction adjacency. The real pointer at `0x33e042` has four unrelated
instructions between its literal load and `ADD r2,pc`. The repaired rule finds
the nearest same-register reaching definition only across one contiguous
basic-block run, stops at calls/jumps, rejects an intervening register write,
and rejects an alternate control-flow entry into the chain. It remains bound
to an in-function 32-bit literal, an odd out-of-function result, and one
non-PLT executable section. Five focused positive/fail-closed tests pass,
including a separated chain and an intervening-clobber near miss. Compilation
and whitespace checks pass.

Standalone `armport scan` now accepts `--isa-state-evidence`, validates that
contract through the existing extraction boundary, and publishes the existing
deterministic executable-ownership ledger. This matters for scan-only
qualification: scans v2 and v3 omitted the retained state sidecar and are
diagnostics only. V4 restores every prior accepted function and reproduces the
expected 788 unresolved ISA-state entries.

### First failed gate

The v4 ownership denominator is incomplete. `.plt` is separately classified
as 4,484 linker-owned bytes. The 3,472,272 `.text` bytes currently partition
as 2,090,528 proved instruction bytes, 94,484 proved embedded-data bytes, 266
proved alignment bytes, 1,286,752 rejected bytes, and 242 unowned bytes. There
are no overlap/ambiguous bytes. The 242 unowned bytes are 79 ranges: 51 of two
bytes, 24 of four bytes, one of eight bytes, and three of twelve bytes.

Exactly 788 rejected candidates still have no proved ISA state. Of the other
415 known-state rejected candidates, 395 are ARM and 20 are Thumb. Their
retained regions contain 439,140 code bytes, 20,948 data bytes, four padding
bytes, and 698,072 unexplained bytes. The dominant explicit failures remain
132 unresolved indirect-control-flow functions and 16 boundary-fallthrough
functions, followed by embedded-data conflicts and incomplete large ranges.

The validated Mproj state artifact contains no observation inside 786 of the
788 unknown ranges. Two ranges each contain one ARM observation 112 bytes from
the candidate entry. Those interior observations do not by themselves prove
entry state and must not be promoted without an exact control-flow constraint
from the entry. Decoder success and THE_GAME_RE's EHABI low-bit assumption
remain prohibited as state evidence.

### Exact next-session path

1. Start from v4; do not resume v2/v3 and do not rerun a semantic campaign.
   Treat `executable-ownership.json` as the byte gate and preserve its role
   categories rather than collapsing rejected ranges into generic gaps.
2. Implement a deterministic ISA-state constraint worklist over the frozen
   5,475 starts. Seed it only from symbol/mapping state, relocation-backed and
   PC-relative pointers, direct interworking edges, the validated exact Mproj
   entries, or qualified runtime/source-build evidence. Propagate only exact
   constraints and fail on disagreement. The two interior Mproj observations
   need a proved entry-to-observation path before use. Any component with no
   independent anchor requires new runtime or source-build evidence; do not
   default it to ARM.
3. Rerun scan-only into a new namespace after the state worklist changes. The
   required gate is zero unknown-state candidates with all current accepted
   starts retained. Stop immediately on a state conflict or regression.
4. Reprocess the 415 known-state rejection frontier. Work by aggregate class:
   bounded indirect/jump-table recovery, boundary fallthrough, embedded-data
   ownership, then incomplete large ranges. Each rule needs one positive
   generalization and one unsupported near miss. Rerun the scan after each
   class and stop at the first ownership/decoder failure.
5. Classify all 79 remaining inter-function gaps as exact instruction,
   data/literal or jump table, proved architectural alignment, or explicit
   conflict. Do not accept generic zero fill inside function ranges. Require
   zero unowned, rejected, and ambiguous executable bytes in the ownership
   ledger; `.plt` remains linker-owned.
6. Only after that gate passes, regenerate independent decoder evidence for
   the new exact-PC set. The old decoder-consensus manifest is bound to the
   647,624-PC floor and cannot validate an expanded set. Then run
   `tools/reconcile_static_inventory.py` with the v4 successor's
   `functions.jsonl` and `rejected_decode.jsonl`, source/reference ELF paths
   above and `/tmp/THE_GAME_RE/libMBExpMobile.so`, reference bounds
   `/tmp/THE_GAME_RE/index/funcbounds.tsv`, the new consensus manifest, and a
   new reconciliation output namespace. Require a complete denominator,
   complete byte ownership, and zero cross-decoder disagreements before
   mapping accepted PCs or starting any campaign.

## 2026-09-23: MBExp static discovery reconciliation and exact-PC checkpoint

Decision: stop before another product or semantic-coverage campaign. Function
starts are now reconciled much more accurately than THE_GAME_RE, and the known
instruction set has independent decoder confirmation, but whole-library static
ownership and the final exact-PC denominator remain incomplete. The next
session must continue source discovery/recovery first. Existing cache paths,
cache bytes, cache identities, and accepted ledgers were not changed.

### What the reconciliation established

The ARMport and THE_GAME_RE inputs are byte-identical copies of
`libMBExpMobile.so`. THE_GAME_RE has 5,204 `funcbounds.tsv` rows: 5,203
positive-size function starts and one zero-size terminal marker. ARMport has
5,472 unique, structurally evidenced starts: 4,164 previously accepted packets
and 1,308 decode-rejected candidates. Every one of THE_GAME_RE's 5,203 real
starts exists in ARMport. ARMport additionally found 269 starts backed by exact
direct-control or relocated-pointer evidence. No ARMport start was duplicated.

All 1,308 rejected entries remain in the corrected static inventory; the
comparison found no basis to discard any as junk. THE_GAME_RE corroborates
1,286 of their starts, while the other 22 are among ARMport's additional exact
starts. Boundaries match exactly for 5,096 functions. The other 107 apparent
boundary disagreements are explained by ARMport finding an additional start
inside a larger THE_GAME_RE range; ARMport's shorter ranges are the refined
ones. The corrected inventory therefore contains 5,472 functions.

THE_GAME_RE must not be used as the ARM/Thumb authority. Its builder treats the
low bit of an `.ARM.exidx` PREL31 result as an ISA-state bit, although linked
EHABI entries provide a boundary but not ARM/Thumb state. That produced 73
direct disagreements with ARMport entries that have independent state
evidence. In particular, THE_GAME_RE cannot resolve ARMport's 788 EHABI-only
unknown-state functions merely by labeling them ARM.

The old 521,461-PC denominator is exactly reproduced from the accepted
function packets. Another 126,163 unique instruction PCs are recoverable from
the proved code regions of known-state rejected functions, producing a
647,624-PC qualified floor. All 647,624 instruction boundaries received an
independent check: libVEX agreed directly on 643,417, and GNU ARM objdump agreed
on the remaining 4,207 Thumb PCs that libVEX does not decode correctly. There
were zero unresolved cross-decoder boundary disagreements. This is still a
floor, not the final denominator: 788 functions covering 128,588 bytes lack
proved ISA state, and the 520 known-state rejected functions still contain
698,348 unexplained bytes in aggregate.

The new byte-ownership audit also found 80 gaps totaling 302 bytes between old
function ranges. Of those, 72 bytes are zero alignment, 68 are ARM NOP
alignment, and 100 are legacy Thumb NOP alignment. The remaining two gaps (62
bytes) contain real Thumb code that both ARMport and THE_GAME_RE had missed:
an 18-byte leaf at RVA `0x33df44` and a callback body at RVA `0x33df80` with
its literal pool. Exact PC-relative Thumb pointers to those entries occur in
decoded code, including pointers at `0x33e042`, `0x33e1cc`, and `0x33e418`.

### What was implemented

Added `tools/reconcile_static_inventory.py` and focused tests. It compares
byte-identical source copies, normalizes ELF section offsets to RVAs, retains
all evidence-backed ARMport starts, explains reference-range splits, emits the
corrected inventory and compressed exact-PC set, audits executable-section
range ownership, and can validate a source-bound independent-decoder evidence
manifest without making the repository depend on the temporary armso virtual
environment. The retained artifacts are in
`armport-workspace/runs/static-inventory-reconciliation-mbexp-v1-20260923/`:

- `corrected-static-functions.jsonl`: 5,472 reconciled function records.
- `qualified-exact-pcs.jsonl.gz`: the 647,624-PC qualified floor.
- `decoder-consensus.jsonl.gz` and `decoder-consensus-manifest.json`: complete
  per-PC libVEX/GNU agreement evidence.
- `reconciliation-report.json`: function-start reconciliation plus the current
  302-byte ownership failure.
- `exact-pc-denominator.json`: the incomplete denominator and stop decision.

Two general extraction fixes were also implemented. Legacy Thumb `mov r8,r8`
(`c046`) is now recognized as architectural NOP padding, while zero fill is
still rejected inside a function because it can encode real instructions.
Adjacent Thumb `LDR literal; ADD register, PC` address materialization now
discovers an out-of-function target only when the computed pointer is odd,
inside a non-PLT executable section, and therefore carries explicit Thumb-state
evidence. This general rule discovers both missed callback entries without
keying behavior to their PCs or instruction positions. Positive and fail-closed
near-miss tests were added. The extraction, reconciliation, and existing
extraction suite checkpoint passes 48/48 tests; compilation and whitespace
checks pass.

### Required next stage before any campaign rerun

1. Run a fresh scan-only MBExp qualification in a new namespace with the two
   extraction fixes. Confirm that the two newly discovered Thumb entries are
   emitted, the affected neighboring functions decode correctly, no previous
   function regresses, and the 302-byte gap report shrinks exactly as expected.
   Do not overwrite the completed product-frontier run or rotate the shared
   Mproj cache.

2. Make executable-byte ownership a first-class gate. Every `.text` byte must
   be classified as reachable instruction, proved embedded data/literal or
   jump table, alignment/padding between proved boundaries, or an explicit
   unresolved conflict. Keep `.plt` separately classified as linker-owned.
   Require zero overlap and zero unclassified bytes. Do not accept generic zero
   fill inside functions as padding.

3. Recover the 788 unknown ARM/Thumb entries using only independent state
   evidence: direct interworking edges, relocation-backed pointers, exact
   PC-relative code pointers, mapping symbols, hash-bound Mproj guest PCs, or
   qualified runtime traces. Propagate these facts through a deterministic
   state-constraint worklist. Do not use decoder success or THE_GAME_RE's
   `.ARM.exidx` low-bit assumption as evidence. Any irreducible residue needs
   runtime/source-build evidence rather than a guessed default to ARM.

4. Reprocess the known-state rejection frontier after the padding and entry
   discoveries. The current major classes are 132 functions with unresolved
   indirect control flow, 16 with boundary fallthrough, embedded-data or
   jump-table entry conflicts, and many incomplete ranges inside very large
   functions. Add reusable CFG, bounded jump-table, PC-relative pointer, and
   literal/data ownership rules, each with an independent-decoder check and an
   unsupported near-miss. Stop on the first failed ownership or decoder gate.

5. Regenerate the corrected inventory and exact-PC set only after the fresh
   extraction closes. The final denominator is valid only when every admitted
   function has proved ISA state and every executable byte has one reconciled
   role. Operationally, “100% discovery” means complete executable-byte
   accounting plus closure over all static and runtime-observed entry evidence;
   a stripped binary cannot justify a stronger claim by decoder preference.

6. Map the existing Mproj, Dynarmic, and direct-rule accepted PCs onto the new
   structural PC set. Preserve evidence for unchanged `(section, offset, mode,
   size)` instructions, quarantine changed boundaries, and publish the revised
   numerator and denominator. The old 184,660/521,461 and projected
   195,339/521,461 percentages remain valid historical measurements of the old
   cohort, not whole-library percentages after discovery expands.

7. Only after the static gate is complete, rerun the ordinary product frontier
   with the already prepared function-production performance and progress/ETA
   fixes. Re-evaluate module eligibility, the unresolved-function frontier,
   object production, and linking. Linking was previously not attempted because
   module eligibility failed; it has not yet produced a linker failure.

8. Start heavy semantic coverage only from that frozen corrected denominator.
   Select one application-relevant family by exact marginal PCs and link/game
   impact, then follow the normal construction, canary, forward/reverse,
   determinism, and acceptance gates. Do not manufacture a cohort by filtering
   post-execution successes.

## 2026-09-13: MBExp baseline plus FP build fully reconciled

The completed v17 MBExp FP integration is the current authority. Its frozen
2,871-unit cohort passed the 533/533 exact-PC typed canary, 7,064/7,064 exact
PCs in the full forward campaign, independent reverse replay, and byte-identical
deterministic merge. Protected acceptance appended 7,064 marginal PCs to the
177,596-PC baseline, producing 184,660/521,461 accepted MBExp PCs and combined
coverage of 198,828/565,652 (35.150234%). The accepted union contains 99,004
unit and evidence records.

The official acceptance finalizer was rerun from the v17 campaign state,
frozen units, canonical merged evidence, prior ledger, and coverage scope. Its
accepted units, accepted evidence, coverage-ledger report, and exact-coverage
summary matched the retained v17 accepted artifacts byte for byte. This closes
the baseline-plus-FP workstream; the old 65/142-PC v1 canary remains a terminal
historical diagnostic, and seven typed Future PCs remain an explicit unsupported
residual. No helper-only or other campaign family ran during reconciliation.

## 2026-09-12: FMOD guarded-region construction repair checkpoint

Artifact reconciliation corrects the previous handoff: static v3 retained
176/254 original target PCs (78 missing), not 168/254. The end-only internal
predicate-join repair in static v4 retained 184/254 (70 missing), an eight-PC
construction gain. That rebuild produced 755 units / 1,331 exact PCs and six
rejected fragments in 28.2 seconds. These are construction counts; the last
canonical execution result remains 72/254 original targets promoted.

The next bounded repair preserves the existing entry anchor through native
guarded register setup and complete memory groups, and checks inverse-guard
ownership throughout the selected unit. It keeps exact source ownership,
ordered fault contracts, and closed CFG admission. Runtime validation now
rejects unaccounted native memory/control inside a group and supports proved
flag-neutral ORR/MOVW companions alongside ADD/SUB/MOV. Derived entry checks
consider only the accesses inside their own guard. The dependency-scoped
guard component advances to v5; existing cache bytes and shared cache location
remain intact.

The measured construction opportunity before this repair is 70 target PCs:
32 in groups with register/FP setup and 38 in group-completion/exit shapes.
The yield of this repair remains an estimate pending the v5 static diagnostic.
The configured state-delta, semantic-preflight, canary, campaign, and acceptance
adapters are registered; three focused adapter/state-delta checks pass. No
post-repair integration readiness or game-impact claim is established.

At the user's request, stop after focused regressions and one same-owner
construction comparison in ns4-e3-fmod-residual-254-rebuild-static-v5-20260912.
Do not launch semantic preflight or any execution campaign in this attempt.

## 2026-09-12: FMOD residual predicate repair pause before next run

The failed 1,025/1,310-PC owner canary was not rerun. Work stopped before the
next official attempt at the user's request. Its prior canonical result remains
72/254 original target PCs promoted and 182 missing.

The current repair changes construction rather than suppressing runtime
failures. Metadata units containing predicated source memory are now rejected
unless the exact unit owns its inverse native guard, and that rejection requests
a whole-CFG fallback. Native predicate coalescing now keeps a complete guarded
memory group through a proved join and permits only a decoded, memory-free,
control-free unconditional completion suffix before the next anchor/guard.
Derived guard proofs distinguish the branch target from the unit exit.
Entry-anchor validation rechecks both offsets, and the dependency-scoped memory
guard component advanced to v4 without rotating or removing the shared cache.

The focused native-predicate constructor and runtime-guard methods pass (two
methods), including a positive two-group internal-join case and a predicated
suffix near miss; the four changed modules compile. Rebuilding the same 103
complete owners in
ns4-e3-fmod-residual-254-rebuild-static-v3-20260912 produced 743 units and
835 anchors. Static target retention is currently 168/254, so the measured
construction remainder is 86 PCs, not 78. Ten fragments remain rejected:
seven for missing whole-CFG memory contracts and three for non-linear cache
CFG. No campaign, reverse replay, acceptance, or coverage step followed.

The highest-value remaining construction shape is now known. A representative
source region is STRNE; LDRNE; B; its native region is the exact inverse
B.EQ; STR; LDR, with the branch target immediately after both accesses.
There is no metadata anchor or declared exit at that internal source-branch
join, so the sound guarded pair is currently discarded. The next fix should
add an end-only, typed internal predicate-join cutpoint (not an independently
materializable entry), bind it to the exact source boundary and native target,
and keep unsupported conditions, targets, extra memory, and control-flow
near-misses closed. After that, handle only the residual proved prefix forms
(FMOV, MOV, ADD, ORR, or SUB) and then the eight pre-existing
paired-CFG exit-automaton units. Rebuild must retain 254/254 target PCs before
the one requested fresh official run.

## 2026-09-12: FMOD residual-254 owner rebuild stopped at forward canary

The 162 failed units from the repaired-baseline semantic preflight mapped to
103 complete fragment owners. Rebuilding those owners with the current unit
constructor retained all 254 target PCs, produced 774 units covering 1,310
exact PCs, and had zero construction rejection. Compared with the legacy
owner slices, the rebuild retained all 1,063 prior owner PCs, exposed 247
additional PCs in the same owners, and materialized 40 complete native guard
regions. Static prioritization predeclared all 774 units and 1,310/1,310 exact
marginal PCs; all 774 execution plans constructed. The required frozen-baseline
state-delta audit returned `decision=READY` at 7,199/7,199 PCs.

The fresh official canary
`ns4-e3-fmod-residual-254-canary-v1-20260912` then failed its forward exact-PC
gate at 1,025/1,310 PCs (78.244275%) and 662/774 units. Of the original 254
target PCs, 72 promoted and 182 remain missing. Promotion outcomes were 662
complete, 104 incomplete-obligation, and eight without a passing witness. The
734 execution errors were memory predicate 344, exit automaton 179, directed
CFG edge not reached 157, unobserved CFG edge pair 51, and unit-case fault 3.
All 774 plans were fresh misses; there were no rejected cache reads or resource
retries.

Per the first-failed-gate rule, the run stopped immediately. No reverse replay,
result acceptance, full baseline integration, coverage regeneration, or other
campaign family followed. The owner rebuild removed the prior vector-mapping
failure class but is not sufficient for the remaining guarded-memory and exit
shapes.

## 2026-09-12: FMOD repaired baseline stopped at semantic preflight

The full FMOD baseline was statically frozen by replacing every unit owned by
the seven repaired fragments, rather than filtering any execution result. The
scope freezer now supports this fail-closed owner overlay: it requires the
declared old and regenerated unit counts, exact equality between declared and
regenerated owner sets, a complete post-replacement dependency graph, and the
existing source/cache/runtime and coverage-scope contracts. Its positive and
owner-near-miss regression passes.

The frozen cohort replaced 16 old units with all 18 regenerated units and kept
4,858 unaffected units. It passed construction with 4,876 units, 8,556 exact
PCs, no duplicates, no missing dependencies, no outside- or mixed-scope units,
and no dependency rejection. The official read-only integration preview passed
at 4,876 units and 8,556/8,556 marginal exact PCs. Fresh integration namespace
`ns4-e3-fmod-scope-baseline-repaired-integration-v1-20260912` then passed
freeze, prioritization, the full static plan, and the required 7,199/7,199
state-delta audit.

Semantic preflight stopped at its forward exact-PC gate. Canonically merged,
identity-validated evidence promoted 6,374/6,628 changed-plan exact PCs
(96.167773%) and 3,558/3,720 units. The 712 execution errors were memory
predicate 469, directed CFG edge not reached 150, vector mapping 92, and one
unobserved CFG edge pair. Promotion outcomes were 3,558 complete, 152
incomplete-obligation, and 10 without a passing witness. There were no resource
retries. Per the first-failed-gate rule, no canary, full campaign, reverse
replay, acceptance, coverage regeneration, or separate FP campaign followed.

## 2026-09-12: FMOD repaired-shape canary fully passed

The five residual failures from the prior 37/70-PC canary were repaired as
general execution shapes. A native inverse memory guard may now jointly
implement an immediately following source conditional branch only when the
source effects are consecutive, the conditions are exact inverses, and the
native target is a declared nonfault paired exit. Predicated immutable scalar
literal materialization and scalar VCVT accept only an exact inverse native
branch immediately spanning the complete FP definition. Focused compound-fault
state solving may relocate an address register fixed by a directed recipe only
for an exact adjacent register/immediate CMP branch whose requested outcome is
preserved; the realized post-solve value is checked again. Unsupported
conditions, targets, intervening effects, flag shapes, and unrelated address
registers remain closed.

Four focused regression methods cover the supported memory, literal,
conversion, and fault-address shapes plus unsupported near misses; all passed.
A fresh direct execution of the five formerly failing production units passed
5/5 units, 57 executions, and zero errors. The narrow memory-guard, FP
semantics, CFG-plan, and fault-plan versions were advanced without modifying or
removing any existing content-addressed cache record.

The first static rebuild attempt stopped at construction because an optional
older ownership-index cache did not match the current ownership contract. No
later gate ran in that namespace. Rebuilding without that stale accelerator in
`ns4-e3-fmod-scope-baseline-repair-canary-static-v3-20260912` produced the
same statically named seven-owner cohort: 18 units, 18 anchors, zero fragment
rejections, 18/18 complete plans, and 70/70 exact marginal PCs. The required
frozen-baseline state-delta audit returned `decision=READY` at 7,199/7,199 PCs.

The official sharded canary at
`ns4-e3-fmod-scope-baseline-repair-canary-campaign-v2-20260912` then passed
18/18 units and 70/70 exact PCs in both forward and reverse execution. It had
zero execution errors, no resource retry, and a byte-identical deterministic
merge. All 18 current plans were fresh misses and complete successes were
appended under the unchanged shared result-cache path; old cache bytes remain
intact.

Per the requested pause, no full baseline integration, acceptance, coverage
regeneration, or separate FP campaign follows in this session. The next session
must stay on FMOD, freeze the current repaired baseline cohort and recompute its
exact-PC threshold, run the official read-only integration preview, then run a
fresh namespace through canary. Resume that same namespace through the full
campaign only if every earlier gate passes; accept separately afterward.

## 2026-09-11: FMOD repaired-shape canary stopped at forward gate

The next-session FMOD prerequisite canary regenerated seven statically named
owners spanning the two repeated guarded-memory cases, predicated conversion,
expanded FP provenance, and both multi-store fault-restart cases. Construction
produced 18 units and 18 anchors with zero fragment rejections. Static
prioritization retained all 18 units for 70 exact marginal PCs, all 18 execution
plans constructed, and the frozen state-delta audit returned `decision=READY`
at 7,199/7,199 PCs.

The official sharded canary then failed its first execution gate. Canonically
merged evidence promoted 37/70 exact PCs (52.857143%), leaving 33 PCs missing;
13/18 units promoted. The 57 aggregate errors were vector mapping 16, FP shape
14, memory predicate 13, directed CFG edge not reached 12, and unit-case fault
2. The campaign state is `failed_forward_gate`. Complete successful results
were appended under the existing shared cache contract; no cache namespace was
rotated and no rejected bytes were removed.

Per campaign discipline, no full baseline integration, reverse replay,
acceptance, coverage regeneration, or separate FP campaign followed. Repair
must resume from these canary failure classes and rerun a newly predeclared
canary before the baseline sequence can continue.

## 2026-09-11: Complete native predicate-region construction checkpoint

The metadata constructor now keeps a translated inverse predicate branch and
every consecutive same-condition source memory operation in one verification
unit. Admission requires an immediately preceding inverse AArch64 conditional
branch, exact native memory anchors for every source operation, a branch target
immediately after the final native access, a contiguous source interval, and
an existing materialized delimiter or declared exit at that target. The entry
continues to use the first immutable fault anchor; a typed derived-entry proof
binds the earlier guard offset to that anchor. Wrong branch conditions,
incomplete targets, mixed source predicates, non-memory gaps, and missing exit
contracts remain uncoalesced and therefore fail closed.

Runtime guard validation now verifies each source-effect/native-access group
under the shared condition and requires the branch to skip the complete final
group. Derived anchored entries are admitted only after re-decoding the unit
and repeating that proof. This covers the observed FMOD `LDRBNE`/`STRNE`
shape without rules keyed to its PCs or instruction positions. Existing units
outside this semantic shape retain their prior identities; only regenerated
guarded units acquire the new builder/proof form. The shared result cache and
all rejected bytes remain untouched.

Focused positive and near-miss regressions cover delimiter coalescing and
multi-effect runtime guard validation. No unit reconstruction, state-delta
audit, integration run, acceptance, coverage regeneration, or separate FP
campaign was started at this checkpoint.

Next session stays on the FMOD family. First regenerate a small static canary
covering the two repeated guarded-memory owners plus the predicated-conversion
and multi-store fault-restart shapes. Require construction, admission, exact
marginal-PC, and state-delta gates before the official read-only preview. If
any canary fails, stop and repair that gate. Only after every canary passes,
regenerate the statically predeclared baseline, run a fresh integration through
canary and then campaign, require the full exact-PC/reverse/determinism gates,
and accept separately. The FP cohort may follow only after canonical baseline
acceptance; it remains a separate predeclared campaign and is not folded into
the baseline run.

## 2026-09-11: Ordered FP provenance repair; remaining baseline work

The fresh v3 rerun reproduced the v2 forward stop: canonically merged,
identity-validated evidence promotes 8,125/8,550 exact PCs (95.029240%),
with 425 missing PCs across 189 unpromoted units. That measurement was checked
again with `measure_mproj_verification_unit_exact_pc_gate`. No canary,
acceptance, or coverage update followed. The earlier accumulator-entry fix
therefore did not establish recovery of those PCs.

Expanded scalar VMLA/VMLS/VNMLA/VNMLS mappings now consume each complete
native sequence in source order. Their inputs use the same proved definitions
as ordinary scalar instructions, so a prior load, arithmetic result, conversion,
or accumulate can feed the next operation without being reseeded as an entry
value. Exact precision, product/sign/order, temporary clobber, alias, and
operand-provenance checks remain closed. Folded unconditional moves retain
their existing barrier proof. The existing semantic-version field advances
only for accumulates with a preceding overlapping input definition; unaffected
unit plans and stored cache identities are preserved.

Static rechecking of the 25 units with FP mapping/shape errors now finds 11
whose mappings validate. This is diagnostic progress, not promoted evidence.
Twelve still lack an explained native FP definition, one has an out-of-unit
memory guard, and one has unsupported predicated conversion. In particular,
mixed dynamic-memory/literal metadata slices omitted immutable literal
contracts. Their builder now emits those contracts even when ordinary memory
also occurs; existing frozen unit bytes are not modified and need regeneration.

The main remaining defect is structural: many predicated-memory units enter
after the native guard, sometimes ending before the guard's complete region.
The v3 errors comprise 475 suppressed accesses, 13 unproved guards, 164
directed edges, 124 unexplained FP definitions, 59 nonentry expanded operands,
44 non-move accumulator definitions, 14 unsupported FP shapes, two fault
restart mismatches, and one unobserved edge pair. Counts overlap by unit and
must not be added as missing-PC counts. Read-only reconstruction of owners
509 and 1864 still produced their five old slices; the general CFG attempt for
owner 509 stopped at literal-contract completeness, before CFG pairing.

Focused regressions now cover computed F32/F64 accumulator chains, a loaded
multiply input, a wrong-register near miss, and alias-sensitive version
selection. Existing scalar execution and F64 mapping checks passed in the
quick check; the earlier negative mapping fixture now expects its earlier,
more precise rejection. The final limited test batch follows this edit; its
result is reported in the conversation because the user requested no actions
after that test turn. No repaired production campaign has run.

Next: finish native-guard region construction and exit/dependency rebuilding;
regenerate literal-bearing units; prove folded branch/memory guards and the
predicated conversion; resolve the two multi-store fault restarts (expected
access 5, observed 3). Statically predeclare the resulting complete cohort,
require state-delta READY, and use the official preview and fresh integration
through canary before any full campaign or acceptance. Keep the shared result
cache path and rejected bytes. The separate low-uplift FP cohort remains
skipped. The user lifted the earlier restriction on structural edits; this
checkpoint stops only at the newly requested edit/test turn limit.

## 2026-09-11: Baseline execution discrepancy; partial FP provenance repair

The retained v98 qualification passed 6,340/6,340 units and 14,168/14,168
exact PCs with zero forward/reverse errors and deterministic merge. All 4,874
units and 3,572 anchors in the scope baseline match records from that run.
However, the backend changed: the older runner skipped suppressed cache
accesses and rewrote branch observations in Python, while current execution
requires native predicate behavior and stricter FP provenance. Identical input
records therefore do not establish that historical evidence satisfies today's
execution contract. The earlier unconditional claim that it remained valid
was too strong.

A bounded FP fix now distinguishes an untouched entry accumulator from a
folded move across flag/control effects. Unrelated flag writers no longer
reject the unchanged entry value; actual folded definitions across barriers,
predicated moves, and alias writes remain rejected. Focused regression tests
cover those cases. This is a partial repair, not recovery of the 189 units /
425 PCs: predicated-memory boundaries, other FP mappings, directed edges, and
the fault mismatch remain unresolved. Work stops here at the user's requested
step limit; no campaign rerun or acceptance occurred.

## 2026-09-11: FMOD scope-baseline v2 stopped at semantic preflight

The repaired read-only preview passed for the predeclared 4,874-unit / 8,550-PC
baseline. Fresh v2 then passed freeze, prioritization, static plan, and state
delta, but failed the semantic-preflight forward gate at 8,125/8,550 exact PCs
(95.029240%): 425 PCs and 189 units were not promoted.

The 896 aggregate execution errors were memory predicate 488, vector mapping
227, directed CFG edge not reached 164, FP shape 14, unit-case fault 2, and CFG
edge pair unobserved 1. There were no resource kills or retries. The run stopped
at that first failure; canary, campaign, replay, acceptance, coverage
regeneration, and the low-uplift FP cohort did not run. Canonical coverage is
unchanged.

## 2026-09-11: FMOD scope-baseline comparison-expression repair checkpoint

The canonical FMOD packet scope contains 44,191 exact PCs. The historical
accepted ledger has 6,340 units, but 1,466 complete units / 5,618 PCs are
wholly outside that scope. Those old accepted bytes and identities remain
preserved. A statically predeclared, dependency-closed recovery baseline keeps
the 4,874 wholly in-scope units / 8,550 exact PCs and rejects no mixed or
dependency-crossing units. This is a new campaign from an empty prior ledger;
it is not a post-execution filter of the historical acceptance.

The first official recovery namespace,
`armport-workspace/runs/ns4-e3-fmod-scope-baseline-recovery-integration-v1-20260911`,
passed freeze, prioritization, the 4,874-unit / 8,550-PC static gate, and state
delta. Semantic preflight then stopped before execution with eight
`comparison_expression_unsupported` records. The other four reported
preflight failures were downstream preconditions. No canary, full campaign,
acceptance, or coverage regeneration ran in that namespace.

The eight records were the taken and fallthrough expressions at four source
sites and reduced to three general gaps:

- A32 logical-immediate `TST #0x100` and `ANDS #0x80000000` records lacked
  explicit shifter-carry metadata even though every valid nonzero-rotation
  encoding has carry equal to the expanded constant's top bit. The solver now
  recovers carry only for a valid A32 modified immediate outside the unrotated
  eight-bit domain and rejects unencodable constants.
- A register-register `ADD` feeding `CMP` discarded the entry-NZCV constraint
  while recursively solving an `RSBEQ` addend. Recursive arithmetic assignment
  now carries and commits the complete GPR, vector, memory, NZCV, and FPSCR
  constraint state. Unsupported predicated producer operations remain closed.
- The exact bounded scalar-FP path interpreter lacked the source chain
  `VMLA.F32 -> VCVT.F64.F32 -> VSQRT.F64 -> VCVT.F32.F64`. It now evaluates
  that finite scalar chain with explicit S/D aliasing and continues to reject
  unmodelled F64 arithmetic.

Three focused regression methods cover the supported general forms and their
unsupported near misses. They pass together with six nearby directed-CFG and
FP solver tests. A bounded rescan of all 4,874 frozen units now constructs 964
directed recipes with zero rejections; each of the four former failure sites
constructs both required outcomes. The directed-recipe contract advanced to
v15. The current-version frozen artifacts are preserved under
`armport-workspace/runs/ns4-e3-fmod-scope-baseline-static-v2-20260911` with the
same predeclared 4,874 units / 8,550 exact PCs. No fresh official execution has
started after this repair.

Next session must stay on this FMOD family. Rerun the read-only integration
preview from `armport-workspace/configs/fmod-scope-baseline-recovery-v1.json`,
then start a fresh recovery namespace through canary. Continue the same
validated namespace through campaign only if every earlier gate passes. If
the full 8,550/8,550 exact-PC gate, reverse replay, and deterministic merge
pass, accept in a separate identity-bound command and regenerate canonical
coverage. Then freeze and qualify the already predeclared in-scope FMOD FP
cohort of 166 units / 340 marginal PCs against that corrected accepted
baseline. Do not reuse or resume the failed v1 integration namespace.

## 2026-09-11: Persistent result reuse and bounded cache recovery

The cache/workflow review found two avoidable costs behind the recent namespace
churn. Semantic preflight treated a resident current-plan result as a freshness
failure, even though affected execution disables cache reads. Campaign replay
also treated every hit as historical compatibility, and aggregation discarded
the hit provenance already present in shard summaries.

Preflight now permits warm affected entries, retains the fresh affected and
production-shape gates, validates cache candidates with the execution consumer's
complete admission checks, and skips redundant warming of an already warm
production closure. Full campaigns compare exact current-plan hits directly
with fresh reverse execution; historical compatibility, artifact-format
normalization under an exact key, and unclassified legacy hits still require a
fresh forward reference. Canonical exact-PC, reverse,
determinism, and protected acceptance requirements remain in force.

Additional cache review fixes cover truncated gzip, malformed JSON and field
types, duplicate same-plan disk lookups, rejected compatibility-hit accounting,
and incomplete results occupying immutable slots. Only complete local results
are newly stored. Rejected entries recover through append-only records under
the same plan key and existing entry-identity calculation; damaged recovery
copies can also be replaced without overwriting retained bytes. Atomic writes
use unique temporary files, and a cache write failure retains computed evidence
while exposing an aggregate failure count. Required cache-replay preflight stops
with a specific storage reason if reuse cannot be demonstrated.

The retained v15 resource report records 663.395 seconds forward, 640.863
seconds reverse, and 606.260 seconds for the unnecessary exact-hit forward
replay, within 1,944.232 seconds of campaign time. Its 23/2,871 forward hits
(0.801115%) were all exact; no historical compatibility hits were present.
A read-only lookup after completion finds 2,871/2,871 structurally valid
current-plan candidates, zero missing entries, and zero rejections in the v15
cache. These are reuse diagnostics, not new promotion or measured speedup.

`WORKFLOW.md` and repository policy now require a persistent cache path across
run names and separate plan-change, physical-hit, write-failure, and replay-time
diagnostics. Existing cache schemas, keys, and stored bytes are preserved.
Validation is confined to the cache/replay regression batch, real bounded
Unicorn cold/warm/recovery equivalence, protected acceptance checks, and
whitespace checking. No production campaign, acceptance, or coverage update
is part of this task. The earlier v10/v11 empty-cache workaround below is
historical and is superseded by this policy.

## 2026-09-11: v15 MBExp full campaign passed; fresh-cache setup automated

The v15 continuation preserves the v14 frozen 2,871-unit / 7,064-exact-PC
cohort and changes only the campaign family and fresh mutable result-cache
namespace. Its first read-only preview exposed an orchestration setup defect:
configuration validation required that new mutable cache leaf to exist already.
No execution or run namespace was created by that failed preview.

Configuration loading now distinguishes the designated mutable result cache
from immutable integration inputs. A missing cache leaf is accepted only under
an existing canonical directory; preview performs zero writes, while `run`
creates and revalidates the exact leaf under both campaign and destination
locks. Files, missing parents, and symlinked leaves still fail closed. Existing
caches and their identities are untouched. Three focused integration tests cover
write-free preview, locked run creation, and the symlink near miss; compilation
and whitespace checks pass.

The repaired official preview passed with 2,871 units, 7,064 raw and marginal
exact PCs, zero replacements, all 16 canary strata, and all eight stages ready.
The fresh v15 run passed state delta (`decision=READY`) and semantic preflight:
342 affected exact PCs across 15 units, with zero execution errors. Its canary
then passed 533/533 exact PCs (100%), reverse replay, and deterministic merge.

The same validated namespace resumed through the predeclared full campaign.
Canonically merged, identity-validated evidence promotes 7,064/7,064 exact PCs
(100%) across all 2,871 units. Reverse replay and byte-identical deterministic
merge both pass, with no failure reasons. Full-stage invocation uptime was
37m08s; the forward cache report recorded 23 hits, 2,848 misses, and zero
rejections. No post-execution success filtering occurred. Acceptance and exact
coverage regeneration have not run and remain a separate protected command.

Pending acceptance, the projected MBExp coverage moves from 177,596/521,461
(34.057389%) to 184,660/521,461 (35.412044%): +1.354655 percentage points, or
+3.977567% relative to the accepted MBExp baseline. FMOD remains
14,168/44,191 (32.060827%), with 0.000000-point / 0.000000% relative uplift.
Combined exact E3 coverage projects from 191,764/565,652 (33.901409%) to
198,828/565,652 (35.150234%): +1.248824 percentage points, or +3.683695%
relative. These are projections, not accepted coverage claims.

## 2026-09-11: v14 MBExp pipeline repair passed canary; progress display corrected

The v13 semantic-preflight stop was a construction/plan-baseline mismatch:
all four configured replacement units were already unchanged in the frozen
v11 plan baseline. `AFFECTED_SELECTOR_CACHE_COMPATIBLE:4` blocked execution;
the other blocked preflight subresults were downstream preconditions.

`armport-workspace/configs/mbexp-fp-semantics-v14.json` now uses the validated
v11 frozen units, anchors, and priority plan directly, declares zero additional
replacements, and retains all four historical repair units as explicit canary
members. The v11 and v13 frozen unit records were identical in the same order.
The executable cohort remains 2,871 units / 7,064 exact marginal PCs; no units
were filtered by execution success. A separate fresh mutable result cache was
created, and existing caches and immutable records were preserved.

The official preview passed. The fresh integration at
`armport-workspace/runs/ns4-e3-mbexp-fp-semantics-integration-v14-20260911`
then passed freeze, prioritize, static-plan, and state-delta (8,896/8,896,
`decision=READY`). Semantic preflight promoted all 342/342 affected exact PCs
across 15 units, with 80 directed recipes, zero execution errors, and passing
production-shape, order-invariance, and cache-replay subresults.

Canary construction included 30 units, 533 exact marginal PCs, all 16 configured
strata, eight unchanged controls, and the historical repair units. Canary
execution passed 533/533 exact PCs (100%) and 30/30 units, reverse replay, and
byte-identical deterministic merge. The official exact-PC measurement was
repeated against authoritative merged evidence and confirmed 533/533. Total
invocation uptime was 15m25s. No full campaign, acceptance, or coverage
regeneration ran. This is the requested pipeline-fix stopping checkpoint.

A requested progress-reporting quick fix now announces initial frozen-input
validation, displays unknown setup work as `progress=?`, and preserves the
current subphase in bounded status. Phase transitions are printed immediately,
so forward/reverse/cache-replay denominator resets are visible. The resumable
top-level stage is unchanged, legacy state records round-trip without adding
fields, and measured zero progress still displays zero. The 36 integration
contract/reporting/orchestration tests pass, including phase transitions,
unknown-versus-measured-zero progress, invalid phase labels, legacy state
compatibility, and phase persistence through the real orchestration event sink.
Compilation and whitespace checks pass. WORKFLOW.md documents both corrections.

The reporting changes were made after v14 started and are not loaded into its
completed process. They change the pinned implementation package boundary;
execution component versions remain identical. Do not resume v14 through the
full campaign under this changed implementation. A continuation needs a fresh
config/cache/run namespace, the same 2,871-unit/7,064-PC frozen cohort and
historical canary members, read-only preview, state-delta, and a passing canary
before the full campaign. Acceptance remains a separate protected command.

## 2026-09-10: v8 semantic-preflight mismatch repair checkpoint

The official v8 integration stopped at semantic preflight, as required, with
2,820 / 2,876 units and 6,704 / 7,071 exact PCs promoted (94.808372%). It did
not run canary, campaign, reverse replay, deterministic merge, coverage, or
acceptance. The failed namespace is terminal and must not be resumed.

The complete differential subset contained 47 units, 260 exact PCs, 829
witnesses, and 361 mismatch events. The general causes were an address
preparation after the paired source completion point, an imprecise internal
`w28` PC anchor, temporary NZCV written by the SMLABB sticky-Q lowering, stale
source-event pairing for lowered PUSH stores, and one structure-store vector
live-in omitted at the exit binding.

The emulator backend is now
`unicorn-boundary-core-v106-unit-completion-projection`. It prefers a complete,
unambiguous per-unit affine PC equation over the metadata-owner anchor and
supports a PC-relative ADD whose addend differs from its destination. A
fail-closed completion recognizer captures one guest scalar before an in-place,
flag-neutral immediate ADD/SUB only when the preceding native instruction maps
the final source effect. Flag-writing and operand-mismatched near misses remain
unsupported. Vector projection now seeds every validated internal live mapping
from the entry image and replaces only source-owned writes at their proved
completion offsets. Lowered block-transfer fault projection validates native
operand order against the source register list, so legacy sequential
descriptors are detected without rewriting their identities; after paired-exit
validation it projects the architectural partial memory and fault observation.

Rerunning the same frozen 47-unit diagnostic reduced mismatches from 361 to
zero across all 829 witnesses. The diagnostic promotes 230 / 260 exact PCs;
the remaining gap is caused by eight pre-existing execution errors rather than
differential mismatches: four fault-scenario-address errors, three memory
predicate errors, and one directed CFG reachability error. Those errors belong
to the next repair checkpoint. No acceptance or coverage regeneration has
occurred.

Focused validation passes the new affine-PC and completion-suffix positive and
near-miss test, the FP memory/writeback/predication test, and the skipped-vector
definition test. Python compilation and diff whitespace validation also pass.
Work pauses here after resolving the differential mismatches, per the requested
break point.

## 2026-09-10: MBExp FP vector spill/literal repair and v8 launch checkpoint

This entry is the durable continuation record for the MBExp FP-semantics family
described in the 2026-09-08 and 2026-09-09 entries below. It records the failed
v7 execution, the subsequent diagnosis and repair, the corrections to two false
diagnostics, the exact frozen-cohort construction result, and the launch state
needed to continue without relying on conversational context.

The canonical v7 forward result remains 6,058 / 7,450 exact PCs promoted
(81.315436%), covering 2,613 / 2,918 units. The required 100% forward gate
failed, so v7 stopped before reverse replay, deterministic merge, coverage, or
acceptance and must never be resumed after the code changes below. Aggregate v7
errors were `VECTOR_MAPPING` 2,240, `FP_SHAPE` 185,
`CFG_EDGE_NOT_REACHED` 54, `MEMORY_PREDICATE` 30, `UNIT_CASE_FAULT` 30,
`STATE_STACK` 11, `CFG_EDGE_PAIR_REMAINS_UNOBSERVED` 6, and
`FAULT_SCENARIO_ADDRESS` 4.

Implemented in the repair:

- Advanced the emulator backend boundary to
  `unicorn-boundary-core-v103-vector-spill-literal-provenance` so new execution
  evidence cannot alias evidence produced by the prior vector mapper.
- Added one exact semantic decoder for canonical S, D, and Q `LDR`, `LDUR`,
  `STR`, and `STUR` transfers through SP plus a nonnegative, naturally aligned
  guest-vector byte offset within the 256-byte canonical vector image.
- Added byte-precise host/guest provenance to internal vector live-in
  materialization. Canonical reloads establish hard provenance. Canonical stores
  require matching provenance or materialize an unwritten entry live-in proved
  by the exact canonical offset. Stores after a conflicting semantic or stack
  definition fail closed. Binding-profile provenance remains an entry hint;
  canonical reloads supersede it because the binding record is not the current
  internal allocator state.
- Preserved alias semantics across S, D, and Q views by comparing absolute guest
  byte ownership. This covers save-before-partial-write, stack reload followed
  by scalar arithmetic, and structure-style aliases without rules keyed to a
  PC, instruction position, owner, or fixture length.
- Added a contract-backed scalar PC-relative `VLDR` fold for the exact lowering
  to `FMOV` from `WZR`/`XZR` or an AArch64 FP immediate with identical bits.
  It requires one identity-valid immutable-literal record bound to the same
  source artifact, effect, guest PC/state, destination, width, literal bytes,
  zero addend, and literal-value materialization. Missing, stale, predicated,
  wrong-width, or otherwise noncanonical folds stay rejected.
- Made `MprojImmutableLiteralContract.from_record` validate both current v6 and
  frozen legacy v3 literal records without normalizing their version or changing
  their existing identity. All 173 frozen records validate: 168 legacy v3 and
  five current v6.
- Made trailing unmatched native FP definitions fail closed. Moved stable
  validator imports out of the per-unit admission loop and made static FP shape
  validation decode the cache-side entry cutpoint's bound raw profile. It no
  longer substitutes the owning fragment's current/default profile or trusts a
  legacy unit profile identifier as current allocator state.
- Added a real-runner Milestone R regression covering scaled S spill/reload plus
  arithmetic, unscaled D spill/reload plus arithmetic, Q save/reload observed
  through an S alias, an immutable zero literal folded to `FMOV`, and legacy
  literal identity. Near misses cover non-SP loads, H-width transfers, a store
  with conflicting semantic provenance, arbitrary trailing FP arithmetic, a
  missing literal contract, and a stale legacy contract.

Two intermediate diagnoses were invalid and were corrected without rewriting
old cache identities. First, 1,965 profile failures came from comparing frozen
anchor-bound profile identities with the current fragment/default profile;
the cache-side entry cutpoint index is the compatible trust path. Second, 32
literal failures came from rebuilding legacy records as current-version
records; the parser now validates each supported version against its own
canonical identity. A later 43-unit binding-provenance rejection was also
discarded after establishing that the entry binding does not describe current
allocator state and that an exact stack reload provides stronger provenance.

Frozen v7 units now pass the construction gate at 2,876 / 2,918 units. The new
stack/literal rules recover 163 units representing 645 unique exact PCs relative
to the same validator with both recognizers disabled. This is static opportunity,
not execution promotion. The remaining 42 rejects represent 379 unique exact
PCs: 25 units / 291 PCs are unproved `VMRS` transfer cutpoints; 10 units / 41
PCs are PC-relative `VLDR`-to-`FMOV` candidates with no immutable-literal
contract; and seven units / 47 PCs have unsupported source operands or
predication. These are separate capabilities and were not absorbed into the
vector spill/literal rule. The ten contractless folds remain fail closed; a
future family may regenerate them only if their bytes are proven file-backed,
otherwise it must exclude them by a general pre-execution static rule and
recompute the marginal exact-PC threshold.

Validation before v8 launch: the new end-to-end regression passes; the nearby
FP memory/predication, skipped-definition vector projection, and immutable
literal tests pass; `py_compile` and `git diff --check` pass; and the full
Milestone R plus FP-extension suite passes 189 tests with five skips. The fresh
v8 integration must run the configured state-delta audit before semantic
preflight, freeze its executable cohort before execution, report exact-PC
promotion, and stop at the first failed gate. Only the official integration
runner may continue a passing canary into the full campaign; acceptance remains
a separate identity-bound command and output namespace.

Safe pre-execution checkpoint: the cohort freezer now represents the candidate
and selected exact-PC frontiers separately, so a general static admission rule
can narrow a cohort without falsely requiring the rejected PCs to remain in the
selected plan. The original candidate frontier remains bound at 2,918 units and
7,450 marginal exact PCs. Current semantic admission produced a new immutable
v8 artifact with 2,876 selected units, 7,071 marginal exact PCs, and 2,624
required anchors at
`armport-workspace/runs/ns4-e3-mbexp-fp-semantics-static-v8-20260910/`.
The first construction attempt against the pre-replacement source stopped at
its candidate-count gate and wrote no artifact; the successful artifact was
built from the canonical frozen v7 units and anchors, which already contain the
validated owner-26131 replacement.

`armport-workspace/configs/mbexp-fp-semantics-v8.json` binds the new cohort,
current backend, zero additional replacements, and an exact static gate of
2,876 units / 7,071 raw PCs / 7,071 marginal PCs. The official read-only preview
passed with `READY_TO_RUN`, 16 required canary strata, and all eight configured
stages. No v8 output namespace has been created and no v8 execution process was
launched before this break. After the break, start a fresh namespace through
canary, poll only its bounded model status, and stop at the first failed gate.
If canary reaches 100% exact-PC promotion, resume that same validated namespace
through campaign. Run acceptance only afterward as a separate command using the
machine-bound state identity and a new output namespace.

## 2026-09-09: Semantic-preflight permission-reset overhead and status timing

- Profiled the existing MBExp semantic-preflight workers without restarting the
  campaign. A 10-second, 499-sample profile spent 99.2% in Unicorn `mem_protect`
  under `_restore_shared_memory`, rather than executing guest instructions.
  Another worker's 8-second, 399-sample profile was entirely in native engine
  teardown. These are short samples, not a whole-stage timing breakdown.
- The harness restored permissions separately on every mapped page for every
  case, including unchanged mappings. Engine ownership now tracks successful
  map/protect operations and skips only known, aligned permission no-ops during
  shared-memory restoration. Fault protection changes still reset normally;
  unknown permissions still reach Unicorn. Failed operations invalidate the
  affected tracking entries before returning, and unmaps discard them. Byte
  restoration, dirty-page handling, and sparse ELF-page restoration remain in
  place. This also avoids redundant native mapping fragmentation.
- A bounded native benchmark with 256 pages and three resets reduced permission
  calls from 768 to zero and reset time from 243.93 ms to 0.84 ms: 290.8x, or
  99.66% less reset time, with identical bytes and permissions. An initial
  2,048-page comparison aborted inside the legacy path at Unicorn's section-table
  assertion; the reported timing comparison uses the smaller bounded case.
  Applying the measured reset ratio to the 99.2% profile share predicts about
  98.9% less time (approximately 87.6x) for that sampled workload mix. This is
  an estimate for the reset-heavy execution portion; full-preflight elapsed
  time and exact-PC promotion were not measured by this optimization session.
- Campaign ETA now samples live unit work before any shard finishes, uses
  consistent live-work samples, and resets its estimate when progress falls
  during a retry. Integration output includes compact `eta=2m05s uptime=27m10s`
  fields; unknown values display `?`. Uptime spans stages within one invocation
  and restarts on resume. Legacy status records still round-trip without adding
  fields or changing their existing identity.
- Kept the configured four-worker ceiling. The container has a 16 GiB limit;
  observed usage was approximately 11.4-12.3 GiB, worker high-water RSS was
  approximately 0.95-0.96 GiB each, and the parent was approximately 3.3 GiB.
  Another worker at observed peak usage would not preserve both the configured
  2 GiB reserve and 15% headroom. Current budgeting uses total capacity rather
  than current occupancy, so its nominal spare-worker allowance is insufficient
  evidence to raise this limit safely.
- Validation: 68 focused tests pass across memory mapping, engine lifecycle,
  integration status/orchestration, campaign resources, directed preflight,
  and existing Unicorn overhead checks. New checks cover no-op call counts,
  fault restoration, sparse pages, unknown/failed/remapped permissions, early
  ETA and retry resets, uptime and legacy-state compatibility. Full memory-fault
  execution artifacts match unconditional permission resets. A direct native
  code-rewrite probe also produced identical results with both reset modes.
  No cache identities, proof requirements, or campaign gates changed. No
  production campaign was launched, resumed, or accepted. Already-loaded
  workers retain their old code; newly launched workers load the optimization,
  and the running parent needs a restart to load the new live-status behavior.

## 2026-09-09: Preflight and later-stage efficiency checkpoint

Implemented across this optimization session:

- Directed source preflight now uses the existing dispatcher owner index
  instead of sorting/scanning all targets for each unit. Missing owners still
  fail closed. Larger recipe groups are submitted first to reduce worker idle
  time, while results are merged in original unit order. Every cache-scan
  result path now advances progress, including early-return paths.
- Anchor validation/indexing and base-recipe preparation are reused within
  each isolated worker: anchor preparation drops from O(U*A) to
  O(W*A + U), for U units, A anchors, and W workers. Directed ELF patch
  merging replaces repeated overlap scans with O(N log N) ordered checking,
  preserving exact duplicate and overlap semantics.
- Parallel preflight rejects results associated with the wrong submitted unit
  and rejects recipe-count drift. Real spawned-process fixture tests cover
  serial/parallel equivalence, reversed input order, fresh seeds and limits,
  per-unit state resets, and missing named-edge rejection.
- Later-stage evidence validation now uses an indexed dependency worklist
  instead of repeatedly sorting pending units and copying the growing
  promoted-ID set. Graph traversal is O(U log U + E), for E dependency
  edges, rather than quadratic copying for independent units or cubic work
  for unfavorably ordered chains. The worklist preserves the previous
  sorted-pass evaluation order, promotion order, and first-failure behavior.
  Identity validation, exact obligation checks, missing/failed-dependency
  rejection, and cycle rejection remain intact.
- Canary construction indexes first representatives, required strata, and
  eligible controls in frozen cohort order. It replaces repeated per-feature
  cohort scans with linear indexing over feature memberships and removes the
  O(U*C) full-set rebuilding during a C-unit dependency closure. Membership
  checks now use one cohort-ID set; deterministic dependency sorting and
  static cohort selection rules are unchanged.

Validation and measurements:

- All 41 focused tests pass, including five new later-stage regressions,
  spawned-worker isolation, canary qualification/controls, exact-PC credit,
  failed predecessors, accepted evidence, and streaming identity equivalence.
  Operation-count tests require one evidence-worklist pop per unit and one
  full cohort-ID set construction. Shuffled-order tests compare against the
  previous scan algorithms and check that input artifacts remain unchanged.
- A synthetic 1,024-unit reverse dependency chain took 1,792.12 ms with the
  previous traversal and 5.72 ms with the indexed traversal (313x), with
  identical promotion order. This isolates traversal; identity/automaton
  costs and end-to-end campaign runtime are not included. Earlier synthetic
  checks measured owner lookup at 584 ms versus 0.06 ms and a
  2,048-base/2,048-override patch merge at 388 ms versus 2.15 ms.
- Fixed two unrelated regression-runner fixture errors found by the broader
  run: both argument fixtures omitted `instruction_limit`. Each now supplies
  an explicit nondefault limit and asserts that it reaches the generated
  cohort command, covering success and failure paths without changing
  production defaults or gates. Diff whitespace validation passes.
- No cache identities, schema versions, proof requirements, or campaign gates
  were changed. No production campaign was launched, resumed, or accepted;
  production exact-PC promotion and end-to-end speedup remain unmeasured.

## 2026-09-09: MBExp shifted-OR fault equations repaired

- Repaired the final two missing fault-entry equations with a semantic,
  fail-closed rule. A VMRS-selected predicated `MOV` may be suppressed only
  when explicit entry FPSCR or scalar-vector materializations prove the
  fallthrough value, and shifted `ORR` is reduced to its base only when the
  shifted operand is thereby proven zero. Unsupported bitwise variants and
  pre-compare vector clobbers remain rejected.
- The frozen 2,918-unit input now reconstructs all 3,104 required fault
  accesses: 3,015 plain affine equations, 87 load-SSA equations, and two
  explicit FP-state equations, with zero missing equations. Both production
  residuals materialize to bounded addresses.
- Entry-state contracts, execution materialization, fault validation, pure
  affine forwarding, loop admission, and the historical state-delta audit now
  handle the new metadata explicitly. Old unit/cache identities remain
  unchanged; only freshly rebuilt units containing the repaired equations get
  new artifact identities.
- Eleven nearby Milestone R tests, the entry-contract and unit-result-cache
  suites, two integration state-delta tests, compilation, and diff validation
  pass. The frozen-baseline 8,896/8,896 exact-PC state-delta audit reports
  `decision=READY`.
- NEXT: finish the read-only preview, then run a fresh v4 namespace through
  the 2,918-unit semantic preflight and canary gates. Stop and repair the first
  failed gate; otherwise resume the same namespace through the 7,450-PC
  campaign and accept in a separate namespace before reporting fresh global
  coverage.

## 2026-09-09: Break checkpoint — directed MBExp recipes repaired

- Resolved the last verified eight directed-recipe failures without owner- or
  PC-specific rules. The six shared conversion/division cases now preserve
  memory constraints while reconstructing a dynamic VLDR base derived from an
  earlier load. Materialization checks constraints created during base solving
  before writing the scalar value, and it prioritizes an already constrained
  exact base.
- Independent unconstrained VLDR producers now start in deterministic
  per-writer guest-data slots. This removed the accidental alias that made the
  fourth repeated-BHI outcome infeasible while retaining a shared base when
  the same live GPR actually requires one.
- The bounded forward F32 interpreter now fails closed on unmodelled scalar
  lane writers, including overlapping D/Q clobbers and conversions delegated
  to the exact backward solver. Whole-path F32 solutions retain incoming GPR,
  vector, and memory constraints and can enumerate alternatives, allowing
  correlated FP comparisons, predicated GPR moves, ORRS, and the final
  predicated FP move to share one valid entry state.
- Added focused positive and unsupported near-miss tests for load-derived VLDR
  placement and FP-selected ORRS inputs. The existing overlapping-vector
  clobber near miss is restored. Eleven nearby directed-CFG tests pass, as do
  compileall and `git diff --check`.
- A compact recheck of all six units belonging to the five previously failing
  owners reports zero directed-recipe rejections. This is an affected-owner
  result, not the required fresh 2,918-unit reconstruction/preflight gate.
- AFTER BREAK: model the two remaining predicated shifted-OR fault-address
  equations soundly with positive-generalization and unsupported near-miss
  tests. Then run one fresh reconstruction and identity-validated compact
  2,918-unit static preflight. Repair and rerun at that gate until it has zero
  failure reasons before creating a new execution namespace.

## 2026-09-09: Break checkpoint — MBExp 7,450-PC campaign preflight

- This work is still the MBExp half of the `/tmp/9k.md` VFP/FPSCR closure
  roadmap. The current predeclared campaign covers the complete actionable
  MBExp frontier: 2,918 executable units and 7,450/7,450 exact marginal PCs.
  None of those PCs has been promoted or accepted yet. FMOD's separate
  2,194-PC family remains for a later session, as required by the one-family
  campaign rule.
- The representative repaired-owner gates are complete: owner 498 passed 6/6,
  owner 2,170 passed 16/16, and rebuilt owner 26,131 passed 30/30 exact PCs.
  Each passed forward execution, reverse replay, and deterministic merge.
  The frozen-baseline state-delta audit passed `READY` at 683/683 units and
  8,896/8,896 exact PCs. The integration preview passed `READY_TO_RUN` with
  all 16 required canary strata.
- A fresh v3 namespace reached semantic preflight and stopped there, before
  canary execution. Its first aggregate failure contained 131 missing
  fault-entry equations and 88 unsupported directed comparison recipes. This
  was a real construction gate, so no full campaign or acceptance was run.
- Recent sessions consolidated fault-address reconstruction behind the
  canonical `source_entry_address_equation` implementation and added semantic
  propagation for scalar memory writeback. A fresh reconstruction now covers
  129 of those 131 previously missing equations. The two residual shapes use
  a predicated selector combined with a base by shifted `ORR`; they still need
  a sound exact model and must not be treated as affine without proving the
  selector and bit constraints.
- Semantic preflight now supplies the directed solver with the same writable
  and immutable ELF regions used by execution. The directed F32 solver gained
  exact immutable PC-relative loads, bounded dynamic VLDR placement, signed
  and unsigned conversion paths, F32 arithmetic/sign operations, F64-to-U32
  back-solving, and SSA-scoped base-use checks. Predicated GPR moves now retain
  their selecting NZCV constraints. These are semantic rules rather than
  owner-, PC-, or fixture-position exceptions.
- The last complete 2,918-unit compact static scan reduced directed-recipe
  rejection from 88 to 12. A later five-owner recheck reduced that subset to
  eight rejections: one repeated-BHI case, six correlated dynamic-load /
  conversion / division cases shared by three owners, and one chained
  FP-compare/predicated-move case. The final forward-predicate adjustment is
  syntax-clean but has not received a fresh aggregate scan or focused tests,
  so eight is the last verified count rather than a claim about the current
  worktree.
- Safe stopping state: `compileall` and `git diff --check` pass for the files
  changed in this repair pass. No new integration namespace, canary, campaign,
  ledger append, or coverage regeneration was launched after the failed v3
  preflight.
- AFTER BREAK: add focused positive-generalization and unsupported-near-miss
  tests for the retained solver changes; resolve the remaining directed
  recipes and the two shifted-OR fault equations; then run one fresh compact
  2,918-unit static reconstruction/preflight audit. Stop if any reason remains.
  When that audit is clean, create a new namespace, run the statically declared
  canaries through exact-PC, reverse, and determinism gates, resume the same
  namespace through the 7,450-PC MBExp campaign, and accept in a separate
  command only after every required gate passes. FMOD follows as its own
  campaign family in a later session.

## 2026-09-08: FP integration v2 stopped at adapter construction

- Final owner-26131 cleanup recheck passed: focused FP/vector, partial NEON
  fault, threshold solver, and reordered block-transfer pairing tests pass;
  bytecode compilation and `git diff --check` are clean. The canonical owner
  replay remains 30/30 exact PCs (100%) with reverse replay and deterministic
  merge both passing.
- The explicit frozen-baseline state-delta audit passed `READY`: 683/683 units,
  8,896/8,896 exact PCs, unchanged cohort, zero lost or gained units, and zero
  planner failures.
- Added the artifact-boundary MBExp coverage scope with 521,461 eligible exact
  PCs and a fresh v2 integration configuration. Its read-only preview passed
  `READY_TO_RUN`: 2,918 units, one predeclared owner-26131 replacement,
  7,450/7,450 raw and marginal exact PCs, and 16 required canary strata.
- STOP at the first fresh-run failure. Freeze and prioritization passed. Static
  planning passed 2,918/2,918 units with 7,450/7,450 prospective exact PCs.
  Before the in-run state-delta stage launched, adapter construction failed as
  `INVALID_ARTIFACT`: configuration validation requires the audited
  `mproj-state-delta-v2-before-execution` and
  `mproj-semantic-preflight-v3-audited` identifiers, but the runtime adapter
  factory does not register either identifier. The last valid namespace receipt
  is static-plan; no canary execution, campaign, or acceptance ran.
- Failed namespace:
  `armport-workspace/runs/ns4-e3-mbexp-fp-semantics-integration-v2-20260908/`.
  Treat it as terminal despite its bounded state retaining the last passed
  static-plan receipt. Repair the general adapter registration inconsistency,
  cover both required identifiers with an orchestration test, then use a new
  namespace from the same predeclared configuration and repeat from canary.

## 2026-09-08: Immediate break checkpoint — owner 26131

- Retained owner-498 F32 threshold-neighbour fix and integer-prefix regressions.
  Fresh canonical forward gates passed: owner 498 = 6/6 exact PCs (100%);
  owner 2170 = 16/16 exact PCs (100%).
- Original owner-26131 replay failed at 0/30 exact PCs: 12 passing witnesses,
  14 differential failures and two MPROJ_FAULT_SCENARIO_ADDRESS errors.
- Diagnosed stale PUSH pairing: cache stores execute out of source register
  order. Current construction already supports relative-address pairing.
  Rebuilt owner 26131 through build_mproj_verification_units with validated
  graph/closure and raw ELF ownership fallback. One unit, zero rejections,
  same 30-PC scope; fp-semantics admission selects 1/1. No saved unit records
  or historical cache identities were edited.
- Implemented generic execution-aware vector projection in mproj_emulator.py:
  capture guest definitions after validated cache completion points; preserve
  skipped definitions and earlier values when later redefinitions are skipped.
  LD1 fault-prefix projection reads completed lanes from independent cache
  memory and preserves faulting/later lanes. No PC/owner-specific rules or new
  recursive hashes. The implementation is retained at the user's instruction.
- Focused tests pass: skipped definitions, redefinitions in different native
  registers, unsupported precision, predicated-memory guard, partial NEON fault
  completion; ten nearby FP/mapping/pairing tests also pass. Compile/diff checks
  passed before removing an unused optional capture_completed parameter; repeat
  those checks after the break. The canonical repaired owner replay PASSED:
  30/30 exact PCs (100%). Reverse and merge checks are recorded below.
- Immediate stop requested. Replay status: passed; state exact-PC: 30/30.
  Reverse artifacts byte-identical: True.
  Merged artifacts byte-identical: True.
  Sent termination to any remaining processes for this explicitly named replay.
- Rebuilt inputs/admission:
  /tmp/armport-owner-replay-20260908/owner-26131-rebuilt-inputs
  Replay: /tmp/armport-owner-replay-20260908/owner-26131-rebuilt-replay
- AFTER BREAK: recheck the final cleanup with focused tests/compile/diff and
  review the passed canonical replay. Then run the frozen-baseline state-delta
  audit (READY), preview a fresh integration configuration (READY_TO_RUN), and
  run representative canary forward/reverse/determinism gates before resuming
  the same namespace through campaign. Accept separately only after all gates
  pass. Stop at the first failed gate.
  State-delta audit, integration preview, replacement canary, full campaign and
  acceptance remain pending. Latest scope was to stop after this owner repair.

## 2026-09-08: Owner 498 threshold-prefix repair and fresh replay gates

- Root cause: the forward F32 path solver cannot evaluate the preceding integer
  guard, so owner 498 falls back to the backward compare solver. That solver
  included the immutable 55.0 value but lacked its ordering neighbours.
- Added exact F32 threshold neighbours to the backward solver. Extended the
  focused regression with an independent integer guard, three positive/negative
  thresholds, retained integer reachability constraints, and an unsupported
  literal-contract near miss. Ten focused tests pass; compile and diff checks pass.
- Original owner-498 unit inputs now construct four branch recipes with zero
  rejections. Fresh cache-disabled canonical forward replay promotes 6/6 exact
  PCs (100%), with 16 passing witnesses and no failures or execution errors.
  No cohort reconstruction or historical identity changes were needed.
- Fresh owner-2170 replay promotes 16/16 exact PCs (100%), with 18 passing
  witnesses and no failures or execution errors.
- STOP: fresh owner-26131 replay fails the forward gate at 0/30 exact PCs,
  with 12 passing witnesses, 14 failed witnesses, and two
  MPROJ_FAULT_SCENARIO_ADDRESS execution errors. Promotion reason is
  MPROJ_UNIT_OBLIGATION_INCOMPLETE. No state-delta audit, integration preview,
  replacement canary, full campaign, or acceptance was run in this attempt.
- Canonical replay artifacts are under
  /tmp/armport-owner-replay-20260908/owner-{498,2170,26131}-threshold-prefix.

# ARMport progress

## 2026-09-08: Joined compatibility progress checkpoint

- Completed compatibility work spans FMOD integer flags, MBExp VFP/NEON,
  memory/fault handling, helpers, runtime ABI, typed exits, RAS/resolver,
  directed CFG, writeback, literals, pointers, and derived addresses.
- Retrospective: audits covered `TOFIX.md`, `TOFIX2.md`, and `ANALYSIS.md`.
  All TOFIX-series findings were fixed; all high- and medium-severity ANALYSIS
  findings were fixed.
- Owner 498's `phys_section_add` assertion was reproduced and isolated to
  eagerly mapping the 9,150-page ELF/BSS zero-fill extent into both Unicorn
  engines. ELF file-backed pages are now mapped initially, zero-backed pages
  are demand-mapped with their effective permissions, touched pages are reset,
  and full logical writable-region digests remain unchanged. No cache or
  evidence identity changed.
- The later semantic failure was isolated to `_solve_f32_path_input`: owner
  498 compares variable `s0` with immutable `s2 = 55.0` through `vldr`,
  `vcmpe.f32`, `vmrs`, and `bgt`. Threshold-adjacent F32 candidates and
  immutable-VLDR interpretation were added. Seven focused mapping/FP tests
  pass, as do compile and diff checks.
- Final outcome: owner 498 completes 15 paired executions without a native
  abort, but still stops at `MPROJ_UNIT_OBLIGATION_INCOMPLETE` with no
  promotion. Before continuing, determine why the new 55.0 recipe is absent
  from this replay, repair or freshly reconstruct the predeclared owner-498
  cohort, and rerun owner 498. Only after it passes should owners 2,170 and
  26,131, state-delta `READY`, integration `READY_TO_RUN`, canary
  forward/reverse/determinism, the same-namespace campaign, and separate
  acceptance run.

## 2026-09-08: Recent scalar VFP instruction additions

The last three scalar-extension sessions added fail-closed admission and
ARM32/AArch64 execution support for:

- `VABS.F64`, `VNEG.F64`, `VNMUL.F64`, `VSQRT.F32`, `VCMP.F64`, and
  `VCMPE.F64`; comparisons include register/zero forms and exact VMRS transfer.
- Non-fused `VMLA.F64`, `VMLS.F64`, `VNMLA.F64`, and `VNMLS.F64`, preserving
  separate product/addition rounding and rejecting temporary-register clobbers.
- Fused `VFMA`, `VFMS`, `VFNMA`, and `VFNMS`, each in scalar `.F32` and `.F64`,
  with explicit accumulator provenance and single-rounding cancellation tests.
- `VCVTB.F16.F32`, `VCVTT.F16.F32`, `VCVTB.F32.F16`, and `VCVTT.F32.F16`,
  including preservation of the untouched half-register and FPSCR controls.
- Immediate-scaled `VCVT` between `.F32`/`.F64` and `.S32`/`.U32` in both
  directions, plus `.S16`/`.U16` fixed-point inputs to `.F32`/`.F64`.
  Fixed-to-F32 requires a proved native round-to-nearest scope where rounding
  is needed. A decoded-instruction-scoped workaround corrects Unicorn 2.1.4's
  fixed-to-F32 rounding behavior and restores FPSCR controls without losing
  exception flags. The existing integer-conversion GPR bridge recognizer was
  also repaired and regression-tested.

Unsupported boundaries remain explicit: float-to-16-bit fixed-point saturation,
F16/F64 conversion (requires a newer source CPU), fused F16/NEON forms, and
predicated forms of these new operations. F64 compare-input solving remains
bounded to live-ins and move/sign chains, not load/arithmetic producers.

Validation: four new parameterized extension methods and six nearby regression
methods pass; syntax checks and `git diff --check` pass. Existing cache identities
are preserved through dependency-scoped semantic versions. No execution campaign
or acceptance was run, and no exact-PC coverage promotion is claimed.

## 2026-09-06: Broad FP cohorts frozen and static planning checkpoint

The no-Futures broad VFP/NEON family has completed its architectural,
admission, regression-baseline, and cohort-freeze prerequisites. The full
Milestone R gate passed 164 tests with five expected environment-dependent
skips. The campaign-resource and integration suites, accepted-evidence focus
tests, integration regressions, `compileall`, and `git diff --check` also
passed. No broad-FP execution campaign or acceptance has started.

The passed eight-cohort MBExp replay was qualified as the current baseline at
`armport-workspace/runs/ns4-e3-mbexp-v78-qualified-baseline-v1-20260906/`.
All 96,133 units and all 177,596 exact PCs passed across the eight frozen
cohorts. Qualification retains per-cohort identity, current-exit-automaton,
dependency, reverse, duplicate, and cumulative exact-PC checks while avoiding
one redundant final reread of the complete accepted ledger.

Both broad-FP cohorts are now frozen by the same fail-closed no-Futures
admission path:

- FMOD: 1,070 executable units, 2,194/2,194 marginal exact PCs, 988 required
  anchors, and no Future or unsupported-opcode residual.
- MBExp: 2,920 candidates, 2,918 executable units, 7,450/7,450 marginal exact
  PCs, 2,661 required anchors, seven Future residual PCs, and no
  unsupported-opcode residual. The two Future units remain visible in the
  candidate count but are excluded from the executable cohort.

FMOD static plan construction then passed for all 1,070 units and 2,194
prospective exact PCs at
`armport-workspace/runs/ns4-e3-fmod-fp-semantics-plan-v1-20260906/`.
MBExp initially stopped at its first construction gate, before writing a plan:
one pathwise `VLDR`/`VCMPE`/`VMRS` unit lacked an exact fallthrough recipe.
The scalar-F32 back-solver now admits validated immutable PC-relative literal
values into its bounded candidate domain and reuses an already constrained,
bounded guest-data base for a later scalar VLDR. A focused test covers a
noncanonical finite literal, a preceding integer branch sharing the base, both
FP branch outcomes, and a malformed immutable-literal contract near miss. The
test and `git diff --check` pass.

Owner fragment 26,131 now constructs. Bounded validation for an already
constrained indexed narrow load includes its proven index contribution, and
the alternative-prefix candidate domain retains nearby values needed to
satisfy a preceding mask test together with a later unsigned threshold. A
focused positive and malformed-shift near miss passes, as do five nearby
directed-CFG tests. The real 30-instruction owner constructs with eight
directed recipes and all 15 fault recipes.

Owner fragment 35,281 now constructs. The backward F32 lane solver inverts
only signed integers with an exact `VCVT.F32.S32` representation, crosses a
validated unpredicated `VMOV S<-GPR` bridge, and back-solves the preceding
integer arithmetic. A general positive test covers distinct S registers,
local arithmetic, and both `VSTRGT` outcomes; malformed VMOV metadata and a
predicated conversion fail closed. The real owner has both predicate recipes
and its selected-fault witness.

The canonical sequential construction probe then passed all 2,918 MBExp
units. The official static plan published all 2,918 plans and exactly 7,450
prospective PCs at
`armport-workspace/runs/ns4-e3-mbexp-fp-semantics-plan-v1-20260906/`.
Focused tests now cover explicit FP canary strata and the unchanged accepted-
coverage snapshot path that skips unnecessary repair replay. Six nearby
directed-F32 methods plus both integration suites pass, 35 tests total;
`compileall` and `git diff --check` pass. No integration config has been
previewed, and no FP canary or campaign has started. Full FP campaigns remain
postponed until the requested later session.

## 2026-09-05: Broad FP architectural differential checkpoint

The active no-Futures VFP/NEON family reached a stable pre-campaign checkpoint.
All nine observed conversion forms now execute ARM32 against their exact
AArch64 direct or GPR-bridged sequences across zero, signed zero, integer
extrema, fractional, out-of-range, infinity, qNaN, and sNaN inputs. Scalar and
immediate VMOV, both GPR directions, split 64-bit VMOV, D/Q `VDUP.32`,
predicated taken/suppressed VMOV, and packed `VMOV.32` lane extraction also
pass end to end. GPR provenance and duplicate width are checked fail closed.

The FPSCR checkpoint covers IOC, DZC, OFC, UFC, IXC, and IDC generation and
stickiness; all four rounding modes for arithmetic and conversion; FZ, DN, and
AHP preservation; finite, infinity, NaN, signed-zero, subnormal, overflow,
underflow, divide-by-zero, and invalid-square-root cases; and independent CPSR
and FPSCR NZCV. F64 arithmetic/conversion/square root and all four expanded
accumulate sequences have real differential coverage.

Scalar S/D VLDR/VSTR and one-D/two-D VLD1/VST1 success paths pass for aligned
and allowed four-byte-aligned D accesses, structure writeback, and taken or
suppressed scalar predicates. A suppressed VLDR bug was fixed by seeding the
old guest destination into the guarded cache output lane. A constructed scalar
VLDR campaign also passes both normal execution and exact fault/restart parity.

Gate result: 17 focused Milestone R methods passed. The next task after the
requested break is the remaining roadmap section 5 gate: differential
multi-register structure fault/partial-completion coverage and the named
unsupported memory near misses. Do not start static no-Futures cohort work
until that gate and the required broader tests pass.

## 2026-09-02: NS4 VFP/FPSCR stabilization gate passed

The active campaign family is the no-Futures broad VFP/NEON frontier described
in `/tmp/9k.md`. Integration and eventual campaign execution will follow the
protected `WORKFLOW.md` sequence; no cohort has been executed or accepted at
this checkpoint.

The initial broad-FP boundary is now fail closed over the exact observed
surface. A table-driven admission test covers 42 source opcode forms both
unpredicated and under all 12 observed ARM conditions, for 546 admitted source
effects. This specifically proves that condition parsing does not mistake the
`LS` in `VMLS` for a predicate. The boundary no longer admits unobserved
accumulate, compare, square-root, vector-duplicate, structure-memory, or
conversion type combinations. Exact `VMRS APSR_nzcv,FPSCR` operand/read/write
shape is required.

The named near misses reject an unknown V opcode, F16 arithmetic, an invalid
conversion pair, malformed VMRS operands, and a typed Future exit. The stale
narrow execution-cache expectation now names the broad FP semantic component,
while the existing assertion proves that a genuinely non-FP unit retains its
unchanged repair-component identity.

Gate result: 15 focused admission and FP/FPSCR test methods ran with 14 passes
and one environment-dependent skip; `compileall` and `git diff --check` both
passed. Decision: continue within this FP family to packed vector-slice mapping
and its positive/generalization and unsupported near-miss tests.

## 2026-09-02: NS4 packed vector-slice mapping gate passed

The cache live-in/projector now distinguishes the 256-byte guest S/D/Q image
from the 32-register AArch64 S/D/Q/V namespace. Adjacent guest D registers map
to explicit low/high eight-byte slices of one host V register. Projection is
still limited to source-written guest slices, while structure-store inputs are
seeded into their exact host bytes.

Focused positive checks cover one-D and packed two-D forms of both `VLD1` and
`VST1`. Fail-closed checks reject a three-D list mapped to one 128-bit host
view, two unrelated guest registers demanding the same host bytes, and a
source-side V register masquerading as guest state. `VMOV.32` extraction now
requires an earlier packed mapping and verifies that the selected cache S lane
falls within the source guest D slice; missing provenance and a lane from the
wrong D half are rejected.

Gate result: four focused vector/binding methods passed, followed by successful
`compileall` and `git diff --check`. Decision: continue within the same FP
family to exact scalar and expanded accumulate sequence matching.

## 2026-09-02: NS4 scalar and expanded-accumulate mapping gate passed

Scalar FP cache mapping now keeps source live-in seeding separate from
source-written result projection. This models translated SSA shapes where an
old guest destination and its new result occupy different host registers,
without losing destination/source aliasing. Focused table coverage exercises
the complete observed scalar arithmetic surface at its required S/F32 or
D/F64 width, including `VNMUL.F32` and `VSQRT.F64`; an F32/D-register near
miss fails closed.

Expanded `VMLA.F32`, `VMLS.F32`, `VNMLA.F32`, and `VNMLS.F32` mappings now
require their exact ordered multiply/negative-multiply, optional negate, and
add sequences. Old-destination, multiplicand, result, and temporary host
registers are validated independently. Each form passes with distinct
operands and with the guest destination aliasing either multiplicand. Reordered
or sign-mismatched sequences fail closed for every form, and a fused `FMADD`
near miss is explicitly rejected to preserve ARM intermediate rounding.

Gate result: five focused scalar/accumulate/vector construction methods and
eight existing FP/FPSCR regression methods passed, followed by successful
`compileall` and `git diff --check`. This is a mapping-construction checkpoint,
not the required end-to-end differential or campaign gate. Decision after the
requested break: remain in this FP family and continue with conversion/move
precision contracts; no cohort has been run.

## 2026-08-31: FMOD E3.F v98 cohort accepted

The multi-session FMOD integer-flags repair campaign is complete. The final
predeclared cohort contains 1,806 units and 7,199 raw source PCs. The requested
historical static plan reported 6,427/6,427 marginal PCs from 1,701
contributors, with 2,009/2,009 required anchors and no anchor conflicts. The
v98 execution plans were regenerated under the current backend identity; old
cache identities and frozen artifacts were not rewritten.

### Translation and solver repairs

The work closed the original 26-PC residual set and the additional failures
exposed by fresh whole-cohort execution. General mechanisms were implemented
instead of address-specific rules:

- recursive directed assignments now preserve and conflict-check entry NZCV
  constraints, including executed and suppressed predicated-load cases;
- exact immediate-CMP domain certificates remove only data-infeasible
  sequential branch outcomes from newly generated unit contracts;
- a bounded binary32 evaluator handles the supported GPR/scalar-VFP conversion
  and arithmetic chain while failing closed on unsupported, predicated,
  non-finite, or overlapping-register cases;
- CFG and semantic repair now cover predicated arithmetic producers and retain
  dynamic PC bookkeeping across repaired effects;
- vector destination projection normalizes ARM condition suffixes before
  semantic matching, so instructions such as predicated `VLDR` and `VMOV` use
  the ordinary vector mapping path;
- each unit boundary resets mutable Unicorn engine, dirty-memory, and overlay
  state while preserving immutable decode and semantic caches.

The combined repaired selector passed 28/28 units and 291 obligation
executions. The last fresh-run regression, owner 13651 at `0xaad14..0xaad28`,
passed 1/1 unit and 13/13 executions after the predicated-vector normalization
fix.

### Cache and campaign integration repairs

Two cache defects explained the earlier misleading promotion results. A
compatible plan was being treated as a successful result even when its cached
record was an incomplete historical failure, and a cache-backed forward pass
was being compared directly with fresh reverse output despite retaining legacy
execution identities. The integration now:

- admits a cached result only when it has a passing witness, the exact required
  obligation union, no opaque dependencies, and a complete mutation proof;
- quarantines incomplete compatible entries and executes those units fresh
  without rewriting the old cache entry;
- supports an explicit campaign-level `--disable-unit-result-cache` option and
  propagates it to every forward shard;
- uses a fresh forward replay as the determinism reference whenever a normal
  forward pass contains cache hits;
- deterministically lets fresh validated campaign evidence supersede historical
  evidence for the same unit during accepted-ledger assembly.

`AUTO.md` records corresponding automation gates for production-shaped shard
closure, order-invariance checks, physical cache-entry validation, incomplete
cache quarantine, transient runner isolation, state-delta auditing, and fresh
forward/reverse determinism.

### Final execution and acceptance

The final cohort is frozen under
`armport-workspace/runs/ns4-e3-fmod-integer-flags-v35-frozen-20260831/`.
The official cache-independent campaign under
`armport-workspace/runs/ns4-e3-fmod-integer-flags-v35-campaign-20260831/`
used seven shards and seven workers:

- fresh forward: 1,806/1,806 units and 7,199/7,199 raw PCs (100%);
- fresh reverse: 1,806/1,806 units and 7,199/7,199 raw PCs;
- all per-shard forward/reverse artifacts were byte-identical;
- canonical forward/reverse merged artifacts were byte-identical;
- peak memory was approximately 0.27 GiB per shard.

Acceptance also exposed a historical bookkeeping issue: the 6,427-PC static
projection had used a combined-library covered set, allowing equal guest
addresses from MBExpMobile to mask 105 FMOD PCs. Recomputing against the actual
7,636-PC FMOD retained baseline gives 6,532 marginal PCs. This does not weaken
the frozen or execution gates—the full 7,199-PC cohort was predeclared and
passed both directions—but it corrects the final gain upward.

Canonical accepted E3 coverage is now:

| Library | Accepted PCs | Denominator | Coverage |
| --- | ---: | ---: | ---: |
| `libfmodex.so` | 14,168 | 44,191 | 32.060827% |
| `libMBExpMobile.so` | 177,596 | 521,461 | 34.057389% |
| Combined | 191,764 | 565,652 | 33.901409% |

This is the historical accepted snapshot for that checkpoint. At that time the
completed v15 MBExp campaign was still unaccepted and projected combined
coverage of 198,828/565,652 (35.150234%). The v17 protected acceptance recorded
at the top of this file later made that projection canonical.

The FMOD ledger gained 6,532 exact PCs over its prior 7,636-PC baseline. The
accepted ledger and exact E3 report are in the final campaign's
`accepted-ledger/` directory. No additional campaign rerun is required.

## 2026-08-30: recent FMOD E3.F campaign repair timeline

This section records the work from the recent sessions leading into the
currently running owner-16751 verification. Existing historical checkpoints
below remain authoritative for earlier campaigns and accepted ledgers.

### Baseline and campaign discipline

- The FMOD E3.F integer-flags family was selected as one campaign family.
- The frozen cohort contains 1,806 valid units and 7,199 raw exact PCs.
- Static planning, including the accepted baseline, selected 1,701 units with
  exactly 6,427 cumulative marginal PCs. This corrected an earlier 7,094-PC
  calculation that accidentally omitted accepted baseline evidence.
- State-delta auditing passed: 23/23 previously valid units stayed valid and
  18/18 intended gains were retained. No full execution was started until the
  exact static gate was satisfied.
- The first full v16 forward campaign stopped at the forward gate: 1,738/1,806
  units promoted, 6,282/7,199 raw exact PCs, 68 units failed, 964 witnesses
  failed, 505 execution errors, 285 CFG-edge errors, 138 case-fault errors,
  and 82 fault-address errors. Reverse replay and acceptance were correctly
  not attempted after that failure.

### Shared repairs already applied

- Infeasible paired exits were removed and stack recipe relocation was made
  consistent with the relocated SP.
- Block-transfer pairing was reordered by actual event order.
- Fault final-memory projection, PC-relative `w28` recovery, PUSH/POP and
  writeback STM/LDM entry equations, exact stack-LDR equations, and
  fail-closed prior-store forwarding were implemented.
- A 41-owner fault-address rebuild removed all 82 fault-address errors; 32/41
  owners passed immediately, followed by additional stack/prefix repairs for
  owners 10111, 15590, 15594, and 15773. Owner 6182 then passed after the
  prior-store forwarding fix.
- PC-literal recovery was corrected to preserve ordered repeated materialized
  targets instead of collapsing them by destination register. Under v81,
  owners 9366 and 9411 promoted; owner 1384 remained incomplete.

### v82-v84 focused repairs

- v82 gave exact directed ELF word overrides precedence over generic entry-load
  writes, with partial overlaps rejected fail-closed. This was a broad
  materialization rule, not a PC-specific exception.
- Owner 1384 still had two CFG misses. Targeted tracing showed that ordinary
  cache reads were being temporarily projected to semantic fault addresses,
  then restored to pre-load registers. That changed the translated data flow:
  the source took the branch to `0x1723c`, while cache fell through to
  `0x17234`.
- v83 restricted cache address substitution to focused-fault runs. Owner 1384
  still passed its ordinary paths, but the large owner-16751 fault run showed
  that v83 projected every access in a focused run, not only the selected fault
  access.
- v84 now applies paired cache-address substitution only when the current
  instruction is the requested fault instruction. This preserves prerequisite
  pointer-chain execution while retaining exact selected-fault address
  projection.
- Owner 1384 was rebuilt and individually verified under v83: 1/1 constructed,
  1/1 promoted, 19 executions, complete obligations, and no errors.

### Current verification state

- Owner 16751 was rebuilt under v83 and ran in isolation: construction passed,
  all 22 ordinary/state witnesses passed, but 125 focused fault attempts still
  failed because an early cache load was projected before the requested later
  access. This directly motivated v84.
- Owner 16751 was rebuilt under v84 with no construction rejections. Its
  isolated execution completed with 147 executions, 0 promoted units, and an
  obligation-incomplete result. The earlier broad-projection corruption is
  gone, but 125 focused-fault cases still do not reach their requested restart
  edge; this remains a distinct giant-owner fault-reachability problem.
- The owner-16751 cache behavior was then narrowed correctly. The v88 result
  had 146 passing witnesses and one failed dynamic fault at source PC
  `0xcd218`; a full rerun was intentionally avoided. Under the v89 source-first
  dynamic-address handoff, only that target obligation was recomputed in
  isolation and passed in 16 seconds, with identical source/cache fault
  addresses and no differential mismatch. The 146 unaffected cached
  obligations were not invalidated or copied.
- Existing v16 artifacts classify the untouched failures by shared reason
  rather than by PC: CFG-only, case-fault/no-witness, incomplete-without-new
  execution errors, and mixed CFG+case-fault groups. The remaining 27-unit
  classification must use those artifacts first and must not trigger a broad
  rerun before a shared fix is identified.

### Exact allowlisted classification of the remaining 27

- The static classifier was rerun with an explicit allowlist of the 27 known
  failed owner-fragment indices, rather than the broader failed-witness
  population. It selected exactly 27 units and no extras, covering 356 source
  PCs.
- Under the current v84 backend, all 27 units construct successfully with zero
  directed-recipe rejections. Their static plans contain 206 directed recipes,
  337 fault recipes, and 135 state recipes. This is a construction result only;
  it does not claim runtime promotion.
- The allowlisted owners are 1762, 3023, 3206, 3835, 4313, 5093, 6172, 6290,
  6324, 6384, 6477, 6656, 7363, 8039, 9074, 9738, 9935, 13350, 13566,
  14069, 14077, 14420, 14488, 15031, 15129, 15692, and 16711.
- The old v16 runtime artifacts further reduce this class to 54 fault-address
  records across those 27 owners and 27 unique source PCs (two obligations per
  PC). No other old fault-address records occur in the allowlisted set. The
  targeted v89 check for `0xcd218` passed; the remaining work is targeted
  verification of this same shared contract, followed by the separate CFG
  obligations.
- A target-only sweep of those 54 old fault obligations completed without a
  full-unit rerun, but none can be promoted from the stale records as-is. The
  current representative failure at `0x1ad08` has matching fault access,
  address, and size, but a source/cache fault-value mismatch. Therefore the old
  `MPROJ_FAULT_SCENARIO_ADDRESS` label is not a reliable current diagnosis; the
  next repair must classify fault-value projection separately before touching
  the CFG class.
- The apparent fault-value class was traced to stale v16 ordered-memory unit
  contracts. For example, owner 1762 paired the source PUSH event at `sp-12`
  with the cache store at `sp-4`; current relative-address pairing correctly
  maps all three PUSH events to their translated stores. A current owner-1762
  rebuild promoted 1/1 with complete obligations, nine executions, and no
  errors.
- The exact 27-owner cohort was rebuilt as
  `ns4-e3-fmod-integer-flags-v30-remaining27-rebuild-20260831`: 27/27 units
  constructed, 356 source PCs, and zero rejections. All 27 memory-event
  contracts changed from stale cache-order pairing to source-address pairing.
- Target-only verification of the two formerly failing fault obligations at
  each owner passed 54/54 with zero mismatches or execution errors. Targeted
  directed replay then observed all 180/180 required CFG outcomes using 72
  passing executions, with zero failed witnesses or errors. Thus all 234 old
  error obligations in this allowlist are cleared by current code without a
  broad unit rerun.
- During the scoped rebuild, the v13 unit-anchor path was briefly supplied as
  a writable ownership-cache destination. It was immediately reconstructed
  from unchanged identity-bound anchors and cache metadata. Validation
  recovered all 5,797 declared anchors, matched the report's anchor-ID digest,
  reproduced the original 915,511-byte canonical gzip, and removed the
  accidental ownership-cache manifest.

### Remaining gated work

After owner 16751 and the remaining 27 are repaired, rebuild all changed units
under one backend identity, run the state-delta audit, freeze the repaired
cohort, and confirm exactly 6,427/6,427 static marginal PCs. Then run the
representative 26-unit canary for 26/26 units and 273/273 raw PCs, followed by
the admitted full campaign through reverse replay, deterministic merge, and
acceptance. Only after acceptance should exact E3 coverage be regenerated for
both `.so` files and their combined total. Stop at the first failed gate.

## 2026-08-30: FMOD E3.F integer-flag static closure checkpoint

The active E3.F family is the FMOD integer-flag campaign built from the frozen
1,806-unit, 7,199-exact-PC v12 static manifest. The stored identity-validated
priority plan fixes the marginal denominator at 6,427 exact PCs, so the 97%
pre-execution threshold is 6,235 PCs. The original v2 admission admitted 1,562
units with a 5,388-PC raw union and only 4,895 / 6,427 marginal PCs
(76.163062%). Its 244 static rejections were 210 incomplete directed paths and
34 non-control PC data-operand units. No full execution was authorized from
that failed static gate.

Several directed-state solver gaps were closed over the subsequent sessions:

- cumulative reachability recipes now retain the latest complete merged state
  instead of conflicting with older cumulative recipes, and bounded
  alternative fallthrough prefixes can select different earlier compare
  solutions;
- compare solving exposes later constants, derived compare boundaries, shift
  quanta, producer constants, and future bounded memory bases to earlier
  choices;
- integer and logical writers enumerate distinct producer solutions, including
  predicated CMP/MOV chains, S-suffixed logical and shift producers, MLA/MUL
  producers, shifted ORR/EOR byte assembly, and independent variants for two
  flag-writer operands;
- later live Boolean uses and later compares now influence prefix ordering,
  avoiding the previous coupled-state starvation without unbounded search;
- byte and halfword loads can materialize compatible adjacent values in the
  word-granular guest-data image, while LDRD destinations retain their exact
  per-word offsets;
- dynamic LDR/VLDR addressing handles pre/post-index details, existing bounded
  live-in bases, separate loaded-pointer lifetimes, and nested same-register
  pointer chains without aliasing unrelated scalar loads;
- constrained-value propagation now follows MOV, immediate ADD/SUB/RSB,
  scalar loads, simple multiplication/accumulation, and values already fixed by
  the active prefix;
- VMRS ownership and VFP compare input solving now preserve a suppressed
  predicated VMOV destination lane. Immutable literal records and architectural
  ARM/Thumb PC reads are also available to the directed solver, but writable
  ELF/GOT pointer chains remain intentionally fail-closed.

The loaded-pointer lifetime repair replaced the collision-prone instruction
index residue with the ordinal of an actual load-produced pointer lifetime.
The concrete 13-PC unit at `0x1cacc` now allocates distinct nested targets and
constructs 8 recipes with zero rejects. Existing live-in bases are reused only
when no local writer starts a newer base lifetime; this closes the 11-PC
MLA/load chain at `0x319a0` without confusing an entry `r2` value with a later
loaded `r2` pointer.

The most recent representative closure results are:

| Source start | Exact PCs | Directed recipes | Rejects | Closed shape |
| --- | ---: | ---: | ---: | --- |
| `0x1cacc` | 13 | 8 | 0 | separate same-register nested-load lifetimes |
| `0x31304` | 57 | 34 | 0 | VMRS/VFP chain with suppressed predicated VMOV lanes |
| `0x319a0` | 11 | 6 | 0 | MLA-derived base plus a later nested pointer load |
| `0x361d4` | 12 | 10 | 0 | predicated CMP writer with independently selected predicate state |
| `0xb4d68` | 16 | 18 | 0 | carried Boolean values across predicated MOV and ANDS branches |

The last complete corrected-source aggregate was taken before these final
closures. It admitted 1,740 units with a 6,543-PC raw union and left 66 units
rejected. The earlier uncorrected aggregate is not a campaign gate. A fresh
identity-validated static aggregate and canonical marginal numerator have not
yet been computed after the five closures above, so 97% is not claimed.

The blanket non-control PC rule must not simply be removed. The frozen
diagnostic found 34 such units: 27 were path-directed and cover 288 raw PCs;
seven remained path-rejected, covering 258 PCs, including the 174-PC
`0xccfd0` ELF/GOT chain. A narrower admission rule must require the existing
immutable literal and architectural-PC contracts and must continue to reject
unbound writable-ELF pointer chains.

Focused validation currently passes 11 / 11 nearby Milestone R methods,
covering integer flag writers, dynamic and pre-indexed LDR, composed and future
load bases, separate pointer lifetimes, dynamic VLDR, VMRS/FPSCR predicates,
joint FP paths, and suppressed predicated VMOV preservation. Python bytecode
compilation also passes. No state-delta audit, canary execution, full campaign,
reverse replay, deterministic merge, ledger acceptance, or coverage
regeneration was run during this static-repair work.

Resume this family by recomputing the corrected-source static cohort and its
exact marginal union, then close residuals until at least 6,235 / 6,427 PCs are
predeclared. Derive the narrower PC/literal rule before including any PC-data
unit. Only after the static gate passes, run the required state-delta audit,
representative canaries, `mproj_unit_campaign_run.py`, byte-identical reverse
replay, deterministic merge, and `mproj_unit_campaign_accept.py`. Stop at the
first failed gate. After this FMOD family is accepted, return to the E3.F order
recorded in `CONTEXT.md` and `/tmp/NS4.md`; do not mix another campaign family
into the same execution session.

## 2026-08-27: fixed 683-unit multi-memory cohort accepted at 100%

Backend v76 preserves legacy state when a recovered address equation lacks
persisted provenance. Loop equations may add state only when static analysis
proves an invariant register equation or a bounded single-load SSA equation.
Failed recovered equations now fall back to the legacy architectural address;
persisted equations still fail closed. This removed the final memory-state and
fault-address regressions without weakening the existing cache identities or
campaign-v29 evidence contract.

The unchanged 683-unit cohort promoted 683 / 683 units and 8,896 / 8,896 exact
PCs in the forward run. Reverse replay and the merged artifacts were
byte-identical. Ledger acceptance added 2,713 marginal MBExp PCs, taking MBExp
from 174,883 / 521,461 to 177,596 / 521,461. Combined E2-to-E3 coverage rose
from 182,519 / 565,652 (32.267012%) to 185,232 / 565,652 (32.746636%), a gain
of 0.479624 percentage points. The remaining gap to 40% is 41,029 PCs.

## 2026-08-27: targeted repair reaches the full 8,896-PC projection

Backend v69 fixes the final dynamic-stack failure by preserving register
definitions across stores. The last owner passes 1 / 1, and the unchanged
35-unit lower set now passes 35 / 35 with zero execution errors. Its 504 PCs
complete the v28 baseline, giving a measured projection of 8,896 / 8,896
exact PCs for the unchanged 683-unit cohort.

## 2026-08-26: targeted repairs project 8,762 of 8,896 cohort PCs

The unchanged v28 baseline remains 8,392 / 8,896 exact PCs. Under backend
v54, the consumed-base unit passed 1 / 1, the targeted set rose from 6 / 8 to
7 / 8, the 10-unit and 4-unit compatibility gates stayed clean, and the
35-unit lower set rose from 18 / 35 to 19 / 35. Their canonically promoted
evidence added 263 PCs over v28, for a measured projection of 8,655 / 8,896.

The next repair corrected ARM `MOVT` address equations. `MOVW` plus `MOVT`
now composes the full constant, while a standalone `MOVT` preserves the entry
register's low 16 bits. Campaign memory planning evaluates the same masked
term. The four affected address owners then passed targeted execution, adding
107 PCs to the working projection and bringing it to 8,762 / 8,896. These
results span development backend revisions and must be revalidated together
under the current backend before acceptance.

Compound fault work reduced 11 source helper escapes to four LDM cases. Exact
STM subevents now accept Unicorn's post-instruction PC and select the matching
restart metadata. LDM fault replay commits only earlier loads before raising
the selected fault. The remaining LDM mismatch was traced to
`corrected_source_access()` returning before it could recover an entry
equation for instructions without a single Capstone memory operand. Backend
v63 removes that early return and installs validated per-load SSA values in
both active Unicorn memory images. The v63 change is syntax-clean but has not
been executed yet.

No full 683-unit campaign, reverse replay, ledger acceptance, or coverage
regeneration was run. Campaign v29 remains frozen. Accepted coverage therefore
remains 182,519 / 565,652, or 32.267012%.

## 2026-08-26: v29 targeted fault repair reached 8,617 projected PCs

The restored backedge guard passed the fixed regression gates: 10 / 10 and
4 / 4 units, both with zero errors. The 35-unit lower set then promoted
12 units and supplied 225 exact PCs outside the v28 baseline. Combining that
measured result with the 8,392-PC baseline projects 8,617 / 8,896 PCs. The
remaining gap is 279 PCs. This is 13 PCs below the old 97% checkpoint and is
not yet the required 8,896 / 8,896 result.

The first 35-unit run exposed 42 preliminary reachability errors. Removing the
preliminary comparison as an evidence gate exposed the real focused failures.
The next repairs fixed provenance-bound fault cutpoints, gave focused faults
precedence over ordinary source stops, and retained per-load SSA across an
earlier store only when a concrete non-alias check passes.

ARM subtract-index addressing was also wrong in old extracted effects. Loads
such as `[r0, -sl]` were recorded and decoded as addition. Backend v51 now
recovers the sign from the executable ARM instruction while preserving the
unchanged unit identities. New extraction records the sign directly. Cache
projection now permits a projected base that is consumed as the load result,
and loop units may use persisted entry equations only when none of their
coefficient registers is written by the unit.

These changes moved the focused 8-unit reachability set from 0 to 3 promoted
units. All source helper escapes and subtract-index address errors are gone.
Eight failures remain, all on the cache side: an earlier access faults before
the requested access. One isolated reproduction proved that the reported
fault address equals the projected semantic address and lies inside one `rw`
state region. The next repair must therefore inspect cache page mapping and
protection lifetime for that exact earlier access, not change address algebra
again.

Campaign v29 remains frozen. At the next session, fix the mapped-page cache
fault without a full campaign, rerun the 8-unit set, then rerun the 10-unit and
4-unit compatibility gates because v51 changed execution behavior. Rerun the
35-unit set only after those gates pass. The full 683-unit campaign remains
blocked until measured promoted evidence projects 8,896 / 8,896 PCs.

## 2026-08-26: derived-address campaign regression isolated

The unchanged 683-unit cohort was exercised from scratch after the resolver,
memory-state, fault, flag, shift, and Q/GE repairs. The v28 baseline remains
8,392 / 8,896 exact PCs with 648 promoted units. None of the new runs passed
the required 8,630-PC gate, so accepted coverage remains 182,519 / 565,652,
or 32.267012%.

The best new implementation was backend v29 with campaign v20. It preserves
the legacy GPR solution, layers recovered load words and derived pages onto
that state, and reaches 7,880 / 8,896 exact PCs with 643 promoted units. It
gains 18 units and 230 PCs over v28 but loses 23 previously promoted units and
742 PCs, a net regression of 512 PCs. The repository is restored to this
measured implementation.

Discarded approaches must not be repeated:

- projecting internal SIMD outputs globally caused 112 vector failures;
- solving all recovered equations together rewrote unrelated entry GPRs and
  reached only 6,807 PCs;
- materializing only the selected derived fault left earlier dependency
  contracts unsatisfied and reached only 4,228 PCs;
- removing aliased-load GPR coalescing without per-load SSA lost another 134
  PCs;
- skipping optional earlier-address projections exposed widespread semantic
  mismatches and reached only 5,866 PCs.

This isolated architectural register names as the wrong representation for
dynamic load values. The v30/v21 repair and its static audit are recorded in
the entry above.

## 2026-08-25: executable per-writer ARM32 flag repair checkpoint

The v26 backend replaces runner-computed integer NZCV correction with an
immutable AArch64 sidecar after each exactly paired cache flag writer. The
sidecar handles arithmetic, compare, logical, immediate shift, rotate, and RRX
semantics, preserves translator scratch registers through the execution
wrapper, and records the original cache bytes plus rewritten sidecar bytes in
repair provenance. Unsupported or shifted-operand near misses receive no
correction. Runner-only Q/GE and SEL evaluators no longer alter campaign state.

The unchanged 683-unit cohort contains 48 flag-bearing units covering 790
exact PCs, seven immediate-shift units covering 139 exact PCs, and no Q/GE or
SEL units. Six executable edge cases and the focused flag checkpoint pass.
The next session should run the unchanged cohort from scratch under the frozen
v26 backend, enforce 8,630 / 8,896 exact PCs, and continue through helper-only,
helper+RAS, and context+helper+resolver after acceptance.

## 2026-08-25: ARM32 Q and GE status repair implemented

The cache boundary now projects sticky CPSR.Q for QADD, QSUB, QDADD, QDSUB,
SSAT, and USAT from exact unit live-ins. It projects CPSR.GE lane results for
signed and unsigned ADD8, SUB8, ADD16, SUB16, ASX, and SAX families. The
same repair evaluates SEL byte selection from live-in GE bits. The projector
rejects conditional operations, shifted operands, multiple status writers,
control flow before the operation, CPSR changes before SEL, and inputs
overwritten inside the unit.

Directed state synthesis now emits GE patterns 0, 5, A, and F when a GE writer
or SEL makes the lane flags live. The recipes were appended after every
existing family, preserving all prior recipe ordinals and cache keys. Boundary
provenance identifies the status projection version, and the emulator backend
identity advanced to v25. Six focused status and flag tests pass, together with
bytecode compilation and the whitespace check.

## 2026-08-25: ARM32 shift flag edge semantics completed

The cache-operand flag path now pairs and evaluates register-controlled LSL,
LSR, ASR, and ROR instructions, plus RRX. Register counts use the ARM low-byte
rule. Counts 0, 32, above 32, and multiples of 32 now produce exact ARM32 N,
Z, and C while preserving V; RRX reads the incoming carry and exports source
bit 0. Two-operand Thumb forms are expanded without weakening operand pairing,
and shifted-operand near misses fail closed.

Five focused flag tests pass, including 17 shift edge cases, both RRX carry-in
states, exact cache pairing, the negative pairing case, bytecode compilation,
and the whitespace check. The emulator backend identity advanced to v24 for
this semantic change.

## 2026-08-25: remaining multi-memory flag and ARM32 address gaps closed

The cache-operand flag projector now handles register logical writers, CMN,
SBCS, and RSCS as ordered ARM32 operations. This preserves carry from an
earlier shift through a later logical writer instead of rejecting the whole
unit. A read-only audit of the unchanged lower tier found 15 flag-bearing
units: 14 now have complete direct instruction pairing and the remaining TST
unit has its executable logical sidecar. No flag-bearing lower-tier unit is
left without a repair path.

Declared guest fault addresses are now compared and reported with ARM32
modulo-32-bit address arithmetic. Full 64-bit addresses remain unchanged for
native and untyped faults. In the old forward artifacts, this exact
sign-extension mismatch affected 44 failed witnesses across 9 units whose
source-PC union is 118. The focused checkpoint passed 11 tests plus bytecode
compilation and the whitespace check.

## 2026-08-24: multi-memory blocker repair implemented

The unchanged 683-unit cohort now has code repairs for the blocker classes
seen in its failed run. Resolver pointer chains are materialized from the final
jointly solved entry registers; missing entry-address equations are recovered
before every memory solve; directed fault states rebuild resolver memory;
ordinary faults identify their exact typed event; compound loads project
completed source events; metadata writeback adjustments require the exact
selected access relation; dynamic stack dependency cycles retain their entry
leaves; internal SIMD temporaries are materialized from paired vector
operations; and executed cache operands now project ARM32 integer flags.

These repair paths cover all 72 lower-tier units and their 1,045 unique cohort
PCs. The failed gate needs 779 recovered PCs. No campaign,
replay, merge, or coverage command was run, so accepted coverage remains
32.267012% until the user permits the CPU-heavy rerun. Nine focused unit tests,
bytecode compilation, and the whitespace check pass.

## 2026-08-24: multi-memory gate corrected; invalid credit retracted

Accepted coverage remains **174,883 / 521,461 MBExp PCs** plus **7,636 /
44,191 FMOD PCs**, or **182,519 / 565,652 exact E3 PCs (32.267012%)**. The
gap to 40% remains **43,742 PCs**. The multi-memory campaign receives no
credit because its corrected exact-PC promotion is below the required gate.

The unchanged predeclared multi-memory cohort contains 683 units and 8,896
exact PCs. Forward execution produced 611 promoted units covering **7,851 /
8,896 exact PCs, or 88.253147%**. Those promoted units contain 2,399 PCs
marginal to the accepted ledger, but the 97% forward gate failed, so none of
them were accepted. All 16 reverse shards completed and all six shard
artifacts were byte-identical; the canonical forward and reverse merges were
also byte-identical across their five artifacts. Reverse determinism cannot
override a failed forward gate.

The initial forward calculation incorrectly treated the presence of an
evidence record as promotion. Campaign assembly writes evidence records for
both promoted and lower-tier units, with `claimed_promoted` distinguishing
them. Counting all 683 records produced the false 8,896 / 8,896 result and the
false 2,713-PC estimate. The acceptance finalizer exposed the discrepancy by
validating the 611 actually promoted units. The resulting ledger was moved to
`rejected-ledger-forward-gate-88.253147`, and `campaign-state.json` now records
`failed_forward_gate`. No invalid ledger remains at the campaign's
`accepted-ledger` path.

Exact-PC measurement now uses
`measure_mproj_verification_unit_exact_pc_gate`. It validates unit and
evidence identities, complete obligations, negative mutations, dependency
closure, and `claimed_promoted` before forming the exact instruction union.
The campaign runner now canonically merges forward shards before measuring
the 97% gate. The acceptance finalizer independently recomputes the same gate,
compares every count with `campaign-state.json`, and refuses to create a
ledger when the counts differ or the recomputed gate fails. A regression test
proves that an unpromoted evidence record cannot enter the numerator.

The campaign's execution repairs remain valid general work. Focused later
faults first prepare only matching source/cache earlier fault pages. Shared
register address equations use ARM32 modular arithmetic. Discarded Unicorn
engines are collected once per completed unit, which allowed all forward and
reverse shards to publish without per-obligation collection cost.

Campaign automation now lives in `tools/mproj_unit_campaign_run.py`. It
materializes shard-local inputs, resumes complete shards, builds the canonical
forward merge, enforces the exact-PC gate, runs reverse only after a passing
gate, compares shard and merged artifacts, and optionally invokes
`tools/mproj_unit_campaign_accept.py`. The acceptance tool appends promoted
units and evidence to a canonical ledger, calculates actual marginal PCs, and
regenerates library and combined exact coverage. The shard planner reads the
effective cgroup memory limit, uses a 6.5 GiB default runner estimate, and
omits identities from console output. `AGENTS.md` requires both automation
tools for future admitted campaigns.

## 2026-08-24: single-memory stratum accepted; multi-memory checkpoint

The predeclared no-path, single-memory, two-exit MBExp cohort contained 313
units, 1,555 exact PCs, and 1,063 PCs marginal to the preceding accepted
ledger. Forward execution promoted all 313 units and all 1,555 exact PCs.
Reverse-order execution promoted the same units with zero errors; executions,
errors, witnesses, mutation proofs, evidence, and report artifacts were
byte-identical. The accepted ledger gained all 1,063 marginal PCs.

Accepted exact coverage is now 174,883 / 521,461 MBExp PCs plus 7,636 /
44,191 FMOD PCs. Combined coverage is 182,519 / 565,652, or 32.267012%.
The local 40% gap is 43,742 PCs. The accepted no-memory and single-memory
campaigns together added 2,774 MBExp PCs during this workstream.

The accepted single-memory campaign is stored under
`ns4-e3-campaign-v28-exact-single-memory-20260824`. Its final forward and
reverse directories are `forward-v21-campaign-v12` and
`reverse-v21-campaign-v12`; the merged artifacts are in `accepted-ledger`.

The repairs which cleared the single-memory cohort are general execution
rules. Focused faults use the runtime-decoded address when an access has no
entry-state affine projection. Fault-side flag repair uses only the source
prefix that executes before the selected access. Thumb calls are flag-neutral,
common Thumb flag chains have executable NZCV sidecars, pre-helper cache exits
materialize the architectural guest LR, and Thumb PC bookkeeping now starts
from the state-bearing guest ID. Large solved stack offsets expand the bounded
stack mapping. Matching ordinary source/cache faults can add a bounded runtime
page and rerun the same obligation from scratch. Emulator instances are
discarded when a concrete memory layout changes.

The next predeclared no-path, multi-memory stratum contains 683 units, 8,896
exact PCs, and 2,713 PCs marginal to the new ledger. It has not passed and has
received no credit. The first unsharded run was killed before publishing a
report, so execution was changed to bounded process shards without changing
cohort membership. A completed 43-unit shard promoted 33 units. Its remaining
errors were 57 exit-automaton failures and 13 address solutions crossing the
ARM32 limit.

The exit failure now has a specific cause. During a focused later-access
obligation, an earlier nonprojectable memory access can fault before the
selected access. The runner then attaches the selected fault edge to the
earlier restart cutpoint; the cutpoint key matches, but the edge does not.
Next, discover and materialize earlier runtime access pages before executing a
focused fault, and move near-limit affine solutions away from the ARM32 wrap.
Then rerun the unchanged 683-unit cohort in bounded shards, assemble one full
forward report, require 97% exact-PC promotion, and run reverse replay before
crediting any of its 2,713 marginal PCs.

## 2026-08-24: exact-access and pre-helper edge campaign accepted

The fixed no-path, no-memory, one-exit cohort contained 549 pre-helper units
and 1,738 marginal MBExp PCs. Forward execution promoted 541 units covering
1,711 / 1,738 exact PCs, or 98.446490%. Reverse-order execution produced
byte-identical executions, errors, witnesses, mutation proofs, evidence, and
report artifacts. The accepted ledger therefore gained 1,711 MBExp PCs.

Accepted exact coverage is now 173,820 / 521,461 MBExp PCs plus 7,636 / 44,191
FMOD PCs. Combined coverage is 181,456 / 565,652, or 32.079087%. The local 40%
gap is 44,805 PCs.

Execution now intercepts the exact focused memory event instead of denying a
whole page. It restores the CPU context before the denied access and restores
denied write bytes, preserving earlier compound events. Pre-helper source
execution stops at the declared call edge and materializes LR plus the target
ISA state without executing the opaque helper.

## 2026-08-24: helper caller campaign checkpoint

Accepted coverage is unchanged at **172,109 / 521,461 MBExp PCs** plus
**7,636 / 44,191 FMOD PCs**, or **179,745 / 565,652 exact E3 PCs
(31.776605%)**. No V26 result passed the forward gate, so no reverse replay or
ledger update was performed.

The helper caller repair now decodes the exact immutable ARM entry prefix and
stops at its first direct call when broad packet attribution begins after the
fragment entry. Exact dispatch-key ownership must identify one fragment; an
ambiguous entry fails closed. This removes unrelated calls collected from
large graph spans without emulating the helper. The builder console also omits
the construction identity from routine output while preserving all stored
cache and artifact identities.

The highest-mass MBExp helper-only canary constructed all 10 pre-helper units
and promoted 7 of 10, meeting the 70% scale threshold. The four-shard corpus
then produced 4,097 pre-helper units across 4,097 owners. Their raw union was
38,849 PCs; 29,843 belonged to the packet corpus and **16,585 were actually
marginal** against the accepted 172,109-PC set. The executable predeclared
cohort retained 2,184 units and **10,615 actual marginal PCs**, so it passed
the campaign mass gate.

Forward execution promoted 1,096 / 2,184 units. Those units covered only
**5,442 / 19,336 predeclared exact PCs (28.144394%)**, below the required 97%.
They covered 4,503 / 10,615 marginal PCs. The leading errors were 3,132
memory-state failures, 671 fault-address failures, 649 exit-automaton failures,
and 414 directed-edge misses. The family is stopped; its passing subset must
not be credited or post-filtered.

NS4-order follow-up canaries also stopped. Helper+RAS constructed executable
units for 4 of 10 owners; its six construction misses split evenly across
cache CFG, source entry, and ownership ambiguity. Context+helper+resolver
constructed units for 2 of 10 owners; its eight misses split evenly across
source entry and ownership ambiguity. Neither family had a 70% promotion
path or one dominant repair, so no corpus build followed.

The next coding target is the general memory-state materializer exposed by the
helper-only forward run. Start with 10 representative failing memory shapes,
permit one general repair, and include an FMOD canary before scaling. Do not
rerun the broad helper corpus unless the repaired 10-record canary reaches
70% and a fresh exact marginal cohort remains above 10,000 PCs.

## 2026-08-22 — consolidated checkpoint since the last accepted coverage change

This is the authoritative summary of the complete recent workstream, not only
the final state-bound-return implementation session. The older dated sections
below remain as historical snapshots of what was known at each break.

### Accepted baseline and promotion accounting

The last accepted addition remains the Level-1 entry-to-helper campaign. Its
predeclared denominator was 1,087 exact E2 source PCs and it promoted 1,073 of
them, or **98.712052%**, across 276 passing units. Sixty-five promoted PCs
overlapped existing evidence, so the campaign added **1,008 exact MBExp E3
PCs**. Forward and reverse artifacts were byte-identical.

Accepted coverage therefore remains **172,109 / 521,461 MBExp PCs** plus
**7,636 / 44,191 FMOD PCs**, or **179,745 / 565,652 exact E3 PCs
(31.776605%)**. The gap to the local 40% goal is **46,516 PCs**. Against the
NS4 starting point, 79,652 / 182,733 required new PCs have been accepted,
which is **43.589281% of the required gain**. Unit counts, witness counts, E2
completeness, and static ownership ceilings are not promotion ratios. No work
described below has yet changed this accepted coverage ledger.

### Coverage-led runtime ABI work completed

The broad runtime ownership ledger was joined to accepted exact-PC evidence.
It identified overlapping planning ceilings of 263,875 uncovered helper-only
PCs, 31,159 context-only PCs, 55,432 RAS-bearing PCs, and 66,792
context+helper+resolver PCs. These were used only to select work; none was
credited as E3 promotion.

The dominant context dependency was identified as guest CPSR.Q carried in
private register x19. The typed Q contract is now complete end to end:

- construction recognizes only the exact `adds; csinc w19,w19,wzr,vc`
  use-chain backed by a source `smlabb` operation;
- pointer use, mixed x19 semantics, wrong producers, and source code without
  the corresponding saturating operation fail closed;
- the contract is identity-bound to exact instruction bytes and propagated
  into verification units;
- `cpsr_q:clear` and `cpsr_q:set` obligations are generated;
- cache entry projects CPSR.Q into x19 and cache exit projects x19 back into
  CPSR.Q only under the typed contract; and
- the NZCV repair sidecar preserves x19 on normal and focused-fault paths.

Focused positive, near-miss, round-trip, and Q-state tests passed. The earlier
full suite reached 96 passing tests and five skips; its sole failure was the
generated-recipe count changing from 66 to 68. That expectation was corrected.
The later RAS recipes increase the current expected count again, to 70, but the
full suite has not yet been rerun against the final combined implementation.

### Scoped construction and measured yield

Exact runtime-component owner scoping and contiguous owner sharding were made
general instead of helper-only. Both `--runtime-stratum` selection and
four-way owner shards retain complete input/cache identity validation.

The complete context-only build covered 715 owners and emitted 1,908 units.
Its exact unit union was only 4,351 PCs, with **494 marginal uncovered PCs**.
The fully typed Q subset contained 481 units across 454 owners, covering 1,406
PCs with only **250 marginal PCs**. Because both results were far below the
10,000-PC minimum work threshold, neither was admitted or campaigned.

The RAS plus validated-runtime-prefix stratum was then built across 2,126
owners. It emitted 3,260 metadata units covering 5,283 exact PCs but only
**575 marginal PCs**. Inspection proved that none of those units contained the
actual x29 RAS sequence or runtime-prefix exit. This invalidated the broad
owner-level yield as a campaign estimate and exposed polluted ownership plus
missing entry-to-return attribution as the real blocker.

### Entry-to-return attribution completed

Construction now derives a deterministic state-selected cached return key in
the current binding profile when closure declares one ARM architectural
return. True entry-to-return subfragments:

- clip polluted source ownership at the first contiguous `indirect_return`;
- retain the exact native-return hit and validated runtime-prefix miss exits;
- support fragment-entry and metadata-anchored entry cutpoints;
- allow independently materialized exit targets behind the current address;
- decode only the exact selected cache interval; and
- prune unreachable instructions after a terminal cache return without
  allowing unreachable credited nodes in ordinary CFG units.

For representative owner 484 this was enough to construct its 12-node ARM
source CFG and 21-node reachable cache CFG. That exposed the next precise
shape mismatch: one architectural ARM return versus two Mproj-private RAS
hit/miss endpoints.

That mismatch is now handled by a separately named, fail-closed proof rather
than weakening general CFG equivalence. General CFG pairing remains exact and
one-to-one. The new proof accepts only:

- exactly one ARM `indirect_return` boundary;
- exactly one cache native-return hit;
- exactly one cache validated runtime-prefix miss;
- the same identity-bound architectural return key for both cache exits; and
- one shared source `FRAGMENT_EXIT` token for both private paths.

Mismatched return keys, duplicate or extra resolver paths, non-return indirect
control, and arbitrary one-to-many CFG shapes remain rejected. Runtime-prefix
contracts preserve their state-bound return stop rule instead of being
flattened to the generic resolver rule.

### State-bound return execution completed

Return units now carry `runtime_ras:empty` and `runtime_ras:nonempty`
obligations. Both ARM and cache execution receive the same selected
architectural return key:

- `runtime_ras:nonempty` installs an exact native RAS entry for the selected
  cached fragment;
- `runtime_ras:empty` clears the RAS so the validated resolver-miss path is
  exercised;
- `bx lr` receives the selected ARM/Thumb return value in guest LR; and
- `pop {...,pc}` receives it in the exact bounded guest-stack PC slot.

The stack-slot solver handles fixed `add/sub sp`, `push/pop`, and
`vpush/vpop` deltas before the final return. Unknown or dynamic SP changes are
rejected instead of guessed. Stack patching occurs after generic bounded-stack
and memory-state materialization so the selected return key cannot be
overwritten by another recipe step.

Focused tests now pass for the exact hit/miss shape, the shared source token,
dead post-return padding, mismatched return keys, an extra resolver path,
non-return indirect control, fixed SP plus VPOP delta solving, exact POP-PC
slot placement, matching native RAS-key installation, empty RAS state, and
dynamic-SP rejection. Four combined focused regression tests pass, touched
modules compile, and `git diff --check` passes.

### V20 through V24 lineage and artifact status

The V-number is the verification-builder/construction generation, not an E3
coverage level. A newer builder changes coverage only after it produces a
predeclared cohort that passes forward promotion, the 97% exact-PC gate, and
reverse byte-identical replay.

| Version | What it contains | Durable artifacts and status |
| --- | --- | --- |
| V20 | An intermediate development step between V19 pre-helper coexistence and V21 multi-entry helper regions. No V20 builder report or completed run is present in the workspace, so it carries no evidence and must not be treated as a cohort. | No durable V20 run; no coverage. |
| V21 | True multi-entry/entry-to-helper region construction and the broad helper-scoped rebuild. The sound Level-1 subset predeclared 1,087 PCs and promoted 1,073 PCs at 98.712052%; reverse replay matched and 1,008 marginal PCs were accepted. | `ns4-e3-units-v21-helper-regions-parallel-20260822`; accepted Level-1 campaign. The similarly named non-parallel directory is an empty abandoned staging directory. |
| V22 | Typed guest-Q/x19 construction plus general exact runtime-stratum owner scoping and sharding. It produced the four-way context-only and RAS+resolver ceiling measurements. Their actual marginal unions were only 494 and 575 PCs, so neither was admitted or campaigned. | Two diagnostic run families under `ns4-e3-units-v22-*`; sound measurements, no coverage evidence. |
| V23 | Entry-to-runtime-return subfragments, state-selected return keys, backward exit boundaries, and dead post-return padding pruning. It exposed the one-source-return/two-private-exit mismatch but did not yet prove the collapse. Only shard 0 was generated, and it predates the final return proof. | `ns4-e3-units-v23-runtime-return-20260822`; partial and stale, never campaign it. |
| V24 | Current source code: exact identity-bound RAS hit/miss pairing, shared source `FRAGMENT_EXIT`, empty/nonempty RAS obligations, exact LR/POP-PC return-key materialization, and fixed stack-delta solving. | No V24 corpus artifacts yet. Focused tests only; coverage remains unchanged until regeneration and campaign acceptance. |

### Why the coverage script still reports 31.776605%

The coverage script is correct. It reconstructs only accepted merged evidence,
and the newest accepted evidence is still the V21 Level-1 helper campaign.
V22 was deliberately measurement-only, V23 is stale diagnostic output, and
V24 has not produced corpus units or campaign evidence. Re-running the
coverage script cannot discover source-code improvements by itself.

A full V24 regeneration is required before the coverage campaign, but
regeneration alone will still leave the percentage unchanged. The complete
sequence is:

1. Generate fresh V24 unit/anchor/rejection/report artifacts for all
   return-bearing strata; do not reuse V23 units with V24 code.
2. Merge the shards and measure the exact uncovered source-PC union against
   the accepted 172,109-PC MBExp set.
3. If the combined marginal denominator is at least 10,000 PCs, create the
   immutable admission/priority plan from that exact union.
4. Execute the predeclared forward cohort and require at least 97% exact-PC
   promotion.
5. Execute reverse order and require byte-identical campaign evidence.
6. Add the accepted merged V24 evidence to the coverage input ledger. Only
   then should the manual coverage script report a value above 31.776605%.

### Current blocker and exact next checklist

Two attempts to reconstruct real owner 484 through the complete identity and
ownership-cache stream terminated before returning a result. They produced no
artifacts and no evidence, so the partial V23 artifacts remain stale and must
not be campaigned. The current implementation therefore has focused proof but
not yet real-corpus admission or a final full-suite result.

1. Validate owner 484 through a targeted low-memory construction path and fix
   any remaining real cache/source shape rejection.
2. Run the complete Milestone R suite, `compileall`, and diff checks against
   the final combined Q plus state-bound-return implementation.
3. Rebuild every return-bearing runtime stratum in four parallel shards,
   taking advantage of the 18 GB container limit.
4. Union the resulting exact source-PC set against the accepted 172,109-PC
   MBExp set. Combine compatible return strata before admission and continue
   only if the predeclared marginal denominator is at least 10,000 PCs.
5. Run the unchanged forward campaign at the **97% exact E2-to-E3 PC gate**,
   followed by byte-identical reverse replay. Credit only the exact marginal
   promoted PC union.
6. If the sound combined return cohort is still below 10,000 marginal PCs,
   move directly to true entry-to-resolver attribution for the
   context+resolver strata instead of reporting another tiny cohort.
7. The user will run the final coverage script manually after the campaign
   artifacts are complete.

The accepted Level-1 helper artifacts remain under
`ns4-e3-units-v21-helper-regions-parallel-20260822`. The measured context and
RAS ceilings remain under `ns4-e3-units-v22-context-only-20260822` and
`ns4-e3-units-v22-ras-resolver-20260822`. The V23 runtime-return construction
is diagnostic and stale relative to the current code. Human-facing IDs remain
omitted; internal cache, contract, unit, and artifact identities remain full
so cache validation is unaffected.

## 2026-08-22 — break checkpoint: context ceiling rejected; runtime-return attribution opened

Accepted coverage is unchanged at **172,109 / 521,461 MBExp PCs** plus
**7,636 / 44,191 FMOD PCs**, or **179,745 / 565,652 exact E3 PCs
(31.776605%)**. The gap to 40% remains **46,516 PCs**. No result from this
session is credited.

The typed x19/CPSR.Q path is now implemented end to end. Construction admits
only the exact `adds; csinc w19, w19, wzr, vc` use-chain backed by a source
`smlabb` operation, rejects mixed pointer and wrong-producer uses, carries the
contract into units, generates Q-clear and Q-set obligations, materializes Q
into x19 at cache entry, and projects x19 back into CPSR.Q at exit. The NZCV
repair sidecar now saves and restores x19. Focused positive, near-miss,
round-trip, and Q-state tests pass. The full suite reached 96 passing tests and
five skips; its only failure was the expected generated-recipe count changing
from 66 to 68, which was corrected but not rerun before this break.

Exact owner scoping and four-way construction are now general rather than
helper-only. The complete context-only scope contained 715 owners and built
1,908 units. Those units cover only **4,351 exact source PCs**, of which just
**494 are uncovered**. The fully typed Q subset is 481 units / 454 owners /
1,406 PCs and only **250 marginal PCs**. This is far below the 10,000-PC rule,
so it was deliberately not admitted or campaigned.

The existing RAS+runtime-prefix scope was then built across 2,126 owners. It
produced 3,260 metadata units but only **5,283 exact PCs / 575 marginal PCs**;
none contains the actual x29/RAS sequence or runtime-prefix exit. This exposed
the real blocker: closure describes one architectural ARM return as two Mproj
private paths (RAS hit and resolver miss), while construction retains only
metadata slices and cannot pair that one source endpoint with both cache
endpoints.

State-bound return attribution is partly implemented. Runtime contracts now
derive one deterministic cached return key in the current binding profile for
closure records whose target is state-selected; entry-to-return subfragments
clip polluted ownership at the first contiguous ARM `indirect_return`; exact
runtime hit/miss exits are retained; independently materialized exit targets
may be backward addresses; and cache CFG construction has an explicit mode to
discard unreachable post-return padding. For representative owner 484, this
now constructs both source and cache CFG regions. It still correctly refuses
the unit because the source has one architectural return edge while the cache
has two private hit/miss edges. Do not campaign V23 yet.

Next work, in order:

1. Add an identity-bound state-selected-return pairing proof that collapses
   the two cache-private hit/miss edges to one architectural source return key.
   Both cache cutpoints must pair to the same source `FRAGMENT_EXIT` token;
   arbitrary one-to-many CFG pairing must remain rejected.
2. Add `runtime_ras:empty` and `runtime_ras:nonempty` obligations. Materialize
   the selected key in LR for `bx lr`, or at the exact stack slot for
   `pop {...,pc}` after solving deterministic SP/VPOP/POP deltas. A nonempty
   recipe must install the matching native RAS entry; an empty recipe must
   reach the validated runtime-prefix miss path.
3. Add positive and near-miss tests for the exact hit/miss shape, dead-padding
   pruning, stack return-slot solving, mismatched keys, extra resolver paths,
   and non-return indirect control. Then rerun all Milestone R tests.
4. Rebuild all return-bearing runtime strata in four parallel shards and
   measure their exact union against the retained 172,109-PC MBExp set. Combine
   compatible strata before admission. Proceed only if the predeclared exact
   marginal denominator is at least 10,000 PCs.
5. Run the unchanged broad cohort forward at the **97% exact-PC E2-to-E3
   promotion gate**, then reverse byte-identical replay. Credit only the exact
   marginal promoted PC union. If the combined sound return cohort remains
   below 10,000 PCs, move to true entry-to-resolver attribution for the
   context+resolver strata rather than reporting another tiny cohort.

Artifacts from the sound ceiling measurements are under
`ns4-e3-units-v22-context-only-20260822` and
`ns4-e3-units-v22-ras-resolver-20260822`. The partial return work is under
`ns4-e3-units-v23-runtime-return-20260822`. Human-facing IDs remain omitted;
internal artifact and cache identities remain complete.

## 2026-08-22 — break checkpoint: coverage-first runtime ABI ledger

The current accepted MBExp E3 union remains **172,109 PCs**; no new coverage
is credited at this checkpoint. Joining the static runtime strata to exact
source ownership and the accepted evidence found these current uncovered
opportunities: helper-only 263,875 PCs, context-only 31,159, RAS-bearing
55,432, and context+helper+resolver 66,792. These overlap and are planning
ceilings, not promoted coverage, but context-only is the first independent
pool above the 10,000-PC work threshold.

The dominant context dependency is a typed architectural register rather than
a memory slot. In 1,292 fragments, every private `x19` use is the exact sticky
overflow sequence `adds; csinc w19, w19, wzr, vc`, which carries ARM CPSR.Q
across translated regions. The runner currently initializes `x19` to zero and
does not project it back to CPSR.Q. A hash-bound guest-Q register contract and
unit-construction propagation are now partly implemented. It is deliberately
fail closed: the one fragment that also uses `x19` as a pointer is excluded,
and a corresponding source saturating operation is required.

Next: finish runner materialization and dematerialization of CPSR.Q, preserve
`x19` across the NZCV repair sidecar, add explicit Q-clear/Q-set obligations,
and add positive and near-miss tests. Then add context-only scoped/sharded
construction, rebuild the full context-only family in parallel, measure its
exact campaignable uncovered-PC union, and run the unchanged broad cohort at
the 97% exact-PC gate. If its sound exact union falls below 10,000 PCs, pivot
immediately to RAS/context+resolver attribution instead of polishing it.

## 2026-08-22 — accepted pre-helper level 1 campaign

The first exact entry-to-helper cohort now clears the 97% E2→E3 PC gate.
Forward and reverse replay are byte-identical. The identity-bound plan contains
278 units and 1,087 exact source PCs; 276 units promoted **1,073 / 1,087 PCs
(98.712052%)**. Of those promoted PCs, 65 overlap prior accepted E3 evidence,
so this campaign adds **1,008 exact MBExp PCs**.

Accepted coverage is now **172,109 / 521,461 MBExp PCs** plus 7,636 / 44,191
FMOD PCs: **179,745 / 565,652 (31.776605%) combined exact E3**. The gap to 40%
is **46,516 PCs**. Against NS4's 100,093-PC starting point, the accepted gain is
79,652 / 182,733 required PCs (**43.589281% of the required gain**).

Backward solver V7 added reusable 32-bit shifts, bitwise operations, multiply
and multiply-accumulate forms, extraction/extension, indexed scalar loads,
shared bounded object bases, and explicit stack patches for GPR and VLDR
inputs. This expanded the broadly recipe-complete helper set from 543 to 604
units. The full 604-unit diagnostic promoted only 1,529 / 4,323 PCs, so it is
not accepted. Its dominant blockers are sparse pointer/object construction and
fault realization: 615 memory-state errors, 222 directed edges not reached,
132 paired fault-address mismatches, 110 exit-automaton errors, and 74
unsupported entry-address projections.

Next: implement sparse writable object-graph projection for load-derived
addresses, solve connected affine address components jointly, and split
pre-helper regions at unavoidable same-page fault conflicts. Regenerate a
level-2 structural admission plan before execution and campaign it at the same
97% exact-PC gate. In parallel with that material helper-memory cohort, open
the typed context/RAS/resolver strata required to supply the remaining 46,516
PCs; the current helper-prefix pool alone cannot reach 40%.

## Current E3 ledger and next material objective

Combined exact E3 coverage is **178,737 / 565,652 (31.598403%)**: 171,101
MBExp PCs and 7,636 FMOD PCs. The gap to 40% is **47,524 PCs**. The remaining
already-complete exact CFG templates are too small to report or campaign
individually, so work now moves to pre-helper/private-runtime splitting and
typed context families with thousand-scale marginal-PC yield.

## NEXT — pre-helper caller promotion

The completed V18 helper-scoped rebuild validates the full graph, closure, and
ownership-cache identity while retaining heavy ownership data only for the
16,340 helper-bearing fragments. It completed without OOM at roughly 6–7 GB
RSS, producing 64,056 proof units. The helper registry now admits one helper
edge when the owner has exactly one declared helper exit and exactly one ARM
direct call; other CFG exits are allowed, while multiple helper edges or calls
remain fail closed. This expands declared pre-helper contracts from 384 to
2,403. The full Milestone R suite passes (94 tests, five expected skips).

V18 still produced only 578 actual pre-helper units covering 1,329 source PCs.
The main reason is that 9,186 helper-bearing fragments emit metadata units and
the builder then skips their independently provable helper-ending CFG. V19 now
allows the metadata units and a separately proved pre-helper CFG to coexist;
failure of the added CFG leaves the metadata proofs unchanged and never claims
helper execution. Its scoped rebuild was interrupted for this break during the
final manifest identity-validation pass, before artifacts were written.

Next: rerun the existing V19 pre-helper-scoped construction command and measure
the exact pre-helper PC union against the retained E3 union. Do not credit the
64,056 unit count or the static helper pool. If V19 exposes a thousand-scale
campaignable PC cohort, bind a broad structural admission plan and execute it
against the 97% **PC-promotion** gate. If yield remains small, implement true
entry-to-call pre-helper subfragment units instead of campaigning tiny exact
templates. Overall E2 is already complete; the only coverage metric is E2 PCs
actually promoted to E3. Human-facing notes show no full IDs; internal
artifacts and cache keys retain their complete identities.

## 2026-08-22 — accepted GPR-load branch cohort: 1,897 / 1,897 E2 PCs promoted

The unchanged predeclared `movw; cmp; bhi; add; ldr; cmp; beq` cohort now
clears the 97% E2→E3 **PC-promotion** gate. Plan ID remains
;
all 271 selected V16 unit IDs are unchanged. Forward promotion is **1,897 /
1,897 exact E2 source PCs (100%)**. All **271 / 271 proof units** closed over
**2,439 / 2,439 passing witnesses**, with zero failed witnesses and zero
execution errors. Unit and witness counts are diagnostics, not the promotion
ratio. Campaign ID is
,
report ID is
,
and execution-record digest is
.

Reverse-order replay used 2,439 / 2,439 content-addressed cache hits and
produced the same campaign, report, and execution-record digests. Forward and
reverse executions, errors, witnesses, mutation proofs, evidence, and reports
are byte-identical. Artifacts are under:

- `campaign/libMBExpMobile.so/gpr-load-v14-forward/`
- `campaign/libMBExpMobile.so/gpr-load-v14-reverse/`

Three systematic repairs cleared the cohort. Directed V5 recipes solve scalar
integer loads and shifted `ADD`/`SUB` producers. Legacy V16 access records now
derive their affine entry address from their already identity-bound normalized
effects, preserving `CMP` inputs and the `LSL #3` multiplier; the representative
focused access resolves to `r4 + 8*r6 + 2000`. Finally, isolated paired
non-writeback fault cutpoints no longer reapply persistent fragment recovery
adjustments to GPRs already seeded with architectural entry values. Unpaired
execution and writeback accesses retain the recovery adjustment.

Exact source-PC accounting gives this cohort **1,897 new MBExp PCs**, with
zero overlap against the retained 168,504-PC MBExp set. The cumulative ledger
is therefore **170,401 / 521,461 MBExp PCs** plus 7,636 / 44,191 FMOD PCs:
**178,037 / 565,652 (31.474652%) combined**. This is a 1,897-PC gain and leaves
48,224 PCs to the local 40% gate and 104,789 PCs to NS4's 282,826-PC (50%)
target. Against `/tmp/NS4.md`'s 100,093-PC starting point, NS4 has completed
77,944 / 182,733 required new PCs, or **42.654583% of the required gain**.

All 92 Milestone R tests pass with five expected skips. `compileall` and
`git diff --check` pass. Next, rebuild the V16 blocker/yield ledger after
crediting these 1,897 PCs and select the next largest complete scalar-load or
remaining integer-expression family. The existing V16 frontier still cannot
reach 40% alone, so helper/pre-helper and typed context work must follow the
general CFG harvest as described below.

## 2026-08-22 — break checkpoint: next 700-PC conditional-load family

After crediting the accepted 271-unit cohort, the refreshed ledger identified
`cmp; beq; ldr; cmp; bls` as the largest repeated unsupported paired-CFG
template: **140 units / 700 exact uncovered PCs / 1,120 paired path
obligations**. Its second comparison could not solve the LDR because the first
branch's fallthrough prefix had already fixed the load-base register to an
unbounded scalar value.

Directed solver V6 now recognizes when a comparison input is reused as a
simple future memory base and prefers the register's deterministic bounded
guest-data slot while solving the earlier edge. A focused regression for the
exact two-branch shape passes, along with the prior dynamic-LDR and shifted
address-composition tests. Static replay across the full 140-unit template now
constructs **560 / 560 source directed recipes with zero expression
rejections**. The replay's `complete 0` diagnostic was only a source-vs-paired
ID comparison artifact: each unit has four source recipes plus four separately
retargeted cache outcomes, while the quick script compared the four source IDs
against all eight required paired IDs.

Next session: add an identity-bound admission policy for this exact normalized
template, confirm all four source recipes retarget to the four cache outcomes,
and run the unchanged 140-unit cohort. Its promotion denominator is the
predeclared exact E2 source-PC union (**700 PCs if all 140 units remain in the
identity-bound plan**), and the 97% gate is measured over those PCs—not over
the unit count. If forward clears, run reverse byte-identity and credit only
the exact marginal PC union. The full Milestone R suite, `compileall`, and
`git diff --check` have **not** been rerun after the V6 change; only the three
focused solver tests have run.

## 2026-08-22 — break checkpoint: scaled GPR-load branch cohort

The coverage-first ledger isolated the largest immediately tractable directed-
CFG shape: scalar `LDR` results feeding integer comparisons. The V5 solver now
places exact integer load values in bounded guest data, composes existing path
constraints before choosing comparison operands, and solves shifted-register
`ADD`/`SUB` address producers without corpus-address exceptions. Across the
2,396 general paired-CFG units, fully recipe-supported units increased from
1,411 to **1,900** and rejected directed outcomes fell from 2,552 to **1,284**.
Focused tests for dynamic `LDR`, prior-edge composition, and shifted address
production pass.

An identity-bound admission plan predeclared the complete repeated
`movw; cmp; bhi; add; ldr; cmp; beq` semantic template: **271 units / 1,897
source PCs**, plan ID
.
The first full V12 forward diagnostic executed 2,168 cases. It produced 2,147
passing and 21 failing witnesses, but promoted 0 / 271 because every unit hit
the same focused-fault construction error:
`MPROJ_FAULT_SCENARIO_ADDRESS: cache effective address differs from paired
semantic access`. Campaign ID is
;
artifacts are under `campaign/libMBExpMobile.so/gpr-load-v5-forward/`. This is
diagnostic only and contributes no coverage yet.

Next, repair `_materialize_directed_fault_state` so the page-bound joint memory
solution preserves the selected fallthrough constraint and recomputes the
paired cache semantic address. Do not change or shrink the 271-unit plan.
Rerun the same forward cohort; after all 271 focused faults execute, diagnose
the remaining 21 path differential failures. The 97% gate requires at least
263 / 271 promoted. Only after that gate clears should reverse replay run and
the cohort's exact marginal PC union be credited.

## NEXT — coverage-first route from 31.14% to NS4's 50% target

The last five sessions restored correctness and promotion quality, but did not
materially move coverage. The accepted 17-unit cohort added only 129 exact
PCs. Current coverage is **176,140 / 565,652 (31.139287%)**. We need another
50,121 PCs to cross the local 40% gate and another **106,686 PCs** to reach
NS4's 282,826-PC target. Future work must therefore be selected and evaluated
by exact marginal PC yield, not merely by promotion ratio or repaired unit
count.

The existing V16 priority plan has a 24,565-PC static marginal ceiling. Even a
perfect harvest would reach only 200,705 / 565,652 (about 35.48%), still
25,556 PCs below 40%. We must both harvest that general CFG/memory frontier
and open the much larger helper/context/runtime strata described by NS4 E3.E.

### 1. Rebuild the blocker and yield ledger before another campaign

Recompute the V16 frontier against the new 176,140-PC exact union. Produce one
identity-bound table grouped by normalized semantic/template family, with:

- exact currently uncovered PC union and overlap;
- units and templates, including template fan-out;
- current promotion ratio and infrastructure-error ratio;
- dominant unsatisfied obligation/error class;
- estimated execution cost and marginal PCs per worker-hour.

The first output should divide the frontier into at least: already-supported
V12 paired CFG/fault units, unsupported predicate/dataflow expressions,
unobserved paired edges, ordered-memory/fault failures, bounded-stack failures,
exit-automaton failures, helper/pre-helper units, RAS units, and typed
context/resolver units. Conservative graph-span PCs must remain separate from
the accepted packet denominator. This ledger, not raw unit count, chooses all
subsequent work.

### 2. Harvest the current general paired-CFG frontier at scale

Use the repaired directed F32, VLDR, VMRS, fault-restart, and endpoint logic to
declare broad structural cohorts from the existing 2,396 general paired-CFG
units. Small 10-unit canaries are allowed only as the first step toward a
100-, 500-, and then full-family cohort in the same workstream; another tiny
standalone cohort with roughly 100-PC yield is not useful.

Fix the highest exact-PC blocker families in descending order. The previous
diagnostic counts to remeasure are 1,923 unsupported CFG expressions across
950 units, 1,888 unobserved paired edges across 918 units, 1,072 fault-address
failures, 811 joint-memory-state failures, 308 exit-automaton failures, and
216 bounded-stack failures. Extend the normalized predicate/dataflow solver
for integer, pointer, address, remaining FP/conversion, and bounded-memory
expressions; do not add corpus-address exceptions or random path search.

Every admitted family remains predeclared and must promote at least 97%, have
no unresolved infrastructure error affecting more than 1% of cases, and pass
byte-identical reverse replay before its exact PC union is credited. Stop
scaling a family if trailing yield falls below NS4's 100 new PCs per
worker-hour threshold.

### 3. Open the helper/context mass required to cross 40%

The current V16 ceiling cannot reach 40%, so implement NS4 E3.E levels 1–2 in
parallel with the general-frontier harvest:

1. Split units at exact pre-helper/private-runtime cutpoints so the caller and
   passing prefixes receive E3 without claiming helper execution.
2. Cluster helper sites by normalized target bytes, call shape, live state,
   memory footprint, and continuation behavior—not symbol or record name.
3. Add hash-bound typed runtime slots for the highest-mass x20/x24–x27
   context use chains, followed by RAS and finite resolver target relations.
4. Scale in NS4 order: helper-only, context-only, RAS-only, helper+RAS, then
   context+helper+resolver. Include FMOD canaries in every family.

The helper-only MBExp planning pool previously contained 200,775 marginal PCs.
That figure overlaps other strata and is not coverage, but it is the first
pool large enough to supply the 25,556+ PCs which the existing V16 ceiling
cannot provide for the 40% gate. Start with pre-helper attribution and typed
side-effect-free prefixes; do not attempt full helper emulation first.

### 4. Improve ownership precision and sparse memory construction

Refine `next_marker_in_same_binding_profile` graph spans and overlapping owner
candidates before using the 259,155-PC residual-subfragment estimate. A large
conservative span is not a translated source-PC set. In parallel, finish NS4
E3.C's sparse object-graph builder for GOT/literal/global/stack/TLS roots,
arrays, pointer chains, aliasing, alignment, and red zones. This is necessary
to turn the memory/ownership frontier into sound units instead of merely
inflating its static ceiling.

### 5. Use semantic repair and long-tail runtime contracts for 40% to 50%

After the general and helper/context campaigns cross 40%, rank genuine
translator mismatches by exact uncovered PC mass and implement NS4 E3.F
repairs in that order. Begin with logical flag carry (`ANDS`/`TST`), then
ADC/SBC/RSC carry rules, shift edge cases, live Q/GE flags, VFP NaN/FPSCR
differences, memory writeback/unaligned behavior, and PC/LR call/return
materialization. Each repair must be normalized, hash-bound, executed on the
real AArch64 artifact, and protected by positive and near-miss negative tests.

### Continuous decision report

After every accepted cohort, record: exact new unique PCs, total coverage,
progress toward 40% and 50%, promotion ratio, infrastructure-error ratio,
genuine mismatch mass, marginal PCs per worker-hour, template fan-out, and
forward/reverse identity. Promotion quality remains a gate; **exact new PCs
are the progress metric**. The next meaningful checkpoint should target
thousands of marginal PCs, not another two-digit or low-hundreds gain.

## 2026-08-22 — accepted V12 pathwise cohort: 17 / 17

The unchanged predeclared pathwise FP-transfer plan now clears the 97% gate.
Its 17 selected unit IDs and plan ID

were not changed after the earlier diagnostic failures. Forward promotion is
**17 / 17 (100%)** over 252 / 252 passing witnesses, with zero failed
witnesses and zero execution errors. Campaign ID is
;
report ID is
.

Reverse-order replay used 252 / 252 content-addressed cache hits and produced
the same campaign, report, and execution-record digests. The forward and
reverse executions, errors, witnesses, mutation proofs, evidence, and reports
are byte-identical. Artifacts are under:

- `campaign/libMBExpMobile.so/flag-v12-directed-fault-endpoint-forward/`
- `campaign/libMBExpMobile.so/flag-v12-directed-fault-endpoint-reverse/`

Two fail-closed repairs completed the cohort. Focused fault cases now compose
the exact preceding fallthrough recipe with the page-bound fault-address
solution, relocating earlier VLDR witness values to their final solved
addresses. A case carrying a fault obligation is rejected unless both source
and cache independently observe that exact `FAULT_RESTART` edge. The remaining
same-address exit ambiguity was an endpoint-identity issue: a direct taken
edge and a straight-line endpoint shared one cutpoint. Automaton V3 selects the
unique non-path endpoint contract only after an observed declared local path
outcome fails exact edge matching; every non-unique case still fails closed.
Backend V12 and execution-cache V3 prevent reuse of stale V11 cases.

Exact source-PC accounting gives this cohort 129 MBExp PCs, with zero overlap
against the retained 168,375-PC MBExp set. The cumulative identity-bound
ledger is therefore 168,504 / 521,461 MBExp PCs plus 7,636 / 44,191 FMOD PCs:
**176,140 / 565,652 (31.139287%)** combined. This is 129 PCs above the prior
checkpoint and leaves 106,686 PCs to NS4's 282,826-PC (50%) target. Against
the `/tmp/NS4.md` starting point of 100,093 PCs, NS4 has completed 76,047 /
182,733 required new PCs, or **41.616457% of the required gain**. The local
40% coverage gate is 50,121 PCs away. Evidence remains under its original
backend/campaign identities; no older unit is relabelled as V12 evidence.

All 88 Milestone R tests pass with five expected skips. `compileall` and
`git diff --check` pass. The 11-unit preflight diagnostic promoted 11 / 11 but
is not a separate admission cohort and contributes no additional coverage.
Next, use the repaired path/fault/endpoint machinery to declare the next
larger sound marginal cohort from the existing V16 frontier, preserving the
97% minimum and forward/reverse determinism requirements.

## 2026-08-22 — break checkpoint: V11 live VMRS transfer

Work continued past the first directed-F32 rerun. Cache recipe retargeting no
longer zips source and cache branches by position. It reconstructs both CFGs,
requires their region IDs to equal the identities stored in the admitted
unit's dominance proof, recovers the exact normalized edge pairs, and then
maps each source outcome recipe to its paired cache outcome. Reconstruction
succeeds for all 70 source/cache outcomes in the unchanged 17-unit cohort.

The main runtime fault was then isolated: after translated
`FCMPE; MRS x21,NZCV`, the cache runner restored the pre-compare guest integer
NZCV before a following branch. In this cohort every source compare is
immediately transferred by `VMRS APSR_nzcv,FPSCR`, so that branch must consume
the FP compare result. Backend V11 keeps the FP NZCV live at this transfer
point only when the source ownership plan proves the VMRS transfer; unowned
temporary FP compares still restore the prior guest flags. The backend is now
`unicorn-boundary-core-v11-live-vmrs-branch-transfer` so stale V10 executions
cannot be reused.

The unchanged predeclared 17-unit plan was rerun under V11. Promotion improved
from 3 / 17 to **6 / 17**, with campaign ID
.
All **237 / 237 completed executions pass differential comparison**; the
previous 103 exit/state mismatches are gone. The only execution errors are now
17 ambiguous cache boundaries plus two consequent missing directed outcomes,
all in unit .
Artifacts are under
`campaign/libMBExpMobile.so/flag-v11-live-vmrs-forward/`.

The other ten unpromoted units each lack one matched fault-restart paired-exit
obligation even though their completed executions pass. Next, diagnose why
those focused fault runs do not credit the paired-exit ID, then repair the 17
ambiguous-boundary attempts in unit `10629...`. After that, run the full test
suite (only the focused ownership tests were run after the V11 change) and
rerun the same 17-unit plan. For this cohort the 97% gate still requires
17 / 17. Do not run reverse replay or credit coverage until forward reaches
that gate.

## 2026-08-22 — NS4 directed F32 V4 cohort rerun

Directed recipe V4 now solves the remaining scalar-FP producer chains without
changing the predeclared admission cohort. Dynamic register-based `VLDR`
inputs are retargeted to bounded guest data with exact 32-bit memory patches;
the base-register values, patch offsets, patch contents, vector inputs, and
path outcome are all covered by the recipe ID. Materialization updates both
the concrete guest-data bytes and the boundary memory digest. PC-relative
immutable literals, indexed/writeback addressing, unbounded offsets, and
conflicting patches remain fail closed.

The scalar F32 solver now handles exact `VMOV`, `VADD`, and `VSUB` producer
chains. For multi-branch regions it solves the complete preceding fallthrough
path jointly, instead of reusing one arbitrary earlier witness that can make a
later edge impossible. Static replay of the unchanged 17-unit pathwise plan
now constructs all **70 / 70** directed recipes with zero unsupported
expressions and zero prefix conflicts. All 84 Milestone R tests pass with five
expected skips.

The complete predeclared plan
`classification/libMBExpMobile.so/admission-v10-pathwise-fp-transfer.json`
(plan ID
)
was rerun forward. It promoted only **3 / 17 (17.65%)**, below the 97% gate;
for a 17-unit cohort the gate requires 17 / 17 because 16 / 17 is only
94.12%. The run produced 270 executions: 167 passed and 103 failed. It also
recorded 59 execution errors: 42 required directed edges lacked a passing
witness and 17 cache boundaries were undeclared or ambiguous. Campaign ID is
;
artifacts are under
`campaign/libMBExpMobile.so/flag-v10-f32-v4-pathwise-forward/`.

The intended ARM32 edges are reached by the new recipes. They remain
uncredited because the paired cache executions fail differential comparison:
all 103 failed executions disagree on the paired exit token, next-key pairing,
and boundary projection; secondary mismatches include dispatch key (56),
vector state (51), CPSR/FPSCR (39 each), and `r1` (16). The next task is to
repair paired source/cache conditional-exit alignment and the remaining exit
automaton ambiguity, then rerun this same 17-unit plan. Do not derive a smaller
cohort from these results. No reverse replay was run and no coverage was
credited.

## 2026-08-22 — NS4 V10 identity-bound baseline and FP-CFG checkpoint

The accepted single-FP-transfer cohort is now a reproducible plan artifact,
not an inline unit-ID filter. `tools/mproj_unit_admit.py` streams the full unit
manifest, validates the upstream priority-plan identity, binds the exact
selection policy and 97% floor, and emits a self-hashed plan. The campaign
runner now rejects mutated or internally inconsistent priority/admission plans
before execution. The canonical single-transfer plan is
`classification/libMBExpMobile.so/admission-v9-single-transfer.json`, plan ID
.
It selects the same 39-unit digest as the prior V9 canary.

Backend V10 adds a fail-closed pathwise FP ownership rule. It transfers the
last cache FP compare that actually executed only when every source FP compare
is immediately followed by its VMRS transfer and those VMRS operations are the
only guest-NZCV writers. This fixes the unsafe static-ordinal assumption for
early-exit multi-compare paths. The predeclared pathwise plan contains 17
units, but its first forward campaign promoted **0 / 17**: 15 units were
obligation-incomplete and two had no passing witness. Its 109 errors were 36
directed edges not reached, 30 paired edges unobserved, 24 unsupported CFG
expressions, and 19 exit-automaton failures. This run is diagnostic only and
must not be admitted or used for coverage. Artifacts are under
`campaign/libMBExpMobile.so/flag-v10-pathwise-transfer-forward/`.

That diagnostic exposed an unsound directed-recipe shortcut: for
`VCMPE; VMRS; branch`, the solver tried to drive the branch by changing the
initial FPSCR even though VCMPE overwrites FPSCR first. Directed recipe V3 now
uses exact IEEE comparison classes to assign live `sN` inputs, persists those
32-bit vector-lane overrides in the recipe identity, materializes them with a
matching vector-state hash, and rejects load/arithmetic-derived FP operands.
The repaired live-input canary promotes 1 / 1 with all 17 obligations complete
(15 cache hits and two new executions). Static replay fully constructs the
four edge recipes for four formerly conflicting multi-compare units; 30
remaining edge outcomes correctly fail closed on `VLDR` or FP-arithmetic
producers. The canary is diagnostic and does not redefine the failed 17-unit
cohort after execution.

The current V10 accepted baseline was rerun from the canonical 39-unit plan.
Forward promotion is **39 / 39 (100%)** over 561 executions with campaign ID
.
Reverse replay used 561 / 561 cache hits, had the same campaign and execution
digests, and produced byte-identical executions, errors, witnesses, mutation
proofs, evidence, and report. Artifacts are under:

- `campaign/libMBExpMobile.so/flag-v10-single-transfer-forward/`
- `campaign/libMBExpMobile.so/flag-v10-single-transfer-reverse/`

All 82 Milestone R tests pass with five expected skips; full `compileall` and
`git diff --check` pass. This remains a quality checkpoint, not a new source-PC
coverage publication. Next, add identity-bound directed memory patches for
sound `VLDR`-to-compare inputs and backward FP arithmetic solving, then repair
the remaining paired-exit/automaton mismatches. Rerun the complete predeclared
pathwise cohort after those repairs; do not shrink it using the diagnostic
results. It must promote at least 97% and pass reverse replay before any PC
union is credited.

## 2026-08-21 — NS4 V9 97%-quality repair checkpoint

Directed-CFG diagnosis showed that 301 rejected edge obligations compared a
live register with an exact `movw`/`movt` constant that the backward solver
never considered. The solver now propagates exact `mov`, `movw`, and `movt`
register constants, fixes the prior unsafe `movt` assignment behavior, and
uses a separately versioned directed-recipe identity. Static replay repairs
300 previously unsupported edges, but only one complete unit because most of
those units also contain memory-derived comparisons. Load-to-compare solving
therefore remains the dominant CFG-expression task.

The larger immediate promotion gain came from correcting FP flag ownership.
The cache harness had treated folded `FCMP` results as temporary PSTATE and
discarded them when no literal `mrs x21,nzcv` survived translation, even when
the source `VCMPE` updated FPSCR.NZCV and a following `VMRS` transferred it to
guest CPSR. Backend V9 now tracks FPSCR.NZCV, guest CPSR.NZCV, and temporary
cache PSTATE independently. It admits the guest transfer only for one exact
source FP compare whose final CPSR writer is `VMRS`; multi-compare/path-
dependent units and units with a later integer flag writer remain fail closed.

The predeclared V9 canary cohort was restricted to selected general paired-CFG
units with that exact single-compare transfer, no conditional direct branch,
and at most eight source effects. It promoted **39 / 39 units (100%)** across
561 obligation executions with zero errors. Reverse-order replay used 561 / 561
content-addressed cache hits and produced byte-identical executions, errors,
witnesses, mutation proofs, evidence, and report. Campaign ID is
.
Artifacts are under:

- `armport-workspace/runs/ns4-e3-units-v16-ownership-union-20260821/campaign/libMBExpMobile.so/flag-v9-single-transfer-canary/`
- `armport-workspace/runs/ns4-e3-units-v16-ownership-union-20260821/campaign/libMBExpMobile.so/flag-v9-single-transfer-reverse/`

All 78 Milestone R tests pass with five skips; `compileall` and
`git diff --check` also pass. This establishes a narrow cohort above the 97%
quality bar, not a new coverage publication. Next, preserve the cohort as a
reproducible identity-bound plan, then expand it without lowering the bar:
repair path-sensitive multi-compare/VMRS ownership and memory-derived directed
comparisons, followed by the remaining CPSR/FPSCR and GPR differential
families. Every widened cohort must be declared before execution, promote at
least 97%, and pass byte-identical reverse replay before its PC union is used.

## 2026-08-21 — NS4 interrupted-session recovery checkpoint

Recovered and completed the interrupted V11 MBExp forward campaign under
backend
and campaign V8. All 179 shards now exist and the canonical merge validates
93,892 / 99,753 promoted MBExp units with 1,239 localized execution errors.
The merged campaign ID is
.
Reverse replay remains pending, so this is a recovered internal checkpoint,
not a deterministic publication.

Exact same-identity source-PC accounting gives 168,375 / 521,461 MBExp PCs.
The retained V13 FMOD merge promotes 4,752 / 5,129 units and covers 7,636 /
44,191 PCs. Combined coverage is therefore **176,011 / 565,652
(31.116482%)**, 659 PCs above V10 and 50,250 PCs short of the local 40% gate.
The MBExp execution errors are 398 fault-address, 362 directed-edge-not-reached,
216 bounded-stack, 138 paired-edge-unobserved, 57 unsupported CFG expression,
50 joint-memory-state, and 18 exit-automaton cases.

The uncommitted V12/V13 construction work admits whole-fragment CFG units with
ordered memory, literal, predicate, and fault contracts while preserving the
identities of older memory-free CFG units. On FMOD this raised the static
eligible-PC ceiling to 9,173 and added 1,657 PCs over the V11 promoted set. The
first marginal campaign promoted only 44 / 421 selected units because 915
obligation executions hit the then-current CFG, fault, stack, and memory-state
frontier. Joint affine register materialization and implicit LDM/STM/PUSH/POP
fault handling were subsequently repaired and identity-versioned.

V14/V15 explored direct ELF graph-span and packet-subfragment ownership. The
FMOD construction grew from 5,129 to 24,641 units, but only 9,187 of its 44,888
static PCs belong to the accepted packet denominator: packet subfragments add
only 14 eligible PCs. Recovery review found that packet fallback candidates
did not include existing direct owners. V16 now unions both candidate sets,
updates the general candidate index before raw-ELF fallback, and has a
regression test for the direct/fallback overlap. Ownership V6 and builder V16
invalidate the stale V15 ownership cache.

V16 MBExp construction is now complete. The first two full-ownership attempts
were OOM-killed by the 16 GiB cgroup while eagerly materializing packet effects
and raw-ELF-only spans. Packet effects are now materialized lazily, and the
builder/tool has an identity-bound `--packet-ownership-only` policy which omits
raw-ELF-only PCs that cannot contribute to the accepted packet denominator.
The packet-only construction produced 101,867 units, including 96,540 metadata
units, from 48,358 active fragments. It rejected 24,372 fragments. Construction
ID is ;
ownership index ID is
.
Artifacts are under
`armport-workspace/runs/ns4-e3-units-v16-ownership-union-20260821/` and
`armport-workspace/cache/ns4-v16-ownership/libMBExpMobile.so`.

The exact eligible V16-versus-promoted-V11 priority plan selects 8,119 units
with a 24,565-PC static marginal ceiling. Priority plan ID is
.
All three forward shards completed and cached about 41,600 new successful
obligation results, but only 1,173 / 8,119 selected units promoted (14.45%).
The selected residual is 1,046 no-passing-witness units and 5,900
obligation-incomplete units. The merged diagnostic campaign ID is
.
Its 6,902 errors are 1,923 unsupported CFG expressions, 1,963 paired CFG edges
still unobserved, 609 directed edges not reached, 1,072 fault-address failures,
811 joint memory-state failures, 308 exit-automaton failures, and 216 bounded-
stack failures. This campaign is diagnostic only: it does not meet the quality
bar and must not be merged into a coverage publication. The last published
internal exact checkpoint therefore remains 176,011 / 565,652 (31.116482%).

### Next work: reach at least 97% promotion before pursuing more coverage

The required acceptance bar is **97% promotion minimum**. Do not treat static
unit volume, individual passing executions, or the 14.45% V16 result as
milestone progress. Do not cherry-pick failures out after execution to create a
high rate: define the sound admitted cohort before the campaign, then require
at least 97% of that complete cohort to promote under one identity.

1. Repair directed-CFG recipe construction and observation first. Among the
   2,396 selected general paired-CFG units, only 1,169 promoted even though
   10,540 / 12,101 completed differential executions passed (87.10%). The main
   completeness blockers are `MPROJ_CFG_EXPRESSION_UNSUPPORTED` (1,923 errors
   across 950 units), `MPROJ_CFG_EDGE_PAIR_REMAINS_UNOBSERVED` (1,888 across
   918 units), and directed recipes not reaching their target (341 across 131
   general-CFG units). Extend `_solve_branch_input` and prefix-constraint
   composition using exact decoded expressions; never substitute random path
   search. Every required source/cache edge pair must receive and observe a
   deterministic recipe.
2. Repair the remaining paired-CFG differential failures, led by 1,110 CPSR
   and 753 FPSCR mismatches. Preserve guest CPSR, FPSCR.NZCV, and cache-
   temporary PSTATE ownership independently. Recheck the 76 paired-exit
   mismatches, 308 exit-automaton errors, and the smaller GPR/fault cases after
   the flag repair rather than masking them.
3. Keep the new linear metadata cohort out of the accepted marginal campaign
   until its semantics are repaired. It promoted only 4 / 5,544 selected units
   and only 13,005 / 31,788 executions passed differential comparison. Its
   dominant mismatches are vector state (8,261), memory (4,554), and R0
   (3,246), indicating that endpoint identity alone is not yet a semantic
   pairing proof. Metadata-CFG executions passed 1,099 / 1,383 but promoted
   0 / 178 units because path obligations remained incomplete; it also stays
   outside the accepted cohort until it independently clears 97%.
4. Add focused regression canaries for each repaired CFG-expression, flag,
   exit, fault-address, and memory-state family. Bump the campaign/recipe,
   backend, differential, or builder identity wherever the changed contract
   requires it so stale execution-cache entries cannot be relabelled.
5. Build a fresh marginal plan against the promoted V11 evidence using only
   the predeclared sound cohort. Run forward shards, require >=97% promotion,
   then perform reverse replay and byte-identical determinism checks before
   computing or publishing the exact source-PC union.
6. Only after promotion quality is restored, return to coverage expansion.
   The V16 frontier reports 259,155 residual-subfragment PCs, but this is
   heavily inflated by `next_marker_in_same_binding_profile` graph spans. One
   observed 184-byte cache fragment had a nominal source span containing 4,411
   packet instructions and candidate sets with hundreds of owners. Improve
   graph-span/ownership precision before using residual-PC mass for planning;
   never credit or prioritize an entire conservative span as if the fragment
   translated every instruction in it.

The exact owned rejection unions measured at V11 remain useful after the 97%
repair: 123,267 cache-CFG PCs, 112,017 ownership-ambiguous PCs, 67,984 memory-
contract PCs, 12,275 exit-contract PCs, and 6,209 source-CFG PCs. These sets
overlap and must not be summed.

## 2026-08-14 — NS4 post-V10 promotion-blocker implementation

Implemented the five highest-volume V10 promotion-blocker families.  Guest
CPSR/NZCV is now kept separate from FPSCR.NZCV and cache-temporary PSTATE
flags.  The remaining work adds typed immutable PC-relative literal/address
contracts with explicit ARM PC+8 and aligned Thumb PC+4 semantics; a joint
ordered-event fault-address solver with typed restart, writeback, memory, and
monitor projection; decoded directed CFG recipes that back-solve supported
branch predicates; and distinct taken/not-taken predicated-memory outcomes
evaluated from saved guest NZCV.  A suppressed predicated cache operation now
performs no access, fault, writeback, or destination modification.

Retained-cache representative canaries promote 1/1 for the previously
incomplete multi-branch CFG unit, 1/1 for the former typed-atomic memory-state
failure, and 1/1 for the LDREQ predication unit.  The LDREQ canary has six
passing witnesses, zero failed witnesses, and zero execution errors.  The full
Python suite passes 285 tests with five expected skips; `py_compile` and
`git diff --check` also pass.

This is implementation and canary evidence, not a new corpus publication.
The official V10 promotion result therefore remains **98,276 / 104,729
(93.838383%)** until the changed builder/backend contract identities receive a
fresh full construction, campaign, deterministic replay, and promotion merge.
No revised aggregate promotion rate is claimed yet.

## 2026-08-14 — NS4 V10 atomic/runtime publication

Published V10 under the new execution backend identity
.
The release freezes typed ordered-memory events, exclusive-monitor and atomic
RMW semantics, fault/restart projection, executable runtime contracts, and
edge-aware exit handling in one backend transition.  Construction remains
fail closed: unsupported memory, runtime, ownership, and CFG shapes stay in the
exact frontier instead of receiving inferred credit.

The final corpus contains 4,976 FMOD and 99,753 MBExp units.  Their static
source-PC union is 190,794 / 565,652 (33.729926%); this is an execution ceiling,
not promoted coverage.  The same-identity full campaign promotes 4,681 FMOD
and 93,595 MBExp units, or 98,276 / 104,729 (93.838383%) combined.  The
remaining 1,357 units have no passing witness and 5,096 have incomplete
obligations.  The 758 explicit localized execution errors comprise 50 exit
automaton, 470 fault-address, 31 bounded-stack, and 207 multi-address memory
state failures; none receives E3 credit.

Official exact coverage is 7,495 / 44,191 FMOD PCs (16.960467%) plus 167,857 /
521,461 MBExp PCs (32.189751%): **175,352 / 565,652 (30.999979%) combined**.
This is +4,469 PCs over V9 and leaves 107,474 PCs to NS4's 50% gate.  It has
completed 75,259 / 182,733 (41.185227%) of the required gain from NS4's
100,093-PC baseline to that gate.  Coverage summary ID is
.

All 12 FMOD and 179 MBExp shards replayed in reverse through the V10 execution
cache.  Canonical forward and reverse witnesses, mutation proofs, errors,
evidence, and reports are byte-identical for both libraries; determinism ID is
.
The official coverage reports and frequency records were generated a second
time through the immutable source-PC ownership caches and are also
byte-identical.  The coverage checker now recognizes the already hash-bound
contextual-owner and paired-CFG proof forms, while continuing to reject an
unknown method, stale digest, wrong owner/record, invalid span, or malformed
proof identity.

The consolidated Milestone R checkpoint passes 60 tests with five expected
skips; `compileall` and `git diff --check` pass.  Official artifacts are under
`armport-workspace/runs/ns4-e3-units-v10-20260813/`; immutable coverage joins
are under `armport-workspace/cache/ns4-v10-coverage-ownership/`.  Reverse shard
scratch and duplicate encoded reverse merges were deleted after determinism
passed; this deletion is not trash-recoverable.  Canonical forward/reverse
merges, determinism, units, frontier, official coverage, and the execution
cache remain retained.

If work resumes, first add one small append-only content dependency manifest:
stable typed nodes plus explicit dependency IDs, conservative descendant
invalidation, and immutable cache namespaces.  Move the execution-cache lookup
ahead of guest-state materialization and use packed indexed cache segments.
Then V11 can remain builder-only, preserve unchanged V10 unit IDs/evidence, and
target residual subfragments before the remaining CFG, ownership, memory, and
runtime frontier.  A backend/runtime semantic change must still create a new
namespace and rerun its affected descendants; old evidence must never be
relabelled.

## 2026-08-13 — NS4 v9 contextual ownership/CFG foundation publication

Published the builder-only V9 slice without changing the execution backend
identity ().
CFG construction, Mproj source ownership, exact frontier accounting, and typed
runtime endpoint contracts now live in dedicated modules.  The source
ownership join has indexed guest-key, span, graph-edge, binding, and endpoint
lookups; interval resolution applies deterministic candidate elimination and
admits exactly one survivor, never a score or nearest-address choice.  Its
immutable join is cached by cache/source/graph/packet/closure identity (113 MiB
compressed for MBExp), so unchanged builds no longer repeat the 521k-PC packet
join.

The generalized CFG layer represents conditional edges, calls, unique returns,
finite indirect exits, and backedges.  Backedges split at independently
materializable headers; missing headers and opaque/ambiguous targets remain
explicit rejections.  Calls can use hash-bound PRE_HELPER contracts already
implemented by the V8 runner.  The corpus helper canary resolved one such cache
endpoint, but its ARM target lacked an independently declared executable source
boundary, so it correctly remained rejected.  Same-key multiple-edge stopping,
atomic semantics, helper emulation, and guessed return keys were not admitted.

Every V8 identity was preserved.  FMOD remains 4,789 units / 7,677 static PCs.
MBExp gains 355 units and 772 static PCs, reaching 97,558 units / 177,405 PCs.
The combined static ceiling is **185,082 / 565,652 (32.720%)**, with no retired
unit or source PC.  Only the 355 new MBExp IDs executed: 354 promoted, one
four-PC unit had no passing witness, and all 2,501 successful obligation results
were cached.  Reverse replay had 2,501 hits, zero misses, and all six artifacts
were byte-identical (determinism ID
).

The stale-filtered same-backend merge promotes 4,526 / 4,789 FMOD units and
91,721 / 97,558 MBExp units.  Exact coverage is 7,257 / 44,191 FMOD PCs plus
163,626 / 521,461 MBExp PCs: **170,883 / 565,652 (30.209917%) combined**.
This is +768 exact PCs over V8 and leaves 111,943 PCs to the 50% gate.  Residual
units are 1,293 no-witness and 4,807 incomplete; the preserved explicit error
set remains 470 fault-address, 185 multi-address-state, and 31 bounded-stack
failures.  Coverage summary ID is
.
Artifacts are under `armport-workspace/runs/ns4-e3-units-v9-20260813/`.

## 2026-08-13 — NS4 v8 repeated-anchor exact-memory publication

Published V8 under the unchanged execution backend identity
.
The builder now groups consecutive native fault anchors carrying the same
complete guest key (PC, ISA state, and binding identity) into one exact unit
interval while retaining every anchor as per-event fault/restart metadata.
This fixes the general LDM/STM lowering shape where several AArch64 memory
events implement one ARM instruction; no library address, record identity, or
opcode-specific admission exception was added.  V8 also admits mixed immutable
PC-relative literals and dynamic memory only when the dynamic events retain
exact metadata peers, and coalesces scalar source events into a wider native
event only when class, source instruction, order, address equation, and total
byte interval are identical.

The final static corpus contains 4,789 FMOD and 97,203 MBExp units.  Its exact
source-PC ceiling is 7,677 FMOD plus 176,633 MBExp PCs: **184,310 / 565,652
(32.583638%)**.  Relative to V7 this is +3,381 net units and +12,347 net PCs.
V8 defines 8,203 new unit identities and retires 4,822 changed identities; the
single retired static PC is not silently retained.  Both the former
guest-PC-set mismatch family and the 1,051-interval event-count mismatch
family are absent from the final residual memory profiles.

Only the 8,203 new identities were executed.  The official stale-filtered
same-identity merge promotes 4,526 / 4,789 FMOD units and 91,367 / 97,203
MBExp units.  Exact promoted coverage is 7,257 / 44,191 FMOD PCs and 162,858 /
521,461 MBExp PCs: **170,115 / 565,652 (30.074145%) combined**.  This is a
gain of **10,633 exact PCs** over V7 and realizes 92.298% of V8's static
ceiling.  The gap to NS4's 50% gate is now 112,711 PCs.  V8 crosses the E3.2
30% coverage gate by 419 PCs; it has reached 60.148% of the 50% numerator and
38.319% of the required gain from NS4's 100,093-PC planning baseline.

Promotion remains fail closed.  The combined residual is 1,292 units with no
passing witness and 4,807 with incomplete obligations.  There are 686 explicit
localized infrastructure errors: 470 fault-address projections, 185
multi-address state conflicts, and 31 bounded-stack materializations.  The
new multi-event fault obligations account for the increase; they do not grant
credit to affected units.

Forward execution wrote successful obligation results to the content-addressed
cache.  Reverse-order replay hit all 24,999 successful delta results and
recomputed only deliberately uncached failures.  All **28 artifacts across
five delta and full-corpus forward/reverse pairs are byte-identical**;
determinism ID is
.
Coverage summary ID is
.
The immutable ownership joins were materialized beside the V8 publication for
faster unchanged coverage reruns.  The consolidated Milestone R suite passes
43 tests with five expected skips; `compileall` and `git diff --check` pass.

Official artifacts are under
`armport-workspace/runs/ns4-e3-units-v8-20260813/`.  The obsolete V5 run was
deleted after confirming V7 and the separate execution cache superseded it;
the deletion is not trash-recoverable.  V7 remains retained as the preserved
evidence base for this publication.

NS4 is not complete.  E3.A/B and E3.G are operational for the currently
supported exact regions, while E3.C/D/E/F remain partial.  Next, rank and
implement the remaining general families by exact uncovered-PC yield: source
CFGs (calls, returns, loops, and indirect exits), contextual endpoint and
ownership ambiguity, atomic/exclusive and remaining typed memory events, then
typed helper/context/resolver contracts.  Reuse V8 evidence and execute only
new identities after each coherent architectural slice.

## 2026-08-13 — NS4 v7 exact memory-contract publication

Published the fail-closed v7 general memory-contract expansion.  The final
post-ASR-tightening corpus contains 4,656 FMOD and 93,955 MBExp units.  Their
static source-PC union is 171,963 / 565,652 (30.400847%); this is an execution
ceiling, not an E3 claim.  Compared with v6, v7 defines 679 new FMOD identities
and 20,972 new MBExp identities while retiring 49 and 291 identities whose
descriptors changed.

The same-backend official merge promotes 4,419 / 4,656 FMOD units and 88,431 /
93,955 MBExp units.  Exact promoted coverage is 6,953 / 44,191 FMOD PCs and
152,529 / 521,461 MBExp PCs: **159,482 / 565,652 (28.194367%) combined**.
This is a gain of **36,873 exact PCs** over v6 and leaves 123,344 PCs to the
NS4 50% gate.  Coverage summary ID is
.
Promotion remains fail closed: FMOD has 38 no-witness and 199 incomplete
units; MBExp has 1,249 no-witness and 4,275 incomplete units.
Explicit infrastructure errors are one FMOD fault-address projection plus 227
MBExp fault-address projections, 178 multi-address state conflicts, and 31
bounded-stack materializations.

Execution was restricted to new unit IDs.  The first MBExp launch exposed
that retained proof state grows beyond the sharding planner's 1.1-GiB RSS
estimate, so concurrency was reduced from six to three before memory pressure
became unsafe.  The three interrupted shards resumed through the
content-addressed cache; their successful obligations were not recomputed.
The reverse pass had zero successful-result cache misses.  Failing obligations
remain deliberately uncached and therefore appear as small miss counts without
writes.

Reverse replay also found a general cold/warm ordering defect: cold execution
retained the last passing mutation proof while cache replay retained the
lexicographically first.  Both paths now choose the canonical minimum witness.
All **42 artifacts across seven forward/reverse pairs are byte-identical**;
determinism ID is
.
The consolidated Milestone R suite passes 42 tests with five expected skips.

V7 completes the width, scalar/vector memory, PC-literal, native-stack
separation, metadata-PC event grouping, cached delta execution, and exact
publication slice.  NS4 itself is not complete because the 50% gate remains
open.  The next high-leverage work is the 2,233 guest-PC-set mismatch family,
the 1,015 event-count mismatch family, then source CFG, endpoint/ownership,
atomic/exclusive, and typed helper/runtime contracts.

## 2026-08-12 — NS4 v7 general memory-contract checkpoint

Completed a broad, fail-closed memory-contract expansion after the v6 commit.
The builder now reports rejected memory intervals by stable semantic family,
unique source-PC mass, source/cache mnemonic distribution, and address-base
distribution.  This exposed and fixed the largest correctness bug: AArch64
`LDRB/STRB` and `LDRH/STRH` widths had been inferred from their `W` register
rather than the opcode.  ARM conditional suffixes, signed narrow loads, and
all four LDM/STM addressing modes are normalized without library-specific
rules.

The next family adds exact scalar FP and NEON memory contracts (`VLDR/VSTR`,
`VLD1/VST1`, and AArch64 `S/D/Q` or arrangement widths), architectural
ARM/Thumb PC-relative literal addresses, metadata-guest-PC event grouping, and
separation of AArch64 native-stack spill traffic from guest memory (`x13`
remains guest SP).  Immutable source literal reads compiled into immediates are
admitted without inventing cache faults.  Unsupported ASR/LSR/ROR indexed
addresses, exclusives/atomics, ambiguous event sets, and multi-register VFP
forms still fail closed.

The last fully measured static build, before the final unsupported-shift
tightening, produced:

| Library | v6 units | v7 candidate units | Candidate unit PCs | Marginal unit PCs |
| --- | ---: | ---: | ---: | ---: |
| `libfmodex.so` | 4,026 | 4,656 | 7,340 | +1,131 |
| `libMBExpMobile.so` | 73,274 | 93,999 | 164,752 | +44,932 |
| Combined | 77,300 | **98,655** | **172,092 / 565,652 (30.423653%)** | **+46,063** |

These are static candidates, not promoted E3.  The final fail-closed shift
tightening removes at least the nine ASR-indexed canary units and requires one
fresh construction before publication.  Official E3 therefore remains the v6
**122,609 / 565,652 (21.675695%)** result.

A stratified new-unit canary exercised 512 units.  FMOD promoted 112/128
(87.5%) with zero execution errors.  MBExp promoted 274/384 (71.4%); its 233
per-obligation errors were concentrated in 13 units: nine unsupported shifted
addresses (now rejected statically), three conflicting multi-address state
systems, and one cache/source address disagreement.  The remaining lower-tier
units were ordinary no-witness or incomplete-obligation outcomes.  The cache
retained 4,018 successful new obligation results.

One consolidated validation passed 42 Milestone R tests with five expected
skips, `compileall`, and `git diff --check`.  Next: rebuild the tightened v7
set, prioritize new units by uncovered PCs and observed family promotion rate,
execute only cache misses with memory-aware shards, reverse replay, and publish
same-identity exact coverage.  After that, resume the 2,233 guest-PC-set and
1,015 event-count mismatch families, then source CFG and endpoint/ownership
work.

## 2026-08-12 — NS4 v6 CFG/memory publication

Published the first fail-closed acyclic-CFG and per-event memory-contract
expansion under the existing v5 execution backend identity
().
The builder now admits only forward, acyclic direct branches whose complete
source/cache paths are reachable and exit-postdominated, requires both sides'
path outcomes, and runs deterministic adaptive path recipes until the declared
outcomes are observed.  Calls, indirect control flow, loops, and ambiguous
targets still fail closed.  Memory contract v3 binds each ordered event to its
actual source PC, cache instruction, decoded fault/restart identity, adjustment
register/offset, and event ordinal.  Later events in an interval are admitted
only when that exact pairing is unique.

| Library | Promoted units | Exact promoted source PCs | Execution errors |
| --- | ---: | ---: | ---: |
| `libfmodex.so` | 3,947 / 4,026 | 6,111 / 44,191 (13.828608%) | 1 |
| `libMBExpMobile.so` | 71,011 / 73,274 | 116,498 / 521,461 (22.340693%) | 198 |
| Combined | **74,958 / 77,300 (96.970246%)** | **122,609 / 565,652 (21.675695%)** | **199** |

This is a 7,359-PC exact gain over v5: +574 FMOD and +6,785 MBExp.  The
remaining gap to the NS4 50% gate is 160,217 PCs.  The residual units are 639
with no passing witness and 1,703 with incomplete obligations.  Explicit
infrastructure errors remain 168 fault-address projections, 30 bounded-stack
materializations, and one FMOD fault-address projection; they remain local to
their affected obligations.

All four priority shards replayed in reverse through the content-addressed
execution cache with 24/24 byte-identical ranked artifacts.  Canonical merge
against the already-verified v5 reverse baseline then produced 10/10
byte-identical official artifacts.  The combined determinism record covers 34
artifacts across six pairs and has ID
.
Coverage summary ID:
.

Backend-identity reuse was audited rather than assumed.  No v5 unit declares a
path outcome, so new source branch tracing is unreachable for preserved
evidence.  Across all 63,028 v5 memory events, exact cache-offset lookup selects
the same decoded metadata event and source restart PC as the previous guest-PC
lookup (zero mismatches).  Thus the changed behavior is isolated by new v6 unit
identities, while unchanged v5 executions remain cache-valid.

Official artifacts are under
`armport-workspace/runs/ns4-e3-units-v6-20260812/`.  The next coverage work is
the largest remaining general memory-contract family, followed by contextual
endpoint/ownership resolution and wider source CFG support for calls, returns,
and loops.

## 2026-08-12 — NS4 v5 official E3 publication

Completed the 72,870-unit v5 campaign under one backend identity
(),
then replayed every shard in reverse order through the content-addressed
execution cache. All 108 shard pairs are byte-identical across executions,
errors, witnesses, mutation proofs, evidence, and reports. Independently
canonicalized forward/reverse merged artifacts are also byte-identical. The
determinism ID is
.

| Library | Promoted units | Exact promoted source PCs | Execution errors |
| --- | ---: | ---: | ---: |
| `libfmodex.so` | 3,640 / 3,705 | 5,537 / 44,191 (12.529701%) | 1 |
| `libMBExpMobile.so` | 67,238 / 69,165 | 109,713 / 521,461 (21.039541%) | 194 |
| Combined | **70,878 / 72,870 (97.266365%)** | **115,250 / 565,652 (20.374718%)** | **195** |

This is an exact same-identity E3 union: overlapping units count once, no v20
evidence is mixed in, and E4/device compatibility is not claimed. It adds
63,317 exact PCs over v20's 51,933-PC result and realizes 96.969% of the
118,852-PC v5 static ceiling. The remaining 1,992 units are 632 with no passing
witness and 1,360 with incomplete obligations. Explicit infrastructure errors
are 165 fault-address projections and 30 bounded-stack materializations; these
fail closed and account for only a small part of the next coverage gap.

The persistent execution cache contains roughly 199,000 deterministic
unit/obligation results (about 1.6 GiB). Compact pre-sharded inputs avoid
rescanning the 850 MiB unit/anchor corpus for every logical shard. Reverse
replay still performs cache decompression, state/proof reconstruction,
canonical sorting, and deterministic gzip output, so worker count controls CPU
load even when Unicorn has no cache misses. The interrupted replay resumed only
its missing shards at three workers.

Published artifacts are retained under
`armport-workspace/runs/ns4-e3-units-v5-20260812/`, including
`exact-e3-coverage-summary.json`, `determinism-forward-reverse.json`, both
merged campaigns, per-library coverage/frequency reports, ownership-join
caches, and compact shard inputs. Coverage summary ID:
.

The next large gain cannot come from polishing the 1,992 residual units: their
entire static loss is only 3,602 PCs. The MBExp builder frontier is instead
43,621 source-CFG intervals, 23,299 unsupported memory-contract intervals,
18,895 endpoint ambiguities, 9,781 ownership ambiguities, 5,618 memory-pairing
ambiguities, and 2,567 cache-CFG intervals.

A read-only source-corpus classification confirms that source CFG is a real
architectural family, not a mnemonic corner case. Across context-expanded
ownership candidates there are 77,891 unique source control/PC-writing
instructions. The dominant shapes are direct calls (`bl`), conditional
branches (`beq`, `bne`, `blt`, `bge`, `bhi`, and related conditions), direct
branches, indirect calls (`blx`), returns (`pop {...,pc}`), and `bx` exits.
Therefore the next implementation must build exact ARM basic blocks and
path/exit obligations from decoded targets and fallthrough edges; simply
allowlisting these opcodes as linear would incorrectly credit instructions on
untaken paths.

NS4 remains 167,576 exact PCs short of its 282,826-PC (50%) gate.

## 2026-08-12 — NS4 E3.G dependency cache and v5 coverage expansion

Implemented the first four post-v20 leverage items without weakening any E3
admission rule or adding library/fragment-specific behavior:

- Added a sharding-safe, content-addressed execution cache keyed by exact unit,
  execution-core component, repair family/plan, differential contract,
  obligation, generated recipe/seed, and runner limits. Entries carry their own
  stable identity and complete canonical execution/witness/mutation records;
  corrupt or stale hits fail closed. The backend core identity is now separate
  from optional NZCV repair identities, so a repair-version change invalidates
  only units which install that repair. Campaign closure and evidence are still
  assembled and validated on every run.
- Added lazy-greedy unit scheduling by exact marginal uncovered source PCs per
  estimated minute. An inverted PC index updates only overlapping candidates,
  avoiding repeated all-unit rescans. `mproj_unit_execute.py --priority-plan`
  consumes the deterministic plan directly.
- Added contextual source-owner proof. Ambiguous instruction candidates are
  admitted only when the intersection over the complete metadata interval,
  both endpoint keys, binding/ISA identity, current graph record/source span,
  and graph-edge identity leaves exactly one owner.
- Added ordered multi-event memory contracts. Scalar byte/half/word accesses,
  `LDRD`/`STRD`, `LDM`/`STM`, AArch64 `LDP`/`STP`, writeback, event order, and
  per-event fault ordinals are identity-bound. Compound faults use independently
  denied pages and exact semantic addresses; atomics, vector shapes, conflicting
  address equations, and nonmatching event sequences remain rejected.
- Replaced the builder's per-function full fragment/Future scans with sorted
  range indexes and binary slicing.

Real-corpus v5 construction (static candidates, **not yet E3 promotions**):

| Library | v20/v4 units | v5 candidate units | v20/v4 unit PCs | v5 candidate PCs | Context-resolved units | Multi-event units |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | 2,377 | 3,705 | 3,488 | 5,643 | 570 | 35 |
| `libMBExpMobile.so` | 30,860 | 69,165 | 48,924 | 113,209 | 30,841 | 936 |
| Combined | 33,237 | **72,870** | 52,412 | **118,852 / 565,652 (21.011505%)** | **31,411** | **971** |

Against the clean v20 promoted-PC set, marginal scheduling finds 2,161 new
FMOD PCs and 64,758 new MBExp PCs: **66,919 exact candidate PCs**. If all v5
candidates promote, the unit-only ceiling becomes 118,852 PCs; this does not
change the current official same-identity v20 result of 51,933 PCs until v5 is
executed. The new execution-core backend ID is
;
v20 evidence cannot be relabeled or mixed with it.

The cache cold/warm canary executed three real FMOD units (16 obligations):
the cold pass recorded 0 hits / 16 misses / 16 writes; reverse-order warm replay
recorded 16 hits / 0 misses / 0 writes and emitted byte-identical execution,
witness, mutation, evidence, and report artifacts. All 40 Milestone R tests,
`compileall`, and `git diff --check` pass.

The next fail-closed MBExp interval frontier after contextual ownership is
43,621 source-CFG, 23,299 unsupported memory-contract, 18,895 endpoint, 9,781
remaining ownership, 5,618 memory-pairing, and 2,567 cache-CFG rejections.
These are pipeline interval counts: downstream counts rose because tens of
thousands of intervals now pass the former ownership gate, not because earlier
families regressed. Next: run the priority-ordered v5 canary/family shards with
the execution cache, repair only common failures, then perform the cold full
and reverse publication campaigns before returning to the remaining NS4 plan.

## 2026-08-12 — NS4 full v20 forward campaign

The complete 33,237-unit corpus was executed and merged under one finalized
v20 backend identity ().
The merge preserved the shard-local result exactly:

| Library | Promoted units | Exact promoted source PCs | Execution errors |
| --- | ---: | ---: | ---: |
| `libfmodex.so` | 2,374 / 2,377 | 3,482 / 44,191 (7.879432%) | 0 |
| `libMBExpMobile.so` | 30,650 / 30,860 | 48,451 / 521,461 (9.291395%) | 0 |
| Combined | **33,024 / 33,237 (99.359148%)** | **51,933 / 565,652 (9.181087%)** | **0** |

The 213 residual units comprise 170 obligation-incomplete units and 43 units
with no passing witness. Exact unit-PC coverage is +1,407 over the prior v16
unit-only result of 50,526 PCs. It must not be combined with the older
100,093-PC planning union because that evidence has a different backend
identity. The NS4 50% mission threshold is 282,826 PCs, leaving 230,893 exact
PCs to gain from new unit construction and evidence. Reverse-order replay and
the final coverage JSON publication remain pending after the session break.

Next E3.G optimization: add a validated content-addressed execution store. Its
key will bind `unit_id`, backend and differential-contract IDs, campaign
version, obligation/recipe ID, and runner limits. The executor will stream
validated cache hits into the canonical spool and invoke Unicorn only for
misses; campaign assembly will still recompute dependency closure and proof
identity. This makes unchanged reruns approach validation/merge cost without
reusing results across any semantic, artifact, recipe, or limit change.

## 2026-08-12 — NS4 v19 lower-tier repair checkpoint

The executable, identity-bound NZCV sidecar, directed bounded-stack state, and
semantic fault-address projection were exercised against all 827 units that
failed the earlier v16 campaign. The v19 lower-tier run recovered **618 / 827**
units: **612 / 819 MBExp** and **6 / 8 FMOD**, with **zero execution or
infrastructure errors**. In particular, the former 22 stack-materialization
failures are closed rather than skipped. Combining this diagnostic with the
preserved v16 promotion count projects **33,028 / 33,237 units (99.371%)**.
This is not an official E3 coverage claim because v16 and v19 evidence cannot
be mixed; a complete same-identity v19 campaign is still required.

The remaining 209 lower-tier units do not share one quick compatibility fix:

| Failure family | MBExp | FMOD | Total | Required general work |
| --- | ---: | ---: | ---: | --- |
| Guest GPR disagreement | 161 | 1 | 162 | Executable guest-register reconstruction from the cache binding/spill dataflow at each cutpoint |
| CPSR/NZCV disagreement | 43 | 1 | 44 | Broader ARM flag micro-IR/postludes for unsupported partial and multi-writer chains |
| FPSCR disagreement | 3 | 0 | 3 | Exact VFP operation and FPSCR exception/rounding projection |

The split is exact at unit granularity. Of the 207 MBExp residuals, 163 have at
least one passing witness but incomplete obligations and 44 have no passing
witness; FMOD has two incomplete units. A complete quick NZCV fix could recover
at most 44 units and move 618 only to 662. Reaching 820+ requires at least 202
of the 209 residuals, so it necessarily includes the 162-unit GPR family plus
almost all flag/FP families. Treating cache-clobbered registers as dead,
projecting them away, or copying source results into the cache observation
would violate NS4's independent-execution rules. This work is therefore
deferred to the general E3.C/E3.F semantic dataflow and repair architecture,
not implemented as a corpus- or unit-specific exception.

Next: run the full 33,237-unit campaign under the single finalized v20 backend identity,
repeat it in reverse order, publish byte-identity/determinism results and exact
source-PC coverage, then direct the next large coverage slice at the rejected
memory/control intervals rather than further polishing this small residual.

## 2026-08-11 — Milestone R NS3 runtime-boundary and path expansion

NS3 produced a deterministic planning result of **100,093 / 565,652 exact E3
PCs (17.695155%)**: 4,861 FMOD and 95,232 MBExp. This is not yet a final v12
publication because ordinary-250 and Future evidence still need migration to
the latest identity.

- Added exact marginal-mass selection, phased progress/ETA reporting, bounded
  two-entry runtime RAS state, typed Future/runtime-prefix/declared-helper
  boundaries, path-aware entry-anchor recovery, reusable-engine cleanup, and
  sparse writable-ELF global initialization.
- Ordinary-250 original/replay evidence is byte-identical under v8 and promotes
  186/250 FMOD plus 227/250 MBExp, producing the 100,093-PC planning result.
- Final lower-tier v12/v8 replay closes every path-generation gap: MBExp is
  69/69 with 4,356/4,356 cases passing; FMOD is 53/54, with only record 11,532's
  12 genuine CPSR carry-semantics disagreements remaining.
- Four v12 lower-tier campaign directories validate across 62,382 indexed
  records; all 28 Milestone R tests, compilation, and `git diff --check` pass.
- Helper, RAS, and runtime-prefix canaries remain deterministic but
  blocker-dominated, so they were preserved instead of scaled or filtered.

The next step is the NS4 architectural leap: sound subfragment verification,
independent paired exits, directed state synthesis, and unified typed runtime
contracts, targeting at least 50% exact E3 coverage.

## 2026-08-11 — Milestone R identity-bound E3 projection and campaigns

Completed the planned v3 E3 contract and its final v6 evidence regeneration:

- Added exact boundary projection for integer NZCV, path-aware FPSCR.NZCV,
  FPCR/FPSR, and live vector state. Added identity-bound decoded fault
  scenarios, deterministic state materialization, marginal unique-source
  selection, and a lightweight fault reachability probe. No record-specific
  projection exception is present.
- Re-established all 68 previous promotions under the frozen v6 fault suite.
  The MBExp projection trio passes 135/135; FMOD 11,765 passes 54/54 and visits
  all nine decoded sites; MBExp 486 passes 51/51 and honestly remains E2 only
  because required static path outcomes are unvisited.
- Final merged v6 campaigns promote 48/54 FMOD and 67/69 MBExp records. Exact
  E3 unique-source coverage is 3,557 / 44,191 (8.049150%) for FMOD and
  59,089 / 521,461 (11.331432%) for MBExp: 62,646 / 565,652 combined
  (11.075007%). E2 remains 565,652 / 565,652. The exact E3 gap is 503,006
  instructions, or 474,724 to the 95% target. E4 remains unclaimed.
- Six final/replay campaign pairs are byte-identical across all 66 retained
  artifacts. Formal validation recomputed 44,793 indexed record identities
  across 14 campaign/merge directories. Coverage and frequency regeneration
  is also byte-identical.
- Published a corpus-backed Phase 1 report over all 667 FMOD and 2,456 MBExp
  binding profiles. It proves the projection behavior through real v6
  campaigns while keeping all four trailing binding words explicitly unknown
  and unused.
- Final verification passes: 25/25 focused Milestone R tests, 241/241 total
  Python tests, dashboard browser-state tests, `compileall`, report identity
  recomputation, and `git diff --check`.

Retained reports:

- `reports/milestone-r-e2-e3-coverage-v3-20260811.json`
- `reports/milestone-r-e3-v3-determinism-20260811.json`
- `reports/milestone-r-e3-v3-artifact-validation-20260811.json`
- `reports/milestone-r-phase1-binding-semantics-20260811.json`

The next compatibility leap should target runtime-private entry state and typed
runtime/dynamic exits, which dominate the remaining record reasons, rather
than spending another session polishing already proven projection semantics.

## 2026-08-09 — Milestone Q graph coverage and Milestone R runtime foundation

Implemented the first generic Mproj-backed compatibility path after Milestone
T:

- Added `MprojFragmentIR` schema 1 and normalized every active real fragment
  and Future. The generic Capstone AArch64 structural backend records register,
  flag, memory, control-flow, trap, runtime, binding, source-span, metadata,
  fault, stack/RAS, and Future evidence without an ARM-idiom whitelist.
- FMOD has 16,889 records: 16,602 E1 and 287 E0. MBExp has 49,453: 47,832 E1
  and 1,621 E0. Exact backend defects remain visible rather than gaining an
  admission exception.
- Joined graph records to unique planned source-instruction mass. FMOD has
  43,399 / 44,191 E1 runtime-assisted path instructions (98.207780%); MBExp has
  508,405 / 521,461 (97.496265%). The reports exclude 283 / 11,676 E0-path
  instructions and 509 / 1,380 unresolved-Future-path instructions. The 95%
  target is met at E1 only; E3 and E4 are zero.
- Published separate per-record static mass and graph fan-in/fan-out overlays.
  Controlled-run frequency is explicitly `not_measured` and remains Q work.

Implemented the initial R runtime foundation:

- Proved the pinned shipped AArch64 v2.1.0 runtime against a deterministic
  static ARM32 write/exit oracle. It loaded the exact paired cache and produced
  byte-identical reports across reruns. The baseline ID is
  `a8943fac...f349289`; the host oracle does not claim kernel compatibility
  ioctl or Android lifecycle coverage.
- Added exact dispatch keyed by canonical guest PC, ARM/Thumb state, and binding
  index. The real tables contain 16,782 / 48,358 active fragment targets and
  107 / 1,095 Futures. Every target is artifact-relative and hash-bound.
- Future resolution prefers an existing exact cached target, otherwise requires
  a declared translator/emulator fallback bound to the request and caches only
  validated targets. It cannot return an unchecked native address.
- Added explicit entry/exit state for r0-r14, CPSR/FPSCR/vector state, bounded
  memory, guest stack, RAS, TLS/signals/callbacks, and fault restart. State and
  transitions are bound to the dispatcher/target identities.
- Added replayable differential cases and exact matched-exit comparison. A
  negative mutation test proves a changed register fails with a stable reason.
  Actual ARM/AArch64 emulator runners, native state materialization, generated
  state/path campaigns, and Android scenarios remain open, so no E3 promotion
  is claimed.

Validation: 226/226 Python tests, the dashboard browser-state test,
`compileall`, and `git diff --check` pass.

Retained reports:

- `reports/milestone-r-runtime-baseline-20260809.json`
- `reports/milestone-r-dispatcher-libfmodex-20260809.json`
- `reports/milestone-r-dispatcher-libMBExpMobile-20260809.json`
- `reports/milestone-r-runtime-state-libfmodex-20260809.json`
- `reports/milestone-r-runtime-state-libMBExpMobile-20260809.json`
- `reports/milestone-r-differential-libfmodex-20260809.json`
- `reports/milestone-r-differential-libMBExpMobile-20260809.json`
- `reports/milestone-q-fragment-ir-libfmodex-20260809.json`
- `reports/milestone-q-fragment-ir-libMBExpMobile-20260809.json`
- `reports/milestone-q-source-coverage-libfmodex-20260809.json`
- `reports/milestone-q-source-coverage-libMBExpMobile-20260809.json`

## 2026-08-09 — Milestone T closed: deterministic, resumable, and scalable

Milestone T is complete.

- Replaced Capstone operand-object `repr()` fallback text with stable structural
  records. The real FMOD WMMX `ldc2`/coprocessor operands no longer contain
  process addresses. Scan schema 20 and decoder contract 3 include the stable
  operand-serialization policy.
- Exact rules-only terminal manifests now resume for `unsupported`,
  `unsupported_layout`, and `translation_failed`. Provider/LLM failures remain
  retryable and `--force` bypasses every terminal cache. A warm FMOD run reused
  1,004 translation decisions and MBExp reused 963 without changing output.
- Replaced quadratic same-global/allocation/copy similarity pairs with a
  deterministic spanning-star representation and indexed cluster-edge lookup.
  On the retained real artifacts, MBExp layout evidence fell from 19,321 to
  4,415 edges and FMOD from 930 to 439 without changing family membership,
  functions, plans, verified output, or blockers. Analysis contract 2 makes the
  representation part of checkpoint identity.

Final T gates:

- Real current-contract one/four-worker comparison: all selected semantic files
  and the complete shard/generated/manifest/object trees are identical for both
  libraries. FMOD identity is `039acd7f...5bb9a87`; MBExp is
  `d8967551...3c3429`. Blocker digests remain
  `f07a53d5...9740e84` and `0e454547...68bdb53`. Only the raw
  `partial-translation-report.json` hash differs because that report embeds the
  absolute j1/j4 output root. The 930 MiB temporary j1 tree was deleted after
  its compact report was published.
- Doubled synthetic corpus: 2,048 functions used 916.325 ms CPU and
  154,828,800 bytes peak RSS; 4,096 used 1,797.731 ms and 285,466,624 bytes.
  Growth is 1.961892x CPU and 1.843757x RSS, below the 2.3x limits, and the
  2,048-function semantic prefix digest matches exactly.
- Final warm real two-library process: FMOD took 7,997.453 ms CPU / 8,909.511
  ms wall and reached 229,978,112 bytes. After MBExp, the process took
  68,387.885 ms CPU / 71,250.994 ms wall for that library and peaked at
  1,435,578,368 bytes (1.337 GiB), below 1.5 GiB. Every pre/post semantic
  artifact identity matches.
- Original cold four-worker measurements remain recorded independently of
  resume: FMOD 39,084.941 ms CPU / 40,069.914 ms wall / 601,870,336 bytes peak
  RSS; MBExp 251,358.960 ms / 252,467.045 ms / 4,341,690,368 bytes. The cold
  decode working set remains large but bounded on this host; warm iteration
  meets the milestone limit.

Final rules-only coverage with and without Mproj cache import:

| Library | Cache | Accepted | Physical / unique instructions | Rejected | Exact / total bytes | Rejected / unowned bytes | Verified objects / instructions | Native instruction coverage | Blockers |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | without | 1,452 | 44,476 / 44,164 | 479 | 186,384 / 773,340 | 584,704 / 2,252 | 70 / 179 | 0.405307% | 1,168 |
| `libfmodex.so` | with | 1,453 | 44,503 / 44,191 | 478 | 186,492 / 773,340 | 584,596 / 2,252 | 70 / 179 | 0.405060% | 1,167 |
| `libMBExpMobile.so` | without | 4,149 | 520,977 / 520,977 | 1,322 | 2,156,646 / 3,476,756 | 1,319,808 / 302 | 45 / 84 | 0.016124% | 5,739 |
| `libMBExpMobile.so` | with | 4,164 | 521,461 / 521,461 | 1,308 | 2,158,094 / 3,476,756 | 1,318,360 / 302 | 45 / 84 | 0.016109% | 5,735 |

Mproj accounts for all 16,782 FMOD and 48,358 MBExp active fragment records;
107 and 1,095 Futures remain excluded, and MBExp's two-record ARM/Thumb conflict
remains explicit. That is essentially complete parsing/accounting of these
caches, not full native import: this standalone route consumes only hash-bound
guest-PC ISA-state evidence. It does not execute cached AArch64 bodies or
Futures. Mproj therefore recovers front-end boundaries but adds zero verified
native instructions; across the cached pair, verified native coverage is only
263 / 565,652 unique planned instructions (0.046495%).

Validation: 216/216 Python tests, dashboard browser-state tests, `compileall`,
and `git diff --check` pass. The final partial artifact trees contain no `.so`.
Retained artifacts and reports:

- `armport-workspace/runs/milestone-t-final-mproj-j4-20260809/`
- `reports/milestone-t-real-j1-j4-determinism-final-20260809.json`
- `reports/milestone-t-doubled-corpus-20260809.json`
- `reports/milestone-t-warm-two-library-final-20260809.json`

Roadmap decision after T: Mproj is the required near-term compatibility
producer, with at least 95% actual executable source-instruction coverage as
the target. Q-S now define a generic `MprojFragmentIR`, E0-E4 certainty tiers,
independent static/dynamic frequency measurements, a cache-backed dispatcher,
dynamic Future resolution, and reproducible ARM-versus-AArch64 boundary-state
differential emulation. This replaces per-instruction/subcase parser growth as
the main strategy. A future Mproj-free ARM lifter will emit the same
producer-neutral fragment contract and reuse the dispatcher, validator,
reports, and release gates.

## 2026-08-09 — Milestone T real Mproj coverage and shard handoff

Completed Mproj cache coverage:

- The native v2.1.0 pretranslator produced hash-bound caches for the real APK
  pair. FMOD reconciles all 16,782 active fragments into 16,779 state entries;
  107 Futures are excluded. MBExp reconciles all 48,358 active fragments:
  48,356 become state entries, while two opposite-mode records at
  `.text+0x2fc730` are one explicit ARM/Thumb conflict; 1,095 Futures are
  excluded. Both artifacts set `all_active_fragments_accounted=true` and bind
  the active/accounted index sets to the same digest.
- The real MBExp cache exposed one producer-valid shared AArch64 code start for
  two indexed fragments. Parser v7 accepts only fragment/fragment code aliases,
  gives both the same bounded bytes, and still rejects any collision involving
  a Future. Evidence now reports shared-code aliases, superseded records, and a
  closed admitted/rejected/Future accounting invariant.
- Building state evidence no longer re-hashes the source once per cache entry;
  the paired evidence build fell to about 1.6 seconds. A rules-only route no
  longer constructs or injects the heavy Mproj native engine; it consumes only
  the pre-scan state contract unless `mproj` is actually in the route.

Rules-only coverage with and without Mproj cache import:

| Library | Cache | Accepted | Physical / unique instructions | Rejected | Exact / total bytes | Rejected / unowned bytes | Verified objects / instructions | Blockers |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | without | 1,452 | 44,476 / 44,164 | 479 | 186,384 / 773,340 | 584,704 / 2,252 | 70 / 179 | 1,168 |
| `libfmodex.so` | with | 1,453 | 44,503 / 44,191 | 478 | 186,492 / 773,340 | 584,596 / 2,252 | 70 / 179 | 1,167 |
| `libMBExpMobile.so` | without | 4,149 | 520,977 / 520,977 | 1,322 | 2,156,646 / 3,476,756 | 1,319,808 / 302 | 45 / 84 | 5,739 |
| `libMBExpMobile.so` | with | 4,164 | 521,461 / 521,461 | 1,308 | 2,158,094 / 3,476,756 | 1,318,360 / 302 | 45 / 84 | 5,735 |

The cache therefore recovers one FMOD function / 27 instructions / 108 exact
bytes and 15 MBExp functions / 484 instructions / 1,448 exact bytes. This is
front-end coverage, not a native-coverage claim: verified output is unchanged.
The cold four-worker cached runs took 42.4 s / 602 MB for FMOD and 265.5 s /
4.35 GB for MBExp. Neither partial run emitted a shared-object file.

Shard work implemented but not yet checked off:

- Scan, analysis, and final translation decisions now publish 16 fixed
  `sha256(function_id) mod 16` shards. Worker count is excluded from identity;
  each shard has a content-addressed checkpoint, packet streams are forced into
  canonical function-ID order, scan state is published before analysis for
  interrupted-run resume, and `function-shards.json` binds the three canonical
  merge digests. A fixture proves one/four-worker equality and rebuilding only
  one deleted shard; 211/211 Python tests pass.
- The real one/four comparison found an older nondeterminism outside the shard
  layer: unsupported Capstone ARM operands are serialized with `repr(op)`, so
  FMOD's WMMX `ldc2` packet contains process addresses and changes its packet
  and shard digest. MBExp packet/analysis/entry/ownership/plan/blocker digests
  match. Its one-worker publication then ran out of disk after verification,
  so its final coverage comparison is incomplete. Fix the operand serializer
  to a structural stable value, reuse terminal failure manifests on resume,
  rerun the real one/four comparison, then run doubled-corpus/warm checks.

Artifacts: the completed four-worker pair is under
`armport-workspace/runs/milestone-t-final-mproj-j4-20260809/`; the interrupted
one-worker pair is under `milestone-t-final-mproj-j1-20260809/`. The two caches
remain under `milestone-t-mproj-state-20260809/*/mproj-cache/`. Redundant
intermediate pipeline artifacts in that cache directory were removed to free
space; only the caches were retained.

## 2026-08-09 — Milestone T optional Mproj guest-PC ISA-state bridge

Implemented:

- Added a separate `mproj-isa-state.json` contract before extraction. It first
  validates the MX64/v15 cache against the source library's strongest recorded
  identity, then maps only currently indexed fragment guest IDs to exact
  executable ELF section/offset identities. Futures and cached AArch64 code are
  explicitly not ISA-state evidence.
- Extraction may consume a cache state only for an independently recovered
  exact entry boundary. A cache fragment cannot seed a function or interior
  entry. The source hash, cache hash, guest IDs, fragment/binding indices,
  section/offset, ARM/Thumb bit, per-entry digest, and whole evidence digest are
  carried into the entry-mode and ownership proofs.
- Absence leaves an EHABI-only entry quarantined, while disagreement with an
  ELF symbol, mapping symbol, relocation, or incoming interworking edge adds an
  explicit state conflict and rejects the candidate before Capstone. Successful
  decoding remains diagnostic rather than ISA-state evidence.
- Scan schema 18, decoder contract 2, independent ISA-state proof v3, and entry
  evidence schema 6 prevent older cached interpretations from masking the new
  contract. Pretranslator execution now happens before scan when requested and
  is reused by the later Mproj translation adapter instead of being run twice.

Validation before the requested session break: 95 focused Python tests
(`test_milestone_k`, `test_extract`, `test_analyze_layout`, and `test_pipeline`),
`py_compile`, and `git diff --check` pass. Positive, absent-evidence,
state-disagreement, and non-seeding fixtures pass. The required real paired
FMOD/MBExp run and full-suite validation were deliberately left for the next
session, so no coverage delta is claimed here.

## 2026-08-09 — Milestone T rebuildable entry and fragment identities

Implemented:

- Proved old-A32 call and AAPCS-transparent tail targets may now become typed
  entries inside an existing sized owner. The pre-ownership safeguard that
  discarded those exact interior entries has been removed; stateful/cold tail
  evidence is still not promoted.
- An entry that lies in a wrapper's shared suffix is mapped to the identical
  instruction boundary in the canonical owner. The donor entry, canonical
  symbol, source offsets, and shared-suffix proof are hash-bound, and object
  verification checks the entry only in the canonical body. This initially
  exposed and then fixed a real `__aeabi_ul2f` plan mismatch without accepting
  a verified regression.
- Anonymous call labels now converge on the same deterministic `hidden_*`
  section/offset identity used by entry evidence. MBExp's 215 references to one
  legacy helper no longer use an orphan `sub_text_337200` name; they point to
  its exact rejected entry record, including the independently proved ARM state
  and its later embedded-data failure.
- Non-transparent tail targets remain non-callable `stateful_code_fragment`
  evidence, but now carry the same stable section/offset identity used by every
  referring instruction. The final paired scan has zero `sub_*` calls and no
  fragment record without an identity: 22 FMOD edges / 17 identities and 252
  MBExp edges / seven identities.

Paired rules-only checkpoint, relative to rule v19:

| Library | Accepted functions | Extracted / unique planned instructions | Rejected candidates | Exact-owned executable bytes | Rejected bytes | Unowned bytes | Verified objects / instructions | Module blockers |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | 1,452 | 44,476 / 44,164 | 479 | 186,384 / 773,340 (24.101%) | 584,704 | 2,252 | 70 / 179 (0.4053% of unique planned) | 1,168 |
| `libMBExpMobile.so` | 4,149 | 520,977 / 520,977 | 1,322 | 2,156,646 / 3,476,756 (62.030%) | 1,319,808 | 302 | 45 / 84 (0.0161%) | 5,739 |

FMOD gains two functions, 57 instructions, and 228 exact-owned bytes; rejected
bytes fall by 120 and unowned bytes by 108. Two anonymous call edges acquire
typed entries. MBExp's accepted and exact-byte census is unchanged, but all 215
orphan call labels now match one explicit rejected identity. Each library gains
one newly visible `REQUIRED_FUNCTION_DECODE_FAILED` blocker; neither loses a
verified object or instruction. Stateful fragments remain closed to native
entry lowering until their incoming state is proved, but their identities are
now complete and non-ambiguous.

Validation: 205 Python tests, dashboard browser-state tests, `py_compile`, and
`git diff --check` pass. Neither partial run emitted a `.so`. Paired artifacts
are under
`armport-workspace/runs/milestone-t-fragment-identities-20260809/`.

## 2026-08-09 — Milestone T exact LDM return proof (rule v19)

Implemented:

- `LDMIA sp!, {pc}` is now an exact single-slot stack-return family with typed
  extraction evidence, condition/fallthrough state, proof-bound AArch64
  lowering, and object verification. A missing writeback or changed addressing
  proof fails closed.
- The extractor no longer treats arbitrary `LDM ... {pc}` as a return. This
  correctly quarantines FMOD's five-instruction `restore_core_regs` runtime
  context transfer, which restores several registers and transfers through PC
  without the ordinary stack-return contract. It belongs to Milestone V.

Paired rules-only checkpoint, relative to rule v18:

| Library | Accepted functions | Extracted / unique planned instructions | Rejected candidates | Exact-owned executable bytes | Rejected bytes | Unowned bytes | Verified objects / instructions | Module blockers |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | 1,450 | 44,419 / 44,107 | 478 | 186,156 / 773,340 (24.072%) | 584,824 | 2,360 | 70 / 179 (0.4058% of unique planned) | 1,167 |
| `libMBExpMobile.so` | 4,149 | 520,977 / 520,977 | 1,321 | 2,156,646 / 3,476,756 (62.030%) | 1,319,808 | 302 | 45 / 84 (0.0161%) | 5,738 |

FMOD changes by -1 accepted function, -5 physical/unique instructions, +1
rejected candidate, and 20 bytes moved from exact-owned to rejected. One alias
whose primary was that runtime helper moves back to unresolved, accounting for
part of the six-blocker increase. There is no verified-object or instruction
loss. MBExp is byte-for-byte unchanged at the reported census level. This is a
trust-boundary correction, not a coverage gain.

Validation: 204 Python tests, dashboard browser-state tests, `py_compile`, and
`git diff --check` pass. Both runs remain `partial_translation` results and
emitted no `.so`. Artifacts are under
`armport-workspace/runs/milestone-t-v19-20260809/`.

## 2026-08-09 — Milestone T stateful joins and exact aliases (rule v18)

Implemented:

- The final FMOD shared-tail group now has one typed native lowering. The
  `__aeabi_ul2f` prefix branches to a hidden stateful join inside
  `__aeabi_l2f`; exact CFG liveness records the incoming registers, and object
  verification checks the join as an interior `STT_NOTYPE` label instead of
  incorrectly assuming a clean AAPCS function entry.
- Same-address ELF function aliases now share one native body and exact
  section/start/size metadata. Supported aliases satisfy extraction and module
  reconstruction without duplicating code; aliases whose primary body was not
  accepted remain explicit blockers.
- Capstone register-controlled ARM shifts now retain the architectural shift
  register instead of a backend numeric ID. Rule v18 implements the bounded
  A32 shift-count and carry/flag semantics used by the recovered helpers. Its
  scratch allocation also avoids both Android's reserved `x18` and the mapped
  A32 `ip` register.

Paired rules-only checkpoint, relative to the decoder-contract baseline:

| Library | Accepted functions | Extracted / unique planned instructions | Rejected candidates | Exact-owned executable bytes | Rejected bytes | Unowned bytes | Verified objects / instructions | Module blockers |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | 1,451 | 44,424 / 44,112 | 477 | 186,176 / 773,340 (24.074%) | 584,804 | 2,360 | 70 / 179 (0.4058% of unique planned) | 1,161 |
| `libMBExpMobile.so` | 4,149 | 520,977 / 520,977 | 1,321 | 2,156,646 / 3,476,756 (62.030%) | 1,319,808 | 302 | 45 / 84 (0.0161%) | 5,738 |

FMOD gains four verified objects and 50 verified instructions with no loss;
the new objects are `__aeabi_l2f`, `__aeabi_ul2f`, `__ashrdi3`, and one hidden
function. Its unique denominator drops by 31 because the final shared suffix is
credited once. Exact aliases close 30 of 37 FMOD groups and all 64 MBExp groups
whose bodies were accepted, reducing module blockers by 113 and 191
respectively. The remaining FMOD alias groups have no accepted primary body;
MBExp retains two alias diagnostics for unsupported export policy rather than
ownership duplication.

Validation: 201 Python tests, dashboard browser-state tests, `py_compile`, and
`git diff --check` pass. Both runs remain honest `partial_translation` results
and emitted no `.so`. Artifacts are under
`armport-workspace/runs/milestone-t-v18-20260809/`.

## 2026-08-09 — Milestone T decoder trust-boundary hardening

Implemented:

- ARM32 extraction now rejects an unknown ARM/Thumb state before Capstone;
  successful decoding is diagnostic, not ISA-state evidence. Every primary,
  alternate, mapping-symbol, and CFG entry is checked for the selected ISA's
  alignment before decoding, and code mappings must resolve to recovered
  instruction boundaries.
- Candidates must be inside `SHF_EXECINSTR` sections. Little-endian ELF,
  AEABI CPU/profile/ISA attributes, entry-state sources, code/boundary sources,
  recursive reachability, and disabled skip-data behavior are published in an
  explicit decoder contract. Analysis rejects changed or inconsistent contracts.
- Mproj cache extents and generated AArch64 function/entry symbols now require
  four-byte boundaries before A64 decoding. Both A64 inspectors require
  contiguous four-byte instructions and publish their decode assumptions.
  Scan schema 13 and entry-evidence schema 5 prevent reuse of older inference.

Paired rules-only checkpoint:

| Library | Accepted functions | Extracted / unique planned instructions | Rejected candidates | Exact-owned executable bytes | Rejected bytes | Unowned bytes | Verified objects / instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | 1,451 | 44,424 / 44,143 | 477 | 186,176 / 773,340 (24.074%) | 584,804 | 2,360 | 66 / 129 (0.2922% of unique planned) |
| `libMBExpMobile.so` | 4,149 | 520,977 / 520,977 | 1,321 | 2,156,646 / 3,476,756 (62.030%) | 1,319,808 | 302 | 45 / 84 (0.0161%) |

This intentionally retracts decoder-inferred coverage. Against rule v17, FMOD
quarantines one 27-instruction EHABI-only entry (108 bytes) with no verified
loss. MBExpMobile quarantines 430 functions / 10,182 instructions / 41,380
bytes; three former one-instruction verified objects were EHABI-only entries
whose ARM state was chosen solely because the ARM decode happened to terminate.
No independent symbol, mapping, relocated-pointer, or incoming interworking
edge proves those states, so they cannot remain native evidence.

Validation: 198 Python tests, dashboard browser-state tests, and `git diff
--check` pass. Adversarial tests cover unknown state, misaligned ARM starts,
misaligned mapping symbols, non-executable symbols, misaligned A64 symbols,
Mproj code extents, and decoder-contract tampering. Both real runs remain honest
`partial_translation` results and emitted no `.so`. Artifacts are under
`armport-workspace/runs/milestone-t-decode-contract-20260809/`.

## 2026-08-09 — Milestone T ownership-group native lowering (rule v17)

Implemented:

- Added a hash-bound native ownership plan that consumes the executable ledger,
  credits overlapped instructions once, and lowers only exact contiguous shared
  suffixes with one canonical owner. Wrapper prefixes now end in symbolic
  AArch64 tail branches instead of duplicating the shared body.
- Multi-entry groups now emit one native body with hidden/public `STT_FUNC`
  entry symbols at proved instruction boundaries. Object verification starts a
  clean ABI path at every emitted entry and rejects changed plan evidence.
- Code-pointer reconstruction recognizes exact interior entries, preferring a
  canonical primary symbol when an overlapping owner starts at that address.
  Rule v17 and scan schema 12 bind cached output to the new contract.

Paired rules-only checkpoint:

| Library | Accepted functions | Extracted / unique planned instructions | Rejected candidates | Exact-owned executable bytes | Rejected bytes | Unowned bytes | Verified objects / instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | 1,452 | 44,451 / 44,170 | 476 | 186,284 / 773,340 (24.088%) | 584,696 | 2,360 | 66 / 129 (0.2921% of unique planned) |
| `libMBExpMobile.so` | 4,579 | 531,159 / 531,159 | 900 | 2,198,026 / 3,476,756 (63.221%) | 1,278,428 | 302 | 48 / 87 (0.0164%) |

Against v16, FMOD is +4 verified objects, +13 verified instructions, and -8
module blockers, with no extraction or ownership-denominator change and no lost
verified object. Its translation denominator is 281 instructions smaller
because shared physical instructions are no longer credited through both
owners. MBExpMobile is unchanged and has no overlapping ownership groups.

FMOD now has exact native plans for all four multi-entry groups and four of five
shared-tail groups. The residual `__aeabi_ul2f` / `__aeabi_l2f` group enters a
stateful internal join rather than the canonical AAPCS entry and remains closed
until one group object can verify that incoming register-state contract.

Validation: 194 Python tests pass, including real AArch64 object checks and a
proof-tampering near miss. Both corpus runs remain honest
`partial_translation` results; no `.so`, pre-release output, or APK was emitted.
Artifacts are under `armport-workspace/runs/milestone-t-v17-20260809/`.

## 2026-08-03 — Milestone T entry/return closure and rule v16

Implemented:

- Added typed external direct-tail evidence. Whole-candidate transparent tails
  may seed ownership gaps; canonical balanced frame epilogues are proved
  separately, while interior targets remain shared/cold evidence and cannot
  split an existing owner.
- Added a bounded old-A32 `MOV lr, pc; B target` call family. It requires an
  independently reachable continuation or a matching entry-save/immediate
  stack-return envelope. Inline-data and owner-boundary lookalikes remain
  non-call evidence; this guard restored the full MBExp extraction census after
  an adversarial corpus regression.
- Rule engine v16 adds guarded predicated scalar/memory operations, predicated
  `MOVW`/`MOVT`, flag-neutral provenance walks, exact observed `ADDS`/`SUBS`
  NZCV, dominating frames with multiple exits, conditional `POP {...,pc}`, and
  conditional `BX lr`, with focused positive and near-miss coverage.
- Scan/run/entry-evidence schemas were advanced so older cached interpretations
  cannot mask the new ownership and edge contracts.

Paired rules-only checkpoint:

| Library | Accepted functions | Source instructions | Rejected candidates | Exact-owned executable bytes | Rejected bytes | Unowned bytes | Verified objects / instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | 1,452 | 44,451 | 476 | 186,284 / 773,340 (24.088%) | 584,696 | 2,360 | 62 / 116 (0.2610%) |
| `libMBExpMobile.so` | 4,579 | 531,159 | 900 | 2,198,026 / 3,476,756 (63.221%) | 1,278,428 | 302 | 48 / 87 (0.0164%) |

Against the preceding ownership checkpoint, FMOD is +35 functions, +1,080
instructions, +4,500 exact-owned bytes, -4,500 rejected bytes, +1 verified
object, +4 verified instructions, and -24 module blockers. MBExpMobile is +2
functions, +50 instructions, +200 exact-owned bytes, -1 rejected candidate,
200 fewer rejected bytes, and -3 module blockers; verified native coverage is
unchanged. The exact edge census contains 100 FMOD and 408 MBExp direct-tail
records plus 39 bounded MBExp old-A32 call records.

Validation: 192 Python tests and the dashboard browser-state test pass. Both
real runs remain honest `partial_translation` results: no `.so`, pre-release
result, or APK was emitted. Artifacts are under
`armport-workspace/runs/milestone-t-v16-20260803/`.

## 2026-08-02 — Milestone T ownership checkpoint

Implemented:

- Added deterministic `executable-ownership.json` publication. It partitions
  every executable byte into proved instruction/data/alignment, linker-owned,
  shared-tail, rejected, ambiguous, or unowned ranges and counts overlaps once.
- Interior symbol, relocation, and direct-call entries now form one decoded
  multi-entry group instead of being discarded or translated as overlapping
  functions. Conflicting ISA-state evidence still rejects the group.
- Module eligibility consumes the ledger and reports bounded ownership
  summaries. Shared-tail and multi-entry native lowering remain fail-closed.
- Added exact conditional post-indexed stack-return evidence and deterministic
  AArch64 lowering with a proof-tampering near miss. Rule engine version is v7.
- Added the ROADMAP requirement to rerun and report both real APK libraries
  after every substantial Milestone T compatibility slice.

Paired rules-only checkpoint:

| Library | Accepted functions | Source instructions | Rejected candidates | Exact-owned executable bytes | Rejected bytes | Unowned bytes | Verified objects / instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libfmodex.so` | 1,417 | 43,371 | 474 | 181,784 / 773,340 (23.506%) | 589,196 | 2,360 | 61 / 112 (0.2582%) |
| `libMBExpMobile.so` | 4,577 | 531,109 | 901 | 2,197,826 / 3,476,756 (63.215%) | 1,278,628 | 302 | 48 / 87 (0.0164%) |

Against the preceding ROADMAP checkpoint, FMOD is +1 function, +35 source
instructions, and -7 rejected candidates; verified native coverage is unchanged.
MBExpMobile is +13 functions and +7,858 source instructions; its current
rules-only result is +35 verified objects and +60 verified instructions versus
the earlier recorded 13 / 27 result. These are partial-translation diagnostics:
neither run linked a `.so` or passed a release gate.

Artifacts are under
`armport-workspace/runs/milestone-t-ownership-20260802/`.
# 2026-09-10: MBExp FP semantic-preflight repair checkpoint (v8 failure bundle)

The official v8 integration namespace
`armport-workspace/runs/ns4-e3-mbexp-fp-semantics-integration-v8-20260910`
passed freeze, prioritize, static-plan, and the required state-delta-before-
execution gate. Semantic preflight then failed and stopped: 2,820/2,876 units
and 6,704/7,071 exact marginal PCs (94.808372%) were promoted. No canary,
full campaign, replay, acceptance, or coverage regeneration ran. The last
validated integration receipt is state-delta; semantic preflight is the next
unresolved gate. The original bounded 47-unit/260-PC diagnostic is retained at
`/tmp/mbexp-v8-differential-diagnostic-v2-inputs` and
`/tmp/mbexp-v8-differential-diagnostic-v2-run`.

The first repair addressed the repair-plan construction and boundary-
projection contract for SMLABB. Supported VFP/NEON operations other than VMRS
are now classified through the existing FP opcode boundary as CPSR.NZCV-
neutral. Legacy immutable units can recover the existing sticky-Q x19 contract
only from their exact cache slice, with matching cache/runtime/owner
provenance and a one-to-one source-SMLABB to native `adds; csinc` chain. The
backend version advanced to v105; prior cache and unit identities were not
rewritten. Standalone plan/contract tests, unsupported VMRS/source-count near
misses, py_compile, and diff checks passed. The production two-unit campaign at
`/tmp/mbexp-smlabb-repair-v2-run` passed 5/5 exact PCs, using two workers, full
artifacts, fresh execution, the production source/cache/runtime, and the
standard 10,000-instruction limit. Forward took 3.280 seconds and peak memory
was about 0.30 GiB per shard. Game impact remains unmeasured.

A fresh 47-unit diagnostic at
`/tmp/mbexp-v8-differential-diagnostic-v3-run` stopped at its forward gate as
required. It improved from 0/260 to 35/260 exact PCs (13.461538%) and promoted
five complete units. The CPSR mismatch class disappeared. Forward took 19.840
seconds and peak memory was about 0.82 GiB per shard. Residual evidence contains
352 differential mismatches across 42 units/225 PCs plus 15 execution errors:
GPR r0 105, r2 73, r1 56, r7 34, r6 24, r3 14, r5 14, r4 7, fault 11,
memory 9, and vector state 5. Execution errors remain eight directed-CFG edge,
four fault-address, and three memory-predicate failures.

The second repair scoped internal PC-base affine recovery to the immutable unit
cache range. The prior whole-fragment scan mixed unrelated earlier PC-relative
materializations into the candidate list. Direct inspection showed unit-scoped
recovery derives the common expected base, while whole-fragment recovery either
failed or returned a wrong base. The focused production cohort at
`/tmp/mbexp-pc-repair-v1-run` contained 21 units/141 exact PCs and stopped at
90/141 (63.829787%). Forward took 9.034 seconds with four workers and peak
memory about 0.47 GiB per shard. This is a partial repair, not qualification.
Before another rerun, use that run's bounded failure bundle to separate units
fixed by scoped recovery from remaining failures and revise the theory. Add a
focused positive regression with an unrelated preceding PC chain and an
ambiguous in-range near miss; this test was not completed before the handoff.

Remaining known general shapes are unmatched trailing native scalar writes,
stale block-transfer event pairing (owners 14905 and 38082), and one structure-
store vector projection mismatch (owner 17982). Explicit preflight failures
also include directed fault-state load-value relocation, predicated VSTR
guards, directed CFG recipes, and one stack-growth case. Continue only this
campaign family. Do not resume the failed v8 namespace. After all bounded
repairs pass, rebuild/freeze a new cohort, run state-delta and then official
semantic preflight, qualify canaries through the configured adapters, and only
then proceed to the full campaign, reverse/determinism, separate identity-bound
acceptance, and coverage regeneration.

# 2026-09-10: MBExp FP semantic-preflight v10 freshness stop

The v10 read-only integration plan passed with 2,871 statically admitted units,
four replacements, and 7,064/7,064 exact marginal PCs. The official namespace
`armport-workspace/runs/ns4-e3-mbexp-fp-semantics-integration-v10-20260910-r2`
then passed freeze, prioritize, static-plan, and state-delta. Semantic preflight
stopped before execution because its shared result cache contained one exact
current-plan result among the 2,871 units that require fresh execution. The
affected cohort therefore admitted 2,870/2,871 fresh units; repair execution was
0/7,064 exact PCs because the precondition failed. No canary, campaign, replay,
acceptance, or coverage regeneration ran.

The one exact hit is owner 3212, a 13-PC unit with no fault obligation. Its cache
record validates, so it must remain intact. A later repaired campaign should use
a new empty mutable cache namespace while preserving the shared content-addressed
cache. Focused regressions now cover exact loaded-CMP branch preservation in the
joint fault solver and inclusion of persisted per-load entry equations in the
state-delta audit; both pass.

# 2026-09-10: MBExp FP semantic-preflight v11 directed-edge stop

The v11 repair changed only the campaign label and mutable result-cache path,
leaving the frozen 2,871-unit/7,064-PC cohort and four replacement selectors
unchanged. The required read-only preview passed, and the official namespace
`armport-workspace/runs/ns4-e3-mbexp-fp-semantics-integration-v11-20260910`
passed freeze, prioritize, static-plan, and state-delta. Its fresh cache was
empty at preflight admission, resolving the v10 freshness failure without
altering the existing shared content-addressed cache.

Semantic preflight then stopped at its forward exact-PC gate. It promoted
2,869/2,871 units and 7,030/7,064 exact PCs (99.518686%). Owner 5042 accounts
for 8 residual PCs and owner 10567 for 26; both failed with
`MPROJ_CFG_EDGE_NOT_REACHED_BY_DIRECTED_RECIPE`. There were exactly two
execution errors. No canary, full campaign, reverse replay, acceptance, or
coverage regeneration ran. Diagnose and repair these two general directed-CFG
execution shapes before declaring another statically frozen campaign.

# 2026-09-10: Exact predicate/cache guard repair and v12 checkpoint

The directed-CFG repair now pairs predicated ARM operations with native cache
branches through the nearest exact CMP register/immediate or register/register
guard. It preserves repeated predicated operations sharing one flag generation,
skips neighboring predicates lowered branchlessly, and fails closed when known
source/cache compare signatures disagree or a predicated flag writer makes the
next guard conditional. Units using this proof receive the v9 CFG execution
component; other units retain the v8 component, so the plan impact remains
statically scoped. The focused regression includes the repeated-guard case and
an unsupported mismatched-register near miss.

The repaired owner-5042/owner-10567 production cohort passed 34/34 exact PCs,
reverse replay, and byte-identical deterministic merge at
`/tmp/mbexp-v12-directed-owners-run-v2`. The v12 official namespace then passed
freeze, prioritize, static-plan, state-delta, and complete semantic preflight:
2,871/2,871 units and 7,064/7,064 exact PCs, including fresh execution,
production-shape equivalence, order invariance, and deterministic cache replay.
Canary freeze stopped before execution because the globally stale baseline plan
index classified every candidate as affected, leaving 29 required feature
controls unavailable inside the frozen cohort. No canary execution, full
campaign, acceptance, or coverage regeneration ran. The next campaign must
compare against the frozen pre-repair v11 plans so the scoped v9 component marks
only materially affected predicate/cache units and leaves eligible v8 controls.
## 2026-09-24: MBExp final discovery edit checkpoint

The last discovery edit is in `armport-workspace/runs/static-discovery-mbexp-scan-v9-20260924/`.
It adds bounded A32 relative-offset dispatch recovery, continues collecting
independent sibling paths after a rejected path, tracks exact register-relative
literal addresses, propagates state from direct branches into already known
entries, and validates matching GCC 4.8 ARM runtime objects by replaying their
immutable bytes and relocations. The runtime archive supplied 696 validated
object correspondences and resolved 173 previously unknown entry states.

The v9 scan has 4,557 accepted and 918 rejected candidates, with zero accepted
regressions against v4. Unknown ISA-state candidates fell from 788 to 609.
Executable ownership improved to 2,529,216 proved instruction bytes,
125,496 proved data bytes, 282 alignment bytes, 817,036 rejected bytes, and
242 unowned bytes. The ownership gate is still incomplete. The focused
extraction/runtime/discovery checkpoint passes 65 tests.

Remaining work is the documented closure gate: recover the 609 unknown states
using independently validated evidence, resolve the 289 ARM and 20 Thumb
known-state rejection frontier, classify the 242 unowned bytes, and require
zero rejected, unowned, or ambiguous executable bytes. Then regenerate the
independent decoder evidence for the expanded exact-PC set, run static
reconciliation, and only after its complete denominator passes proceed to
translation or any campaign. The old decoder-consensus artifact remains a
floor and must not be reused as the final denominator.

## 2026-09-24: MBExp unknown-ISA closure ready for v13 regeneration

Status: the source changes are complete and a read-only replay against the
exact v12 frontier resolves all 73/73 unknown-state candidates. No v13 scan has
been generated yet, by request. Therefore the last published artifact remains
`armport-workspace/runs/static-discovery-mbexp-scan-v12-20260924/` with 4,746
accepted functions, 738 rejected candidates, 73 unknown-state candidates
(11,448 bytes), 795,992 rejected executable bytes, and 242 unowned bytes. The
new zero is a pre-regeneration result, not yet a published scan claim.

The discovery trajectory is now:

| Checkpoint | Unknown-state candidates | Relevant result |
| --- | ---: | --- |
| Initial documented frontier | 788 | 1,286,752 rejected executable bytes |
| v9 | 609 | relocation-aware runtime replay and bounded discovery began recovering stripped entries |
| v12 | 73 | runtime code/EHABI correspondence retained every v11 accepted function and added 79 |
| current read-only replay of the v12 denominator | 0 | 73/73 state gaps resolved; regeneration pending |

The exact v12 residual attribution is:

| Evidence rule | Candidates resolved | Why it is independent state evidence |
| --- | ---: | --- |
| A32 state-preserving direct-branch stub | 49 | An EHABI boundary starts with an unconditional A32 `B` to an independently ARM-proved entry; `BL`, conditional, self, conflicting, and Thumb-target cases fail closed. This covers 42 one-word veneers and seven larger alias/wrapper ranges whose primary entry exits in the first instruction. |
| PC-relative control-target consensus | 18 | At least two distinct raw A32 or Thumb branch/call equations reach independently state-known code in one ISA and none do in the competing ISA. Decode success is never used to choose the mode. |
| Runtime archive leaf backtracking | 2 | A short GNU runtime wrapper's unresolved branch relocation is followed backward to the concrete linked target, whose complete relocation-free body must exactly equal the named GCC 4.8 archive definition. Only then is the caller's original relocation replay admitted. |
| EHABI/Thumb frame correspondence | 3 | The entry's Thumb-1 `PUSH` mask, a matching `POP {...,pc}`, and the independently encoded personality-zero EHABI restoration set must agree exactly. Unsupported unwind operations or any mask/return mismatch fail closed. |
| A32 literal-materializing tail stub | 1 | A PC-relative A32 load/add chain must resolve every trailing literal to allocated non-executable data, while an unconditional terminal A32 branch reaches known ARM code and no competing Thumb control equation exists. |
| **Total** | **73** | **Read-only residual: 0** |

The four hand-inspected final application/library functions are:

- `0x55348`, ARM: a DSO/C++ finalizer-registration adapter. It materializes the
  DSO data address, supplies a null object argument, and tail-branches to the
  ARM `__cxa_atexit` PLT entry. It is lifecycle/runtime plumbing rather than
  gameplay logic, but incorrect state would break constructor/destructor
  registration semantics.
- `0x33aba8`, Thumb: curl 7.23.1's static `hash_element_dtor` from
  `lib/hash.c`. It invokes configured destructors and frees hash elements. It
  matters to libcurl resource cleanup and error/shutdown paths.
- `0x34e5bc`, Thumb: curl 7.23.1's static `safe_strequal` from
  `lib/sslgen.c`. It null-safely compares SSL configuration strings and feeds
  `Curl_ssl_config_matches`, so it affects TLS connection/config reuse.
- `0x3508b0`, Thumb: curl 7.23.1's static `AddFormInfo` from
  `lib/formdata.c`. It allocates and links multipart form metadata, so it is
  relevant when the game uses HTTP form uploads.

The read-only audit also found two entries that the earlier projection had
incorrectly counted under control-target consensus: `0x39cd18` and `0x39cf1c`.
They are stripped GNU libstdc++ `stdio_filebuf` accessor-instantiation groups.
Each EHABI range contains short `fd()`/`file()` wrappers and branches to exact
`basic_file` leaf implementations. They are standard-stream/file-descriptor
plumbing, normally low gameplay importance, but they must be discoverable if
the corresponding C++ I/O path executes. The runtime proof count consequently
increases from 1,648 to 1,650; both new proofs use complete
`runtime_object_link_replay_v1`, not a byte-signature shortcut.

Why these were not found first:

- The binary is stripped: these hidden/static functions have no `STT_FUNC`
  low-bit state and the linked EHABI PREL31 records prove boundaries but not
  ARM versus Thumb state.
- Successful ARM/Thumb decoding is deliberately not accepted as state
  evidence. The three curl helpers looked obvious in Thumb disassembly, but
  two use only indirect calls and `safe_strequal` has only one direct call, so
  they were below the repeated-control-equation threshold.
- The finalizer adapter has `cantunwind` and only one direct branch. Its second
  independent fact is the PC-relative data materialization, which the earlier
  control-only rule did not model.
- EHABI linker coalescing grouped adjacent libstdc++ leaf wrappers. Their
  archive matches had only four immutable bytes plus a branch relocation; the
  prior 16-byte global-placement guard correctly refused to use those weak
  matches. Symbol-specific exact leaf backtracking now resolves the concrete
  relocations without weakening that guard.

Implementation is in `src/armport/extract.py`,
`src/armport/extract_isa.py`, and `src/armport/extract_runtime.py`. Positive
generalization and unsupported near-miss coverage is in
`tests/test_extract_discovery_evidence.py` and
`tests/test_extract_runtime.py`. The complete owning checkpoints pass: 24/24
discovery-evidence tests and 9/9 runtime-reference tests, plus `py_compile` and
`git diff --check`. The compact in-memory audit reported: runtime leaf
backtrack 2, branch stubs 49, control consensus 18, EHABI Thumb frames 3, A32
literal tail 1, total 73, remaining 0.

### Regeneration command (wait for explicit approval)

Create a new namespace; do not overwrite v12:

```bash
PYTHONPATH=src python3 -m armport.cli scan \
  armport-workspace/runs/mnb_noobb_3-1-5ec62d1760c8-20260801-073731/source-libraries/armeabi-v7a/libMBExpMobile.so \
  --isa-state-evidence armport-workspace/runs/product-frontier-mbexp-v1-20260923/mproj-isa-state.json \
  --runtime-reference \
    armport-workspace/reference-libraries/ndk-runtime/gnustl-4.8-armv7.a.base64 \
    armport-workspace/runs/static-discovery-runtime-research-v1-20260924/gnustl-4.8-all-contained-min4-matches.jsonl \
  --output-dir armport-workspace/runs/static-discovery-mbexp-scan-v13-20260924
```

After regeneration, require zero unknown-state rejections, all 4,746 v12
accepted function IDs retained, deterministic ownership accounting, and no new
state conflicts before calling unknown-state discovery complete. Zero unknown
state does **not** by itself complete the translation gate: use v13 to quantify
and repair the remaining known-state decode rejections and rejected/unowned
executable bytes, then regenerate independent decoder evidence over the
expanded exact-PC denominator and run static reconciliation. Do not launch an
execution campaign before those static gates pass.

## 2026-09-24: MBExp v13 regeneration — unknown-state gate passed

The approved regeneration completed successfully at
`armport-workspace/runs/static-discovery-mbexp-scan-v13-20260924/` using the
documented ELF, Mproj evidence, GCC 4.8 runtime archive, and correspondence
index. The unknown-state gate is now published and closed:

- 4,807 accepted functions, up from 4,746.
- 678 rejected candidates, down from 738.
- 0 unknown-state candidates and 0 unknown-state bytes, down from 73 and
  11,448.
- All 4,746 v12 accepted function IDs were retained; 0 were lost and 61 new
  functions were accepted.
- Proved instruction bytes increased from 2,549,748 to 2,558,482.
- Rejected executable bytes decreased from 795,992 to 786,460.
- Unowned bytes remain 242; the ownership ledger is therefore still
  `complete=false` and module eligibility remains `unsupported_module`.

The v13 rejection frontier is now entirely known-state work. Its dominant
categories are 76 boundary fallthroughs, 60 unresolved indirect-control-flow
cases, 21 embedded-data entries at one boundary shape, 12 at another, and the
remaining bounded unexplained-range families. No unknown-state rejection
remains. The v13 process reported 4,997 module blockers, so this is a static
discovery milestone, not permission to translate or launch an execution
campaign.

Next session: preserve v13 as the immutable discovery baseline, repair the
known-state rejection and 242 unowned-byte frontier with general semantic
rules, regenerate the decoder evidence over the expanded 4,807-function exact
set, and run static reconciliation. Require zero rejected, unowned, or
ambiguous executable bytes before moving to translation or campaign gates.
