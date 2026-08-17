# ARMport progress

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
`d82b9365bd72300fb7095677a14d056281adcaf56686b655adf6d70cf08d40f4`.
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
`032cec40a59b661dc8a0112f6be077a652b0f49fa8390d36bc4fa8058e1c9e2a`.

All 12 FMOD and 179 MBExp shards replayed in reverse through the V10 execution
cache.  Canonical forward and reverse witnesses, mutation proofs, errors,
evidence, and reports are byte-identical for both libraries; determinism ID is
`31d64737df985f666a98f99b48faadbdac4bab996fc9144f6746358bb3c90e75`.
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
identity (`dd54288644a6e8cc16032e8530f8813fd73e7704bb8058a9f61ee8569c99fda0`).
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
`b33379c333e906c25472555ae1e22826212292268768cedb3ac88f0e4323ed08`).

The stale-filtered same-backend merge promotes 4,526 / 4,789 FMOD units and
91,721 / 97,558 MBExp units.  Exact coverage is 7,257 / 44,191 FMOD PCs plus
163,626 / 521,461 MBExp PCs: **170,883 / 565,652 (30.209917%) combined**.
This is +768 exact PCs over V8 and leaves 111,943 PCs to the 50% gate.  Residual
units are 1,293 no-witness and 4,807 incomplete; the preserved explicit error
set remains 470 fault-address, 185 multi-address-state, and 31 bounded-stack
failures.  Coverage summary ID is
`25f3830bd79463306c96e503514658f9ae7f64ebc196919c9e715579a905b4e4`.
Artifacts are under `armport-workspace/runs/ns4-e3-units-v9-20260813/`.

## 2026-08-13 — NS4 v8 repeated-anchor exact-memory publication

Published V8 under the unchanged execution backend identity
`dd54288644a6e8cc16032e8530f8813fd73e7704bb8058a9f61ee8569c99fda0`.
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
`992c6483fa8c4b416bcdbecafd56046092837867d1387dea73ce01873df9ed64`.
Coverage summary ID is
`feec249cd5f3d25451a51e641f498c4e31e51da02af47fd83e9ef5460b86acf5`.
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
`c53f8fb21f7f66d6049c1ed0892340b4b4ddb9d5afd8364a18120118ab6efe66`.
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
`7b5f8a52d1cf65540eb368a40f4be28562315da9cdcee459fe82030c6f3ff43c`.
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
(`dd54288644a6e8cc16032e8530f8813fd73e7704bb8058a9f61ee8569c99fda0`).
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
`4e1bd7b6359c35e367b0162e6cf9edc2af625cdd25a0f9c469ee91bd4f8c4b9a`.
Coverage summary ID:
`e5a04516b512146d33b32d57ad0057af35bc7f4eb05fa361d8cbf6a8512a85bf`.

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
(`dd54288644a6e8cc16032e8530f8813fd73e7704bb8058a9f61ee8569c99fda0`),
then replayed every shard in reverse order through the content-addressed
execution cache. All 108 shard pairs are byte-identical across executions,
errors, witnesses, mutation proofs, evidence, and reports. Independently
canonicalized forward/reverse merged artifacts are also byte-identical. The
determinism ID is
`238cf5ae932289c97ca98afbf5b28a4fafd12b9214ce31ff3d82a918086a4de5`.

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
`595238849ae4c41f82f0f90030155439feddcd9d81aec2095d15eed2c5a10b11`.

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
`09718867bc7a40c3982bba79092260091824e17eedcae9d3eaca3599242c8509`;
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
v20 backend identity (`f1541d917e4cd34aa9fa540c60bf782544936ee7b4465196152b4f121ab9bc50`).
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
