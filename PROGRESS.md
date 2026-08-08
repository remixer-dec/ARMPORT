# ARMport progress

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
