# ARMport progress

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
