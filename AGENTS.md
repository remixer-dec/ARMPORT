# Repository agent policy

- Environment: this repository is being worked on in an AArch64 (`aarch64`) container.

- Preserve compatibility with existing content-addressed caches and their current
  SHA-256 identities. Do not invalidate or rewrite existing cache identities merely to
  simplify diagnostics.
- Do not add a new SHA-256 identity for every intermediate step or nested record.
  New hashing must protect a concrete trust boundary, immutable artifact, cache
  key, or replay contract. Prefer one identity at the artifact boundary over
  recursively hashing every field and sub-step.
- Treat full hashes as machine data. Do not dump, enumerate, narrate, or manually
  inspect hash lists during routine work.
- Diagnostic output must omit hash and digest fields by default. Report aggregate
  counts, named categories, reason codes, and short human-readable labels.
- Keep the result-cache path stable across run namespaces. Fresh-validation
  requirements are enforced by cache-read policy, never by emptying or rotating
  the shared cache. Report actual hits and phase time separately from plan matches.
- Preserve rejected cache bytes. Recompute and append complete recovery records
  under the existing cache contract; never publish incomplete unit results as
  reusable successes or weaken exact-PC/replay gates to improve hit rates.
- Read or print a full hash only when diagnosing one specific identity mismatch
  and the exact value is necessary. Keep that output narrowly scoped and do not
  repeat it in progress notes.
- When querying large JSON artifacts, explicitly select non-hash fields, cap the
  output, and aggregate records before printing.
- Do not delegate complex tasks to subagents, only easy ones
- When you need to check something via a custom python script, use compact output format, not JSON.

## Campaign discipline

- Work on one campaign family per session. If it fails a required gate, stop
  and report the failure. Do not advance to another family in the same session
  unless the user explicitly requests it.
- Select canaries that represent the distinct failure classes and execution
  shapes in the proposed family. A highest-mass-only canary is not sufficient
  when it omits common memory, control-flow, fault, or runtime-contract shapes.
- Measure and report exact PC-weighted promotion for every canary and campaign.
  Unit and owner promotion counts are secondary diagnostics and must not be
  used as substitutes for the exact-PC gate.
- Stop at the first failed construction, admission, marginal-PC, forward,
  reverse, determinism, or coverage gate. Do not continue into later campaign
  stages merely to gather more results.
- Do not launch a full execution campaign until its statically predeclared
  executable cohort satisfies the configured exact marginal-PC threshold.
  Recompute the threshold after any static admission rule narrows the cohort.
- Never create an accepted cohort by filtering successful units after execution.
  Any narrower cohort must be defined by a general static rule before execution
  and must be rerun as a new predeclared campaign.
- Keep campaign diagnostics to one compact aggregate report unless a specific
  failure requires a narrowly scoped follow-up. Report the gate, exact-PC
  numerator and denominator, dominant reason counts, and the stop or continue
  decision.
- For admitted unit cohorts, use `tools/mproj_unit_campaign_run.py` for sharding, the exact-PC gate, reverse replay, and deterministic merge instead of manual shell orchestration.
- After deterministic replay passes, use `tools/mproj_unit_campaign_accept.py` to append the canonical accepted ledger and regenerate exact coverage instead of custom scripts.
- Compute exact-PC gates only from canonically merged, identity-validated evidence via `measure_mproj_verification_unit_exact_pc_gate`; evidence-record presence is never promotion.
- Before rerunning a repaired derived-address cohort, run `tools/mproj_state_delta_audit.py` against the frozen baseline and require `decision=READY`.
- Use `PYTHONPATH=src python3 tools/mproj_unit_integrate.py CONFIG.json` for a read-only preview, then `... mproj_unit_integrate.py run CONFIG.json --output RUN --through canary`; resume the same validated namespace with `--through campaign` only after canary passes.
- Query long runs with `... mproj_unit_integrate.py status --state RUN/integration-state.json --format model`; accept only in a separate command using the machine-bound state value in `RUN/integration-state-identity.json`, an explicit state path, and a new output namespace.

## Component test navigation

- Route by file first and method keyword second. Use `rg -n '^    def test_.*KEYWORD'`
  against the owning component suite; current definitions are in the component
  suites listed below.
- Stable topic routes are:
  `verification/evidence -> tests/test_mproj_verification_ir.py`,
  `construction/ownership -> tests/test_mproj_unit_construction.py and
  tests/test_mproj_source_ownership.py`,
  `exits/memory faults -> tests/test_mproj_exit_contracts.py and
  tests/test_mproj_memory_faults.py`,
  `directed integer -> tests/test_mproj_directed_cfg_integer.py`,
  `directed memory -> tests/test_mproj_directed_cfg_memory.py`,
  `directed FP/fault -> tests/test_mproj_directed_cfg_fp.py and
  tests/test_mproj_directed_faults.py`,
  `FP/FPSCR -> tests/test_mproj_fp_mapping.py,
  tests/test_mproj_fp_execution.py, and tests/test_mproj_fpscr.py`,
  `runtime control -> tests/test_mproj_runtime_boundaries.py and
  tests/test_mproj_runtime_dispatch.py`, and
  `campaign/closure -> tests/test_mproj_campaign_contracts.py and
  tests/test_mproj_static_closure.py`.
- Run one current method with
  `PYTHONPATH=src python3 -m unittest tests.MODULE.CLASS.METHOD` and run the
  owning module for the component checkpoint. Use
  `PYTHONPATH=src python3 tools/run_tests.py` for the complete suite.

## Approach
- Treat translation failures as reproducible inputs: isolate the first mismatch
  and its contract, then make a reusable semantic fix checked against independent
  source behavior. Investigate suspected verifier defects separately; never
  adjust the oracle merely to make a candidate pass.
- Turn recurring extraction, comparison, case reduction, and test selection into
  reusable scripts. State missing semantic facts explicitly when automation
  cannot establish them. This development guidance does not relax campaign gates.
- Maintainibility focus: when translating, make sure a case is covering all possible scenarios within its boundary, so that we do not have to rework it later on.
- Do not add fragile translation rules keyed to specific PCs, fixture lengths, or
  fixed instruction positions. Express fixes as semantic, fail-closed rules that
  apply to every supported instance of the instruction/data-flow shape, with a
  positive generalization test and an unsupported near-miss test.
- Build per-run indexes and dependency worklists instead of repeated scans; be aware of scaling, deterministic ordering, and fail-closed behavior before adding parallelism.
- Try to increase use of parallel tools when they do not depend on each other to reduce amount of turns needed to complete the task
- Never use this exact syntax "from armport.mproj import". U cannot directly import from mproj, but you can do it from sub-modules.
- Be efficient in work: parallel tool calls instead of multi-turn operations are preffered.
- When built-in tools are not enough, we have a python ../../solab/armso-mcp/.venv env with some extra tools:
| Backend | Use |
|---|---|
| **pyelftools** | Fast ELF metadata, symbols, sections, segments, address conversion |
| **Rizin + rzpipe** | RE commands, xrefs, strings, disassembly |
| **angr** | Block lifting, CFG, function discovery, bounded symbolic execution |
| **Miasm** | Independent ARM/Thumb/AArch64 disassembly, CFG, IR lifting |
| **AndroidNativeEmu (ANE)** | Lightweight ARMv7 Android emulation, JNI calls |
| **Qiling** | Fuller Android/Linux emulation using a rootfs |
These are for edge cases and can be used directly not via mcp
