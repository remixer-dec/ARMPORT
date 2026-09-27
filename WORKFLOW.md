# Mproj integration workflow

This is the operator guide for safely integrating a frozen Mproj verification
unit cohort. The workflow validates and freezes inputs, proves static and
runtime gates, replays the campaign deterministically, and only then allows a
separate acceptance command to create a new coverage ledger.

Acceptance requires a frozen source/library PC universe. Freeze the existing
eligible instruction inventory (JSONL records with `guest_pc`, `isa_state`, and
`size`) using `PYTHONPATH=src python3 tools/mproj_coverage_scope_freeze.py SOURCE
ELIGIBLE.jsonl --library LIBRARY --library-key KEY --output SCOPE.json`. This
inventory must be the established coverage denominator, not the passing cohort.
Set `accepted_baseline.coverage_scope` to that file in integration configuration;
direct acceptance uses `--coverage-scope SCOPE.json`. The library labels,
denominator, source identity, and every prior/incoming PC must match this scope.
Historical cache/runtime revisions within the same source scope remain valid.

New campaign states bind acceptance to the exact cohort and canonical evidence
that passed forward/reverse replay. Older unbound passing states cannot authorize
acceptance. Existing content-addressed cache records remain unchanged.

FP semantic admission and `mproj_fp_semantics_cohort_freeze.py` require `--cache`
to prove operand widths, lanes, predication, and lowering with the runner's
static mapper before counting the executable cohort. Unsupported shapes are
rejected before the marginal-PC threshold is recomputed.

The wrapper orchestrates the existing Mproj tools; it does not replace their
planners, emulator, exact-PC validator, merge logic, or acceptance logic.
`outdated/AUTO.md` records the original design and safety rationale. The implementation
status and remaining verification work are recorded at the end of this guide;
implemented does not mean release-qualified until the corresponding integration
tests pass.

Progress can be mirrored to a local or remote log service by setting `LOG_SERVER`
to its base URL, for example `LOG_SERVER=http://127.0.0.1:8765`. When
`LOG_SERVER` is unset, the sender probes these defaults in order and uses the
first healthy service: `http://192.168.64.1:8765`, then
`http://host.docker.internal:8765`. An explicit `LOG_SERVER` is used by itself. The
shared progress sender probes `GET /health` once, then posts each progress
update to `POST /progress` using the `ProgressReport` contract. Remote failures
are best-effort: they are bounded and disable further remote attempts without
changing local console/state reporting or the task result. Unknown numeric
values are sent as `0` (with `cpus_total=1` when its schema-required minimum is
otherwise unknown). Integration runs calculate `total_progress_all_tasks` over
the selected ordered stages, while each standalone phase reports its aggregate
work across its own workers/shards.

## Before starting

Create a versioned integration configuration using the schema shown in
`outdated/AUTO.md`. It must name all inputs explicitly, including:

- source ELF, Mproj cache, pinned runtime, baseline and regenerated units, and
  anchor candidates;
- prior accepted units/evidence and expected prior exact-PC coverage;
- semantic replacement selectors and expected old/new obligation counts;
- exact unit and marginal-PC targets;
- state-delta baseline/candidate campaigns;
- canary strata, campaign settings, reusable result cache, resources, and
  adapter versions.

Immutable input paths must already exist. The mutable `unit_result_cache` leaf
may be absent under an existing canonical parent; preview does not create it,
and `run` creates it under the workflow locks. Reuse the same result-cache path
across run namespaces, including repaired and interrupted runs.
The configured runs root must be a real
directory, not a symlink. Every new output must be a nonexistent direct child
of that runs root.

When moving the execution-plan baseline forward, keep the construction inputs
consistent with it. If the new baseline already contains earlier replacements,
use its validated frozen units, anchors, and priority plan as construction
inputs, and declare only replacements still to be applied. Keep historical
repair units that need regression coverage in `canary.unit_ids`. A replacement
whose new unit has an unchanged baseline plan fails semantic preflight with
`AFFECTED_SELECTOR_CACHE_COMPATIBLE`; an empty result cache does not resolve
that mismatch. Reusing validated frozen inputs from a stopped run does not
authorize resuming it or reusing its failed execution evidence.

## Normal sequence

Run commands from the repository root with `PYTHONPATH=src`.

### 1. Preview without writing

```sh
PYTHONPATH=src python3 tools/mproj_unit_integrate.py integration-config.json
```

This is the default `plan` command. It performs no writes. It validates the
configuration, accepted baseline evidence, replacement selectors, unit
identities, anchor closure, expected unit count, and raw/marginal exact-PC
counts. It also checks field-specific path types, the current campaign/backend
versions, and the implementation/version boundary used for later resume.
Continue only when its one-line result ends in
`decision=READY_TO_RUN`.

The explicit spelling is equivalent:

```sh
PYTHONPATH=src python3 tools/mproj_unit_integrate.py plan integration-config.json
```

### 2. Freeze, audit, and run the canary

```sh
PYTHONPATH=src python3 tools/mproj_unit_integrate.py run \
  integration-config.json \
  --output armport-workspace/runs/NEW-UNIQUE-RUN \
  --through canary
```

The output must not exist. The wrapper creates a private staging namespace and
publishes the requested run name only after the frozen cohort has been
re-read, validated, catalogued, and receipted.

This command stops after the canary has passed its 100% exact-PC, reverse, and
deterministic merge gates. A failed or blocked gate stops the sequence; the
full campaign is not started.

### 3. Resume the same run through the full campaign

```sh
PYTHONPATH=src python3 tools/mproj_unit_integrate.py run \
  integration-config.json \
  --output armport-workspace/runs/NEW-UNIQUE-RUN \
  --through campaign
```

For an existing output, `run` is a resume request. It validates the latest
receipt, artifact catalog, direct input boundaries, adapter versions, and
referenced outputs before selecting the next stage. The direct boundary binds
the current orchestrator/adapter API, official tools, backend, campaign,
execution-plan components, directed recipes, semantic repair, runtime contract,
and the exact state-delta files consumed by the audit. It does not discover a
run by “latest” or modification time.

Resume skips only stages with valid passed receipts. An interrupted stage uses
a new attempt directory; partial attempt files are not evidence. A namespace
whose state is `blocked` or `failed` is terminal and cannot be turned into a
pass. Correct the inputs or implementation and use a new output namespace.
Structured preemption, node-loss, and eviction interruptions retain a running
state at the last passed receipt and consume a persisted, bounded
infrastructure-retry allowance. Exhausting that allowance makes the namespace
terminal. Unstructured failures are not treated as resumable infrastructure
events.

After a successful full campaign, the run contains
`integration-state-identity.json`. Treat its state value as machine data for
the protected acceptance handoff; routine logs intentionally do not print it.

### 4. Check progress safely

```sh
PYTHONPATH=src python3 tools/mproj_unit_integrate.py status \
  --state armport-workspace/runs/NEW-UNIQUE-RUN/integration-state.json \
  --format model
```

`status` reads one bounded state file. It does not scan shards, evidence, or
caches. During campaigns it reports completed/total shards, weighted work,
active/effective cores, cache counts when available, retry count, and ETA once
enough work has completed. Final campaign state also retains sampled RSS and
aggregate CPU-core consumption when the platform exposes them.

Progress belongs to the displayed `phase` within the top-level stage; a new
phase can start at zero when forward execution, reverse replay, or cache replay
begins. Phase transitions are emitted immediately. Setup with no measured work
denominator displays `progress=?`, and initial frozen-input validation is
announced before the run namespace is published. Older status records remain
readable without a phase field. Reporting changes load on the next invocation;
the implementation-bound resume checks still apply.

### 5. Accept in a separate protected step

```sh
PYTHONPATH=src python3 tools/mproj_unit_integrate.py accept \
  integration-config.json \
  --state armport-workspace/runs/NEW-UNIQUE-RUN/integration-state.json \
  --expect-state-id STATE_VALUE_FROM_INTEGRATION_STATE_IDENTITY_JSON \
  --output armport-workspace/runs/NEW-UNIQUE-ACCEPTED-LEDGER
```

Acceptance is never implied by `run`. It requires an explicit campaign state,
the expected state identity from the protected handoff, and a different new
output namespace. It revalidates the campaign receipt, merged evidence,
exact-PC gate, prior accepted ledger, marginal gain, monotonic coverage, and
library denominator. The `accept` adapter assembles and invokes the official
acceptance command, then re-reads the resulting accepted units/evidence. The
separate `coverage` adapter independently validates the primary-library and
combined exact coverage before publication.

The accepted namespace contains the new immutable ledger and the exact E3
coverage summary. The prior ledger is not edited, and no `latest` pointer is
updated.

Coverage-uplift reporting must include every configured library and the combined
E3 total. For each, report exact before/after counts and percentages, absolute
percentage-point uplift, and relative percent gain. Before protected acceptance,
label these values as projected; only accepted-ledger coverage may be reported
as accepted uplift. A campaign's exact-PC promotion percentage is a separate
gate metric and must not be presented as coverage uplift.

## Stages and data flow

```text
explicit config + immutable inputs + prior accepted ledger
                         |
                         v
plan (read-only) -> freeze -> prioritize -> static-plan
                                           |
                                           v
                             semantic-preflight -> state-delta
                                                        |
                                                        v
                         canary-freeze -> canary-campaign
                                                        |
                                                        v
                              full-campaign -> protected accept -> coverage
```

The run stages are:

1. `freeze` applies exactly-one semantic replacements, preserves unaffected
   records, closes required anchors, and writes canonical unit artifacts.
2. `prioritize` recomputes the exact marginal plan against validated accepted
   evidence and requires the configured unit/PC target.
3. `static-plan` builds one current complete execution plan per frozen unit and
   audits prospective cache compatibility.
4. `semantic-preflight` validates accepted evidence, derives the
   current-versus-baseline changed-plan and dependency closure, indexes semantic
   feature families, physically opens cache candidates, and separates exact,
   compatible, absent, rejected, quarantined, and affected-fresh results. It
   requires the affected selector to reflect an actual baseline-to-current plan
   change. A current-plan cache entry may already exist from an earlier attempt;
   its presence never blocks fresh validation. Cache admission uses the same
   witness, obligation, and mutation-proof validation as execution.
   It then source-executes every generated directed recipe to its named ARM32
   edge, runs the complete affected selector fresh with caches disabled, runs a
   production-shard-shaped closure including unchanged shape companions, and
   compares promoted affected units and exact PCs. Finally it reads the
   configured result cache, warming the production closure only if necessary,
   and compares its evidence with the fresh production forward/reverse result.
   Warm affected entries still receive the complete fresh execution gate.
5. `state-delta` invokes the official audit and requires its authoritative
   report to contain the configured readiness decision.
6. `canary-freeze` predeclares every affected unit, configured execution
   strata, a representative unchanged unit for each affected shape, and the
   graph dependencies required to make that unit set valid.
7. `canary-campaign` executes that frozen matrix fresh, with result-cache reads
   disabled, and requires complete forward/reverse/deterministic evidence.
8. `full-campaign` uses content-addressed cache entries and executes misses.
   Hits matching the current plan and artifact format compare directly with
   fresh reverse execution. Historical compatibility, normalization of old
   artifact formats under an exact key, and unknown legacy hit provenance
   require an additional fresh forward reference. Every route retains canonical
   merge, byte-identical forward/reverse artifacts, and 100% exact-PC promotion.
9. `accept` is a replaceable protected-stage adapter that independently
   revalidates the authoritative campaign evidence, accepted baseline, and
   marginal exact-PC union before creating a new ledger with the official tool.
10. `coverage` is a separate adapter that validates and publishes exact
    per-library and combined E3 counts.

Each passed stage publishes an immutable receipt and a cumulative
`artifact-catalog.json`. Downstream stages consume artifact roles from that
catalog, not guessed filenames or console text. `integration-state.json` is
bounded operational state; canonical evidence remains in the official
campaign artifacts.

## Starting from a particular stage

There is intentionally no unsafe `--start-at STAGE` override.

- To start from the beginning, choose a new output and run `--through canary`.
- To continue after canary, use the same config and output with
  `--through campaign`.
- To continue after an interruption, repeat the same `run` command. The next
  stage is selected from the last validated receipt in O(1) control-plane work.
- To rerun a failed stage after changing code or inputs, use a new namespace;
  failed namespaces are immutable terminal diagnostics.
- To perform only acceptance, call `accept` with the explicit completed state,
  expected state identity, and a new ledger output.

Skipping static, canary, reverse, determinism, or exact-PC gates is not
supported. Manually copying a receipt or editing `integration-state.json` makes
the checkpoint stale and blocks resume.

## Cache operating policy

Keep these three concepts separate: the **Mproj cache** is the translated native
code being verified; the **result cache** saves completed execution work; and
**stage receipts** permit resume under a frozen implementation. Many historical
source/cache mismatches in `PROGRESS.md` are translation or execution-contract
defects, not failures of result reuse.

The operator owns the persistent result-cache path and the matching frozen plan
baseline. The cache implementation owns admission, quarantine, recovery, and
bounded aggregate diagnostics. New run names do not require new cache names.
For the next MBExp configuration, retain the existing v15 result-cache path:
it now contains all 2,871 current-plan candidates. Do not move or copy them into
an empty directory merely to give the next campaign a new label.

| Observation | Action |
| --- | --- |
| Unchanged plan, physically absent result | Check the explicit cache path and write-failure counts. A plan match alone is not a physical hit. |
| Changed backend, source, native artifact, runtime, recipe, seed, limit, or unit | Expect a new exact key. Scope future semantic version changes to their proven dependency boundary; never relabel old results. |
| Affected current-plan result already exists | Keep it. Preflight and canary enforce fresh execution by disabling cache reads. |
| Corrupt or incomplete entry | Reject it, execute fresh, and append a complete replacement under `recovered/`, using its existing entry identity. Retain the original bytes and key. |
| Cache write fails | Retain computed campaign evidence and report `write_failures`. A required cache-replay gate stops explicitly with `CACHE_STORAGE_UNAVAILABLE` if it cannot prove reuse. |
| Stage receipt no longer matches implementation | Keep the cache and failed/stale namespace. Use a new validated run; freeze code through protected acceptance to avoid this operational restart. |

Only complete local unit results with the required obligation union, passing
witnesses, a complete mutation proof, and no execution errors are newly stored.
Dependency closure and exact-PC promotion remain campaign gates. Recovery
records use the same schema, plan key, and entry identity calculation as the
original cache; good primary entries still need only one read. Recovery lookup
uses a per-run index for each rejected or missing key. The legacy obligation
cache is a separate artifact format and is not an automatic whole-unit hit.

Each campaign's compact cache line reports exact, compatible, recovered,
artifact-rebind and unclassified hits, misses, rejections, write failures, forward hit percentage,
and the reason for any extra fresh replay. `campaign-resource-summary.json`
retains these counts under `cache_reuse` alongside per-phase wall times. Use
these together to assess benefit: a warm unchanged forward pass should avoid
guest execution, while plan validation, merge, and mandatory fresh reverse
execution still cost time. Hit percentage is not exact-PC promotion or coverage
uplift, and forward-only savings must not be reported as total workflow savings.

The September 11 v15 report recorded 23/2,871 forward hits (0.801115%), zero
compatibility hits, and 606.260 seconds of extra fresh forward replay within
1,944.232 seconds of recorded campaign time. The two workflow defects above
explain this avoidable cost: namespace rotation stranded reusable entries, and
the replay policy treated exact hits as historical ones. After v15 completed,
a read-only lookup found 2,871/2,871 structurally valid current-plan candidates,
zero missing entries, and zero rejections in its retained cache. This is a
reuse diagnostic, not additional promoted coverage or a measured new speedup.

## Resource, cache, and failure expectations

- Logical shard membership and merge order are deterministic and independent
  of worker count. Membership uses a versioned deterministic cost balance over
  instruction and obligation counts. Expensive shards are dispatched first
  through a bounded ready queue to avoid a long final tail.
- Worker count is capped by configured limits, process affinity, cgroup CPU
  constraints, and memory headroom. When no worker-memory estimate is supplied,
  a conservative default is used rather than an unbounded CPU-only decision.
- Compatible result-cache reads stay enabled for the full campaign. The fresh
  canary and required fresh replay are explicit semantic gates; retries do not
  copy, clear, rewrite, or globally disable the reusable cache.
  Exact hits in the current artifact format do not require an extra fresh forward pass; fresh reverse
  execution and deterministic byte comparison remain mandatory. Unknown legacy
  hit provenance and normalization of historical artifacts keep the conservative
  fresh-forward requirement, including when an execution-plan key is unchanged.
- Only a correlated OOM signal is classified as OOM. Confirmed OOM retries are
  bounded and lower pressure for untouched work; repeated single-worker
  exhaustion stops as `INSUFFICIENT_MEMORY`. Generic kills and semantic
  failures are not retried. Worker process groups sample RSS, cgroup memory,
  CPU time, exit status, and the OOM counter into noncanonical resource reports.
- Console output is compact and identity-free. Detailed stdout/stderr and
  resource records live under the relevant attempt directory. Full SHA-256
  values remain machine data in cache keys, artifact catalogs, receipts, and
  protected bindings; routine plan, progress, status, and result lines do not
  enumerate or narrate them.

Distinct nonzero exit codes identify invalid configuration/state, unsafe
paths, stale checkpoints, failed gates, insufficient resources,
infrastructure interruption, and tool failures. CI should use the exit code
and validated state/receipt artifacts, not parse prose logs.

## Current implementation checkpoint

The following mechanisms are implemented and covered by the focused contract
checkpoint:

- authoritative fresh-replay evidence selection and protected rejection of the
  cache-backed forward artifact when replay is required;
- implementation/version-bound resume, complete consumed-file state-delta
  boundaries, and atomic stage-boundary publication/recovery;
- strict state-delta process success, typed configuration paths, current
  campaign/backend validation, exact marginal canary/campaign accounting, and
  deterministic cost-balanced scheduling;
- final campaign progress/cache/resource retention, sampled CPU/RSS records,
  bounded OOM handling, and persisted bounded structured-infrastructure retry
  state;
- public `accept` and `coverage` adapter execution paths with protected
  baseline, marginal, monotonicity, and denominator revalidation;
- explicit semantic-preflight subresults, source-only directed-recipe
  execution, physical cache admission, fresh combined repair, production-shape
  comparison, and forward/reverse/cache-backed order checks, including a
  named-edge near miss;
- fresh-replay-only protected acceptance, prior-ledger immutability, exact
  coverage regeneration, replaceable stage-adapter execution, and full
  eight-stage orchestration through the campaign boundary;
- resumable first-stage infrastructure interruption, durable bounded retry
  exhaustion, and bounded large-cohort shard dispatch.

The synthetic/focused implementation matrix is complete. Before treating the
workflow as release-complete, run the real campaign-family qualification using
the frozen production inputs:

- run the read-only preview and verify the frozen exact-PC denominators;
- run through the representative canary gate and stop on any construction,
  admission, marginal-PC, execution, replay, determinism, or coverage failure;
- only after the canary passes, resume the same namespace through the full
  campaign and perform protected acceptance in a separate output namespace;
- retain the resulting compact resource summary as the production scheduling
  and memory qualification record.

The focused checkpoint is not a substitute for that production-input campaign;
release sign-off still depends on its gates passing.
