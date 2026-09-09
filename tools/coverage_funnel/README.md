# Independent Mproj coverage funnel

This directory implements the independent accounting/planning portion of
`NEXT.md`. It imports existing `armport` validators, ownership indexing,
helper admission, execution-plan construction, and prioritization. It changes
no existing component, cache entry, unit identity, or historical frontier
serialization. Starting-point verification and campaign execution remain
separate, deferred work.

Run from the repository root:

```sh
PYTHONPATH=src python3 -m tools.coverage_funnel freeze survey-config.json --output /tmp/helper-funnel-inputs-v1
PYTHONPATH=src python3 -m tools.coverage_funnel report /tmp/helper-funnel-inputs-v1/inputs.json --output /tmp/helper-funnel-report-v1
```

`report` and `propose` use up to seven worker processes by default for
identity-bearing JSONL record construction, validation, and directed-path
admission. Use `--workers N` to select a different process limit. Commands emit periodic plain-text
progress to stderr. Add `--human` to render the same progress with `tqdm` bars
while large graph, closure, packet, unit, and evidence inputs are consumed and
accepted evidence is validated. Plain progress includes the overall stage,
exact completed/total work count, remaining work, state, exact percentage,
process uptime, and phase ETA. An incomplete phase never rounds up to 100%.
When a task is still running, heartbeats report the time since the last completed
task and suppress a stale ETA. Admission first reports its complete
cheap precheck, then counts only candidates that require directed-path solving.

`freeze` pins existing artifacts by file identity in one manifest. It does not
declare them valid or determine the accepted starting point. `report` validates
those inputs against existing artifact contracts and computes the funnel. It
never constructs missing proof units or runs ARM/AArch64 verification.

The optional, separate proposal command applies the static mass gate before
selection, closes dependencies, then checks the actual selected marginal union:

```sh
PYTHONPATH=src python3 -m tools.coverage_funnel propose /tmp/helper-funnel-inputs-v1/inputs.json --output /tmp/helper-funnel-proposal-v1
```

It stops at the first failed gate; subsequent libraries are explicitly marked
unprocessed. A successful proposal is an input for further qualification, not
permission to launch or accept a campaign. Selection uses the existing greedy
prioritizer. Required companion units survive even at zero marginal PCs. A
`unit_limit` limits greedy seeds; closing the unit graph can increase the final
cohort size. Default minimum: 10,000 exact marginal PCs, configurable per library.
No live timings or execution outcomes influence selection.

All output directories must be new. Reports publish atomically after validation;
input/plan failures produce a compact error and discard the temporary output.
Input files are opened read-only. File pins are validated once, and file metadata
is checked again before publication to detect concurrent edits/replacement.
Diagnostic records omit hashes. `inputs.json`, the optional existing-format
priority plan, and copied proof units/anchors are machine artifacts retaining
the existing identities.

## Configuration

Paths are relative to the config file. All required files must exist; an empty
JSONL file can explicitly represent an empty units/evidence ledger, anchor set,
or rejection set. An omitted optional stage means **unmeasured**, not empty.
Use one exact helper-only family across libraries. Owner selection uses
`_decision_stratum_components == {declared_cache_runtime_helper}`; helper+RAS
and helper+context owners are excluded.

```json
{
  "schema_version": 1,
  "libraries": [
    {
      "library": "libMBExpMobile.so",
      "level1": false,
      "proposal": {"minimum_marginal_exact_pcs": 10000},
      "artifacts": {
        "source": "inputs/libMBExpMobile.so",
        "cache": "inputs/libMBExpMobile.mproj",
        "runtime": "inputs/runtime.so",
        "packets": "inputs/packets.jsonl.gz",
        "graph_report": "inputs/graph-report.json",
        "graph_records": "inputs/graph-records.jsonl.gz",
        "closure_report": "inputs/closure-report.json",
        "closure_records": "inputs/closure-records.jsonl.gz",
        "ownership_cache": "inputs/ownership.jsonl.gz",
        "units": "inputs/units.jsonl.gz",
        "anchors": "inputs/anchors.jsonl.gz",
        "rejections": "inputs/rejections.jsonl.gz",
        "accepted_units": "accepted/accepted-units.jsonl.gz",
        "accepted_evidence": "accepted/accepted-evidence.jsonl.gz"
      }
    }
  ]
}
```

The ownership cache's existing `<path>.manifest.json` is required and pinned
automatically. Use the existing ownership cache generated against these exact
source/cache/graph/closure/packet artifacts. Old incompatible caches fail closed;
the reporter never repairs or rewrites them.

Optional artifact fields:

| Field | Meaning |
| --- | --- |
| `coverage_scope` | Existing canonical coverage scope. Its instruction universe must equal the packet corpus exactly. |
| `plan_index` | Existing rows produced by `tools/mproj_unit_cache_plan.py`. Also supply `master_seed` and `instruction_limit` at the library level, matching that run. |
| `selection` | Existing predeclared priority/admission plan. Membership, source boundary, dependency closure and applicable baseline/corpus identities are checked. It is never inferred from execution success. |
| `after_units`, `after_evidence` | Both files from a later canonical accepted ledger, after the official protected acceptance flow. The report validates promotion and computes the difference from the pinned baseline. These are not campaign-result files. |
| `cost_snapshot` | Frozen whole-attempt estimates described below. Optional; absent total cost is unmeasured. |

Every supplied plan-index row is compared with the complete plan rebuilt by the
current `build_mproj_verification_unit_execution_plan`. This is static analysis
and may take time; it does not execute a campaign or open/write a result cache.
An invalid/stale/incomplete supplied plan is a failure, not a removable candidate.
Missing plans leave affected units unknown. Admission rejects are survey data;
admission alone never establishes executability. No missing plans are generated
or persisted by the reporter.

The tool validates accepted ledgers with
`validate_mproj_accepted_verification_unit_evidence`; record presence alone earns
no PCs. Historical accepted cache/runtime identities can differ from the current
construction artifacts, but source identities must match. It does not establish
protected acceptance provenance from arbitrary evidence or run a campaign gate;
the supplied accepted ledgers must come from the official acceptance workflow.

## Reading the outputs

`funnel-report.json` gives bounded per-library and combined summaries:

```text
owner PCs -> constructed units -> static executable units -> selected cohort -> accepted gain
```

The diagnostic classification coverage covers the full uncovered packet corpus,
including PCs outside the active helper family. Its 90% target is an informative
status, not a campaign gate. It maps each classified PC either to an exact
helper owner or to one unambiguous runtime-component
stratum. Missing ownership candidates, missing/unpromoted closure records, and
conflicting strata remain explicit residuals. This classification makes no
construction, translation, or execution claim and does not switch campaign
families.

Internal keys are `(source artifact, guest_pc, isa_state, instruction_size)`.
Library labels resolve to pinned source artifacts; duplicate source artifacts
under different labels are rejected. Equal guest addresses in two libraries
cannot cancel or deduplicate each other.

Every measured stage reports its raw exact union, accepted overlap, out-of-corpus
count, and eligible marginal union: `(stage intersect packet corpus) minus baseline`.
The last stage is the accepted ledger gain within the owner scope; unrelated
gains are reported separately. Regressing ledgers fail. New owner-scope acceptance
outside a supplied selection is an accounting blocker, not silently filtered.
Graph-span owner estimates are labelled separately and never count as exact
ownership. Out-of-corpus instructions stay in their whole proof unit and block
a proposal pending reconciliation with the official coverage consumer.

For every measured transition, retained PCs plus lost PCs equals the previous
marginal union. A PC survives if any alternative candidate proves it. Losses have
one deterministic primary reason plus all known overlapping blockers. Historical
construction diagnostics often reveal only their first error. The existing
admission API returns aggregate reason counts, so candidate losses use the exact
`ADMISSION_REJECTED` category; detailed admission reason counts remain secondary
unit diagnostics, without guessing which PCs belong to each reason. The report
marks these diagnoses incomplete and does not claim that one repair unlocks
every affected PC. It creates no per-unit plan hashes for diagnostics and copies
no admission predicates. Unknown later stages do not manufacture losses.

Each `library-N/` contains streamed `candidates.jsonl.gz`, `losses.jsonl.gz`,
`shapes.jsonl.gz`, and `dependencies.jsonl.gz`. Shape records include entry/exit
contracts, live state, control flow, predication, memory address/base-alias shapes,
fault obligations, runtime components, and accepted overlap. A pre-helper caller
does not prove execution of the helper. Runtime execution, template fan-out and
engineering unlock rates are not invented from owner metadata.

`propose` additionally writes `proposal.json`. When its gate passes, it writes
`proposed-priority-plan.json`, `proposed-units.jsonl.gz`, and
`proposed-anchors.jsonl.gz`, preserving proof identities. The proposed cohort is
separate from the funnel's supplied selected stage. To survey it as selected,
explicitly pin that proposal's priority plan in a new config/manifest. Do not
reuse an old manifest after acceptance or static admission changes.

Console output is one aggregate line: stage counts, at most five dominant
reasons, readiness, and (for proposals) the gate numerator/threshold and decision.
Exit codes: `0` means accounting is complete, inputs were pinned, or a static
proposal passed; `2` means valid but incomplete accounting or a stopped proposal;
`1` means input/plan validation failed. Argument errors use argparse's code `2`.
`ACCOUNTED` is not a verification or campaign readiness claim.

## Optional cost snapshot

The snapshot must contain exactly: `schema_version: 1`, nonempty descriptive
`workload`, `implementation`, `measurement_source`, and `hardware`; positive
integer `sample_count` and `concurrency`; `confidence` (`low`, `medium`, `high`);
and `stages` containing all of:

`construction`, `preflight`, `canary`, `forward`, `fresh_forward`, `reverse`,
`merge`, `compatibility`.

Each stage has nonnegative integer milliseconds named `state`, `fault`, `nzcv`
and `shared_worker_ms`. The first three are estimates per corresponding existing
obligation; each total must be positive. Totals feed the existing prioritizer's
cost model. Shared setup/regression cost is counted once per library cohort after
closure. A zero stage estimate explicitly asserts that the stage adds no cost
for this workload; it does not waive a required check. Record enough provenance
in the descriptive fields to review that assumption.

Reports separate worker-hours from an ideal parallel wall-time lower bound;
they do not promise scheduling efficiency. Without a snapshot, the existing
state/fault/NZCV defaults rank candidates with low confidence and total
verification hours remain unmeasured. Dependency rankings are affected-PC
unions, not PCs unlocked per engineering day. Template reuse and cache savings
do not substitute for per-instance validation.

## Verification and boundaries

```sh
PYTHONPATH=src python3 -m unittest tools.coverage_funnel.test_funnel
PYTHONPATH=src python3 -m compileall -q tools/coverage_funnel
git diff --check
```

This package does not implement semantic repairs, broaden the helper admission
boundary, qualify capabilities, select campaign canaries, generate integration
configs claiming readiness, resume campaigns, or accept evidence. Those later
NEXT checkpoints require measured blockers and the existing verification gates.
Use the official integration/campaign/acceptance tools for that work. Existing
frontier CLI output is also unchanged under this task's isolation constraint.
