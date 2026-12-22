"""Offline SR-E2 trace comparison and bounded, fail-closed replay.

E1 binary artifacts stay unchanged. Diagnostic context is optional and bound
to one complete trace, not hashed independently for every call. Thread matching
is explicit: a missing/differently numbered thread is never silently resynced.
"""

from __future__ import annotations

from functools import wraps
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Mapping, Sequence

from .io import read_json, sha256_file, stable_digest
from .sr_trace import EVENT_NAMES, TraceError, _compare_runs, _pointer_class, load_trace_plan
from .sr_replay_trace import _Pointers, _difference, _uint, read_trace, trace_imports
from .sr_replay_adapters import ReplayAdapters
from .sr_replay_payloads import load_payloads
from .sr_trace_nondeterminism import load_output_mask

# These APIs observe state without creating objects, modifying storage, or
# performing external side effects. A scalar prototype alone is NOT sufficient.
_EVENT = "handle(AInputEvent)"
SCALAR_OBSERVERS = {
    **{s: ((), "int32") for s in ("getpid", "getppid", "getuid", "geteuid", "getgid", "getegid")},
    **{s: ((_EVENT,), "int32") for s in (
        "AMotionEvent_getAction", "AMotionEvent_getPointerCount", "AInputEvent_getType", "AInputEvent_getSource",
        "AKeyEvent_getAction", "AKeyEvent_getKeyCode", "AKeyEvent_getRepeatCount", "AKeyEvent_getMetaState")},
    "AMotionEvent_getPointerId": ((_EVENT, "int32"), "int32"),
    **{s: ((_EVENT, "int32"), "f32_softfp") for s in ("AMotionEvent_getX", "AMotionEvent_getY")},
    **{s: ((_EVENT,), "int64_pair") for s in (
        "AMotionEvent_getEventTime", "AMotionEvent_getDownTime", "AKeyEvent_getEventTime", "AKeyEvent_getDownTime")},
}


def _diagnostic(record: Mapping[str, Any] | None) -> Any:
    if record is None:
        return None
    return {key: record[key] for key in ("kind", "name", "thread", "sequence", "arguments", "result", "errno")} | {
        "buffers": [{k: b[k] for k in ("argument", "phase", "flags", "length")} for b in record["buffers"]]}


def load_context(path: Path | None, trace: Path, records: Sequence[Mapping[str, Any]]) -> dict[tuple[int, int], Any]:
    if path is None:
        return {}
    context = read_json(path)
    if context.get("schema") != "armport_sr_e2_context_v1" or context.get("trace_sha256") != sha256_file(trace):
        raise TraceError("SR_E2_CONTEXT_BINDING: diagnostic context does not match trace")
    available = {(r["thread"], r["sequence"]) for r in records}
    result = {}
    for item in context["records"]:
        key = (_uint(item["thread"], 32, "context thread"), _uint(item["sequence"], 64, "context sequence"))
        if key in result or key not in available or len(item["guest_backtrace"]) > 64:
            raise TraceError("SR_E2_CONTEXT: invalid context coordinate/depth")
        pc = item.get("guest_pc")
        if pc is not None:
            _uint(pc, 32, "guest PC")
        for frame in item["guest_backtrace"]:
            _uint(frame, 32, "guest backtrace PC")
        result[key] = {"guest_pc": pc, "guest_backtrace": item["guest_backtrace"]}
    return result


def compare_traces(plan_path: Path, reference: Path, candidate: Path, *,
                   thread_map: Mapping[int, int] | None = None, context_path: Path | None = None,
                   require_context: bool = False, output_mask_path: Path | None = None,
                   reference_payload_path: Path | None = None, candidate_payload_path: Path | None = None) -> dict[str, Any]:
    plan = load_trace_plan(plan_path)
    left, right = read_trace(reference, plan), read_trace(candidate, plan)
    contexts = load_context(context_path, candidate, right)
    if plan.get('replay_capture', {}).get('pre_format_payloads') is True:
        from .sr_variadic import resolve_format_arguments
        if reference_payload_path is None or candidate_payload_path is None:
            raise TraceError('SR_E2_FORMAT_INPUT: both authenticated payload artifacts required')
        left_data = load_payloads(reference_payload_path, plan, sha256_file(reference), left)
        right_data = load_payloads(candidate_payload_path, plan, sha256_file(candidate), right)
        left = resolve_format_arguments(left, plan, left_data)
        right = resolve_format_arguments(right, plan, right_data)
    masks = {}
    if output_mask_path is not None:
        masks = load_output_mask(output_mask_path, plan_path, reference)
    if require_context:
        # Production qualification may not turn unavailable locations into a
        # successful report. Structural events have no executing guest frame.
        for row in right:
            if row["kind"] != "call":
                continue
            location = contexts.get((row["thread"], row["sequence"]))
            if location is None or location["guest_pc"] is None or not location["guest_backtrace"]:
                raise TraceError("SR_E2_CONTEXT_REQUIRED: every candidate call needs an exact guest PC and backtrace")
    left_threads, right_threads = {r["thread"] for r in left}, {r["thread"] for r in right}
    mapping = dict(thread_map) if thread_map is not None else {t: t for t in left_threads}
    if (set(mapping) != left_threads or set(mapping.values()) != right_threads or len(set(mapping.values())) != len(mapping)
            or any(isinstance(t, bool) or not isinstance(t, int) or t <= 0 for t in (*mapping, *mapping.values()))):
        raise TraceError("SR_E2_THREADS: supply an exact bijective reference-to-SR thread map")
    left_index = {(r["thread"], r["sequence"]): r for r in left}
    right_index = {(r["thread"], r["sequence"]): r for r in right}
    reverse = {v: k for k, v in mapping.items()}
    keys = sorted(set(left_index) | {(reverse[t], s) for t, s in right_index})
    pointers = _Pointers()
    per_thread: dict[str, Any] = {}
    first = None
    matched = 0
    for t, s in keys:
        a, b = left_index.get((t, s)), right_index.get((mapping[t], s))
        reason = "missing_record" if a is None or b is None else _difference(
            a, b, pointers, output_mask=masks.get(a['name']) if a['kind'] == 'call' else None)
        if reason is None:
            matched += 1
            continue
        if str(t) not in per_thread:
            per_thread[str(t)] = {"candidate_thread": mapping[t], "sequence": s, "reason": reason}
        if first is None:
            location = contexts.get((mapping[t], s), {"guest_pc": None, "guest_backtrace": []})
            if require_context and any(r is not None and r["kind"] == "call" for r in (a, b)):
                if location["guest_pc"] is None or not location["guest_backtrace"]:
                    raise TraceError("SR_E2_CONTEXT_REQUIRED: divergent/missing call needs runtime failure location evidence")
            first = {"reference_thread": t, "candidate_thread": mapping[t], "sequence": s,
                     "reason": reason, **location, "reference": _diagnostic(a), "candidate": _diagnostic(b)}
            if reason == "buffers":
                first["buffer_content_equal"] = False
    report = {"schema": "armport_sr_e2_compare_v1", "decision": "PASS" if first is None else "FAIL",
            "reference_records": len(left), "candidate_records": len(right), "matched_records": matched,
            "thread_count": len(mapping), "first_divergence": first, "thread_divergences": per_thread}
    if output_mask_path is not None:
        report['nondeterminism'] = dict(policy='source_bound_outputs_only', imports=sorted(masks),
                                       inputs_aliases_extents_order='STRICT')
    return report


def scalar_replay_reason(meta: Mapping[str, Any]) -> str | None:
    if _pointer_class(meta["return_class"]):
        return "object_result_requires_adapter"
    if meta["buffers"] or any(p["class"].startswith(("struct(", "gptr(out,", "gptr(inout,")) for p in meta["parameters"]):
        return "output_or_buffer_payload_requires_adapter"
    if meta["symbol"] not in SCALAR_OBSERVERS:
        return "side_effect_contract_not_supported"
    classes, returned = SCALAR_OBSERVERS[meta["symbol"]]
    if tuple(p["class"] for p in meta["parameters"]) != classes or meta["return_class"] != returned:
        return "observer_abi_contract_differs"
    return None


def build_replay_plan(plan_path: Path, reference: Path, symbols: Sequence[str], *,
                      adapters: ReplayAdapters | None = None) -> dict[str, Any]:
    """Admission for full replay, NEVER a whitelist which masks divergences."""
    plan = load_trace_plan(plan_path)
    imports = trace_imports(plan)
    if len(set(symbols)) != len(symbols) or any(s not in imports for s in symbols):
        raise TraceError("SR_E2_REPLAY_IMPORTS: selected imports must be unique and plan-declared")
    reference_id = sha256_file(reference)
    if adapters is not None:
        adapters.validate_binding(plan, reference_id)
    records = adapters.records if adapters is not None else read_trace(reference, plan)
    selected = set(symbols)
    observed = Counter(r["name"] for r in records if r["kind"] == "call")
    reasons = {}
    for symbol in sorted(symbols):
        meta = imports[symbol]
        reason = (adapters.reason(symbol, selected) if adapters is not None and symbol in adapters.contracts
                  else scalar_replay_reason(meta))
        if reason is None and meta.get("trace_policy", "always") != "always":
            reason = "sampled_or_passthrough_reference"
        if reason is None and not observed[symbol]:
            reason = "reference_import_not_observed"
        if reason:
            reasons[symbol] = reason
    result = {"schema": "armport_sr_e2_replay_plan_v1", "trace_plan_id": plan["trace_plan_id"],
              "reference_sha256": reference_id, "symbols": sorted(symbols),
              "decision": "READY" if not reasons else "BLOCKED", "unsupported": reasons,
              "reference_records": len(records), "reference_threads": len({r["thread"] for r in records})}
    if adapters is not None:
        result["adapter_contracts"] = adapters.descriptor()
    result["replay_plan_id"] = stable_digest(result)
    return result


def build_alignment_replay(plan_path, reference, symbols, *, output_mask_path,
                           alignment_required=False, adapters=None):
    """L4 replay admission only after alignment needs it, within source scope.

    The mask binds the two frozen source captures, including differences which
    could not establish output masks. Generic E2 replay callers keep their
    existing contract; L4 adds its scope to the same replay-plan identity.
    """
    if alignment_required is not True or not symbols:
        raise TraceError('SR_L4_REPLAY_NEED: record-only first; explicit alignment need required')
    load_output_mask(output_mask_path, plan_path, reference)
    mask = read_json(Path(output_mask_path))
    plan = load_trace_plan(Path(plan_path))
    sources = [Path(item['path']) for item in mask['sources']]
    eligible = sorted(set(_compare_runs(*sources, plan)['imports']) - set(EVENT_NAMES.values()))
    if not set(symbols).issubset(eligible):
        raise TraceError('SR_L4_REPLAY_SCOPE: imports must belong to frozen source nondeterminism set')
    replay = build_replay_plan(Path(plan_path), Path(reference), symbols, adapters=adapters)
    replay['l4_scope'] = dict(scenario=mask['scenario'], source_mask_id=mask['mask_id'],
                            eligible_imports=eligible, alignment_required=True)
    replay['replay_plan_id'] = stable_digest({k: v for k, v in replay.items() if k != 'replay_plan_id'})
    return replay


def _fail_stop(method):
    @wraps(method)
    def checked(self, *args, **kwargs):
        if self.failed:
            raise TraceError("SR_E2_REPLAY_FAILED: divergence is terminal for this session")
        try:
            if self.adapters is not None and self.adapters.in_effect:
                raise TraceError("SR_E2_ADAPTER_EFFECT: replay callbacks cannot reenter guest replay")
            result = method(self, *args, **kwargs)
            if self.failed:
                raise TraceError("SR_E2_REPLAY_FAILED: divergence is terminal for this session")
            return result
        except TraceError:
            self.failed = True
            raise
    return checked


class ReplaySession:
    """Offline per-thread replay cursor; checks every call, including live ones.

    Use enter before a hostcall. A returned result replaces the hostcall. Otherwise
    use leave after it. finish rejects missing calls or an unfinished live call.
    Optional reference-bound adapters add explicit output/handle/effect contracts;
    the default scalar observer policy is unchanged.
    """
    def __init__(self, plan_path: Path, reference: Path, symbols: Sequence[str],
                 *, thread_map: Mapping[int, int] | None = None,
                 adapters: ReplayAdapters | None = None) -> None:
        self.plan = build_replay_plan(plan_path, reference, symbols, adapters=adapters)
        if self.plan["decision"] != "READY":
            counts = Counter(self.plan["unsupported"].values())
            raise TraceError("SR_E2_REPLAY_UNSUPPORTED: " + ",".join(f"{k}:{v}" for k, v in sorted(counts.items())))
        self.symbols = frozenset(symbols)
        records = adapters.records if adapters is not None else read_trace(reference, load_trace_plan(plan_path))
        self.threads: dict[int, list[dict[str, Any]]] = defaultdict(list)
        reference_threads = {r["thread"] for r in records}
        mapping = dict(thread_map) if thread_map is not None else {t: t for t in reference_threads}
        if set(mapping) != reference_threads or len(set(mapping.values())) != len(mapping) or any(
                isinstance(v, bool) or not isinstance(v, int) or v <= 0 for v in mapping.values()):
            raise TraceError("SR_E2_THREADS: replay requires an exact thread map")
        for r in records:
            self.threads[mapping[r["thread"]]].append(r)
        for rows in self.threads.values():
            rows.sort(key=lambda r: r["sequence"])
        self.cursors: dict[int, int] = defaultdict(int)
        self.pending: dict[int, list[tuple[Mapping[str, Any], Mapping[str, Any]]]] = defaultdict(list)
        self.pointers = _Pointers()
        self.failed = False
        self.adapters = adapters
        if adapters is not None:
            if adapters.claimed:
                raise TraceError("SR_E2_ADAPTER_SESSION: adapters cannot be shared by replay sessions")
            adapters.claimed = True

    @_fail_stop
    def enter(self, actual: Mapping[str, Any]) -> dict[str, Any] | None:
        thread = actual["thread"]
        if thread not in self.threads or self.cursors[thread] >= len(self.threads[thread]):
            raise TraceError("SR_E2_REPLAY_ORDER: unexpected thread/call")
        expected = self.threads[thread][self.cursors[thread]]
        if actual.get("flags", 0) or any(b["flags"] for b in actual["buffers"]):
            raise TraceError("SR_E2_CAPTURE: failed actual call cannot be replayed")
        if actual["return_class"] != expected["return_class"]:
            raise TraceError("SR_E2_REPLAY_DIVERGENCE: result_type")
        if actual["sequence"] != self.cursors[thread]:
            raise TraceError("SR_E2_REPLAY_ORDER: sequence differs")
        reason = _difference(expected, actual, self.pointers, results=False)
        if reason:
            raise TraceError(f"SR_E2_REPLAY_DIVERGENCE: {reason}")
        self.cursors[thread] += 1
        if expected["name"] in self.symbols:
            if self.adapters is not None:
                self.adapters.check_handles(expected, actual)
                if expected["name"] in self.adapters.contracts:
                    return self.adapters.replace(expected, actual, self.pointers)
            return {"result": list(expected["result"]), "errno": expected["errno"]}
        self.pending[thread].append((expected, dict(actual)))
        return None

    @_fail_stop
    def leave(self, actual: Mapping[str, Any]) -> None:
        thread = actual["thread"]
        if not self.pending.get(thread):
            raise TraceError("SR_E2_REPLAY_ORDER: no pending live call")
        expected, entered = self.pending[thread][-1]
        if any(actual[k] != entered[k] for k in ("kind", "name", "thread", "sequence", "arguments")):
            raise TraceError("SR_E2_REPLAY_ORDER: live call identity changed")
        reason = _difference(expected, actual, self.pointers)
        if reason:
            raise TraceError(f"SR_E2_REPLAY_DIVERGENCE: {reason}")
        self.pending[thread].pop()

    def finish(self) -> None:
        if self.adapters is not None and self.adapters.in_effect:
            self.failed = True
            raise TraceError("SR_E2_ADAPTER_EFFECT: replay callbacks cannot finish guest replay")
        if self.failed:
            raise TraceError("SR_E2_REPLAY_FAILED: divergence is terminal for this session")
        if any(self.pending.values()) or any(self.cursors[t] != len(rows) for t, rows in self.threads.items()):
            raise TraceError("SR_E2_REPLAY_INCOMPLETE: reference calls remain")
