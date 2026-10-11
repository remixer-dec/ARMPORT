"""Offline SR-E2 trace comparison and bounded, fail-closed replay.

E1 binary artifacts stay unchanged. Diagnostic context is optional and bound
to one complete trace, not hashed independently for every call. Thread matching
is explicit: a missing/differently numbered thread is never silently resynced.
"""

from __future__ import annotations

import hashlib
import struct
from functools import wraps
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Mapping, Sequence, TYPE_CHECKING

from .io import read_json, sha256_file, stable_digest
from .sr_trace import (BUFFER, EVENT_NAMES, HEADER, HEADER_MAGIC, RECORD,
                       RECORD_END, RECORD_MAGIC, TraceError, _pointer_class,
                       iter_trace, load_trace_plan)

if TYPE_CHECKING:
    from .sr_replay_adapters import ReplayAdapters

MAX_TRACE_BYTES = 512 * 1024 * 1024
MAX_RECORDS = 1_000_000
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


def _uint(value: Any, bits: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 1 << bits:
        raise TraceError(f"SR_E2_RECORD: invalid {label}")
    return value


def trace_imports(plan: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    result = {}
    for index, meta in enumerate(plan["imports"]):
        name = meta["symbol"]
        if meta["index"] != index or name in result:
            raise TraceError("SR_E2_PLAN: duplicate import or noncanonical index")
        occupied: set[int] = set()
        for parameter in meta["parameters"]:
            word, width = parameter["word"], parameter["width"]
            _uint(word, 8, "argument word")
            if width not in (1, 2) or word + width > 24 or occupied.intersection(range(word, word + width)):
                raise TraceError("SR_E2_PLAN: invalid argument layout")
            occupied.update(range(word, word + width))
        result[name] = meta
        v = meta.get("variadic")
        if v is not None:
            if (not isinstance(v, dict) or set(v) != {"mode", "format_argument", "first_word", "word_limit"} or
                    v["mode"] not in {"printf", "scanf"} or v["word_limit"] != 24 or
                    type(v["format_argument"]) is not int or type(v["first_word"]) is not int or
                    not 0 <= v["format_argument"] < len(meta["parameters"]) or not 0 < v["first_word"] < 24 or
                    meta["parameters"][v["format_argument"]]["width"] != 1 or
                    meta["parameters"][v["format_argument"]]["word"] >= v["first_word"] or
                    [p["word"] for p in meta["parameters"] if p["word"] >= v["first_word"]] != list(range(v["first_word"], 24)) or
                    any(p["width"] != 1 or not p["class"].startswith("varargs(") for p in meta["parameters"] if p["word"] >= v["first_word"])):
                raise TraceError("SR_E2_PLAN: invalid bounded variadic ABI")
    return result


def read_trace(path: Path, plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Add E2 sequence/capture validation to the existing E1 decoder."""
    if path.stat().st_size > MAX_TRACE_BYTES:
        raise TraceError("SR_E2_TRACE_LIMIT: trace exceeds the bounded reader")
    trace_imports(plan)
    records = []
    sequences: dict[int, set[int]] = defaultdict(set)
    for record in iter_trace(path, plan):
        if len(records) >= MAX_RECORDS:
            raise TraceError("SR_E2_TRACE_LIMIT: too many records")
        thread, sequence = record["thread"], record["sequence"]
        if not thread or sequence in sequences[thread]:
            raise TraceError("SR_E2_SEQUENCE: zero thread or duplicate sequence")
        if record["flags"] or record["name"] == "capture.error" or any(b["flags"] for b in record["buffers"]):
            raise TraceError("SR_E2_CAPTURE: incomplete capture cannot be compared or replayed")
        sequences[thread].add(sequence)
        records.append(record)
    if not records:
        raise TraceError("SR_E2_TRACE_EMPTY: no records")
    for values in sequences.values():
        if min(values) != 0 or max(values) != len(values) - 1:
            raise TraceError("SR_E2_SEQUENCE: noncontiguous per-thread sequence")
    return records


def write_trace(path: Path, plan: Mapping[str, Any], records: Sequence[Mapping[str, Any]],
                *, start_ns: int = 0) -> None:
    """Write the SAME binary schema as E1, exclusively to a new artifact."""
    imports = trace_imports(plan)
    chunks = [HEADER.pack(HEADER_MAGIC, 1, HEADER.size, 0,
                          bytes.fromhex(plan["boundary_ledger_id"]), _uint(start_ns, 64, "start"),
                          len(imports), 0)]
    if not records or len(records) > MAX_RECORDS:
        raise TraceError("SR_E2_RECORD: empty or oversized record collection")
    seen: dict[int, set[int]] = defaultdict(set)
    total = HEADER.size
    for record in records:
        thread = _uint(record["thread"], 32, "thread")
        sequence = _uint(record["sequence"], 64, "sequence")
        if not thread or sequence in seen[thread]:
            raise TraceError("SR_E2_SEQUENCE: zero thread or duplicate sequence")
        seen[thread].add(sequence)
        kind, name = record["kind"], record["name"]
        if kind == "call" and name in imports:
            meta = imports[name]
            parameters = meta["parameters"]
            arguments = record["arguments"]
            if len(arguments) != len(parameters):
                raise TraceError("SR_E2_ARGUMENTS: argument count differs")
            words = [0] * max((p["word"] + p["width"] for p in parameters), default=0)
            for parameter, argument in zip(parameters, arguments, strict=True):
                if argument["class"] != parameter["class"] or len(argument["words"]) != parameter["width"]:
                    raise TraceError("SR_E2_ARGUMENTS: argument type/width differs")
                words[parameter["word"]:parameter["word"] + parameter["width"]] = [
                    _uint(w, 32, "argument") for w in argument["words"]]
            index, record_kind = meta["index"], 0
        elif kind == "event" and name in EVENT_NAMES.values():
            index = next(k for k, v in EVENT_NAMES.items() if v == name)
            record_kind, words = 1, []
            if record["arguments"] or record["buffers"]:
                raise TraceError("SR_E2_EVENT: event has call payload")
        else:
            raise TraceError("SR_E2_RECORD: unknown import/event")
        buffers = record["buffers"]
        if len(buffers) > 16:
            raise TraceError("SR_E2_BUFFERS: too many buffers")
        payload = struct.pack(f"<{len(words)}I", *words)
        buffer_keys = set()
        for buffer in buffers:
            arg, phase = _uint(buffer["argument"], 8, "buffer argument"), buffer["phase"]
            if kind != "call" or arg >= len(parameters) or arg < 0 or phase not in {"pre", "post"} or (arg, phase) in buffer_keys:
                raise TraceError("SR_E2_BUFFERS: invalid buffer coordinate")
            buffer_keys.add((arg, phase))
            digest = bytes.fromhex(buffer["sha256"])
            if len(digest) != 32:
                raise TraceError("SR_E2_BUFFERS: invalid buffer identity")
            payload += BUFFER.pack(arg, 1 if phase == "pre" else 2,
                                   _uint(buffer.get("flags", 0), 16, "buffer flags"),
                                   _uint(buffer["length"], 32, "buffer length"), digest)
        result = record["result"]
        if len(result) != 2:
            raise TraceError("SR_E2_RECORD: result requires two guest words")
        size = RECORD.size + len(payload) + 4
        chunks.append(RECORD.pack(RECORD_MAGIC, size, record_kind,
                                 _uint(record.get("flags", 0), 8, "flags"), thread, sequence,
                                 index, len(words), len(buffers), 0,
                                 *[_uint(w, 32, "result") for w in result],
                                 _uint(record["errno"] & 0xffffffff, 32, "errno"),
                                 _uint(record.get("timestamp_ns", 0), 64, "timestamp")) +
                      payload + struct.pack("<I", RECORD_END))
        total += size
        if total > MAX_TRACE_BYTES:
            raise TraceError("SR_E2_TRACE_LIMIT: trace exceeds writer limit")
    if any(min(values) != 0 or max(values) != len(values) - 1 for values in seen.values()):
        raise TraceError("SR_E2_SEQUENCE: noncontiguous per-thread sequence")
    # Validation precedes creating the artifact; no overwrite or partial success.
    with path.open("xb") as stream:
        stream.write(b"".join(chunks))


def buffer_record(argument: int, phase: str, data: bytes) -> dict[str, Any]:
    # The buffer digest is required by the existing trace wire contract.
    return {"argument": argument, "phase": phase, "flags": 0,
            "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}


class _Pointers:
    """Injective address correspondence; preserves aliasing across args/results."""
    def __init__(self) -> None:
        self.forward: dict[tuple[str, int], int] = {}
        self.reverse: dict[tuple[str, int], int] = {}

    def equal(self, cls: str, left: int, right: int) -> bool:
        if not left or not right:
            return left == right
        domain = cls if cls.startswith("handle(") else "function" if cls.startswith("gfnptr(") else "memory"
        a, b = (domain, left), (domain, right)
        if a in self.forward or b in self.reverse:
            return self.forward.get(a) == right and self.reverse.get(b) == left
        self.forward[a], self.reverse[b] = right, left
        return True


def _difference(left: Mapping[str, Any], right: Mapping[str, Any], pointers: _Pointers,
                *, results: bool = True, output_mask: Mapping[str, Any] | None = None) -> str | None:
    if (left["kind"], left["name"]) != (right["kind"], right["name"]):
        return "call_order"
    if len(left["arguments"]) != len(right["arguments"]):
        return "arguments"
    for a, b in zip(left["arguments"], right["arguments"], strict=True):
        if a["class"] != b["class"] or len(a["words"]) != len(b["words"]):
            return "argument_type"
        if _pointer_class(a["class"]):
            if not pointers.equal(a["class"], a["words"][0], b["words"][0]):
                return "pointer_alias"
        elif a["words"] != b["words"]:
            return "arguments"
    a_buffers = sorted(left["buffers"], key=lambda b: (b["argument"], b["phase"]))
    b_buffers = sorted(right["buffers"], key=lambda b: (b["argument"], b["phase"]))
    if not results:
        a_buffers = [b for b in a_buffers if b["phase"] == "pre"]
        b_buffers = [b for b in b_buffers if b["phase"] == "pre"]
    elif output_mask:
        # Keep argument, phase, flags and length. Only source-proven varying
        # POST contents may differ; PRE data and missing buffers remain errors.
        masked = set(output_mask['post_buffers'])
        def compared_buffer(b):
            return {k: v for k, v in b.items() if not
                    (k == 'sha256' and b['phase'] == 'post' and b['argument'] in masked)}
        a_buffers = [compared_buffer(b) for b in a_buffers]
        b_buffers = [compared_buffer(b) for b in b_buffers]
    if a_buffers != b_buffers:
        return "buffers"
    if results:
        if left["return_class"] != right["return_class"]:
            return "result_type"
        if _pointer_class(left["return_class"]):
            if not pointers.equal(left["return_class"], left["result"][0], right["result"][0]):
                return "pointer_alias"
        elif (len(left['result']) != len(right['result']) or
              any(a != b for i, (a, b) in enumerate(zip(left['result'], right['result']))
                  if not output_mask or i not in output_mask['result_words'])):
            return "result"
        if left["errno"] != right["errno"] and not (output_mask and output_mask['errno']):
            return "errno"
    # Timestamp is capture timing, not a guest-return value. Clock API results
    # and their output buffers still compare exactly.
    return None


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
        from .sr_replay_payloads import load_payloads
        from .sr_variadic import resolve_format_arguments
        if reference_payload_path is None or candidate_payload_path is None:
            raise TraceError('SR_E2_FORMAT_INPUT: both authenticated payload artifacts required')
        left_data = load_payloads(reference_payload_path, plan, sha256_file(reference), left)
        right_data = load_payloads(candidate_payload_path, plan, sha256_file(candidate), right)
        left = resolve_format_arguments(left, plan, left_data)
        right = resolve_format_arguments(right, plan, right_data)
    masks = {}
    if output_mask_path is not None:
        from .sr_trace_nondeterminism import load_output_mask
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
