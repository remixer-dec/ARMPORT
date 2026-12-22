"""Prepare immutable native cursor rows from complete, validated E1 artifacts.

No API is admitted by this transport step. The supplied cohort is static and
retained verbatim, including unobserved imports; native semantic admission and
complete scenario coverage remain independent required gates.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

from .io import sha256_file, write_json
from .sr_replay import scalar_replay_reason
from .sr_replay_trace import read_trace, trace_imports
from .sr_replay_adapters import SCALAR_CLASSES
from .sr_replay_payloads import load_payloads, required_payload_keys
from .sr_trace import EVENT_NAMES, TraceError, load_trace_plan, _LENGTH_KIND


def prepare_native_reference(plan_path: Path, trace: Path, payloads: Path,
                             symbols: Sequence[str], output: Path) -> dict:
    plan = load_trace_plan(plan_path)
    imports = trace_imports(plan)
    selected = set(symbols)
    if not selected or len(selected) != len(symbols) or not selected <= imports.keys():
        raise TraceError("SR_E2_REFERENCE_COHORT: unique plan-declared imports required")
    if any(imports[s].get("trace_policy", "always") != "always" for s in selected):
        raise TraceError("SR_E2_REFERENCE_COHORT: sampled/passthrough replay is not complete")
    records = sorted(read_trace(trace, plan), key=lambda r: (r["thread"], r["sequence"]))
    trace_id = sha256_file(trace)
    data = load_payloads(payloads, plan, trace_id, records)
    expected = required_payload_keys(plan, records)
    if data.keys() != expected:
        raise TraceError("SR_E2_REFERENCE_PAYLOAD: exact required buffer coverage required")
    # Type/canonical metadata checks precede creation of any output artifact.
    policies = {"always": 1, "sample": 2, "passthrough": 3}
    source = ['#include "sr_e2_reference.h"', 'const struct sr_e2_cursor_import sr_e2_reference_imports[] = {']
    for meta in imports.values():
        words = max((p["word"] + p["width"] for p in meta["parameters"]), default=0)
        mask = sum(((1 << p["width"]) - 1) << p["word"] for p in meta["parameters"] if p["class"] in SCALAR_CLASSES)
        width = 0 if meta["return_class"] == "void" else 2 if meta["return_class"] in {"f64_softfp", "int64_pair", "int64", "uint64"} else 1
        policy = meta.get("trace_policy", "always")
        limit = meta.get("sample_limit", 0)
        if policy not in policies or type(limit) is not int or not 0 <= limit <= 255 or (policy == "sample" and not limit):
            raise TraceError("SR_E2_REFERENCE_POLICY: invalid sampling contract")
        source.append(f'  {{{{{meta["index"]}, {json.dumps(meta["symbol"])}, {words}, {width}, {int(scalar_replay_reason(meta) is None)}}}, '
                      f'{mask}u, {policies[policy]}, {limit}, {int(meta["symbol"] in selected)}}},')
    source += ['};', f'const size_t sr_e2_reference_import_count = {len(imports)};']
    source.append('const struct sr_e1_meta sr_e2_capture_metas[] = {')
    for meta in imports.values():
        parameters = meta["parameters"]
        if len(parameters) > 24 or len(meta["buffers"]) > 16:
            raise TraceError("SR_E2_REFERENCE_CAPTURE: native argument/buffer bound exceeded")
        words = ','.join(str(p["word"]) for p in parameters) or '0'
        widths = ','.join(str(p["width"]) for p in parameters) or '0'
        rules = []
        for r in meta["buffers"]:
            if r["length_kind"] not in _LENGTH_KIND or r["phase"] not in {"pre", "post"}:
                raise TraceError("SR_E2_REFERENCE_CAPTURE: unsupported extent/phase")
            values = [r["argument"], 1 if r["phase"] == "pre" else 2, _LENGTH_KIND[r["length_kind"]], r["a"], r["b"], r["unit"]]
            if any(type(v) is not int or not 0 <= v <= 255 for v in values):
                raise TraceError("SR_E2_REFERENCE_CAPTURE: native extent encoding exceeded")
            rules.append('{' + ','.join(str(v) for v in values) + '}')
        width = 0 if meta["return_class"] == "void" else 2 if meta["return_class"] in {"f64_softfp", "int64_pair", "int64", "uint64"} else 1
        v = meta.get("variadic")
        mode = {"printf": 1, "scanf": 2}[v["mode"]] if v else 0
        source.append(f'  {{.symbol={json.dumps(meta["symbol"])}, .argument_count={len(parameters)}, .buffer_count={len(rules)}, '
                      f'.timestamp={int(bool(meta.get("timestamp")))}, .trace_policy={policies[meta.get("trace_policy", "always")]}, '
                      f'.sample_limit={meta.get("sample_limit", 0)}, .result_words={width}, .argument_word={{{words}}}, '
                      f'.argument_width={{{widths}}}, .buffers={{{",".join(rules) or "{0}"}}}, '
                      f'.variadic_mode={mode}, .format_argument={v["format_argument"] if v else 0}, '
                      f'.variadic_word={v["first_word"] if v else 0}}},')
    source += ['};', 'const uint8_t sr_e2_capture_result_types[] = {' + ','.join(
        str(1 if m["return_class"] in {"int32", "int64"} else 2 if m["return_class"] in {"uint32", "uint64"} else 0)
        for m in imports.values()) + '};']
    events = {name: number for number, name in EVENT_NAMES.items()}
    rows = []
    observed = set()
    payload_bytes = 0
    for index, row in enumerate(records):
        if row["kind"] == "event":
            if row["name"] == "capture.error" or row["result"][1] or row["errno"]:
                raise TraceError("SR_E2_REFERENCE_EVENT: invalid lifecycle/phase event")
            rows.append(f'  {{{row["thread"]}u, {events[row["name"]]}u, {row["result"][0]}u, {row["sequence"]}ull, NULL, NULL}},')
            continue
        meta = imports[row["name"]]
        width = 0 if row["return_class"] == "void" else 2 if row["return_class"] in {"f64_softfp", "int64_pair", "int64", "uint64"} else 1
        if (width < 2 and row["result"][1]) or (not width and row["result"][0]):
            raise TraceError("SR_E2_REFERENCE_RESULT: noncanonical result width")
        observed.add(row["name"])
        words = [0] * 24
        for parameter, argument in zip(meta["parameters"], row["arguments"], strict=True):
            words[parameter["word"]:parameter["word"] + parameter["width"]] = argument["words"]
        buffers = []
        for buffer_index, buffer in enumerate(row["buffers"]):
            pointer = "NULL"
            if buffer["phase"] == "post":
                value = data[row["thread"], row["sequence"], buffer["argument"], "post"]
                payload_bytes += len(value)
                if value:
                    pointer = f'bytes_{index}_{buffer_index}'
                    source.append(f'static const uint8_t {pointer}[] = {{{",".join(str(b) for b in value)}}};')
            digest = ','.join(str(b) for b in bytes.fromhex(buffer["sha256"]))
            buffers.append(f'  {{{buffer["argument"]}, {1 if buffer["phase"] == "pre" else 2}, {buffer["length"]}u, {{{digest}}}, {pointer}}},')
        payload = "NULL"
        if buffers:
            source += [f'static const struct sr_e2_reference_buffer buffers_{index}[] = {{', *buffers, '};',
                       f'static const struct sr_e2_reference_payload payload_{index} = {{{len(buffers)}, buffers_{index}}};']
            payload = f'&payload_{index}'
        source += [f'static const struct sr_e2_call call_{index} = {{',
                   f'  .meta = &sr_e2_reference_imports[{meta["index"]}].meta, .thread = {row["thread"]}u, .sequence = {row["sequence"]}ull,',
                   f'  .words = {{{",".join(str(w) + "u" for w in words)}}},',
                   f'  .result = {{{row["result"][0]}u, {row["result"][1]}u}}, .guest_errno = {row["errno"]}', '};']
        rows.append(f'  {{{row["thread"]}u, 0, 0, {row["sequence"]}ull, &call_{index}, {payload}}},')
    threads = sorted({r["thread"] for r in records})
    if len(threads) > 4096:
        raise TraceError("SR_E2_REFERENCE_THREADS: cursor thread-map bound exceeded")
    source += ['const struct sr_e2_reference_row sr_e2_reference_rows[] = {', *rows, '};',
               f'const size_t sr_e2_reference_row_count = {len(rows)};',
               f'const uint32_t sr_e2_reference_threads[] = {{{",".join(str(t) + "u" for t in threads)}}};',
               f'const size_t sr_e2_reference_thread_count = {len(threads)};', '']
    report = {"schema": "armport_sr_e2_native_reference_v1", "decision": "PREPARED_NOT_ADMITTED",
              "trace_plan_id": plan["trace_plan_id"], "reference_sha256": trace_id,
              "selected_imports": sorted(selected), "unobserved_imports": sorted(selected - observed),
              "imports": len(imports), "rows": len(rows), "threads": len(threads),
              "post_buffers": sum(key[3] == "post" for key in expected),
              "post_bytes": payload_bytes, "native_semantics": "HOST_REQUIRED",
              "replay_admission": "NOT_RUN", "game_replay": "NOT_RUN"}
    output.mkdir(parents=True, exist_ok=False)
    # Exclusive namespace and source creation; rejected bytes are never replaced.
    with (output / "sr_e2_reference.c").open("x") as stream:
        stream.write('\n'.join(source))
    write_json(output / "reference.json", report)
    return report
