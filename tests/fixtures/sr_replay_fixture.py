"""Small E1-wire fixtures shared by replay component suites."""
from armport.io import stable_digest
from armport.sr_trace import PLAN_SCHEMA


def meta(index: int, symbol: str, classes: list[str], returned: str = "int32", policy: str = "always") -> dict:
    parameters, offset = [], 0
    for cls in classes:
        width = 2 if cls in {"int64_pair", "f64_softfp"} else 1
        if width == 2:
            offset = (offset + 1) & ~1
        parameters.append({"class": cls, "word": offset, "width": width})
        offset += width
    return {"index": index, "symbol": symbol, "parameters": parameters,
            "return_class": returned, "buffers": [], "trace_policy": policy}


def plan(imports: list[dict] | None = None) -> dict:
    result = {"schema": PLAN_SCHEMA, "schema_version": 1, "boundary_ledger_id": "00" * 32,
              "imports": imports or [meta(0, "getpid", []), meta(1, "observe", ["int32"])]}
    result["trace_plan_id"] = stable_digest(result)
    return result


def record(name: str, sequence: int, *, words: list[list[int]] | None = None, classes: list[str] | None = None,
           result: list[int] | None = None, returned: str = "int32", thread: int = 1) -> dict:
    return {"kind": "call", "name": name, "thread": thread, "sequence": sequence, "flags": 0,
            "arguments": [{"class": cls, "words": value} for cls, value in zip(classes or [], words or [], strict=True)],
            "buffers": [], "result": result or [0, 0], "return_class": returned, "errno": 0, "timestamp_ns": 0}
