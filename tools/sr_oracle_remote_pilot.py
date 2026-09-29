"""Run the bounded SR-A3 ARM32 device-oracle pilot and deterministic rerun."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from armport.io import read_jsonl, write_json
from armport.sr_device_oracle import (
    SR_ORACLE_OK,
    SR_ORACLE_PAGE_EXECUTE,
    SR_ORACLE_PAGE_READ,
    SR_ORACLE_PAGE_WRITE,
    SrOracleInstance,
    SrOraclePage,
    encode_oracle_batch,
    parse_oracle_output,
)


SAFE_MNEMONICS = {
    "adc", "add", "and", "asr", "bic", "clz", "cmn", "cmp", "eor",
    "lsl", "lsr", "mov", "movt", "movw", "mvn", "nop", "orr", "rsc",
    "rsb", "ror", "sbc", "sub", "teq", "tst", "ubfx", "uxtb", "uxth",
}
PAGE_SIZE = 4096
PILOT_CENSUS_IDENTITY = "sr-0.4-census-fmodex-v2-accepted"


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


def _request(endpoint: str, token: str, method: str, path: str, value: object | None = None) -> dict:
    body = b"" if value is None else _canonical(value)
    request = urllib.request.Request(
        endpoint.rstrip("/") + path,
        data=body if method != "GET" else None,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as failure:
        detail = failure.read().decode("utf-8", "replace")[:300]
        raise RuntimeError(f"{method} {path} failed: HTTP {failure.code} {detail}") from failure


def _select_forms(census: Path, count: int) -> list[dict]:
    selected: list[dict] = []
    seen: set[str] = set()
    for record in read_jsonl(census):
        ownership = record["ownership_pc_counts"]
        accepted = record["pc_count"] - ownership.get("fallback_lookup_qualified", 0)
        form = record["form_key"]
        key = json.dumps(form, sort_keys=True, separators=(",", ":"))
        if (
            record["library"] != "libfmodex.so"
            or accepted <= 0
            or ownership.get("fallback_lookup_qualified", 0) != 0
            or form["base_mnemonic"] not in SAFE_MNEMONICS
            or form.get("pc_sp_roles")
            or key in seen
        ):
            continue
        pc = record["exemplar_pcs"][0]
        if pc % 4 or pc % PAGE_SIZE > PAGE_SIZE - 4:
            continue
        seen.add(key)
        selected.append({
            "encoding": record["instance_key"]["encoding"],
            "guest_pc": pc,
            "base_mnemonic": form["base_mnemonic"],
        })
        if len(selected) == count:
            break
    if len(selected) != count:
        raise RuntimeError(f"accepted-only pilot has {len(selected)} safe forms, need {count}")
    return selected


def _batch(forms: list[dict], vectors: int) -> bytes:
    pages_by_address: dict[int, SrOraclePage] = {}
    instances: list[SrOracleInstance] = []
    for index, form in enumerate(forms, start=1):
        pc = form["guest_pc"]
        page_address = pc & ~(PAGE_SIZE - 1)
        pages_by_address.setdefault(
            page_address,
            SrOraclePage(page_address, bytes(PAGE_SIZE), SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_WRITE | SR_ORACLE_PAGE_EXECUTE),
        )
        instances.append(SrOracleInstance(
            instance_id=index,
            guest_pc=pc,
            isa=1,
            encoding=bytes.fromhex(form["encoding"]),
            vector_seed=0xA300_0000_0000_0000 + index * 0x10001,
            vector_count=vectors,
        ))
    return encode_oracle_batch(tuple(instances), tuple(pages_by_address[address] for address in sorted(pages_by_address)))


def _identity(body: dict) -> str:
    return hashlib.sha256(_canonical(body)).hexdigest()


def _submit_and_wait(endpoint: str, token: str, capabilities: dict, batch: bytes, run_label: str) -> tuple[bytes, float, dict]:
    artifact_identity = "sr-a3-fmodex-accepted-pilot-v1"
    artifact = {
        "reference": {
            "kind": "runtime_artifact", "identity": artifact_identity,
            "size_bytes": len(batch), "content_hex": None,
        },
        "content_hex": batch.hex(),
    }
    started = time.monotonic()
    _request(endpoint, token, "POST", "/v1/artifacts", artifact)
    body = {
        "schema_version": 1,
        "provider_profile": "a32_instance_batch_v1",
        "provider_identity": capabilities["provider_identity"],
        "capability_identity": capabilities["capability_identity"],
        "batch_artifact": {"kind": "runtime_artifact", "identity": artifact_identity, "size_bytes": len(batch)},
        "census_binding": {
            "census_identity": PILOT_CENSUS_IDENTITY,
            "library": "libfmodex.so", "qualification_class": "accepted",
            "accepted_pc_count": 98016, "fallback_pc_count": 0,
        },
        "limits": {"max_batch_bytes": len(batch), "max_output_bytes": 8 * 1024 * 1024, "max_wall_time_ms": 300000},
        "run_label": run_label,
    }
    body["request_identity"] = _identity(body)
    submission = _request(endpoint, token, "POST", "/v1/sr-oracle/jobs", body)
    job_id = submission["job_id"]
    deadline = time.monotonic() + 360
    while time.monotonic() < deadline:
        status = _request(endpoint, token, "GET", f"/v1/sr-oracle/jobs/{job_id}")
        if status["state"] in {"completed", "failed", "cancelled"}:
            if status["state"] != "completed":
                raise RuntimeError(f"oracle job {status['state']}: {status.get('reason_code')}")
            result = _request(endpoint, token, "GET", f"/v1/sr-oracle/jobs/{job_id}/result")
            return bytes.fromhex(result["output_hex"]), time.monotonic() - started, result
        time.sleep(0.1)
    raise RuntimeError("oracle job exceeded host polling deadline")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--census", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--forms", type=int, default=20)
    parser.add_argument("--vectors", type=int, default=1000)
    args = parser.parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token:
        raise SystemExit(f"missing {args.auth_token_env}")
    if args.forms != 20 or args.vectors != 1000:
        raise SystemExit("SR-A3 pilot is fixed at 20 forms x 1,000 vectors")
    capabilities = _request(args.endpoint, token, "GET", "/v1/sr-oracle/capabilities")
    if not capabilities.get("job_submission_available"):
        raise SystemExit("oracle admission is not available on the installed APK")
    forms = _select_forms(args.census, args.forms)
    batch = _batch(forms, args.vectors)
    first, first_wall, first_result = _submit_and_wait(args.endpoint, token, capabilities, batch, "pilot-r1")
    second, second_wall, second_result = _submit_and_wait(args.endpoint, token, capabilities, batch, "pilot-r2")
    first_model = parse_oracle_output(first)
    second_model = parse_oracle_output(second)
    if first_model.status != SR_ORACLE_OK or second_model.status != SR_ORACLE_OK:
        raise SystemExit(f"oracle status failure first={first_model.status} second={second_model.status}")
    # elapsed_nanoseconds is intentionally measured data, so deterministic
    # replay compares the canonical semantic sections and ignores that field.
    normalized_first = first[:48] + b"\0" * 8 + first[56:]
    normalized_second = second[:48] + b"\0" * 8 + second[56:]
    deterministic = normalized_first == normalized_second
    vectors = first_model.vector_runs
    throughput = vectors / max(first_wall, 1e-9) * 60.0
    report = {
        "schema": "sr_a3_remote_pilot_v1",
        "endpoint": args.endpoint,
        "forms": len(forms),
        "vectors_per_form": args.vectors,
        "vector_runs": vectors,
        "instances": len(first_model.instances),
        "first_wall_seconds": first_wall,
        "second_wall_seconds": second_wall,
        "first_child_elapsed_nanoseconds": first_model.elapsed_nanoseconds,
        "second_child_elapsed_nanoseconds": second_model.elapsed_nanoseconds,
        "throughput_vectors_per_minute": throughput,
        "throughput_gate": throughput >= 100000.0,
        "deterministic_rerun": deterministic,
        "first_status": first_model.status,
        "second_status": second_model.status,
        "accepted_only": True,
        "fallback_pc_count": 0,
        "forms_selected": forms,
        "response_bytes": [first_result["output_bytes"], second_result["output_bytes"]],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, report)
    print(
        "sr-a3-pilot=" + ("PASS" if deterministic and throughput >= 100000.0 else "FAIL") +
        f" forms={len(forms)} vectors={vectors} deterministic={str(deterministic).lower()} "
        f"throughput_vectors_per_minute={throughput:.0f} fallback_pc_count=0 output={args.output}"
    )
    return 0 if deterministic and throughput >= 100000.0 else 1


if __name__ == "__main__":
    main()
