#!/usr/bin/env python3
"""Capture SR-D2 legacy ctype bytes through the installed ARM32 worker."""

from __future__ import annotations

import argparse
import io
import os
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import ArmportError, InputError
from armport.io import stable_digest, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_support import (
    FAMILY_FIND_EXIDX,
    SrSupportHttpClient,
    SupportExport,
    SupportFamilyRequest,
    encode_support_batch,
)


WORDS = 384
TRIALS = 64
CTYPE_XOR = 0xA5C33C5A
TOLOWER_XOR = 0x5A3CC3A5
CAPTURE_SEED = 0xD2C7_1B1C_2026_1002


def probe_binding(image: bytes) -> tuple[int, SupportExport]:
    with io.BytesIO(image) as handle:
        elf = ELFFile(handle)
        if elf["e_machine"] != "EM_ARM" or elf.elfclass != 32:
            raise InputError("SR_D2_DEVICE_DATA: probe is not ELF32 ARM")
        table = elf.get_section_by_name(".sr_image_table")
        symbols = elf.get_section_by_name(".dynsym")
        if table is None or symbols is None:
            raise InputError("SR_D2_DEVICE_DATA: probe sections are missing")
        found = [
            (index, symbol) for index, symbol in enumerate(symbols.iter_symbols())
            if symbol.name == "__gnu_Unwind_Find_exidx" and symbol["st_shndx"] != "SHN_UNDEF"
        ]
        if len(found) != 1:
            raise InputError("SR_D2_DEVICE_DATA: probe export is missing or ambiguous")
        index, symbol = found[0]
        return int(table["sh_addr"]), SupportExport(
            FAMILY_FIND_EXIDX, index, int(symbol["st_value"]), symbol.name,
        )


def capture(endpoint: str, token: str, image: bytes, output: Path, cache: Path, *,
            max_jobs: int, progress_server: str) -> dict[str, object]:
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise InputError(f"SR_D2_DEVICE_DATA: output namespace is not empty: {output}")
    output.mkdir(parents=True, exist_ok=True)
    table_rva, export = probe_binding(image)
    client = SrSupportHttpClient(endpoint, token, cache, cache_read_policy="fresh")
    reporter = ProgressReporter(script_name="sr_d2_device_data", server=progress_server)
    ctype: dict[int, int] = {}
    tolower: dict[int, int] = {}
    repeated = 0
    trials = 0
    jobs = 0
    while len(ctype) < WORDS:
        if jobs >= max_jobs:
            raise InputError(
                f"SR_D2_DEVICE_DATA: coverage incomplete words={len(ctype)}/{WORDS}"
            )
        family = SupportFamilyRequest(FAMILY_FIND_EXIDX, CAPTURE_SEED,
                                      trials, TRIALS)
        batch = encode_support_batch(
            image, table_rva=table_rva, exports=[export], families=[family],
            max_output_bytes=64 * 1024,
        )
        result, cache_hit, _ = client.execute(batch, run_label=f"sr-d2-data-{jobs:03d}")
        if result.status != 0 or len(result.families) != 1:
            raise InputError("SR_D2_DEVICE_DATA: device probe rejected")
        if result.families[0].trials_run != TRIALS or len(result.mismatches) != TRIALS:
            raise InputError("SR_D2_DEVICE_DATA: probe observations are incomplete")
        for mismatch in result.mismatches:
            pc = mismatch.reference[0]
            index = pc % WORDS
            values = (mismatch.candidate[1] ^ CTYPE_XOR,
                      mismatch.candidate[2] ^ TOLOWER_XOR)
            if index in ctype:
                repeated += 1
                if (ctype[index], tolower[index]) != values:
                    raise InputError("SR_D2_DEVICE_DATA: repeated device word differs")
            else:
                ctype[index], tolower[index] = values
        jobs += 1
        trials += TRIALS
        complete = len(ctype)
        reporter.report(stage="D2", phase="device-data", items_completed=complete,
                        items_total=WORDS, cache_hits=int(cache_hit),
                        cache_misses=int(not cache_hit), cpus_active=1, cpus_total=1)
        print(f"sr-d2 device-data words={complete}/{WORDS} jobs={jobs}", flush=True)
    ctype_bytes = b"".join(ctype[index].to_bytes(4, "little") for index in range(WORDS))
    tolower_bytes = b"".join(tolower[index].to_bytes(4, "little") for index in range(WORDS))
    (output / "ctype.bin").write_bytes(ctype_bytes)
    (output / "tolower.bin").write_bytes(tolower_bytes)
    body: dict[str, object] = {
        "schema": "armport_sr_d2_device_data_v1", "decision": "PASS",
        "provider_profile": client.capabilities["provider_profile"],
        "worker_session_generation": client.capabilities["worker_session_generation"],
        "words": WORDS, "bytes_per_table": len(ctype_bytes), "jobs": jobs,
        "trials": trials, "repeated_observations": repeated,
    }
    body["capture_id"] = stable_digest({
        **body, "ctype": ctype_bytes.hex(), "tolower": tolower_bytes.hex(),
    })
    write_json(output / "capture-summary.json", body)
    reporter.report(stage="D2", phase="device-data", progress=100,
                    total_progress_all_tasks=100, cpus_active=0, cpus_total=1)
    return body


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--max-jobs", type=int, default=128)
    parser.add_argument("--progress-server", default="http://192.168.64.1:8765")
    args = parser.parse_args()
    try:
        token = os.environ.get(args.auth_token_env, "")
        if not token:
            raise InputError("SR_D2_DEVICE_DATA: auth token is unavailable")
        report = capture(args.endpoint, token, args.probe.read_bytes(), args.output, args.cache,
                         max_jobs=args.max_jobs, progress_server=args.progress_server)
        print(
            f"sr-d2 device-data decision={report['decision']} words={report['words']} "
            f"jobs={report['jobs']} trials={report['trials']}"
        )
        return 0
    except (ArmportError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
