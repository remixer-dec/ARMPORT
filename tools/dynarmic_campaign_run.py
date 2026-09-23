#!/usr/bin/env python3
"""Run the frozen Task 7B scalar-F32 Dynarmic campaign.

The launcher binds each statically admitted source instruction to an ordinary
ARMport target before campaign execution.  It is intentionally explicit about
all input artifacts and keeps Dynarmic acceptance as a separate command.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import shutil
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Callable

from elftools.elf.elffile import ELFFile

from armport.dynarmic_branch import DynarmicTranslationEngine
from armport.dynarmic_campaign import (
    DynarmicCampaignPlan,
    DynarmicCampaignProgress,
    run_dynarmic_campaign,
    dynarmic_campaign_state_record,
    write_dynarmic_campaign,
    DynarmicCampaignResult,
    validate_dynarmic_campaign_state,
)
from armport.dynarmic_verification_adapter import (
    DynarmicQualificationSpecification,
    DynarmicVerificationBoundary,
    DynarmicVerificationBoundaryAdapter,
    frozen_dynarmic_cases,
)
from armport.io import read_json, stable_digest, write_json
from armport.translation_engine import EngineRequest, TranslationRegion, instruction_identity
from armport.verify import Assembler


_OPERATIONS = frozenset(("vadd.f32", "vsub.f32", "vmul.f32"))
_REGISTER = re.compile(r"s(?:[0-9]|[12][0-9]|3[01])\Z")
_DEFAULT_REMAINING_EXACT_PCS = 336_801
_DEFAULT_FULL_THRESHOLD = 10_000


def _parse_pc(value: object) -> int:
    if isinstance(value, bool):
        raise ValueError("guest PC is boolean")
    return int(str(value), 0)


def _accepted_keys(path: Path, source_identity: str) -> set[tuple[str, int, str, int]]:
    result: set[tuple[str, int, str, int]] = set()
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            for instruction in record.get("source_instructions", ()):
                if (
                    instruction.get("isa_state") == "arm"
                    and int(instruction.get("size", 0)) == 4
                ):
                    result.add((source_identity, _parse_pc(instruction["guest_pc"]), "arm", 4))
    return result


def _candidate_instruction(
    instruction: object,
) -> tuple[str, tuple[int, int, int]] | None:
    if not isinstance(instruction, dict):
        return None
    mnemonic = str(instruction.get("mnemonic", ""))
    if mnemonic not in _OPERATIONS or int(instruction.get("size", 0)) != 4:
        return None
    operands = instruction.get("operands")
    if (
        not isinstance(operands, list)
        or len(operands) != 3
        or any(
            not isinstance(item, dict)
            or item.get("type") != "register"
            or not _REGISTER.fullmatch(str(item.get("name", "")))
            for item in operands
        )
    ):
        return None
    names = tuple(str(item["name"]) for item in operands)
    if instruction.get("writeback") is not False:
        return None
    if set(map(str, instruction.get("registers_read", ()))) != set(names[1:]):
        return None
    if list(map(str, instruction.get("registers_written", ()))) != [names[0]]:
        return None
    return mnemonic, tuple(int(name[1:]) for name in names)


def _load_candidates(
    *, source: Path, packets: Path, source_identity: str
) -> dict[tuple[str, int, str, int], tuple[dict[str, Any], dict[str, Any]]]:
    with source.open("rb") as handle:
        elf = ELFFile(handle)
        section_addresses = {
            index: int(section["sh_addr"])
            for index, section in enumerate(elf.iter_sections())
        }
    result: dict[
        tuple[str, int, str, int], tuple[dict[str, Any], dict[str, Any]]
    ] = {}
    with packets.open("r", encoding="utf-8") as handle:
        for line in handle:
            packet = json.loads(line)
            if packet.get("source_isa") != "arm":
                continue
            boundary = (packet.get("extraction_evidence") or {}).get("boundary") or {}
            try:
                section_address = section_addresses[int(boundary["section_index"])]
                section_offset = int(boundary["section_offset"])
            except (KeyError, TypeError, ValueError):
                continue
            for instruction in packet.get("instructions", ()):
                decoded = _candidate_instruction(instruction)
                if decoded is None:
                    continue
                _mnemonic, _registers = decoded
                offset = int(instruction["offset"])
                key = (source_identity, section_address + section_offset + offset, "arm", 4)
                if key in result:
                    raise ValueError("duplicate statically admitted exact PC")
                result[key] = (packet, instruction)
    return result


def _alias(registers: tuple[int, int, int]) -> str:
    destination, left, right = registers
    if destination == left == right:
        return "all"
    if destination == left:
        return "destination-left"
    if destination == right:
        return "destination-right"
    return "distinct"


def _canary_keys(
    candidates: dict[tuple[str, int, str, int], tuple[dict[str, Any], dict[str, Any]]],
) -> list[tuple[str, int, str, int]]:
    selected: dict[tuple[str, str], tuple[str, int, str, int]] = {}
    for key, (_packet, instruction) in sorted(candidates.items(), key=lambda item: item[0][1]):
        decoded = _candidate_instruction(instruction)
        assert decoded is not None
        mnemonic, registers = decoded
        selected.setdefault((mnemonic, _alias(registers)), key)
    required = {
        (operation, alias)
        for operation in _OPERATIONS
        for alias in ("distinct", "destination-left", "destination-right", "all")
    }
    if set(selected) < required:
        missing = sorted(required - set(selected))
        raise ValueError(f"frozen Dynarmic canary shapes are missing: {missing}")
    return [selected[item] for item in sorted(required)]


def _request(
    packet: dict[str, Any], instruction: dict[str, Any], target: str = "aarch64-linux-android21"
) -> EngineRequest:
    # The branch contract is a one-instruction region, so keep the exact
    # function boundary metadata but align the packet instruction list with
    # the one-entry function plan.  The source bytes still come from the
    # original ELF plus extraction boundary below.
    packet = {**packet, "instructions": [instruction]}
    instruction_id = instruction_identity(packet, instruction)
    offset = int(instruction["offset"])
    region_seed = {
        "function_id": packet["function_id"],
        "instruction_id": instruction_id,
        "offset": offset,
    }
    region = TranslationRegion(
        f"dynarmic-region-{stable_digest(region_seed)[:20]}",
        "full_function",
        (instruction_id,),
        offset,
        offset + 4,
        "a32-scalar-entry",
        "a32-scalar-exit",
        ("single-instruction",),
    )
    plan_body = {
        "function_id": packet["function_id"],
        "instruction_id": instruction_id,
        "offset": offset,
        "route": ["dynarmic_a32"],
    }
    function_plan = {
        "plan_id": f"dynarmic-plan-{stable_digest(plan_body)[:20]}",
        "route": ["dynarmic_a32"],
        "instructions": [{
            "instruction_id": instruction_id,
            "offset": offset,
            "size": 4,
            "mnemonic": str(instruction["mnemonic"]),
        }],
    }
    return EngineRequest(
        packet=packet,
        function_plan=function_plan,
        region=region,
        module_context={},
        layout_facts=[],
        target_style="speed",
        target=target,
    )


def _progress_event(
    *, stage: str, phase: str, completed: int, total: int, status: str = "running",
    overall_percent: float | None = None,
) -> dict[str, Any]:
    percent = 100.0 if total <= 0 else min(100.0, completed * 100.0 / total)
    return {
        "schema_version": 1,
        "kind": "progress",
        "stage": stage,
        "phase": phase,
        "status": status,
        "items_completed": max(0, min(completed, total)),
        "items_total": max(0, total),
        "work_completed": max(0, min(completed, total)),
        "work_total": max(0, total),
        "actual_percent": round(percent, 6),
        "overall_percent": round(
            percent if overall_percent is None else overall_percent, 6
        ),
        "eta_seconds": None,
    }


def _materialize(
    *,
    keys: Iterable[tuple[str, int, str, int]],
    candidates: dict[tuple[str, int, str, int], tuple[dict[str, Any], dict[str, Any]]],
    engine: DynarmicTranslationEngine,
    adapter: DynarmicVerificationBoundaryAdapter,
    matrix: bool,
    progress: Callable[[dict[str, Any]], None],
) -> tuple[DynarmicCampaignPlan, dict[str, DynarmicVerificationBoundary]]:
    selected = tuple(sorted(keys))
    total = len(selected)
    boundaries: dict[str, DynarmicVerificationBoundary] = {}
    specifications: list[DynarmicQualificationSpecification] = []
    for completed, key in enumerate(selected, 1):
        progress(_progress_event(
            stage="dynarmic-campaign(1/4)",
            phase=f"materialize-targets({completed - 1}/{total})",
            completed=completed - 1,
            total=total,
            overall_percent=(completed - 1) * 25.0 / total if total else 25.0,
        ))
        packet, instruction = candidates[key]
        request = _request(packet, instruction)
        result = engine.translate(request)
        if result.status != "translated":
            reason = result.metadata.get("reason_codes") or ("DYNARMIC_TRANSLATION_FAILED",)
            raise ValueError(str(reason[0]))
        manifest = {
            "status": "translated",
            "engine": engine.identity(),
            "engine_result_id": (
                "dynarmic-result-"
                + stable_digest({"source_key": list(key)})[:20]
            ),
        }
        boundary = adapter.bind(
            source_elf=engine.source_elf,
            request=request,
            result=result,
            manifest=manifest,
            engine=engine,
        )
        cases = frozen_dynarmic_cases(boundary)
        specification = DynarmicQualificationSpecification.create(
            boundary,
            cases=(
                cases
                if matrix
                else (
                    next(
                        case
                        for case in cases
                        if "values:ordinary_exact_normals" in case.required_obligations
                    ),
                )
            ),
        )
        boundaries[specification.target_identity] = boundary
        specifications.append(specification)
        progress(_progress_event(
            stage="dynarmic-campaign(1/4)",
            phase=f"materialize-targets({completed}/{total})",
            completed=completed,
            total=total,
            overall_percent=completed * 25.0 / total if total else 25.0,
        ))
    plan = DynarmicCampaignPlan.create(
        source_artifact_identity=selected[0][0],
        specifications=specifications,
        predeclared_source_keys=selected,
        accepted_source_keys=(),
        remaining_exact_pcs=_DEFAULT_REMAINING_EXACT_PCS,
        marginal_threshold=1 if matrix else _DEFAULT_FULL_THRESHOLD,
    )
    return plan, boundaries


def _reason(error: BaseException) -> str:
    code = getattr(error, "reason_code", None)
    if isinstance(code, str) and code:
        return code
    message = str(error).split(":", 1)[0].strip()
    if re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", message):
        return message
    return type(error).__name__.upper()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-elf", type=Path, required=True)
    parser.add_argument("--packets", type=Path, required=True)
    parser.add_argument("--accepted", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--build-metadata", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--cohort", choices=("canary", "full"), required=True)
    parser.add_argument("--progress-file", type=Path)
    parser.add_argument("--progress-seconds", type=float, default=10.0)
    parser.add_argument(
        "--remote-progress",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="mirror progress to LOG_SERVER/defaults after /health succeeds (default: enabled)",
    )
    args = parser.parse_args(argv)
    if args.progress_seconds < 0:
        parser.error("--progress-seconds must be nonnegative")
    if not args.source_elf.is_file() or not args.packets.is_file() or not args.accepted.is_file():
        parser.error("all frozen input artifacts must be files")
    if not args.helper.is_file() or not args.build_metadata.is_file():
        parser.error("helper and approved build metadata must be files")
    output = args.output_dir
    if output.exists() and any(output.iterdir()):
        parser.error("output namespace must be new and empty")
    output.mkdir(parents=True, exist_ok=True)
    progress_path = args.progress_file or output / "progress.json"
    reporter = DynarmicCampaignProgress(
        progress_path,
        remote_enabled=args.remote_progress,
        interval_seconds=args.progress_seconds,
    )
    started = time.monotonic()
    current = _progress_event(
        stage="dynarmic-campaign(1/4)",
        phase="load-inputs(0/1)",
        completed=0,
        total=1,
        overall_percent=0.0,
    )
    last_event = current

    def publish(event: dict[str, Any]) -> None:
        nonlocal last_event
        last_event = dict(event)
        reporter(last_event)

    publish(current)
    try:
        source_identity = hashlib.sha256(args.source_elf.read_bytes()).hexdigest()
        accepted = _accepted_keys(args.accepted, source_identity)
        candidates = _load_candidates(
            source=args.source_elf,
            packets=args.packets,
            source_identity=source_identity,
        )
        marginal = sorted(set(candidates) - accepted)
        marginal_candidates = {key: candidates[key] for key in marginal}
        selected = (
            _canary_keys(marginal_candidates)
            if args.cohort == "canary"
            else marginal
        )
        if not selected:
            raise ValueError("the selected Dynarmic cohort is empty")
        publish(_progress_event(
            stage="dynarmic-campaign(1/4)",
            phase="load-inputs(1/1)",
            completed=1,
            total=1,
            overall_percent=5.0,
        ))
        assembler_path = shutil.which("aarch64-linux-gnu-as")
        if assembler_path is None:
            raise ValueError("DYNARMIC_AARCH64_ASSEMBLER_UNAVAILABLE")
        engine = DynarmicTranslationEngine(
            helper_command=args.helper,
            source_elf=args.source_elf,
            build_metadata=args.build_metadata,
        )
        adapter = DynarmicVerificationBoundaryAdapter(
            Assembler([assembler_path], "gas", "aarch64-linux-android21")
        )
        plan, boundaries = _materialize(
            keys=selected,
            candidates=candidates,
            engine=engine,
            adapter=adapter,
            matrix=args.cohort == "canary",
            progress=publish,
        )
        publish(_progress_event(
            stage="dynarmic-campaign(1/4)",
            phase=f"materialize-targets({len(selected)}/{len(selected)})",
            completed=len(selected),
            total=len(selected),
            overall_percent=25.0,
        ))
        # The full cohort uses the statically predeclared marginal set.  The
        # canary is deliberately thresholded at one target per selected shape.
        result = run_dynarmic_campaign(
            plan=plan,
            boundaries=boundaries,
            progress_callback=publish,
        )
        campaign_path = output / "campaign-result.json"
        state_path = output / "campaign-state.json"
        write_dynarmic_campaign(campaign_path, result)
        write_json(state_path, dynarmic_campaign_state_record(result))
        reread = DynarmicCampaignResult.from_record(read_json(campaign_path))
        validate_dynarmic_campaign_state(read_json(state_path), reread)
        print(
            "status=" + str(result.report["status"])
            + " decision=" + str(result.report["decision"])
            + " targets=" + str(result.report["evidence_records"])
            + " exact_pcs=" + str(result.report["promoted_exact_pcs"])
            + "/" + str(result.report["exact_pc_denominator"])
            + " elapsed_seconds=" + f"{time.monotonic() - started:.3f}",
            flush=True,
        )
        return 0
    except BaseException as error:
        # Leave the last valid progress checkpoint in place, then publish a
        # compact terminal diagnostic without exposing identity values.
        failed = dict(last_event)
        failed["status"] = "failed"
        failed["reason"] = _reason(error)
        publish(failed)
        print(f"status=failed reason={_reason(error)}", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
