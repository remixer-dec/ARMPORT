"""AArch64 assembly, ABI, structural, and layout checks with one repair."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ProviderError, ToolchainError
from .io import safe_name, write_json
from .layout import layouts_for_function
from .models import CheckDiagnostic
from .object_verify import inspect_function_object
from .provider import ModelProvider
from .translate import (
    _validate_layout_acknowledgement,
    _validate_translation_response,
    validate_model_assembly,
)

_SIDE_EFFECT_CALLS = {
    "malloc",
    "calloc",
    "realloc",
    "free",
    "memcpy",
    "memmove",
    "write",
    "read",
    "open",
    "close",
    "pthread_mutex_lock",
    "pthread_mutex_unlock",
}
_REGISTER_RE = re.compile(r"\b([wx](?:[12]?[0-9]|30)|sp|xzr|wzr)\b", re.I)
_MEMORY_IMMEDIATE_RE = re.compile(
    r"\[\s*(x(?:[12]?[0-9]|30|zr))\s*"
    r"(?:,\s*#(-?(?:0x[0-9a-f]+|\d+)))?",
    re.I,
)


@dataclass(slots=True)
class Assembler:
    arguments: list[str]
    kind: str
    target: str = "aarch64-linux-android21"
    sysroot: Path | None = None

    def assemble(self, source: Path, output: Path) -> list[CheckDiagnostic]:
        output.parent.mkdir(parents=True, exist_ok=True)
        if self.kind == "clang":
            command = [
                *self.arguments,
                f"--target={self.target}",
                "-c",
                str(source),
                "-o",
                str(output),
            ]
            if self.sysroot:
                command.insert(len(self.arguments) + 1, f"--sysroot={self.sysroot}")
        else:
            command = [*self.arguments, "-o", str(output), str(source)]
        try:
            completed = subprocess.run(
                command, text=True, capture_output=True, check=False, timeout=120
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ToolchainError(f"assembler invocation failed: {error}") from error
        if completed.returncode == 0:
            return []
        detail = completed.stderr.strip() or completed.stdout.strip()
        return [
            CheckDiagnostic(
                checker="assembler",
                code="assembly_failed",
                message=detail[-8000:] or f"assembler exited with {completed.returncode}",
            )
        ]


def resolve_assembler(
    command: str | None,
    *,
    target: str,
    sysroot: Path | None,
    allow_gnu_as: bool = False,
) -> Assembler:
    if command:
        arguments = shlex.split(command)
        if not arguments:
            raise ToolchainError("assembler command is empty")
        kind = "clang" if "clang" in Path(arguments[0]).name else "gas"
        if kind == "gas" and not allow_gnu_as:
            raise ToolchainError(
                "GNU as was selected; pass --allow-non-android-toolchain only "
                "for local testing"
            )
        return Assembler(arguments, kind, target, sysroot)

    configured = os.environ.get("ARMPORT_CLANG")
    if configured:
        return Assembler([configured], "clang", target, sysroot)
    discovered = shutil.which("clang")
    if discovered:
        return Assembler([discovered], "clang", target, sysroot)
    if allow_gnu_as:
        gas = shutil.which("aarch64-linux-gnu-as")
        if gas:
            return Assembler([gas], "gas", target, sysroot)
    raise ToolchainError(
        "Android Clang was not found; set ARMPORT_CLANG or pass --assembler"
    )


def verify_translations(
    packets: list[dict[str, Any]],
    manifests: list[dict[str, Any]],
    *,
    assembler: Assembler,
    object_dir: Path,
    manifest_dir: Path,
    module_context: dict[str, Any],
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
    provider: ModelProvider | None = None,
    object_report_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Verify outputs and perform no more than one repair per function."""

    packet_by_id = {packet["function_id"]: packet for packet in packets}
    verified: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    for manifest in sorted(manifests, key=lambda item: item["function_id"]):
        function_id = manifest["function_id"]
        packet = packet_by_id.get(function_id)
        if packet is None:
            continue
        if manifest.get("status") not in {"translated", "verified"}:
            verified.append(manifest)
            continue
        source = Path(str(manifest["output_file"]))
        diagnostics = _run_checks(
            packet=packet,
            source=source,
            assembler=assembler,
            object_path=object_dir / f"{safe_name(function_id)}.o",
            module_context=module_context,
            layout_candidates=layout_candidates,
            frozen_layouts=frozen_layouts,
            object_report_path=(
                object_report_dir / f"{safe_name(function_id)}.json"
                if object_report_dir
                else None
            ),
        )
        errors = [item for item in diagnostics if item.severity == "error"]
        if errors and provider is not None and int(manifest.get("attempt", 0)) < 1:
            diagnostics = _repair_and_recheck(
                packet=packet,
                manifest=manifest,
                source=source,
                initial_diagnostics=diagnostics,
                provider=provider,
                assembler=assembler,
                object_path=object_dir / f"{safe_name(function_id)}.o",
                module_context=module_context,
                layout_candidates=layout_candidates,
                frozen_layouts=frozen_layouts,
                object_report_path=(
                    object_report_dir / f"{safe_name(function_id)}.json"
                    if object_report_dir
                    else None
                ),
            )
            errors = [item for item in diagnostics if item.severity == "error"]

        manifest["diagnostics"] = [item.to_dict() for item in diagnostics]
        manifest["status"] = "translation_failed" if errors else "verified"
        manifest_path = manifest_dir / f"{safe_name(function_id)}.json"
        write_json(manifest_path, manifest)
        verified.append(manifest)
        if errors:
            failures.append(
                {
                    "schema_version": 1,
                    "function_id": function_id,
                    "status": "translation_failed",
                    "reasons": [item.message for item in errors],
                }
            )
    return verified, failures


def lint_aapcs64(
    assembly: str, *, prototype: dict[str, Any] | None = None
) -> list[CheckDiagnostic]:
    parsed = _parse_assembly(assembly)
    diagnostics: list[CheckDiagnostic] = []
    if not parsed.instructions:
        return [
            CheckDiagnostic(
                checker="abi",
                code="no_instructions",
                message="generated function contains no instructions",
            )
        ]

    stack_diagnostics = _check_stack_paths(parsed)
    diagnostics.extend(stack_diagnostics)
    diagnostics.extend(_check_callee_saved(parsed))
    diagnostics.extend(_check_return_register(parsed, prototype or {}))
    if not any(item.mnemonic == "ret" for item in parsed.instructions) and not any(
        item.mnemonic in {"b", "br"} and index == len(parsed.instructions) - 1
        for index, item in enumerate(parsed.instructions)
    ):
        diagnostics.append(
            CheckDiagnostic(
                checker="abi",
                code="missing_return",
                message="no return or terminal tail call was found",
            )
        )
    return diagnostics


def structural_checks(
    *,
    packet: dict[str, Any],
    assembly: str,
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
) -> list[CheckDiagnostic]:
    parsed = _parse_assembly(assembly)
    diagnostics: list[CheckDiagnostic] = []
    if packet.get("exported") and not _has_global_directive(
        assembly, str(packet["symbol"])
    ):
        diagnostics.append(
            CheckDiagnostic(
                checker="structure",
                code="export_not_global",
                message=(
                    f"exported source symbol {packet['symbol']!r} is not declared "
                    "global in the translation"
                ),
            )
        )
    if not packet.get("exported") and not _has_global_directive(
        assembly, str(packet["symbol"])
    ):
        diagnostics.append(
            CheckDiagnostic(
                checker="structure",
                code="internal_symbol_not_global",
                message=(
                    f"internal source symbol {packet['symbol']!r} must remain "
                    "globally linkable between generated function objects"
                ),
            )
        )
    if not packet.get("exported") and not _has_symbol_directive(
        assembly, ".hidden", str(packet["symbol"])
    ):
        diagnostics.append(
            CheckDiagnostic(
                checker="structure",
                code="internal_symbol_not_hidden",
                message=(
                    f"internal source symbol {packet['symbol']!r} must be global "
                    "hidden for cross-object linking without accidental export"
                ),
            )
        )
    if packet.get("exported") and _has_symbol_directive(
        assembly, ".hidden", str(packet["symbol"])
    ):
        diagnostics.append(
            CheckDiagnostic(
                checker="structure",
                code="export_marked_hidden",
                message=(
                    f"exported source symbol {packet['symbol']!r} is marked hidden"
                ),
            )
        )
    generated_calls = set()
    for item in parsed.instructions:
        if not item.operands:
            continue
        target = _normalize_symbol(item.operands[-1])
        if item.mnemonic == "bl" or (
            item.mnemonic == "b" and target not in parsed.labels
        ):
            generated_calls.add(target)
    source_calls = {_normalize_symbol(item) for item in packet.get("calls", [])}
    missing = source_calls - generated_calls
    extra = generated_calls - source_calls
    for symbol in sorted(missing):
        severity = "error" if symbol in _SIDE_EFFECT_CALLS else "warning"
        diagnostics.append(
            CheckDiagnostic(
                checker="structure",
                code="missing_call",
                message=f"source direct call {symbol!r} is absent from the translation",
                severity=severity,
            )
        )
    for symbol in sorted(extra):
        diagnostics.append(
            CheckDiagnostic(
                checker="structure",
                code="extra_call",
                message=f"translation introduced direct call {symbol!r}",
                severity="warning",
            )
        )

    target_blocks = 1 + sum(
        item.mnemonic.startswith("b.")
        or item.mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}
        for item in parsed.instructions
    )
    source_blocks = max(int(packet.get("basic_blocks", 1)), 1)
    tolerance = max(3, int(source_blocks * 0.75))
    if abs(target_blocks - source_blocks) > tolerance:
        diagnostics.append(
            CheckDiagnostic(
                checker="structure",
                code="block_count_drift",
                message=(
                    f"source has about {source_blocks} blocks; generated control flow "
                    f"has about {target_blocks}"
                ),
                severity="warning",
            )
        )

    mentioned_text = assembly
    for global_symbol in packet.get("global_references", []):
        if global_symbol.startswith(".Ldata_"):
            continue
        if global_symbol not in mentioned_text:
            diagnostics.append(
                CheckDiagnostic(
                    checker="structure",
                    code="missing_global_reference",
                    message=f"source global {global_symbol!r} is not referenced",
                    severity="warning",
                )
            )
    diagnostics.extend(
        _check_layout_offsets(
            packet, assembly, layout_candidates, frozen_layouts
        )
    )
    return diagnostics


@dataclass(slots=True)
class _Instruction:
    line: int
    mnemonic: str
    operands: list[str]


@dataclass(slots=True)
class _ParsedAssembly:
    instructions: list[_Instruction]
    labels: dict[str, int]


def _parse_assembly(assembly: str) -> _ParsedAssembly:
    instructions: list[_Instruction] = []
    labels: dict[str, int] = {}
    for line_number, original in enumerate(assembly.splitlines(), 1):
        line = original.split("//", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        if ":" in line:
            label, remainder = line.split(":", 1)
            if label.strip() and not any(char.isspace() for char in label.strip()):
                labels[label.strip()] = len(instructions)
                line = remainder.strip()
                if not line:
                    continue
        if line.startswith("."):
            continue
        pieces = line.split(None, 1)
        mnemonic = pieces[0].lower()
        operands = _split_operands(pieces[1] if len(pieces) > 1 else "")
        instructions.append(_Instruction(line_number, mnemonic, operands))
    return _ParsedAssembly(instructions, labels)


def _split_operands(value: str) -> list[str]:
    result: list[str] = []
    start = 0
    depth = 0
    for index, character in enumerate(value):
        if character in "[{(":
            depth += 1
        elif character in "]})":
            depth = max(0, depth - 1)
        elif character == "," and depth == 0:
            result.append(value[start:index].strip())
            start = index + 1
    tail = value[start:].strip()
    if tail:
        result.append(tail)
    return result


def _check_stack_paths(parsed: _ParsedAssembly) -> list[CheckDiagnostic]:
    diagnostics: list[CheckDiagnostic] = []
    states: dict[int, int] = {0: 0}
    queue: deque[int] = deque([0])
    reported_merges: set[int] = set()
    while queue:
        index = queue.popleft()
        if index >= len(parsed.instructions):
            continue
        instruction = parsed.instructions[index]
        incoming = states[index]
        effect, understood = _stack_effect(instruction)
        outgoing = incoming + effect
        if not understood:
            diagnostics.append(
                CheckDiagnostic(
                    checker="abi",
                    code="unknown_stack_write",
                    message=f"line {instruction.line}: unsupported write to sp",
                    line=instruction.line,
                )
            )
        if instruction.mnemonic in {"bl", "blr"} and outgoing % 16:
            diagnostics.append(
                CheckDiagnostic(
                    checker="abi",
                    code="misaligned_call_stack",
                    message=(
                        f"line {instruction.line}: stack is not 16-byte aligned "
                        f"at a call (delta {outgoing})"
                    ),
                    line=instruction.line,
                )
            )
        if instruction.mnemonic == "ret" and outgoing != 0:
            diagnostics.append(
                CheckDiagnostic(
                    checker="abi",
                    code="unrestored_stack",
                    message=(
                        f"line {instruction.line}: return leaves stack delta "
                        f"{outgoing}"
                    ),
                    line=instruction.line,
                )
            )
        for successor in _successors(index, instruction, parsed):
            previous = states.get(successor)
            if previous is None:
                states[successor] = outgoing
                queue.append(successor)
            elif previous != outgoing and successor not in reported_merges:
                reported_merges.add(successor)
                diagnostics.append(
                    CheckDiagnostic(
                        checker="abi",
                        code="stack_merge_mismatch",
                        message=(
                            f"control-flow paths reach instruction {successor + 1} "
                            f"with stack deltas {previous} and {outgoing}"
                        ),
                        line=parsed.instructions[successor].line
                        if successor < len(parsed.instructions)
                        else None,
                    )
                )
    return _deduplicate_diagnostics(diagnostics)


def _stack_effect(instruction: _Instruction) -> tuple[int, bool]:
    operands = [item.lower().replace(" ", "") for item in instruction.operands]
    mnemonic = instruction.mnemonic
    if len(operands) >= 3 and operands[:2] == ["sp", "sp"]:
        immediate = _parse_immediate(operands[2])
        if immediate is None:
            return 0, False
        if mnemonic == "sub":
            return immediate, True
        if mnemonic == "add":
            return -immediate, True
    if mnemonic in {"stp", "str"}:
        memory = next((item for item in operands if item.startswith("[sp")), "")
        if memory.endswith("]!"):
            immediate = _memory_displacement(memory)
            return (-immediate if immediate is not None else 0), immediate is not None
    if mnemonic in {"ldp", "ldr"}:
        memory_index = next(
            (index for index, item in enumerate(operands) if item.startswith("[sp")),
            None,
        )
        if memory_index is not None:
            memory = operands[memory_index]
            if memory.endswith("]!"):
                immediate = _memory_displacement(memory)
                return (-immediate if immediate is not None else 0), immediate is not None
            if memory_index + 1 < len(operands):
                immediate = _parse_immediate(operands[memory_index + 1])
                if immediate is not None:
                    return -immediate, True
    writes_sp = bool(operands) and operands[0] == "sp" and mnemonic not in {"cmp"}
    return 0, not writes_sp


def _successors(
    index: int, instruction: _Instruction, parsed: _ParsedAssembly
) -> list[int]:
    next_index = index + 1
    mnemonic = instruction.mnemonic
    if mnemonic in {"ret", "br"}:
        return []
    if mnemonic == "b":
        target = _branch_target(instruction, parsed)
        return [target] if target is not None else []
    if mnemonic.startswith("b.") or mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}:
        target = _branch_target(instruction, parsed)
        result = [next_index] if next_index < len(parsed.instructions) else []
        if target is not None:
            result.append(target)
        return result
    return [next_index] if next_index < len(parsed.instructions) else []


def _branch_target(
    instruction: _Instruction, parsed: _ParsedAssembly
) -> int | None:
    if not instruction.operands:
        return None
    return parsed.labels.get(_normalize_symbol(instruction.operands[-1]))


def _check_callee_saved(parsed: _ParsedAssembly) -> list[CheckDiagnostic]:
    used: set[str] = set()
    saved: set[str] = set()
    restored: set[str] = set()
    has_call = False
    platform_register_used = False
    for instruction in parsed.instructions:
        registers = {
            _canonical_x_register(item)
            for item in _REGISTER_RE.findall(" ".join(instruction.operands))
        }
        platform_register_used = platform_register_used or "x18" in registers
        protected = {
            item
            for item in registers
            if item in {f"x{index}" for index in range(19, 31)}
        }
        if instruction.mnemonic in {"stp", "str"} and any(
            operand.lower().replace(" ", "").startswith("[sp")
            for operand in instruction.operands
        ):
            saved |= protected
        elif instruction.mnemonic in {"ldp", "ldr"} and any(
            operand.lower().replace(" ", "").startswith("[sp")
            for operand in instruction.operands
        ):
            restored |= protected
        else:
            used |= protected
        has_call = has_call or instruction.mnemonic in {"bl", "blr"}
    if has_call:
        used.add("x30")
    diagnostics: list[CheckDiagnostic] = []
    if platform_register_used:
        diagnostics.append(
            CheckDiagnostic(
                checker="abi",
                code="reserved_platform_register",
                message="x18 is reserved by the Android AArch64 platform ABI",
            )
        )
    for register in sorted(used):
        if register not in saved:
            diagnostics.append(
                CheckDiagnostic(
                    checker="abi",
                    code="callee_saved_not_saved",
                    message=f"{register} is used but not saved",
                )
            )
        if register not in restored:
            diagnostics.append(
                CheckDiagnostic(
                    checker="abi",
                    code="callee_saved_not_restored",
                    message=f"{register} is used but not restored",
                )
            )
    return diagnostics


def _check_return_register(
    parsed: _ParsedAssembly, prototype: dict[str, Any]
) -> list[CheckDiagnostic]:
    role = prototype.get("return_role")
    if role is None and isinstance(prototype.get("returns"), dict):
        role = prototype["returns"].get("role")
    if role not in {"pointer", "code_pointer"}:
        return []
    diagnostics: list[CheckDiagnostic] = []
    for index, instruction in enumerate(parsed.instructions):
        if instruction.mnemonic != "ret":
            continue
        for previous in reversed(parsed.instructions[max(0, index - 12) : index]):
            destination = _written_destination(previous)
            if destination == "w0":
                diagnostics.append(
                    CheckDiagnostic(
                        checker="abi",
                        code="truncated_pointer_return",
                        message=(
                            f"line {previous.line}: pointer return is last written "
                            "through w0 instead of x0"
                        ),
                        line=previous.line,
                    )
                )
                break
            if destination == "x0":
                break
    return diagnostics


def _written_destination(instruction: _Instruction) -> str | None:
    if not instruction.operands:
        return None
    if instruction.mnemonic.startswith(
        ("str", "stp", "cmp", "cmn", "tst", "b", "ret")
    ):
        return None
    candidate = instruction.operands[0].strip().lower()
    return candidate if re.fullmatch(r"[wx](?:[12]?[0-9]|30)", candidate) else None


def _check_layout_offsets(
    packet: dict[str, Any],
    assembly: str,
    candidates: dict[str, Any],
    frozen: dict[str, Any],
) -> list[CheckDiagnostic]:
    function_candidates = {
        item["candidate_id"]: item
        for item in candidates.get("object_candidates", [])
        if item.get("function_id") == packet["function_id"]
    }
    if not function_candidates:
        return []
    observed_by_base: dict[str, set[int]] = {}
    for match in _MEMORY_IMMEDIATE_RE.finditer(assembly):
        base = match.group(1).lower()
        offset = int(match.group(2), 0) if match.group(2) else 0
        observed_by_base.setdefault(base, set()).add(offset)
    observed_target_offsets = set().union(*observed_by_base.values()) if observed_by_base else set()
    diagnostics: list[CheckDiagnostic] = []
    for family in frozen.get("object_families", []):
        source_ids = set(family.get("source_candidates", [])) & function_candidates.keys()
        if not source_ids:
            continue
        expected_bases = {
            f"x{str(function_candidates[candidate_id].get('base_register', ''))[1:]}"
            for candidate_id in source_ids
            if str(function_candidates[candidate_id].get("base_register", "")).startswith(
                "r"
            )
        }
        source_offsets = {
            int(field["armv7_offset"])
            for candidate_id in source_ids
            for field in function_candidates[candidate_id].get("fields", [])
        }
        for field in family.get("fields", []):
            arm_offset = int(field["armv7_offset"])
            target_offset = int(field["aarch64_offset"])
            if arm_offset not in source_offsets:
                continue
            if target_offset not in observed_target_offsets:
                diagnostics.append(
                    CheckDiagnostic(
                        checker="layout",
                        code="target_offset_not_observed",
                        message=(
                            f"frozen {family['object_family']} field {arm_offset} -> "
                            f"{target_offset} is not visible in generated memory operands"
                        ),
                        severity="warning",
                    )
                )
            if (
                arm_offset != target_offset
                and any(
                    arm_offset in observed_by_base.get(base, set())
                    for base in expected_bases
                )
                and field.get("role") in {"pointer", "code_pointer", "size"}
            ):
                diagnostics.append(
                    CheckDiagnostic(
                        checker="layout",
                        code="legacy_offset_reused",
                        message=(
                            f"generated code still uses ARMv7 offset {arm_offset} for "
                            f"widened {field.get('role')} field"
                        ),
                    )
                )
    return diagnostics


def _run_checks(
    *,
    packet: dict[str, Any],
    source: Path,
    assembler: Assembler,
    object_path: Path,
    module_context: dict[str, Any],
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
    object_report_path: Path | None,
) -> list[CheckDiagnostic]:
    if not source.is_file():
        return [
            CheckDiagnostic(
                checker="orchestrator",
                code="missing_output",
                message=f"generated assembly is missing: {source}",
            )
        ]
    assembly = source.read_text(encoding="utf-8")
    diagnostics = [
        CheckDiagnostic(
            checker="assembly_policy",
            code="invalid_model_assembly",
            message=message,
        )
        for message in validate_model_assembly(assembly, packet["symbol"])
    ]
    if not diagnostics:
        diagnostics.extend(assembler.assemble(source, object_path))
    prototype = module_context.get("known_prototypes", {}).get(
        _normalize_symbol(packet["symbol"]), {}
    )
    if not diagnostics and object_path.is_file():
        object_report, object_diagnostics = inspect_function_object(
            object_path,
            symbol=str(packet["symbol"]),
            source_calls=[str(item) for item in packet.get("calls", [])],
            source_globals=[
                str(item) for item in packet.get("global_references", [])
            ],
            prototype=prototype,
            known_prototypes=module_context.get("known_prototypes", {}),
        )
        diagnostics.extend(object_diagnostics)
        if object_report_path is not None:
            write_json(object_report_path, object_report)
    diagnostics.extend(lint_aapcs64(assembly, prototype=prototype))
    diagnostics.extend(
        structural_checks(
            packet=packet,
            assembly=assembly,
            layout_candidates=layout_candidates,
            frozen_layouts=frozen_layouts,
        )
    )
    return _deduplicate_diagnostics(diagnostics)


def _repair_and_recheck(
    *,
    packet: dict[str, Any],
    manifest: dict[str, Any],
    source: Path,
    initial_diagnostics: list[CheckDiagnostic],
    provider: ModelProvider,
    assembler: Assembler,
    object_path: Path,
    module_context: dict[str, Any],
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
    object_report_path: Path | None,
) -> list[CheckDiagnostic]:
    previous = source.read_text(encoding="utf-8")
    layout_facts, _ = layouts_for_function(
        packet["function_id"], layout_candidates, frozen_layouts
    )
    request = {
        "contract_version": 2,
        "task": "repair_translation",
        "instructions": [
            "Repair only the reported defects while preserving function behavior.",
            "Keep the exact frozen layout decisions and AAPCS64 ABI.",
            "Return one complete replacement assembly function.",
            "This is the only repair attempt; do not introduce unsupported guesses.",
        ],
        "response_schema": {
            "status": "translated",
            "analysis": {
                "function_kind": "string",
                "argument_roles": {},
                "control_flow_changes": [],
                "layout_facts_used": [],
                "assumptions": [],
            },
            "assembly": "complete replacement assembly",
            "model_metadata": {},
        },
        "original_function": packet,
        "previous_translation": previous,
        "previous_analysis": manifest.get("analysis", {}),
        "frozen_layout_facts": layout_facts,
        "diagnostics": [item.to_dict() for item in initial_diagnostics],
        "required_corrections": [
            item.message for item in initial_diagnostics if item.severity == "error"
        ],
    }
    manifest["attempt"] = 1
    try:
        response = provider.invoke(request)
        assembly, analysis, metadata = _validate_translation_response(response)
        _validate_layout_acknowledgement(analysis, layout_facts)
        policy_errors = validate_model_assembly(assembly, packet["symbol"])
        if policy_errors:
            raise ProviderError("; ".join(policy_errors))
    except ProviderError as error:
        return [
            *initial_diagnostics,
            CheckDiagnostic(
                checker="repair",
                code="repair_failed",
                message=str(error),
            ),
        ]
    backup = source.with_suffix(".attempt0.S")
    shutil.copy2(source, backup)
    source.write_text(assembly.rstrip() + "\n", encoding="utf-8")
    manifest["analysis"] = analysis
    manifest["assumptions"] = [
        str(item) for item in analysis.get("assumptions", [])
    ]
    manifest["model_metadata"] = metadata
    return _run_checks(
        packet=packet,
        source=source,
        assembler=assembler,
        object_path=object_path,
        module_context=module_context,
        layout_candidates=layout_candidates,
        frozen_layouts=frozen_layouts,
        object_report_path=object_report_path,
    )


def _parse_immediate(value: str) -> int | None:
    cleaned = value.strip().lower()
    if cleaned.startswith("#"):
        cleaned = cleaned[1:]
    try:
        return int(cleaned, 0)
    except ValueError:
        return None


def _memory_displacement(memory: str) -> int | None:
    match = re.search(r",#(-?(?:0x[0-9a-f]+|\d+))", memory)
    return int(match.group(1), 0) if match else 0


def _canonical_x_register(value: str) -> str:
    lowered = value.lower()
    return f"x{lowered[1:]}" if lowered.startswith("w") else lowered


def _normalize_symbol(value: str) -> str:
    return value.strip().split("@", 1)[0]


def _has_global_directive(assembly: str, symbol: str) -> bool:
    return _has_symbol_directive(assembly, (".global", ".globl"), symbol)


def _has_symbol_directive(
    assembly: str, directives: str | tuple[str, ...], symbol: str
) -> bool:
    accepted = (directives,) if isinstance(directives, str) else directives
    for line in assembly.splitlines():
        stripped = line.split("//", 1)[0].strip()
        pieces = stripped.split(None, 1)
        if not pieces or pieces[0] not in accepted:
            continue
        names = pieces[1] if len(pieces) > 1 else ""
        if symbol in {item.strip() for item in names.split(",")}:
            return True
    return False


def _deduplicate_diagnostics(
    diagnostics: list[CheckDiagnostic],
) -> list[CheckDiagnostic]:
    result: list[CheckDiagnostic] = []
    seen: set[tuple[str, str, str, int | None]] = set()
    for item in diagnostics:
        key = (item.checker, item.code, item.message, item.line)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result
