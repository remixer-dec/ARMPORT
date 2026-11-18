"""Static and assembler-backed lint for SR AArch64 templates."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import InputError, ToolchainError
from .io import read_jsonl
from .sr_contract import get_sr_contract, validate_sr_contract
from .sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateResult,
    emit_unsupported_trap,
)


SR_TEMPLATE_LINT_VERSION = 1
_REGISTER = re.compile(
    r"(?i)(?<![A-Za-z0-9_.])"
    r"(?:[wx](?:[0-9]|[12][0-9]|30)|[wx]zr|wsp|sp|nzcv|"
    r"[vqdshb](?:[0-9]|[12][0-9]|3[01]))"
    r"(?![A-Za-z0-9_.])"
)


@dataclass(frozen=True, slots=True)
class TemplateLintIssue:
    reason_code: str
    line_number: int
    label: str


class TemplateLinter:
    """Validate a contract once and retain only isolated register policies."""

    def __init__(self, contract: Mapping[str, Any] | None = None):
        registers = validate_sr_contract(
            get_sr_contract() if contract is None else contract)['register_map']
        self._guest_integer = {_physical(str(value)): str(value).lower()
                               for value in registers['guest_core'].values()}
        self._dedicated = {_physical(str(value)): str(value).lower()
                           for value in registers['dedicated_host'].values()}
        self._scratch = frozenset(_physical(str(value)) for value in registers['integer_scratch'])
        self._forbidden = frozenset(_physical(str(value)) for value in registers['forbidden'])

    def lint(self, result: TemplateResult) -> tuple[TemplateLintIssue, ...]:
        issues = self.lint_lowered(result.lines)
        if result.internal_error:
            return (TemplateLintIssue('SR_TEMPLATE_INTERNAL_ERROR', 1, result.internal_error),
                    *issues)
        return issues

    def lint_lowered(self, lines, *, bound_control=()):
        """Check rewrites while retaining frame operations in the bound transfer."""
        allowed_frame_lines = frozenset(bound_control)
        issues = _lint_with_registers(lines, self._guest_integer, self._dedicated,
                                     self._scratch, self._forbidden)
        return tuple(issue for issue in issues
                     if issue.reason_code != "SR_TEMPLATE_HOST_FRAME_REGISTER"
                     or lines[issue.line_number - 1] not in allowed_frame_lines)


def lint_template_text(
    result: TemplateResult, *, contract: Mapping[str, Any] | None = None,
) -> tuple[TemplateLintIssue, ...]:
    """Check one untrusted contract, or use TemplateLinter for a whole emission."""
    if contract is None:
        global _DEFAULT_LINTER
        if _DEFAULT_LINTER is None:
            _DEFAULT_LINTER = TemplateLinter()
        return _DEFAULT_LINTER.lint(result)
    return TemplateLinter(contract).lint(result)


_DEFAULT_LINTER: TemplateLinter | None = None


def _lint_with_registers(lines, guest_integer, dedicated, scratch, forbidden):
    issues: list[TemplateLintIssue] = []

    for line_number, source_line in enumerate(lines, 1):
        line = source_line.split("//", 1)[0]
        for match in _REGISTER.finditer(line):
            name = match.group(0).lower()
            if name == "nzcv" or name in {"xzr", "wzr"}:
                continue
            if (
                name[0] in {"v", "q", "d", "s", "h", "b"}
                and len(name) > 1
                and name[1].isdigit()
            ):
                continue
            if name in {"sp", "wsp"} or _physical(name) in {"x29", "x30"}:
                issues.append(
                    TemplateLintIssue(
                        "SR_TEMPLATE_HOST_FRAME_REGISTER",
                        line_number,
                        f"host frame register {name} is forbidden inside templates",
                    )
                )
                continue
            physical = _physical(name)
            if physical in forbidden:
                issues.append(
                    TemplateLintIssue(
                        "SR_TEMPLATE_FORBIDDEN_REGISTER",
                        line_number,
                        f"contract-forbidden register {name} is used",
                    )
                )
            elif physical in guest_integer and name != guest_integer[physical]:
                issues.append(
                    TemplateLintIssue(
                        "SR_TEMPLATE_GUEST_WIDTH",
                        line_number,
                        f"guest register {name} must use its 32-bit mapping",
                    )
                )
            elif physical in dedicated and name != dedicated[physical]:
                issues.append(
                    TemplateLintIssue(
                        "SR_TEMPLATE_DEDICATED_WIDTH",
                        line_number,
                        f"dedicated register {name} has the wrong width",
                    )
                )
            elif physical not in guest_integer and physical not in dedicated and physical not in scratch:
                issues.append(
                    TemplateLintIssue(
                        "SR_TEMPLATE_SCRATCH_REGISTER",
                        line_number,
                        f"register {name} is outside the contract scratch set",
                    )
                )

    if any(_instruction(line) == "bl" for line in lines):
        branch_index = next(
            index for index, line in enumerate(lines) if _instruction(line) == "bl"
        )
        before = _physical_registers(lines[:branch_index])
        after = _physical_registers(lines[branch_index + 1 :])
        for physical in sorted({"x16", "x17"} & before & after):
            issues.append(
                TemplateLintIssue(
                    "SR_TEMPLATE_CALL_LIVE_SCRATCH",
                    branch_index + 1,
                    f"{physical} appears live across a host call",
                )
            )
    return tuple(issues)


def require_template_lint(
    result: TemplateResult,
    *,
    contract: Mapping[str, Any] | None = None,
    assembler: str = "aarch64-linux-gnu-as",
) -> None:
    issues = lint_template_text(result, contract=contract)
    if issues:
        first = issues[0]
        raise InputError(f"{first.reason_code}: line {first.line_number}: {first.label}")
    assemble_template_batch((result,), assembler=assembler)


def assemble_template_batch(
    results: Sequence[TemplateResult],
    *,
    assembler: str = "aarch64-linux-gnu-as",
) -> None:
    """Assemble templates together under the product ARMv8.0 baseline."""

    executable = shutil.which(assembler)
    if executable is None:
        raise ToolchainError(f"SR_TEMPLATE_ASSEMBLER_MISSING: {assembler}")
    if not results:
        raise InputError("SR_TEMPLATE_ASSEMBLY: no templates were supplied")
    source_lines = [".arch armv8-a", ".text"]
    for index, result in enumerate(results):
        symbol = f"sr_template_{index:08x}"
        source_lines.extend(
            (
                ".p2align 2",
                f".type {symbol}, %function",
                f"{symbol}:",
                *result.lines,
                f".size {symbol}, .-{symbol}",
            )
        )
    source_lines.append('.section .note.GNU-stack,"",%progbits')
    with tempfile.TemporaryDirectory(prefix="armport-sr-template-") as temporary:
        root = Path(temporary)
        source = root / "templates.S"
        output = root / "templates.o"
        source.write_text("\n".join(source_lines) + "\n", encoding="utf-8")
        completed = subprocess.run(
            [executable, "-march=armv8-a", "-o", str(output), str(source)],
            check=False,
            capture_output=True,
            text=True,
        )
    if completed.returncode:
        detail = next(
            (
                line.strip()
                for line in completed.stderr.splitlines()
                if line.strip() and "assembler messages" not in line.lower()
            ),
            "assembler rejected template text",
        )
        raise ToolchainError(f"SR_TEMPLATE_ARMV8_BASELINE: {detail}")


def run_trap_template_gate(
    form_paths: Iterable[Path],
    *,
    assembler: str = "aarch64-linux-gnu-as",
) -> dict[str, Any]:
    """Lint and assemble one universal trap template for every census form."""

    contract = get_sr_contract()
    results: list[TemplateResult] = []
    form_count = 0
    libraries: set[str] = set()
    for path in form_paths:
        resolved = path.resolve()
        if not resolved.is_file():
            raise InputError(f"SR_TEMPLATE_GATE_INPUT: forms file is missing: {resolved}")
        for record in read_jsonl(resolved):
            form_key = record.get("form_key")
            if not isinstance(form_key, Mapping):
                raise InputError("SR_TEMPLATE_GATE_INPUT: form record lacks form_key")
            if form_count > 0xFFFF_FFFF:
                raise InputError("SR_TEMPLATE_GATE_INPUT: too many forms")
            instance = TemplateInstance(
                isa=str(form_key.get("isa", "")),
                encoding=b"",
                it_cond=None,
                form_key=dict(form_key),
                library=resolved.parent.name,
            )
            context = TemplateContext.create(form_count, contract=contract)
            result = emit_unsupported_trap(instance, context)
            issues = lint_template_text(result, contract=contract)
            if issues:
                first = issues[0]
                raise InputError(
                    f"{first.reason_code}: form {form_count}: {first.label}"
                )
            results.append(result)
            form_count += 1
        libraries.add(resolved.parent.name)
    if not results:
        raise InputError("SR_TEMPLATE_GATE_INPUT: census contains no forms")
    assemble_template_batch(results, assembler=assembler)
    return {
        "schema_version": SR_TEMPLATE_LINT_VERSION,
        "status": "passed",
        "decision": "READY_FOR_SR_A2",
        "form_records": form_count,
        "censuses": len(libraries),
        "lint_failures": 0,
        "assembly_failures": 0,
    }


def _physical(register: str) -> str:
    normalized = register.lower()
    if normalized in {"sp", "wsp"}:
        return "sp"
    if len(normalized) >= 2 and normalized[0] in {"w", "x"} and normalized[1:].isdigit():
        return "x" + normalized[1:]
    raise InputError(f"SR_TEMPLATE_LINT_REGISTER: invalid integer register {register!r}")


def _instruction(line: str) -> str:
    stripped = line.split("//", 1)[0].strip().lower()
    if not stripped or stripped.startswith(".") or stripped.endswith(":"):
        return ""
    return stripped.split(None, 1)[0]


def _physical_registers(lines: Sequence[str]) -> set[str]:
    values: set[str] = set()
    for line in lines:
        for match in _REGISTER.finditer(line.split("//", 1)[0]):
            name = match.group(0).lower()
            if name[:1] in {"w", "x"} and name not in {"wzr", "xzr"}:
                values.add(_physical(name))
    return values
