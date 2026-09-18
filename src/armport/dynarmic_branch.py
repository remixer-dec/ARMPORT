"""Optional, bounded Dynarmic A32 translation producer.

The branch supports only the frozen Task 7A scalar-F32 instruction family. It
does not import or link Dynarmic: all frontend work stays behind the explicit
child-helper boundary.
"""

from __future__ import annotations

import hashlib
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from elftools.elf.elffile import ELFFile

from .dynarmic_bridge import (
    BRIDGE_CONTRACT_VERSION,
    BridgeLimits,
    DynarmicBridge,
    DynarmicBridgeError,
    DynarmicRequest,
    SourceLocation,
    response_disposition,
)
from .io import read_json, stable_digest
from .translation_engine import (
    EngineCapability,
    EngineRequest,
    EngineResult,
    TranslationEngine,
    address_profile_capability,
    address_profile_decline_result,
)


DYNARMIC_ENGINE_VERSION = "dynarmic-a32-scalar-f32-v1"
DYNARMIC_GRAPH_SCHEMA_VERSION = 1
DYNARMIC_PROFILE = "compat32"
DYNARMIC_SOURCE_PC = 0x1000
_REGISTER = re.compile(r"s(?:[0-9]|[12][0-9]|3[01])\Z")
_MNEMONICS = {
    "vadd.f32": (0xEE300A00, "FPAdd32", "fadd"),
    "vsub.f32": (0xEE300A40, "FPSub32", "fsub"),
    "vmul.f32": (0xEE200A00, "FPMul32", "fmul"),
}
_ENCODING_MASK = 0xFFB00F50


class DynarmicGraphError(ValueError):
    def __init__(self, reason_code: str, label: str):
        self.reason_code = reason_code
        super().__init__(f"{reason_code}: {label}")


@dataclass(frozen=True, slots=True)
class AdmittedScalarF32:
    instruction_id: str
    mnemonic: str
    destination: int
    left: int
    right: int
    source_bytes: bytes


class DynarmicTranslationEngine(TranslationEngine):
    """Translate an explicitly selected scalar-F32 region through Dynarmic IR."""

    name = "dynarmic_a32"
    version = DYNARMIC_ENGINE_VERSION
    capabilities = ("full_function", "instruction_run")

    def __init__(
        self,
        *,
        helper_command: str | Path,
        source_elf: Path,
        build_metadata: Path,
        limits: BridgeLimits | None = None,
    ) -> None:
        self.helper_command = helper_command
        self.source_elf = Path(source_elf)
        self.build_metadata_path = Path(build_metadata)
        self.build_metadata = read_json(self.build_metadata_path)
        if (
            self.build_metadata.get("approval_status") != "approved"
            or self.build_metadata.get("contract_version") != BRIDGE_CONTRACT_VERSION
        ):
            raise ValueError("DYNARMIC_BUILD_METADATA_UNAPPROVED")
        self.source_identity = hashlib.sha256(self.source_elf.read_bytes()).hexdigest()
        helper = str(helper_command)
        resolved_helper = shutil.which(helper)
        if resolved_helper is None and Path(helper).is_file():
            resolved_helper = str(Path(helper).resolve())
        self.helper_identity = (
            hashlib.sha256(Path(resolved_helper).read_bytes()).hexdigest()
            if resolved_helper is not None
            else "unavailable"
        )
        self.limits = limits or BridgeLimits(
            source_bytes=4,
            mapped_bytes=4,
            operation_count=16,
            output_bytes=64 * 1024,
            guest_steps=8,
            wall_time_ms=5000,
        )

    def identity(self) -> dict[str, Any]:
        return {
            **super().identity(),
            "profile": DYNARMIC_PROFILE,
            "protocol": BRIDGE_CONTRACT_VERSION,
            "source_input": "explicit-elf",
            "limits": self.limits.to_dict(),
            "build_metadata_identity": stable_digest(self.build_metadata),
            "helper_artifact_identity": self.helper_identity,
        }

    def check_capability(self, request: EngineRequest) -> EngineCapability:
        profile_decline = address_profile_capability(request, self)
        if profile_decline is not None:
            return profile_decline
        reason = _static_admission_reason(request)
        if reason is not None:
            return EngineCapability("declined", reason, _reason_label(reason))
        if request.target != "aarch64-linux-android21":
            return EngineCapability(
                "declined",
                "DYNARMIC_TARGET_UNSUPPORTED",
                "the frozen producer targets aarch64-linux-android21 only",
            )
        return EngineCapability("supported")

    def translate(self, request: EngineRequest) -> EngineResult:
        profile_decline = address_profile_decline_result(request, self)
        if profile_decline is not None:
            return profile_decline
        reason = _static_admission_reason(request)
        if reason is not None:
            return _declined(reason)
        try:
            admitted = _admitted_instruction(request, self.source_elf)
        except DynarmicGraphError as error:
            return EngineResult(
                status="failed",
                diagnostics=[str(error)],
                metadata={"reason_codes": [error.reason_code]},
            )

        bridge = DynarmicBridge(self.helper_command)
        try:
            capability, reason_code, label = bridge.capability(
                operation="translate_a32", pilot_profile=DYNARMIC_PROFILE
            )
            if capability == "unavailable":
                # Only a genuinely absent optional helper is an availability
                # miss. A present helper that crashes, times out, or violates
                # the protocol is a failed selected route and must not fall
                # through as though static admission declined it.
                if reason_code != "BRIDGE_HELPER_UNAVAILABLE":
                    return EngineResult(
                        status="failed",
                        diagnostics=[label],
                        metadata={"reason_codes": [reason_code]},
                    )
                return EngineResult(
                    status="unavailable",
                    diagnostics=[label],
                    metadata={"reason_codes": [reason_code]},
                )
            if capability == "declined":
                return _declined(reason_code, label)
            handshake = bridge.handshake
            assert handshake is not None
            expected_revision = str(self.build_metadata.get("source", {}).get("revision", ""))
            expected_build = str(self.build_metadata.get("helper", {}).get("build", ""))
            if (
                handshake.upstream_revision != expected_revision
                or handshake.helper_build != expected_build
            ):
                return EngineResult(
                    status="failed",
                    diagnostics=["helper handshake disagrees with approved build metadata"],
                    metadata={"reason_codes": ["DYNARMIC_HELPER_METADATA_MISMATCH"]},
                )
            response = bridge.request(
                DynarmicRequest(
                    operation="translate_a32",
                    request_label=f"{request.packet['function_id']}:{admitted.instruction_id}"[:128],
                    source_artifact={
                        "artifact_identity": self.source_identity
                    },
                    source_bytes=admitted.source_bytes,
                    source_locations=(
                        SourceLocation(
                            admitted.instruction_id,
                            DYNARMIC_SOURCE_PC,
                            "arm",
                            32,
                        ),
                    ),
                    pilot_profile=DYNARMIC_PROFILE,
                    limits=self.limits,
                    payload={
                        "architecture_version": "v7",
                        "cpsr": 0x10,
                        "fpscr": 0,
                        "allowed_exit_ids": ["fallthrough"],
                    },
                )
            )
            disposition = response_disposition(response)
            if disposition == "declined":
                payload = response["payload"]
                return _declined(str(payload["reason_code"]), str(payload["label"]))
            if disposition != "ok":
                payload = response["payload"]
                code = str(payload.get("reason_code", "DYNARMIC_TRANSLATION_FAILED"))
                return EngineResult(
                    status="failed",
                    diagnostics=[str(payload.get("label", "helper translation failed"))],
                    metadata={"reason_codes": [code]},
                )
            graph = validate_dynarmic_graph(response["payload"].get("graph"), admitted)
            assembly, target_maps = _lower_graph(request, admitted)
            return EngineResult(
                status="translated",
                assembly=assembly,
                analysis={"layout_facts_used": [], "assumptions": []},
                metadata={
                    "assembly_kind": (
                        "region_body"
                        if request.region.kind != "full_function"
                        else "full_function"
                    ),
                    "boundary_contract": {
                        "entry_state": request.region.entry_state,
                        "exit_state": request.region.exit_state,
                    },
                    "target_maps": target_maps,
                    "dynarmic_graph": graph,
                    "producer": self.name,
                    "producer_version": self.version,
                    "helper_build": handshake.helper_build,
                    "upstream_revision": handshake.upstream_revision,
                    "protocol": BRIDGE_CONTRACT_VERSION,
                    "profile": DYNARMIC_PROFILE,
                },
            )
        except DynarmicBridgeError as error:
            return EngineResult(
                status="failed",
                diagnostics=[error.label],
                metadata={"reason_codes": [error.reason_code]},
            )
        finally:
            bridge.close()


def validate_dynarmic_graph(
    value: object, admitted: AdmittedScalarF32
) -> dict[str, Any]:
    """Validate the complete pre-optimization graph and exact origin cover."""

    required = {
        "schema_version",
        "profile",
        "source_instructions",
        "operations",
        "terminal",
        "entry_pc",
        "end_pc",
        "condition",
        "memory_effects",
        "runtime_effects",
    }
    if not isinstance(value, dict) or set(value) != required:
        raise DynarmicGraphError("DYNARMIC_GRAPH_SCHEMA", "graph fields are invalid")
    if (
        value["schema_version"] != DYNARMIC_GRAPH_SCHEMA_VERSION
        or value["profile"] != "compat32-scalar-f32-v1"
        or value["entry_pc"] != DYNARMIC_SOURCE_PC
        or value["end_pc"] != DYNARMIC_SOURCE_PC + 4
        or value["condition"] != "al"
        or value["memory_effects"] != []
        or value["runtime_effects"] != []
    ):
        raise DynarmicGraphError("DYNARMIC_GRAPH_BOUNDARY", "graph boundary is outside the pilot")
    expected_source = {
        "instruction_id": admitted.instruction_id,
        "pc": DYNARMIC_SOURCE_PC,
        "mode": "arm",
        "width": 32,
        "bytes": admitted.source_bytes.hex(),
    }
    if value["source_instructions"] != [expected_source]:
        raise DynarmicGraphError("DYNARMIC_GRAPH_SOURCE", "graph source record does not match")

    operations = value["operations"]
    if not isinstance(operations, list) or len(operations) != 4:
        raise DynarmicGraphError("DYNARMIC_GRAPH_OPERATIONS", "graph must contain four operations")
    expected_kinds = [
        "A32GetExtendedRegister32",
        "A32GetExtendedRegister32",
        _MNEMONICS[admitted.mnemonic][1],
        "A32SetExtendedRegister32",
    ]
    expected_operands = [
        [{"kind": "s_register", "value": admitted.left}],
        [{"kind": "s_register", "value": admitted.right}],
        [{"kind": "value", "value": "op-1"}, {"kind": "value", "value": "op-2"}],
        [
            {"kind": "s_register", "value": admitted.destination},
            {"kind": "value", "value": "op-3"},
        ],
    ]
    defined: set[str] = set()
    for index, operation in enumerate(operations, 1):
        if not isinstance(operation, dict) or set(operation) != {
            "id", "kind", "type", "operands", "origins"
        }:
            raise DynarmicGraphError("DYNARMIC_GRAPH_OPERATION_SCHEMA", "operation is malformed")
        operation_id = f"op-{index}"
        if (
            operation["id"] != operation_id
            or operation["kind"] != expected_kinds[index - 1]
            or operation["operands"] != expected_operands[index - 1]
            or operation["origins"] != [admitted.instruction_id]
            or operation["type"] != ("Void" if index == 4 else "U32")
        ):
            raise DynarmicGraphError("DYNARMIC_GRAPH_OPERATION", "operation shape or origin is invalid")
        for operand in operation["operands"]:
            if operand["kind"] == "value" and operand["value"] not in defined:
                raise DynarmicGraphError("DYNARMIC_GRAPH_USE_BEFORE_DEF", "operation references an undefined value")
        defined.add(operation_id)
    terminal = value["terminal"]
    if terminal != {
        "kind": "fallthrough",
        "exit_id": "fallthrough",
        "target_pc": DYNARMIC_SOURCE_PC + 4,
        "origins": [admitted.instruction_id],
    }:
        raise DynarmicGraphError("DYNARMIC_GRAPH_EXIT", "terminal is incomplete or foreign")
    return value


def _static_admission_reason(request: EngineRequest) -> str | None:
    if request.packet.get("source_isa") != "arm":
        return "DYNARMIC_SOURCE_MODE_UNSUPPORTED"
    if len(request.region.instruction_ids) != 1:
        return "DYNARMIC_SOURCE_SHAPE_UNSUPPORTED"
    planned = _region_instruction(request)
    if planned is None or planned.get("size") != 4:
        return "DYNARMIC_SOURCE_SHAPE_UNSUPPORTED"
    raw = _raw_instruction(request, str(planned["instruction_id"]))
    if raw is None or raw.get("mnemonic") not in _MNEMONICS:
        return "DYNARMIC_OPCODE_UNSUPPORTED"
    operands = raw.get("operands")
    if (
        not isinstance(operands, list)
        or len(operands) != 3
        or any(
            not isinstance(item, Mapping)
            or item.get("type") != "register"
            or not _REGISTER.fullmatch(str(item.get("name", "")))
            for item in operands
        )
    ):
        return "DYNARMIC_OPERAND_FORM_UNSUPPORTED"
    names = [str(item["name"]) for item in operands]
    if (
        raw.get("writeback") is not False
        or set(map(str, raw.get("registers_read", []))) != set(names[1:])
        or list(map(str, raw.get("registers_written", []))) != [names[0]]
    ):
        return "DYNARMIC_DECODE_EFFECT_MISMATCH"
    return None


def _admitted_instruction(request: EngineRequest, source_elf: Path) -> AdmittedScalarF32:
    planned = _region_instruction(request)
    assert planned is not None
    instruction_id = str(planned["instruction_id"])
    raw = _raw_instruction(request, instruction_id)
    assert raw is not None
    source_bytes = _read_instruction_bytes(source_elf, request.packet, int(raw["offset"]), 4)
    word = int.from_bytes(source_bytes, "little")
    names = [str(item["name"]) for item in raw["operands"]]
    expected = tuple(int(item[1:]) for item in names)
    decoded = (
        ((word >> 12) & 15) * 2 + ((word >> 22) & 1),
        ((word >> 16) & 15) * 2 + ((word >> 7) & 1),
        (word & 15) * 2 + ((word >> 5) & 1),
    )
    mnemonic = str(raw["mnemonic"])
    if word & _ENCODING_MASK != _MNEMONICS[mnemonic][0] or decoded != expected:
        raise DynarmicGraphError(
            "DYNARMIC_SOURCE_DECODE_MISMATCH",
            "source bytes do not match the admitted semantic instruction",
        )
    return AdmittedScalarF32(instruction_id, mnemonic, *decoded, source_bytes)


def _read_instruction_bytes(source_elf: Path, packet: Mapping[str, Any], offset: int, size: int) -> bytes:
    evidence = packet.get("extraction_evidence")
    boundary = evidence.get("boundary") if isinstance(evidence, Mapping) else None
    if not isinstance(boundary, Mapping):
        raise DynarmicGraphError("DYNARMIC_SOURCE_BOUNDARY", "packet has no exact ELF boundary")
    section_index = boundary.get("section_index")
    section_offset = boundary.get("section_offset")
    if type(section_index) is not int or type(section_offset) is not int:
        raise DynarmicGraphError("DYNARMIC_SOURCE_BOUNDARY", "packet ELF boundary is malformed")
    try:
        with source_elf.open("rb") as handle:
            elf = ELFFile(handle)
            section = elf.get_section(section_index)
            data = section.data()
            start = section_offset + offset
            result = data[start : start + size]
    except (OSError, ValueError, TypeError) as error:
        raise DynarmicGraphError("DYNARMIC_SOURCE_UNAVAILABLE", "source ELF cannot be read") from error
    if len(result) != size:
        raise DynarmicGraphError("DYNARMIC_SOURCE_BOUNDARY", "instruction bytes are outside the source boundary")
    return bytes(result)


def _region_instruction(request: EngineRequest) -> dict[str, Any] | None:
    wanted = request.region.instruction_ids[0] if len(request.region.instruction_ids) == 1 else None
    return next(
        (
            item
            for item in request.function_plan.get("instructions", [])
            if isinstance(item, dict) and item.get("instruction_id") == wanted
        ),
        None,
    )


def _raw_instruction(request: EngineRequest, instruction_id: str) -> dict[str, Any] | None:
    planned = request.function_plan.get("instructions", [])
    raw = request.packet.get("instructions", [])
    by_id = {
        str(plan["instruction_id"]): item
        for plan, item in zip(planned, raw)
        if isinstance(plan, dict) and isinstance(item, dict) and plan.get("instruction_id")
    }
    return by_id.get(instruction_id)


def _lower_graph(
    request: EngineRequest, admitted: AdmittedScalarF32
) -> tuple[str, list[dict[str, Any]]]:
    operation = _MNEMONICS[admitted.mnemonic][2]
    # GNU as drops ``.L`` symbols unless invoked with a tool-specific flag.
    # Use retained, non-global labels scoped by the stable region label so the
    # neutral object resolver works identically with Clang and GNU assemblers.
    region_label = re.sub(r"[^A-Za-z0-9_]", "_", request.region.region_id)
    start_label = f"armport_dynarmic_{region_label}_map_0_start"
    end_label = f"armport_dynarmic_{region_label}_map_0_end"
    if request.region.kind == "full_function":
        symbol = str(request.packet["symbol"])
        assembly = (
            ".text\n.p2align 2\n"
            f".global {symbol}\n.type {symbol}, %function\n{symbol}:\n"
            + f"{start_label}:\n"
            + f"    {operation} s{admitted.destination}, s{admitted.left}, s{admitted.right}\n"
            + "    ret\n"
            + f"{end_label}:\n"
            + f".size {symbol}, .-{symbol}\n"
        )
        includes_tail = True
    else:
        assembly = (
            f"{start_label}:\n"
            f"    {operation} s{admitted.destination}, s{admitted.left}, s{admitted.right}\n"
            f"{end_label}:\n"
        )
        includes_tail = False
    mapping = {
        "mapping_id": "dynarmic-map-0",
        "region_id": request.region.region_id,
        "source_instruction_ids": [admitted.instruction_id],
        "start_label": start_label,
        "end_label": end_label,
        "includes_synthesized_tail": includes_tail,
    }
    return assembly, [mapping]


def _declined(reason_code: str, label: str | None = None) -> EngineResult:
    return EngineResult(
        status="declined",
        diagnostics=[label or _reason_label(reason_code)],
        metadata={"capability_decision": True, "reason_codes": [reason_code]},
    )


def _reason_label(reason_code: str) -> str:
    return {
        "DYNARMIC_WIDE_DATA64_UNSUPPORTED": "wide_data64 is outside the compat32 pilot",
        "DYNARMIC_SOURCE_MODE_UNSUPPORTED": "only unconditional ARM mode is supported",
        "DYNARMIC_SOURCE_SHAPE_UNSUPPORTED": "the pilot requires exactly one 32-bit instruction",
        "DYNARMIC_OPCODE_UNSUPPORTED": "instruction opcode is outside scalar vadd/vsub/vmul f32",
        "DYNARMIC_OPERAND_FORM_UNSUPPORTED": "the pilot requires three scalar S-register operands",
        "DYNARMIC_DECODE_EFFECT_MISMATCH": "decoded effects do not match the scalar register form",
    }.get(reason_code, "Dynarmic declined the bounded translation request")
