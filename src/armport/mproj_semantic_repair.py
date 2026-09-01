"""Fail-closed executable ARM32 flag repairs for Mproj AArch64 units."""

from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Iterable, Mapping
from typing import Any

from .io import stable_digest
from .mproj_verification_ir import MprojVerificationUnit
from .mproj_flag_ownership import (
    MPROJ_FP_FLAG_OWNERSHIP_VERSION,
    MPROJ_PATHWISE_FP_FLAG_OWNERSHIP_VERSION,
    source_fp_compare_transfer_plan,
    source_fp_immediate_transfer_ordinals,
)
from .mproj_fp_semantics import (
    classify_mproj_fp_source_mnemonic,
    mproj_fp_semantics_version,
    mproj_fp_unit_source_opcodes,
)


MPROJ_SEMANTIC_REPAIR_SCHEMA_VERSION = 1
MPROJ_SEMANTIC_REPAIR_VERSION = (
    "arm32-semantic-feature-manifest-v22-complete-impact-tags"
)

_FLAG_NEUTRAL = frozenset({
    "adc", "add", "addhs", "and", "asr", "bfc", "bfi", "bic", "dmb",
    "bl", "blx", "eor", "ldr", "ldrb", "ldrh", "lsl", "lsr", "mla", "mls",
    "mov", "moveq", "movge",
    "movhi", "movhs", "movlo", "movls", "movlt", "movne", "movt", "movw", "rsbmi",
    "mul", "mvn", "orr", "rsb", "sbc", "sbfx", "smlabb", "smmul",
    "smulbb", "smull", "str", "strb", "strh", "sub", "sxth", "ubfx", "uxtab", "uxtb",
    "uxth", "umull", "vadd.f32", "vadd.f64", "vcmpe.f32", "vcvt.f32.f64",
    "vcvt.f32.s32", "vcvt.f32.u32", "vcvt.s32.f32", "vdiv.f32", "vmov",
    "vmov.f32", "vmov.f64", "vmov.i32", "vmul.f32", "vneg.f32",
    "vsub.f32", "vabs.f64", "vneg.f64", "vnmul.f64", "vsqrt.f32",
    "vcmp.f64", "vcmpe.f64",
})
_FLAG_WRITERS = frozenset({
    "adcs", "adds", "ands", "asrs", "bics", "cmn", "cmp", "eors",
    "lsls", "lsrs", "movs", "muls", "mvns", "orrs", "rors", "rrxs",
    "rsbs", "rscs", "sbcs", "subs", "teq", "tst",
})
_FLAG_DEPENDENT = frozenset({
    "adc", "moveq", "movge", "movhi", "movhs", "movlo", "movls",
    "movlt", "movne", "rsbmi", "sbc",
})


def _is_flag_neutral_mnemonic(mnemonic: str) -> bool:
    """Recognize source operations that cannot modify ARM CPSR.NZCV.

    The FP semantic boundary owns the supported VFP/NEON vocabulary,
    including conditioned spellings.  Those operations use FPSCR for FP
    status; only VMRS publishes FP flags to CPSR.
    """

    value = str(mnemonic).lower()
    if value in _FLAG_NEUTRAL:
        return True
    fp_opcode = classify_mproj_fp_source_mnemonic(value)
    return fp_opcode is not None and fp_opcode.base != "vmrs"


@dataclass(frozen=True, slots=True)
class MprojNzcvRepairPlan:
    unit_id: str
    family: str
    effect_id: str | None
    destination_register: int | None
    left_operand: dict[str, Any] | None
    right_operand: dict[str, Any] | None
    preserved_initial_mask: int
    constant_nzcv: int
    plan_id: str

    def as_record(self) -> dict[str, Any]:
        return {**self._identity_body(), "plan_id": self.plan_id}

    def _identity_body(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_SEMANTIC_REPAIR_SCHEMA_VERSION,
            "repair_version": MPROJ_SEMANTIC_REPAIR_VERSION,
            "unit_id": self.unit_id,
            "family": self.family,
            "effect_id": self.effect_id,
            "destination_register": self.destination_register,
            "left_operand": self.left_operand,
            "right_operand": self.right_operand,
            "preserved_initial_mask": f"0x{self.preserved_initial_mask:08x}",
            "constant_nzcv": f"0x{self.constant_nzcv:08x}",
            "source_semantics_justification": {
                "preserve": "ARM32 source sequence does not write NZCV",
                "constant_chain": "Thumb immediate MOVS/LSLS chain has statically exact N/Z/C and preserves only the recorded input flags",
                "movs_immediate": "Thumb MOVS immediate writes N/Z and preserves C/V",
                "adds": "ARM32 32-bit addition NZCV",
                "adds_then_movs_immediate": "ARM32 addition C/V followed by constant Thumb MOVS N/Z",
                "subs": "ARM32 32-bit subtraction NZCV with C meaning no borrow",
                "rsbs": "ARM32 reverse subtraction NZCV with C meaning no borrow",
                "cmn": "ARM32 32-bit comparison addition NZCV",
                "cmp": "ARM32 32-bit comparison subtraction NZCV with C meaning no borrow",
                "logical": "ARM32 logical result writes N/Z, derives C from shifter carry, and preserves V",
                "cache_logical_preserve_v": "the executed AArch64 logical writer supplies exact N/Z/C while input CPSR supplies preserved V",
                "lsls": "ARM32 logical shift left writes N/Z/C and preserves V",
            }[self.family],
            "near_miss_policy": "unsupported mnemonic, shift, alias, or operand shape is not repaired",
        }

    def apply(
        self,
        *,
        initial_cpsr: int,
        cache_cpsr: int,
        final_gprs: tuple[int, ...],
    ) -> int:
        if self.family == "preserve":
            nzcv = initial_cpsr & 0xF000_0000
        elif self.family == "constant_chain":
            nzcv = (
                (initial_cpsr & self.preserved_initial_mask)
                | self.constant_nzcv
            ) & 0xF000_0000
        elif self.family == "cache_logical_preserve_v":
            nzcv = (cache_cpsr & 0xE000_0000) | (
                initial_cpsr & 0x1000_0000
            )
        else:
            if self.family == "adds_then_movs_immediate":
                if self.destination_register is None:
                    return cache_cpsr
                result = final_gprs[self.destination_register] & 0xFFFF_FFFF
                right = _operand_value(self.right_operand, final_gprs)
                if right is None:
                    return cache_cpsr
                left = (result - right) & 0xFFFF_FFFF
                carry = int(left + right > 0xFFFF_FFFF)
                overflow = int(
                    bool((~(left ^ right) & (left ^ result)) & 0x8000_0000)
                )
                nzcv = (
                    self.constant_nzcv
                    | (carry << 29)
                    | (overflow << 28)
                )
                return (cache_cpsr & ~0xF000_0000) | nzcv
            if self.family in {"cmn", "cmp"}:
                left = _operand_value(self.left_operand, final_gprs)
                right = _operand_value(self.right_operand, final_gprs)
                if left is None or right is None:
                    return cache_cpsr
                if self.family == "cmn":
                    result = (left + right) & 0xFFFF_FFFF
                    carry = int(left + right > 0xFFFF_FFFF)
                    overflow = int(
                        bool((~(left ^ right) & (left ^ result)) & 0x8000_0000)
                    )
                else:
                    result = (left - right) & 0xFFFF_FFFF
                    carry = int(left >= right)
                    overflow = int(
                        bool(((left ^ right) & (left ^ result)) & 0x8000_0000)
                    )
                nzcv = _nz(result) | (carry << 29) | (overflow << 28)
                return (cache_cpsr & ~0xF000_0000) | nzcv
            if self.family == "logical" and self.destination_register is None:
                left = _operand_value(self.left_operand, final_gprs)
                right = _operand_value(self.right_operand, final_gprs)
                if left is None or right is None:
                    return cache_cpsr
                result = left & right
            elif self.destination_register is None:
                return cache_cpsr
            else:
                result = final_gprs[self.destination_register] & 0xFFFF_FFFF
            if self.family == "movs_immediate":
                nzcv = _nz(result) | (initial_cpsr & 0x3000_0000)
            elif self.family == "logical":
                right = self.right_operand or {}
                if right.get("type") == "immediate" and (
                    int(right.get("value", 0)) < 0
                    or int(right.get("value", 0)) > 0xFF
                ):
                    carry = (int(right["value"]) & 0x8000_0000) >> 2
                else:
                    carry = initial_cpsr & 0x2000_0000
                nzcv = _nz(result) | carry | (initial_cpsr & 0x1000_0000)
            elif self.family == "lsls":
                source = _operand_value(self.left_operand, final_gprs)
                shift = _operand_value(self.right_operand, final_gprs)
                if source is None or shift is None or not 1 <= shift <= 31:
                    return cache_cpsr
                carry = (source >> (32 - shift)) & 1
                nzcv = _nz(result) | (carry << 29) | (initial_cpsr & 0x1000_0000)
            else:
                right = _operand_value(self.right_operand, final_gprs)
                if right is None:
                    return cache_cpsr
                if self.family == "adds":
                    left = (result - right) & 0xFFFF_FFFF
                    carry = int(left + right > 0xFFFF_FFFF)
                    overflow = int(bool((~(left ^ right) & (left ^ result)) & 0x8000_0000))
                elif self.family == "subs":
                    left = (result + right) & 0xFFFF_FFFF
                    carry = int(left >= right)
                    overflow = int(bool(((left ^ right) & (left ^ result)) & 0x8000_0000))
                else:  # rsbs: result = right - left
                    left = (right - result) & 0xFFFF_FFFF
                    carry = int(right >= left)
                    overflow = int(bool(((right ^ left) & (right ^ result)) & 0x8000_0000))
                nzcv = _nz(result) | (carry << 29) | (overflow << 28)
        return (cache_cpsr & ~0xF000_0000) | nzcv


def plan_mproj_nzcv_repair(
    unit: MprojVerificationUnit,
    *,
    source_effects: Iterable[Mapping[str, Any]] | None = None,
) -> MprojNzcvRepairPlan | None:
    """Return a general semantic plan only for completely understood shapes."""

    effects = tuple(
        dict(item)
        for item in (
            unit.normalized_effects if source_effects is None else source_effects
        )
        if item.get("side") == "arm32_source"
    )
    mnemonics = tuple(str(item.get("mnemonic", "")).lower() for item in effects)
    if effects and all(_is_flag_neutral_mnemonic(mnemonic) for mnemonic in mnemonics):
        return _plan(unit, "preserve", None, None, None, None, 0xF000_0000, 0)
    movs_chain = _movs_immediate_only_chain(effects)
    if movs_chain is not None:
        effect, constant = movs_chain
        return _plan(
            unit,
            "constant_chain",
            effect,
            None,
            None,
            None,
            0x3000_0000,
            constant,
        )
    constant_chain = _constant_thumb_flag_chain(effects)
    if constant_chain is not None:
        effect, preserved, constant = constant_chain
        return _plan(
            unit,
            "constant_chain",
            effect,
            None,
            None,
            None,
            preserved,
            constant,
        )
    arithmetic_chain = _arithmetic_then_movs_immediate(effects)
    if arithmetic_chain is not None:
        effect, destination, right, constant = arithmetic_chain
        return _plan(
            unit,
            "adds_then_movs_immediate",
            effect,
            destination,
            None,
            right,
            0,
            constant,
        )
    writer_indices = [
        index for index, mnemonic in enumerate(mnemonics) if mnemonic in _FLAG_WRITERS
    ]
    if not writer_indices:
        return None
    index = writer_indices[-1]
    effect = effects[index]
    mnemonic = mnemonics[index]
    dependent_tail = tuple(
        value
        for value in mnemonics[index + 1:]
        if value in _FLAG_DEPENDENT
    )
    if any(not _is_flag_neutral_mnemonic(mnemonic)
           for mnemonic in mnemonics[index + 1:]):
        return None
    if dependent_tail and not (
        mnemonic == "tst"
        and all(
            value in {"moveq", "movne", "movhi", "movhs", "movlo", "movls"}
            for value in dependent_tail
        )
    ):
        # A boundary postlude cannot repair a flag value after a later source
        # instruction has already consumed that value.
        return None
    operands = tuple(effect.get("operands") or ())
    if any(operand.get("shift") for operand in operands if isinstance(operand, dict)):
        return None
    destination = _register_index(operands[0].get("name")) if operands else None
    trailing_writes = _register_writes(effects[index + 1:])
    if mnemonic in {"cmn", "cmp"} and len(operands) == 2:
        left = dict(operands[0])
        right = dict(operands[1])
        left_register = (
            _register_index(left.get("name"))
            if left.get("type") == "register"
            else None
        )
        right_register = (
            _register_index(right.get("name"))
            if right.get("type") == "register"
            else None
        )
        if (
            left.get("type") == "register"
            and left_register is not None
            and right.get("type") in {"register", "immediate"}
            and not (right.get("type") == "register" and right_register is None)
            and left_register not in trailing_writes
            and right_register not in trailing_writes
        ):
            return _plan(unit, mnemonic, effect, None, left, right, 0, 0)
    if mnemonic == "movs" and (
        effect.get("isa_state") == "thumb"
        and int(effect.get("size", 0)) == 2
        and len(writer_indices) == 1
        and len(operands) == 2
        and destination is not None
        and destination not in trailing_writes
        and operands[1].get("type") == "immediate"
        and 0 <= int(operands[1].get("value", -1)) <= 0xFF
    ):
        return _plan(unit, "movs_immediate", effect, destination, None, None, 0x3000_0000, 0)
    if mnemonic in {"adds", "subs", "rsbs"} and len(operands) in {2, 3}:
        right = dict(operands[-1])
        right_register = (
            _register_index(right.get("name"))
            if right.get("type") == "register"
            else None
        )
        if (
            destination is not None
            and right.get("type") in {"register", "immediate"}
            and not (right.get("type") == "register" and right_register is None)
            and right_register != destination
            and destination not in trailing_writes
            and right_register not in trailing_writes
        ):
            return _plan(unit, mnemonic, effect, destination, None, right, 0, 0)
    # Partial flag writers can use the input C/V only when no earlier source
    # instruction in the unit wrote flags.  Constant chains were handled by
    # the exact symbolic matcher above.
    earlier_writers_preserve_v = (
        mnemonic == "lsls"
        and all(mnemonics[item] == "movs" for item in writer_indices[:-1])
    )
    if len(writer_indices) != 1 and not earlier_writers_preserve_v:
        return None
    if mnemonic in {"ands", "orrs", "tst"} and len(operands) in {2, 3}:
        right = dict(operands[-1])
        if right.get("shift"):
            return None
        right_register = (
            _register_index(right.get("name"))
            if right.get("type") == "register"
            else None
        )
        supported_right = (
            right.get("type") == "register" and right_register is not None
        ) or (
            right.get("type") == "immediate"
            and (
                effect.get("isa_state") == "thumb"
                or int(right.get("value", 0)) < 0
                or int(right.get("value", 0)) > 0xFF
            )
        )
        if supported_right:
            if mnemonic == "tst":
                left = dict(operands[0])
                left_register = _register_index(left.get("name"))
                if (
                    left_register is not None
                    and left_register not in trailing_writes
                    and right_register not in trailing_writes
                ):
                    return _plan(
                        unit, "logical", effect, None, left, right,
                        0x3000_0000, 0,
                    )
            if (
                destination is not None
                and destination not in trailing_writes
                and right_register not in trailing_writes
            ):
                return _plan(unit, "logical", effect, destination, None, right, 0x3000_0000, 0)
        if (
            mnemonic == "tst"
            and right.get("type") == "immediate"
            and int(right.get("value", 0)) > 0xFF
            and not (int(right.get("value", 0)) & 0x8000_0000)
        ):
            return _plan(
                unit,
                "cache_logical_preserve_v",
                effect,
                None,
                None,
                right,
                0x1000_0000,
                0,
            )
    if mnemonic == "lsls" and len(operands) == 3 and destination is not None:
        left = dict(operands[1])
        right = dict(operands[2])
        left_register = _register_index(left.get("name"))
        if (
            left_register is not None
            and left_register != destination
            and destination not in trailing_writes
            and left_register not in trailing_writes
            and right.get("type") == "immediate"
            and 1 <= int(right.get("value", 0)) <= 31
        ):
            return _plan(unit, "lsls", effect, destination, left, right, 0x1000_0000, 0)
    return None


def _plan(
    unit,
    family,
    effect,
    destination,
    left,
    right,
    preserved_initial_mask,
    constant_nzcv,
) -> MprojNzcvRepairPlan:
    provisional = MprojNzcvRepairPlan(
        unit_id=unit.unit_id,
        family=family,
        effect_id=(str(effect["effect_id"]) if effect is not None else None),
        destination_register=destination,
        left_operand=left,
        right_operand=right,
        preserved_initial_mask=preserved_initial_mask,
        constant_nzcv=constant_nzcv,
        plan_id="0" * 64,
    )
    return MprojNzcvRepairPlan(
        unit_id=provisional.unit_id,
        family=provisional.family,
        effect_id=provisional.effect_id,
        destination_register=provisional.destination_register,
        left_operand=provisional.left_operand,
        right_operand=provisional.right_operand,
        preserved_initial_mask=provisional.preserved_initial_mask,
        constant_nzcv=provisional.constant_nzcv,
        plan_id=stable_digest(provisional._identity_body()),
    )


@dataclass(frozen=True, slots=True)
class MprojExecutableNzcvRepair:
    """One immutable sidecar whose AArch64 bytes run before/after a unit."""

    plan: MprojNzcvRepairPlan
    original_cache_bytes: bytes
    prelude_address: int
    postlude_address: int
    state_address: int
    prelude_bytes: bytes
    postlude_bytes: bytes
    artifact_id: str

    @property
    def instruction_count(self) -> int:
        return (len(self.prelude_bytes) + len(self.postlude_bytes)) // 4

    def as_record(self) -> dict[str, Any]:
        return {**self._identity_body(), "artifact_id": self.artifact_id}

    def _identity_body(self) -> dict[str, Any]:
        rewritten = self.prelude_bytes + self.original_cache_bytes + self.postlude_bytes
        return {
            "schema_version": MPROJ_SEMANTIC_REPAIR_SCHEMA_VERSION,
            "repair_version": MPROJ_SEMANTIC_REPAIR_VERSION,
            "plan": self.plan.as_record(),
            "original_cache_bytes": self.original_cache_bytes.hex(),
            "rewritten_bytes": rewritten.hex(),
            "segments": {
                "prelude_address": f"0x{self.prelude_address:x}",
                "original_cache_execution": "in_place",
                "postlude_address": f"0x{self.postlude_address:x}",
                "state_address": f"0x{self.state_address:x}",
            },
            "relocation_safety": {
                "original_cache_bytes_relocated": False,
                "absolute_sidecar_addresses_hash_bound": True,
                "sidecar_position_is_outside_guest_address_space": True,
            },
            "live_register_safety": {
                "guest_x0_x15_preserved": True,
                "scratch_registers": ["x16", "x17", "x18", "x19"],
                "runtime_x20_x29_preserved": True,
                "link_x30_and_sp_preserved": True,
            },
            "execution_policy": "common input materialization initializes a hash-bound NZCV slot; the postlude computes ARM flags in executable AArch64 and returns to the independently selected boundary",
        }


def build_mproj_executable_nzcv_repair(
    *,
    unit: MprojVerificationUnit,
    original_cache_bytes: bytes,
    prelude_address: int,
    postlude_address: int,
    state_address: int,
    original_entry_address: int,
    source_effects: Iterable[Mapping[str, Any]] | None = None,
) -> MprojExecutableNzcvRepair | None:
    """Construct hash-bound executable bytes for one admitted repair plan."""

    plan = plan_mproj_nzcv_repair(unit, source_effects=source_effects)
    if plan is None or not original_cache_bytes:
        return None
    if (
        plan.family == "cache_logical_preserve_v"
        and not _single_executed_cache_logical_writer(original_cache_bytes)
    ):
        return None
    # The immutable slot is initialized from the common paired input before
    # either execution.  Keeping the prelude empty preserves all translator
    # scratch live-ins at internal unit cutpoints; the repair itself remains
    # executable because the postlude loads and combines the slot in AArch64.
    prelude = b""
    postlude = _executable_postlude(plan, state_address)
    provisional = MprojExecutableNzcvRepair(
        plan=plan,
        original_cache_bytes=bytes(original_cache_bytes),
        prelude_address=prelude_address,
        postlude_address=postlude_address,
        state_address=state_address,
        prelude_bytes=prelude,
        postlude_bytes=postlude,
        artifact_id="0" * 64,
    )
    return MprojExecutableNzcvRepair(
        plan=plan,
        original_cache_bytes=provisional.original_cache_bytes,
        prelude_address=prelude_address,
        postlude_address=postlude_address,
        state_address=state_address,
        prelude_bytes=prelude,
        postlude_bytes=postlude,
        artifact_id=stable_digest(provisional._identity_body()),
    )


@dataclass(frozen=True, slots=True)
class MprojExecutableIntegerFlagStepRepair:
    """One exact cache writer followed by executable ARM32 NZCV semantics."""

    effect_id: str
    mnemonic: str
    operands: tuple[dict[str, Any], ...]
    immediate_carry: str | int | None
    original_cache_bytes: bytes
    sidecar_address: int
    state_address: int
    sidecar_bytes: bytes
    artifact_id: str

    @property
    def instruction_count(self) -> int:
        return len(self.sidecar_bytes) // 4

    def as_record(self) -> dict[str, Any]:
        return {**self._identity_body(), "artifact_id": self.artifact_id}

    def _identity_body(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_SEMANTIC_REPAIR_SCHEMA_VERSION,
            "repair_version": MPROJ_SEMANTIC_REPAIR_VERSION,
            "effect_id": self.effect_id,
            "mnemonic": self.mnemonic,
            "operands": self.operands,
            "immediate_carry": self.immediate_carry,
            "original_cache_bytes": self.original_cache_bytes.hex(),
            "rewritten_bytes": (
                self.original_cache_bytes + self.sidecar_bytes
            ).hex(),
            "segments": {
                "original_cache_execution": "in_place",
                "sidecar_address": f"0x{self.sidecar_address:x}",
                "state_address": f"0x{self.state_address:x}",
            },
            "source_semantics_justification": (
                "the sidecar executes the paired ARM32 writer's NZCV rules "
                "from its captured cache operands and preceding guest NZCV"
            ),
            "relocation_safety": {
                "original_cache_bytes_relocated": False,
                "sidecar_addresses_hash_bound": True,
            },
            "live_register_safety": {
                "guest_x0_x15_preserved": True,
                "wrapper_restores_scratch_x16_x20": True,
                "link_x30_and_sp_preserved": True,
            },
            "execution_policy": (
                "the immutable AArch64 sidecar runs immediately after its "
                "exact paired cache instruction"
            ),
        }


_LOGICAL_FLAG_WRITERS = frozenset({
    "ands", "bics", "eors", "mvns", "orrs", "teq", "tst",
})
_ARITHMETIC_FLAG_WRITERS = frozenset({
    "adcs", "adds", "cmn", "cmp", "rsbs", "rscs", "sbcs", "subs",
})
_IMMEDIATE_SHIFT_TYPES = {
    1: "asr",
    2: "lsl",
    3: "lsr",
    4: "ror",
    5: "rrx",
}
_REGISTER_SHIFT_TYPES = {
    6: "asr",
    7: "lsl",
    8: "lsr",
    9: "ror",
}
_EXECUTABLE_INTEGER_FLAG_WRITERS = frozenset({
    "adcs", "adds", "ands", "asrs", "bics", "cmn", "cmp", "eors",
    "lsls", "lsrs", "movs", "mvns", "orrs", "rors", "rrxs", "rsbs",
    "rscs", "sbcs", "subs", "teq", "tst",
})
_ARM_CONDITION_SUFFIXES = frozenset({
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le",
})


def arm32_integer_flag_writer_mnemonic(mnemonic: str) -> str | None:
    """Return the executable flag operation behind an ARM predicate.

    Predication controls whether a writer executes; it does not change the
    writer's arithmetic.  Restrict suffix stripping to the closed set of
    executable integer flag writers so ordinary mnemonics ending in condition
    letters cannot be misclassified.
    """

    value = str(mnemonic).lower()
    if value in _EXECUTABLE_INTEGER_FLAG_WRITERS:
        return value
    stem, separator, qualifier = value.partition(".")
    if len(stem) <= 2 or stem[-2:] not in _ARM_CONDITION_SUFFIXES:
        return None
    operation = stem[:-2] + (separator + qualifier if separator else "")
    return operation if operation in _EXECUTABLE_INTEGER_FLAG_WRITERS else None


def arm32_integer_flag_writer_predicate(mnemonic: str) -> str | None:
    """Return ``al`` or the canonical predicate for a supported writer."""

    value = str(mnemonic).lower()
    operation = arm32_integer_flag_writer_mnemonic(value)
    if operation is None:
        return None
    if value == operation:
        return "al"
    condition = value.partition(".")[0][-2:]
    return {"hs": "cs", "lo": "cc"}.get(condition, condition)


def arm32_shifted_operand_spec(
    operand: Mapping[str, Any],
) -> tuple[str, str, int | str] | None:
    """Return one canonical ARM32 shifter specification or fail closed.

    A return value of ``None`` means that the operand is unshifted. Invalid
    partial or noncanonical shift metadata raises ``ValueError`` so callers do
    not accidentally interpret a malformed shifted operand as unshifted.
    """

    if operand.get("shift"):
        raise ValueError("legacy shifted operand metadata is unsupported")
    shift_type = int(operand.get("shift_type") or 0)
    shift_value = operand.get("shift_value")
    shift_register = operand.get("shift_register")
    if not shift_type and shift_value is None and shift_register is None:
        return None
    if operand.get("type") != "register":
        raise ValueError("only ARM register operands can carry a shift")
    if shift_type in _REGISTER_SHIFT_TYPES:
        if shift_value is not None or not isinstance(shift_register, str):
            raise ValueError("register shift metadata is incomplete")
        if _register_index(shift_register) is None:
            raise ValueError("register shift count is not an ARM32 GPR")
        return _REGISTER_SHIFT_TYPES[shift_type], "register", shift_register.lower()
    name = _IMMEDIATE_SHIFT_TYPES.get(shift_type)
    if name is None or shift_register is not None or not isinstance(shift_value, int):
        raise ValueError("immediate shift metadata is incomplete")
    if name == "rrx":
        if shift_value != 0:
            raise ValueError("RRX has no immediate count")
    elif name == "lsl":
        if not 1 <= shift_value <= 31:
            raise ValueError("LSL immediate count is noncanonical")
    elif name in {"lsr", "asr"}:
        if not 1 <= shift_value <= 32:
            raise ValueError(f"{name.upper()} immediate count is noncanonical")
    elif not 1 <= shift_value <= 31:
        raise ValueError("ROR immediate count is noncanonical")
    return name, "immediate", shift_value


def _integer_flag_operands_are_supported(
    mnemonic: str, operands: tuple[dict[str, Any], ...]
) -> bool:
    try:
        operands = canonical_arm32_integer_flag_operands(mnemonic, operands)
    except ValueError:
        return False
    if len(operands) not in {2, 3}:
        return False
    shifts: list[tuple[int, tuple[str, str, int | str]]] = []
    try:
        for index, operand in enumerate(operands):
            shift = arm32_shifted_operand_spec(operand)
            if shift is not None:
                shifts.append((index, shift))
    except (TypeError, ValueError):
        return False
    if not shifts:
        return True
    return (
        mnemonic in (_LOGICAL_FLAG_WRITERS | _ARITHMETIC_FLAG_WRITERS)
        and len(shifts) == 1
        and shifts[0][0] == len(operands) - 1
    )


def canonical_arm32_integer_flag_operands(
    mnemonic: str, operands: tuple[dict[str, Any], ...]
) -> tuple[dict[str, Any], ...]:
    """Expand Capstone's two-operand shifted aliases for flag sidecars."""

    if mnemonic not in {"asrs", "lsls", "lsrs", "rors"} or len(operands) != 2:
        return operands
    shift = arm32_shifted_operand_spec(operands[1])
    if shift is None:
        return operands
    if shift[0] != mnemonic[:-1]:
        raise ValueError("shift alias and mnemonic disagree")
    source = {
        key: value
        for key, value in operands[1].items()
        if key not in {"shift", "shift_type", "shift_value", "shift_register"}
    }
    amount = (
        {"type": "immediate", "value": int(shift[2])}
        if shift[1] == "immediate"
        else {"type": "register", "name": str(shift[2])}
    )
    return dict(operands[0]), source, amount


def mproj_unit_may_use_integer_flag_step_repair(unit: Any) -> bool:
    """Conservatively bind unit-result identities to per-writer repairs."""

    writers = tuple(
        effect
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
        and arm32_integer_flag_writer_mnemonic(
            str(effect.get("mnemonic", ""))
        ) is not None
    )
    return bool(writers) and all(
        arm32_integer_flag_writer_mnemonic(
            str(effect.get("mnemonic", ""))
        ) is not None
        and _integer_flag_operands_are_supported(
            str(
                arm32_integer_flag_writer_mnemonic(
                    str(effect.get("mnemonic", ""))
                )
            ),
            tuple(
                dict(item)
                for item in effect.get("operands", ())
                if isinstance(item, Mapping)
            ),
        )
        for effect in writers
    )


def mproj_semantic_repair_manifest(unit: Any) -> dict[str, Any]:
    """Return the narrow repair identity that can affect one unit."""

    boundary = plan_mproj_nzcv_repair(unit)
    integer_steps = mproj_unit_may_use_integer_flag_step_repair(unit)
    vector_live_ins = any(
        effect.get("side") == "arm32_source"
        and (
            str(effect.get("mnemonic", "")).lower().startswith("vmla.")
            or (
                str(effect.get("mnemonic", "")).lower().startswith("vmov")
                and str(effect.get("mnemonic", "")).lower()
                not in {"vmov", "vmov.f32", "vmov.f64", "vmov.i32"}
            )
        )
        for effect in unit.normalized_effects
    )
    pc_bookkeeping = any(
        effect.get("side") == "arm32_source"
        and any(
            isinstance(operand, Mapping)
            and operand.get("type") == "register"
            and str(operand.get("name", "")).lower() == "pc"
            for operand in effect.get("operands", ())
        )
        for effect in unit.normalized_effects
    )
    source_effects = tuple(
        effect
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
    )
    cache_effects = tuple(
        effect
        for effect in unit.normalized_effects
        if effect.get("side") != "arm32_source"
    )
    cache_mnemonics = tuple(
        str(effect.get("mnemonic", "")).lower() for effect in cache_effects
    )
    features: set[str] = set()
    if integer_steps:
        features.add("integer_flag_writer")
    if any(
        arm32_integer_flag_writer_predicate(
            str(effect.get("mnemonic", ""))
        )
        not in {None, "al"}
        for effect in source_effects
    ):
        features.add("predicated_integer_flag_writer")
    if any(name.startswith(("ccmp", "ccmn")) for name in cache_mnemonics):
        features.add("translated_conditional_compare")
    fp_transfer_plan = source_fp_compare_transfer_plan(source_effects)
    fp_opcodes = mproj_fp_unit_source_opcodes(source_effects)
    if fp_opcodes:
        features.add("source_fp_semantics")
    if fp_transfer_plan is not None:
        features.add("source_vmrs_ownership")
    if source_fp_immediate_transfer_ordinals(source_effects):
        features.add("adjacent_vcmp_vmrs_transfer")
    if vector_live_ins:
        features.add("composite_vector_live_in")
    vector_names = {
        name
        for effect in unit.normalized_effects
        for operand in effect.get("operands", ())
        if isinstance(operand, Mapping)
        for name in (str(operand.get("name", "")).lower(),)
        if len(name) > 1 and name[0] in "sdqv" and name[1:].isdigit()
    }
    if len(vector_names) > 1:
        features.add("overlapping_vector_projection")
    if pc_bookkeeping:
        features.add("direct_pc_bookkeeping")
    result = {
        "version": (
            MPROJ_SEMANTIC_REPAIR_VERSION
            if boundary is not None or features
            else None
        ),
        "plan_id": boundary.plan_id if boundary is not None else None,
    }
    if features:
        result["semantic_features"] = sorted(features)
    if fp_transfer_plan is not None:
        result["fp_flag_ownership_version"] = (
            MPROJ_PATHWISE_FP_FLAG_OWNERSHIP_VERSION
            if fp_transfer_plan.selection == "last_executed"
            else MPROJ_FP_FLAG_OWNERSHIP_VERSION
        )
    if fp_opcodes:
        result["fp_semantics_version"] = mproj_fp_semantics_version(source_effects)
        result["fp_semantic_families"] = sorted(
            {opcode.family for opcode in fp_opcodes}
        )
    if integer_steps:
        result["integer_flag_steps"] = True
    if vector_live_ins:
        result["composite_vector_live_ins"] = True
    if pc_bookkeeping:
        result["direct_pc_bookkeeping"] = True
    return result


def build_mproj_executable_integer_flag_step_repair(
    *,
    effect: Mapping[str, Any],
    original_cache_bytes: bytes,
    sidecar_address: int,
    state_address: int,
) -> MprojExecutableIntegerFlagStepRepair | None:
    """Build an executable repair for one exactly paired ARM32 flag writer."""

    if not original_cache_bytes:
        return None
    operands = tuple(
        dict(item) for item in effect.get("operands", ())
        if isinstance(item, Mapping)
    )
    mnemonic = arm32_integer_flag_writer_mnemonic(
        str(effect.get("mnemonic", ""))
    )
    if mnemonic is None:
        return None
    try:
        operands = canonical_arm32_integer_flag_operands(mnemonic, operands)
    except ValueError:
        return None
    if not operands or not _integer_flag_operands_are_supported(
        mnemonic, operands
    ):
        return None
    immediate_carry: str | int | None = None
    if (
        mnemonic in _LOGICAL_FLAG_WRITERS
        and operands[-1].get("type") == "immediate"
    ):
        immediate_carry = effect.get("logical_immediate_carry")
        if immediate_carry not in {"preserve", 0, 1}:
            return None
    sidecar = _executable_integer_flag_step(
        mnemonic=mnemonic,
        operands=operands,
        state_address=state_address,
        immediate_carry=immediate_carry,
    )
    if sidecar is None:
        return None
    provisional = MprojExecutableIntegerFlagStepRepair(
        effect_id=str(effect.get("effect_id", "")),
        mnemonic=mnemonic,
        operands=operands,
        immediate_carry=immediate_carry,
        original_cache_bytes=bytes(original_cache_bytes),
        sidecar_address=sidecar_address,
        state_address=state_address,
        sidecar_bytes=sidecar,
        artifact_id="0" * 64,
    )
    return MprojExecutableIntegerFlagStepRepair(
        effect_id=provisional.effect_id,
        mnemonic=provisional.mnemonic,
        operands=provisional.operands,
        immediate_carry=provisional.immediate_carry,
        original_cache_bytes=provisional.original_cache_bytes,
        sidecar_address=provisional.sidecar_address,
        state_address=provisional.state_address,
        sidecar_bytes=provisional.sidecar_bytes,
        artifact_id=stable_digest(provisional._identity_body()),
    )


def _single_executed_cache_logical_writer(code: bytes) -> bool:
    """Require one AArch64 logical NZCV owner for the partial repair."""

    try:
        import capstone
    except ImportError:
        return False
    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    decoder.detail = True
    writers = tuple(
        instruction
        for instruction in decoder.disasm(code, 0)
        if instruction.update_flags
    )
    return len(writers) == 1 and writers[0].mnemonic.lower() in {"tst", "ands"}


def _arithmetic_then_movs_immediate(
    effects: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], int, dict[str, Any], int] | None:
    """Bind final MOVS N/Z to C/V from the preceding full flag writer."""

    writer_indices = [
        index
        for index, effect in enumerate(effects)
        if str(effect.get("mnemonic", "")).lower() in _FLAG_WRITERS
    ]
    if len(writer_indices) < 2:
        return None
    arithmetic_index, movs_index = writer_indices[-2:]
    arithmetic = effects[arithmetic_index]
    movs = effects[movs_index]
    if (
        str(arithmetic.get("mnemonic", "")).lower() != "adds"
        or str(movs.get("mnemonic", "")).lower() != "movs"
        or any(
            not _is_flag_neutral_mnemonic(
                str(effect.get("mnemonic", "")).lower()
            )
            for effect in effects[movs_index + 1:]
        )
    ):
        return None
    arithmetic_operands = tuple(arithmetic.get("operands") or ())
    movs_operands = tuple(movs.get("operands") or ())
    if len(arithmetic_operands) not in {2, 3} or len(movs_operands) != 2:
        return None
    destination = _register_index(arithmetic_operands[0].get("name"))
    right = dict(arithmetic_operands[-1])
    right_register = (
        _register_index(right.get("name"))
        if right.get("type") == "register"
        else None
    )
    value = int(movs_operands[1].get("value", -1))
    trailing_writes = _register_writes(effects[arithmetic_index + 1:])
    if (
        destination is None
        or destination in trailing_writes
        or right.get("type") not in {"register", "immediate"}
        or (right.get("type") == "register" and right_register is None)
        or right_register in trailing_writes
        or movs.get("isa_state") != "thumb"
        or int(movs.get("size", 0)) != 2
        or movs_operands[1].get("type") != "immediate"
        or not 0 <= value <= 0xFF
    ):
        return None
    return arithmetic, destination, right, _nz(value)


def _movs_immediate_only_chain(
    effects: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], int] | None:
    """Resolve N/Z when every flag writer is a Thumb MOVS immediate."""

    writers = tuple(
        effect
        for effect in effects
        if str(effect.get("mnemonic", "")).lower() in _FLAG_WRITERS
    )
    if not writers:
        return None
    for effect in writers:
        operands = tuple(effect.get("operands") or ())
        if (
            str(effect.get("mnemonic", "")).lower() != "movs"
            or effect.get("isa_state") != "thumb"
            or int(effect.get("size", 0)) != 2
            or len(operands) != 2
            or operands[1].get("type") != "immediate"
            or not 0 <= int(operands[1].get("value", -1)) <= 0xFF
        ):
            return None
    if any(
        str(effect.get("mnemonic", "")).lower() != "movs"
        and not _is_flag_neutral_mnemonic(
            str(effect.get("mnemonic", "")).lower()
        )
        for effect in effects
    ):
        return None
    final = writers[-1]
    value = int(tuple(final.get("operands") or ())[1]["value"])
    return final, _nz(value)


def _constant_thumb_flag_chain(
    effects: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], int, int] | None:
    constants: dict[int, int] = {}
    # Each flag is either inherited from the initial state (None) or exact.
    flags: dict[int, int | None] = {
        0x8000_0000: None,
        0x4000_0000: None,
        0x2000_0000: None,
        0x1000_0000: None,
    }
    last_writer = None
    for effect_index, effect in enumerate(effects):
        mnemonic = str(effect.get("mnemonic", "")).lower()
        operands = tuple(effect.get("operands") or ())
        if _is_flag_neutral_mnemonic(mnemonic):
            if last_writer is not None and mnemonic in _FLAG_DEPENDENT:
                return None
            for register in effect.get("register_writes", ()):
                index = _register_index(str(register))
                if index is not None:
                    constants.pop(index, None)
            continue
        if (
            mnemonic == "movs"
            and effect.get("isa_state") == "thumb"
            and int(effect.get("size", 0)) == 2
            and len(operands) == 2
            and operands[1].get("type") == "immediate"
        ):
            destination = _register_index(operands[0].get("name"))
            value = int(operands[1].get("value", -1))
            if destination is None or not 0 <= value <= 0xFF:
                return None
            constants[destination] = value
            flags[0x8000_0000] = int(bool(value & 0x8000_0000))
            flags[0x4000_0000] = int(value == 0)
            last_writer = effect
            continue
        if (
            mnemonic == "lsls"
            and effect.get("isa_state") == "thumb"
            and int(effect.get("size", 0)) == 2
            and len(operands) == 3
            and operands[2].get("type") == "immediate"
        ):
            destination = _register_index(operands[0].get("name"))
            source = _register_index(operands[1].get("name"))
            shift = int(operands[2].get("value", 0))
            if destination is None or source not in constants or not 1 <= shift <= 31:
                return None
            source_value = constants[source]
            result = (source_value << shift) & 0xFFFF_FFFF
            constants[destination] = result
            flags[0x8000_0000] = int(bool(result & 0x8000_0000))
            flags[0x4000_0000] = int(result == 0)
            flags[0x2000_0000] = (source_value >> (32 - shift)) & 1
            last_writer = effect
            continue
        return None
    if last_writer is None:
        return None
    preserved = 0
    constant = 0
    for mask, value in flags.items():
        if value is None:
            preserved |= mask
        elif value:
            constant |= mask
    return last_writer, preserved, constant


def _save_initial_nzcv(state_address: int, original_entry_address: int) -> bytes:
    words = [0xD53B4210]  # mrs x16, nzcv
    words.extend(_mov_imm64(17, state_address))
    words.append(0xF9000000 | (17 << 5) | 16)  # str x16, [x17]
    words.extend(_mov_imm64(17, original_entry_address))
    words.append(0xD61F0000 | (17 << 5))  # br x17
    return _words(words)


def _executable_postlude(plan: MprojNzcvRepairPlan, state_address: int) -> bytes:
    words: list[int] = []
    if plan.family == "preserve":
        words.extend(_load_initial_nzcv(state_address, destination=16, address_register=17))
        words.append(0xD51B4210)  # msr nzcv, x16
    elif plan.family == "constant_chain":
        words.extend(_load_initial_nzcv(state_address, destination=16, address_register=17))
        words.extend(_mov_imm64(17, plan.preserved_initial_mask))
        words.append(_logical_register("and", 16, 16, 17, is_64=True))
        if plan.constant_nzcv:
            words.extend(_mov_imm64(17, plan.constant_nzcv))
            words.append(_logical_register("orr", 16, 16, 17, is_64=True))
        words.append(0xD51B4210)
    elif plan.family == "adds_then_movs_immediate":
        assert plan.destination_register is not None
        words.extend(_load_operand(17, plan.right_operand))
        words.append(
            _add_sub_register(
                16, plan.destination_register, 17, subtract=True
            )
        )
        words.append(_add_sub_register(31, 16, 17, set_flags=True))
        words.append(0xD53B4210)  # mrs x16, nzcv
        words.extend(_mov_imm64(17, 0x3000_0000))
        words.append(_logical_register("and", 16, 16, 17, is_64=True))
        if plan.constant_nzcv:
            words.extend(_mov_imm64(17, plan.constant_nzcv))
            words.append(_logical_register("orr", 16, 16, 17, is_64=True))
        words.append(0xD51B4210)  # msr nzcv, x16
    elif plan.family in {"adds", "subs", "rsbs"}:
        assert plan.destination_register is not None
        words.extend(_load_operand(17, plan.right_operand))
        destination = plan.destination_register
        if plan.family == "adds":
            words.append(_add_sub_register(16, destination, 17, subtract=True))
            words.append(_add_sub_register(31, 16, 17, set_flags=True))
        elif plan.family == "subs":
            words.append(_add_sub_register(16, destination, 17))
            words.append(_add_sub_register(31, 16, 17, subtract=True, set_flags=True))
        else:
            words.append(_add_sub_register(16, 17, destination, subtract=True))
            words.append(_add_sub_register(31, 17, 16, subtract=True, set_flags=True))
    elif plan.family in {"cmn", "cmp"}:
        words.extend(_load_operand(16, plan.left_operand))
        words.extend(_load_operand(17, plan.right_operand))
        words.append(
            _add_sub_register(
                31,
                16,
                17,
                subtract=plan.family == "cmp",
                set_flags=True,
            )
        )
    elif plan.family == "cache_logical_preserve_v":
        words.append(0xD53B4210)  # mrs x16, nzcv
        words.extend(_mov_imm64(17, 0xE000_0000))
        words.append(_logical_register("and", 16, 16, 17, is_64=True))
        words.extend(
            _load_initial_nzcv(
                state_address, destination=17, address_register=18
            )
        )
        words.extend(_mov_imm64(18, 0x1000_0000))
        words.append(_logical_register("and", 17, 17, 18, is_64=True))
        words.append(_logical_register("orr", 16, 16, 17, is_64=True))
        words.append(0xD51B4210)  # msr nzcv, x16
    elif plan.family in {"movs_immediate", "logical", "lsls"}:
        if plan.destination_register is not None:
            result_register = plan.destination_register
        else:
            left = _register_index((plan.left_operand or {}).get("name"))
            if left is None:
                raise ValueError("unsupported executable TST operand")
            words.extend(_load_operand(17, plan.right_operand))
            words.append(_logical_register("and", 16, left, 17, is_64=False))
            result_register = 16
        words.append(_logical_register("ands", 31, result_register, result_register, is_64=False))
        words.append(0xD53B4210)  # mrs x16, nzcv
        preserved = plan.preserved_initial_mask
        constant = plan.constant_nzcv
        if plan.family == "logical":
            right = plan.right_operand or {}
            if right.get("type") == "immediate" and (
                int(right.get("value", 0)) < 0 or int(right.get("value", 0)) > 0xFF
            ):
                preserved &= ~0x2000_0000
                constant |= int(bool(int(right["value"]) & 0x8000_0000)) << 29
        if preserved:
            words.extend(_load_initial_nzcv(state_address, destination=17, address_register=18))
            words.extend(_mov_imm64(18, preserved))
            words.append(_logical_register("and", 17, 17, 18, is_64=True))
            words.append(_logical_register("orr", 16, 16, 17, is_64=True))
        if plan.family == "lsls":
            source = _register_index((plan.left_operand or {}).get("name"))
            shift = int((plan.right_operand or {}).get("value", 0))
            if source is None or not 1 <= shift <= 31:
                raise ValueError("unsupported executable LSLS operand")
            words.append(_ubfx32(17, source, 32 - shift, 1))
            words.append(_lsl64(17, 17, 29))
            words.append(_logical_register("orr", 16, 16, 17, is_64=True))
        if constant:
            words.extend(_mov_imm64(17, constant))
            words.append(_logical_register("orr", 16, 16, 17, is_64=True))
        words.append(0xD51B4210)
    else:  # pragma: no cover - planner and constructor are coupled
        raise ValueError("unsupported executable NZCV repair family")
    words.append(0xD61F0000 | (19 << 5))  # br x19 (selected boundary)
    return _words(words)


def _executable_integer_flag_step(
    *,
    mnemonic: str,
    operands: tuple[dict[str, Any], ...],
    state_address: int,
    immediate_carry: str | int | None,
) -> bytes | None:
    """Emit AArch64 for one ARM32 NZCV writer.

    State slots contain preceding NZCV at offset 0 and normalized operand
    values at offsets 8, 16, and 24. x19 is the wrapper-provided return target.
    """

    if mnemonic not in _EXECUTABLE_INTEGER_FLAG_WRITERS or len(operands) not in {2, 3}:
        return None
    words = [
        *_mov_imm64(20, state_address),
        _load_unsigned(16, 20, 0, is_64=True),
    ]

    def load(register: int, operand_index: int) -> None:
        words.append(
            _load_unsigned(register, 20, 8 * (operand_index + 1), is_64=False)
        )

    def finish_partial(*, preserve: int, carry_source: tuple[int, int] | None = None) -> None:
        # The preceding ANDS supplies N/Z. ARM logical and shift writers take
        # C from the declared owner and preserve V.
        words.append(0xD53B4200 | 18)  # mrs x18, nzcv
        if carry_source is not None:
            register, bit = carry_source
            words.append(_ubfx32(17, register, bit, 1))
            words.append(_lsl64(17, 17, 29))
        words.extend(_mov_imm64(20, 0xC000_0000))
        words.append(_logical_register("and", 18, 18, 20, is_64=True))
        if preserve:
            words.extend(_mov_imm64(20, preserve))
            words.append(_logical_register("and", 16, 16, 20, is_64=True))
            words.append(_logical_register("orr", 18, 18, 16, is_64=True))
        if carry_source is not None:
            words.append(_logical_register("orr", 18, 18, 17, is_64=True))
        words.append(0xD51B4200 | 18)  # msr nzcv, x18

    if mnemonic in {"adds", "adcs", "cmn", "subs", "rsbs", "rscs", "sbcs", "cmp"}:
        left_index = (
            0 if mnemonic in {"cmn", "cmp"} or len(operands) == 2 else 1
        )
        right_index = len(operands) - 1
        shift = arm32_shifted_operand_spec(operands[right_index])

        def finish_arithmetic() -> None:
            words.extend(_mov_imm64(20, state_address))
            words.append(
                _load_unsigned(
                    17, 20, 8 * (left_index + 1), is_64=False
                )
            )
            if mnemonic in {"adcs", "rscs", "sbcs"}:
                words.append(0xD51B4200 | 16)  # msr nzcv, x16
            subtract = mnemonic in {"subs", "rsbs", "rscs", "sbcs", "cmp"}
            reverse = mnemonic in {"rsbs", "rscs"}
            left, right = (18, 17) if reverse else (17, 18)
            if mnemonic in {"adcs", "rscs", "sbcs"}:
                base = 0x3A000000 if not subtract else 0x7A000000
                words.append(base | (right << 16) | (left << 5) | 31)
            else:
                words.append(
                    _add_sub_register(
                        31, left, right, subtract=subtract, set_flags=True
                    )
                )

        if shift is None:
            load(18, right_index)
            finish_arithmetic()
        elif shift[1] == "immediate":
            load(18, right_index)
            _emit_immediate_shifted_operand(
                words=words,
                shift_name=shift[0],
                amount=int(shift[2]),
            )
            finish_arithmetic()
        else:
            load(17, right_index)
            load(18, len(operands))
            _emit_register_shift_step(
                words=words,
                mnemonic=f"{shift[0]}s",
                finish_zero=finish_arithmetic,
                finish_nonzero=finish_arithmetic,
            )
    elif mnemonic == "movs":
        load(17, 1)
        words.append(_logical_register("ands", 31, 17, 17, is_64=False))
        finish_partial(preserve=0x3000_0000)
    elif mnemonic in {"ands", "bics", "eors", "mvns", "orrs", "teq", "tst"}:
        right_index = len(operands) - 1
        shift = arm32_shifted_operand_spec(operands[right_index])

        def finish_logical(
            *, preserve: int, carry_source: tuple[int, int] | None = None
        ) -> None:
            if mnemonic == "mvns":
                words.append(
                    _logical_register("orn", 18, 31, 18, is_64=False)
                )
            else:
                left_index = (
                    0 if mnemonic in {"teq", "tst"} or len(operands) == 2 else 1
                )
                words.extend(_mov_imm64(20, state_address))
                words.append(
                    _load_unsigned(
                        20, 20, 8 * (left_index + 1), is_64=False
                    )
                )
                operation = {
                    "ands": "and",
                    "bics": "bic",
                    "eors": "eor",
                    "orrs": "orr",
                    "teq": "eor",
                    "tst": "and",
                }[mnemonic]
                words.append(
                    _logical_register(
                        operation, 18, 20, 18, is_64=False
                    )
                )
            words.append(
                _logical_register("ands", 31, 18, 18, is_64=False)
            )
            finish_partial(preserve=preserve, carry_source=carry_source)

        if shift is None:
            load(18, right_index)
            if operands[right_index].get("type") != "immediate" or immediate_carry == "preserve":
                finish_logical(preserve=0x3000_0000)
            elif immediate_carry in {0, 1}:
                if immediate_carry:
                    words.extend(_mov_imm64(17, 1))
                finish_logical(
                    preserve=0x1000_0000,
                    carry_source=(17, 0) if immediate_carry else None,
                )
            else:  # pragma: no cover - constructor validates this ownership
                raise ValueError("logical immediate carry owner is missing")
        elif shift[1] == "immediate":
            load(18, right_index)
            _emit_immediate_shifted_operand(
                words=words,
                shift_name=shift[0],
                amount=int(shift[2]),
            )
            finish_logical(preserve=0x1000_0000, carry_source=(17, 0))
        else:
            load(17, right_index)
            load(18, len(operands))
            _emit_register_shift_step(
                words=words,
                mnemonic=f"{shift[0]}s",
                finish_zero=lambda: finish_logical(preserve=0x3000_0000),
                finish_nonzero=lambda: finish_logical(
                    preserve=0x1000_0000, carry_source=(17, 0)
                ),
            )
    elif mnemonic in {"lsls", "lsrs", "asrs", "rors"}:
        amount_operand = operands[-1]
        source_index = 0 if len(operands) == 2 else 1
        load(17, source_index)
        if amount_operand.get("type") == "immediate":
            amount = int(amount_operand.get("value", 0))
            if amount == 0:
                words.append(_logical_register("ands", 31, 17, 17, is_64=False))
                finish_partial(preserve=0x3000_0000)
            else:
                carry_bit: int
                if mnemonic == "lsls":
                    if amount > 32:
                        words.extend(_mov_imm64(18, 0))
                        carry_bit = -1
                    else:
                        words.append(_lsl32(18, 17, amount) if amount < 32 else 0x2A1F03F2)
                        carry_bit = 32 - amount
                elif mnemonic == "lsrs":
                    if amount > 32:
                        words.extend(_mov_imm64(18, 0))
                        carry_bit = -1
                    else:
                        words.append(_lsr32(18, 17, amount) if amount < 32 else 0x2A1F03F2)
                        carry_bit = amount - 1
                elif mnemonic == "asrs":
                    words.append(_asr32(18, 17, min(amount, 31)))
                    carry_bit = min(amount, 32) - 1
                else:
                    rotation = amount & 31
                    words.append(
                        _ror32(18, 17, rotation)
                        if rotation
                        else 0x2A0003F2 | (17 << 16)
                    )
                    carry_bit = (rotation - 1) if rotation else 31
                words.append(_logical_register("ands", 31, 18, 18, is_64=False))
                finish_partial(
                    preserve=0x1000_0000,
                    carry_source=(17, carry_bit) if carry_bit >= 0 else None,
                )
        elif amount_operand.get("type") == "register":
            load(18, len(operands) - 1)
            _emit_register_shift_step(
                words=words,
                mnemonic=mnemonic,
                finish_zero=lambda: (
                    words.append(
                        _logical_register("ands", 31, 18, 18, is_64=False)
                    ),
                    finish_partial(preserve=0x3000_0000),
                ),
                finish_nonzero=lambda: (
                    words.append(
                        _logical_register("ands", 31, 18, 18, is_64=False)
                    ),
                    finish_partial(
                        preserve=0x1000_0000, carry_source=(17, 0)
                    ),
                ),
            )
        else:
            return None
    else:  # rrxs
        load(17, 1)
        words.append(_lsr32(18, 17, 1))
        words.append(_ubfx64(20, 16, 29, 1))
        words.append(_lsl64(20, 20, 31))
        words.append(_logical_register("orr", 18, 18, 20, is_64=False))
        words.append(_logical_register("ands", 31, 18, 18, is_64=False))
        finish_partial(preserve=0x1000_0000, carry_source=(17, 0))
    words.append(0xD61F0000 | (19 << 5))  # br x19
    return _words(words)


def _emit_immediate_shifted_operand(
    *, words: list[int], shift_name: str, amount: int
) -> None:
    """Shift W18 and leave its ARM shifter carry in bit zero of W17."""

    if shift_name == "lsl":
        words.append(_ubfx32(17, 18, 32 - amount, 1))
        words.append(_lsl32(18, 18, amount))
    elif shift_name == "lsr":
        words.append(_ubfx32(17, 18, amount - 1, 1))
        words.append(
            _lsr32(18, 18, amount) if amount < 32 else 0x2A1F03F2
        )
    elif shift_name == "asr":
        words.append(_ubfx32(17, 18, amount - 1, 1))
        words.append(_asr32(18, 18, min(amount, 31)))
    elif shift_name == "ror":
        words.append(_ror32(18, 18, amount))
        words.append(_ubfx32(17, 18, 31, 1))
    elif shift_name == "rrx":
        words.append(_ubfx32(17, 18, 0, 1))
        words.append(_lsr32(18, 18, 1))
        words.append(_ubfx64(20, 16, 29, 1))
        words.append(_lsl64(20, 20, 31))
        words.append(_logical_register("orr", 18, 18, 20, is_64=False))
    else:  # pragma: no cover - normalized matcher owns the closed set
        raise ValueError("unsupported shifted logical operand")


def _emit_register_shift_step(
    *,
    words: list[int],
    mnemonic: str,
    finish_zero: Any,
    finish_nonzero: Any,
) -> None:
    """Emit register-controlled ARM32 shift result and NZCV ownership."""

    # ARM32 register shifts use only the low byte of the count. The caller has
    # loaded the source into W17, the count into W18, and prior NZCV into X16.
    words.append(_ubfx32(18, 18, 0, 8))
    zero_branch = len(words)
    words.append(0)  # cbz w18, zero_count
    greater_branch: int | None = None
    boundary_branch: int | None = None

    if mnemonic == "lsls":
        words.append(_compare_immediate32(18, 32))
        greater_branch = len(words)
        words.append(0)  # b.hi above_32
        words.append(_variable_shift("lsl", 18, 17, 18, is_64=True))
        words.append(_ubfx64(17, 18, 32, 1))
    elif mnemonic == "lsrs":
        words.append(_compare_immediate32(18, 32))
        greater_branch = len(words)
        words.append(0)  # b.hi above_32
        words.append(_add_sub_immediate32(20, 18, 1, subtract=True))
        words.append(_variable_shift("lsr", 18, 17, 18, is_64=True))
        words.append(_variable_shift("lsr", 17, 17, 20, is_64=False))
        words.append(_ubfx32(17, 17, 0, 1))
    elif mnemonic == "asrs":
        words.append(_compare_immediate32(18, 32))
        boundary_branch = len(words)
        words.append(0)  # b.hs at_least_32
        words.append(_add_sub_immediate32(20, 18, 1, subtract=True))
        words.append(_variable_shift("asr", 18, 17, 18, is_64=False))
        words.append(_variable_shift("asr", 17, 17, 20, is_64=False))
        words.append(_ubfx32(17, 17, 0, 1))
    else:
        words.append(_variable_shift("ror", 18, 17, 18, is_64=False))
        words.append(_ubfx32(17, 18, 31, 1))

    nonzero_finish_branch = len(words)
    words.append(0)  # b nonzero_finish

    if greater_branch is not None:
        above_32 = len(words)
        _patch_conditional_branch(words, greater_branch, above_32, condition=8)
        words.append(0x2A1F03F2)  # mov w18, wzr
        words.append(0x2A1F03F1)  # mov w17, wzr
    elif boundary_branch is not None:
        at_least_32 = len(words)
        _patch_conditional_branch(words, boundary_branch, at_least_32, condition=2)
        words.append(_asr32(18, 17, 31))
        words.append(_ubfx32(17, 17, 31, 1))

    nonzero_finish = len(words)
    _patch_unconditional_branch(words, nonzero_finish_branch, nonzero_finish)
    finish_nonzero()
    done_branch = len(words)
    words.append(0)  # b done

    zero_count = len(words)
    _patch_compare_and_branch_zero(words, zero_branch, zero_count, register=18)
    words.append(0x2A1103F2)  # mov w18, w17
    finish_zero()
    _patch_unconditional_branch(words, done_branch, len(words))


def _load_initial_nzcv(
    state_address: int, *, destination: int, address_register: int
) -> list[int]:
    return [
        *_mov_imm64(address_register, state_address),
        0xF9400000 | (address_register << 5) | destination,
    ]


def _load_unsigned(destination: int, base: int, offset: int, *, is_64: bool) -> int:
    scale = 8 if is_64 else 4
    if offset % scale or not 0 <= offset // scale < 4096:
        raise ValueError("AArch64 load offset is not encodable")
    opcode = 0xF9400000 if is_64 else 0xB9400000
    return opcode | ((offset // scale) << 10) | (base << 5) | destination


def _load_operand(destination: int, operand: dict[str, Any] | None) -> list[int]:
    if operand is None:
        raise ValueError("missing executable repair operand")
    if operand.get("type") == "immediate":
        return _mov_imm64(destination, int(operand.get("value", 0)) & 0xFFFF_FFFF)
    source = _register_index(operand.get("name"))
    if source is None:
        raise ValueError("unsupported executable repair register")
    # add Wd, Wn, #0 is a flag-neutral register move.
    return [0x11000000 | (source << 5) | destination]


def _mov_imm64(register: int, value: int) -> list[int]:
    value &= 0xFFFF_FFFF_FFFF_FFFF
    return [
        0xD2800000 | (((value >> (16 * halfword)) & 0xFFFF) << 5) | (halfword << 21) | register
        if halfword == 0
        else 0xF2800000 | (((value >> (16 * halfword)) & 0xFFFF) << 5) | (halfword << 21) | register
        for halfword in range(4)
    ]


def _logical_register(
    operation: str, destination: int, left: int, right: int, *, is_64: bool
) -> int:
    base = {
        ("and", False): 0x0A000000,
        ("and", True): 0x8A000000,
        ("orr", False): 0x2A000000,
        ("orr", True): 0xAA000000,
        ("eor", False): 0x4A000000,
        ("eor", True): 0xCA000000,
        ("bic", False): 0x0A200000,
        ("bic", True): 0x8A200000,
        ("orn", False): 0x2A200000,
        ("orn", True): 0xAA200000,
        ("ands", False): 0x6A000000,
        ("ands", True): 0xEA000000,
    }[(operation, is_64)]
    return base | (right << 16) | (left << 5) | destination


def _add_sub_register(
    destination: int,
    left: int,
    right: int,
    *,
    subtract: bool = False,
    set_flags: bool = False,
) -> int:
    base = 0x0B000000
    if subtract:
        base |= 0x4000_0000
    if set_flags:
        base |= 0x2000_0000
    return base | (right << 16) | (left << 5) | destination


def _add_sub_immediate32(
    destination: int,
    source: int,
    immediate: int,
    *,
    subtract: bool = False,
    set_flags: bool = False,
) -> int:
    if not 0 <= immediate < 4096:
        raise ValueError("AArch64 add/sub immediate is not encodable")
    base = 0x11000000
    if subtract:
        base |= 0x4000_0000
    if set_flags:
        base |= 0x2000_0000
    return base | (immediate << 10) | (source << 5) | destination


def _compare_immediate32(source: int, immediate: int) -> int:
    return _add_sub_immediate32(
        31, source, immediate, subtract=True, set_flags=True
    )


def _variable_shift(
    operation: str,
    destination: int,
    source: int,
    amount: int,
    *,
    is_64: bool,
) -> int:
    base = {
        ("lsl", False): 0x1AC02000,
        ("lsl", True): 0x9AC02000,
        ("lsr", False): 0x1AC02400,
        ("lsr", True): 0x9AC02400,
        ("asr", False): 0x1AC02800,
        ("asr", True): 0x9AC02800,
        ("ror", False): 0x1AC02C00,
        ("ror", True): 0x9AC02C00,
    }[(operation, is_64)]
    return base | (amount << 16) | (source << 5) | destination


def _branch_displacement(source_index: int, target_index: int, bits: int) -> int:
    displacement = target_index - source_index
    lower = -(1 << (bits - 1))
    upper = 1 << (bits - 1)
    if not lower <= displacement < upper:
        raise ValueError("AArch64 sidecar branch is out of range")
    return displacement & ((1 << bits) - 1)


def _patch_conditional_branch(
    words: list[int], source_index: int, target_index: int, *, condition: int
) -> None:
    words[source_index] = (
        0x54000000
        | (_branch_displacement(source_index, target_index, 19) << 5)
        | condition
    )


def _patch_compare_and_branch_zero(
    words: list[int], source_index: int, target_index: int, *, register: int
) -> None:
    words[source_index] = (
        0x34000000
        | (_branch_displacement(source_index, target_index, 19) << 5)
        | register
    )


def _patch_unconditional_branch(
    words: list[int], source_index: int, target_index: int
) -> None:
    words[source_index] = 0x14000000 | _branch_displacement(
        source_index, target_index, 26
    )


def _ubfx32(destination: int, source: int, lsb: int, width: int) -> int:
    return 0x53000000 | (lsb << 16) | ((lsb + width - 1) << 10) | (source << 5) | destination


def _lsl64(destination: int, source: int, shift: int) -> int:
    return 0xD3400000 | ((64 - shift) << 16) | ((63 - shift) << 10) | (source << 5) | destination


def _lsl32(destination: int, source: int, shift: int) -> int:
    return 0x53000000 | ((32 - shift) << 16) | ((31 - shift) << 10) | (source << 5) | destination


def _lsr32(destination: int, source: int, shift: int) -> int:
    return 0x53000000 | (shift << 16) | (31 << 10) | (source << 5) | destination


def _asr32(destination: int, source: int, shift: int) -> int:
    return 0x13000000 | (shift << 16) | (31 << 10) | (source << 5) | destination


def _ror32(destination: int, source: int, shift: int) -> int:
    return 0x13800000 | (source << 16) | (shift << 10) | (source << 5) | destination


def _ubfx64(destination: int, source: int, lsb: int, width: int) -> int:
    return 0xD3400000 | (lsb << 16) | ((lsb + width - 1) << 10) | (source << 5) | destination


def _words(values: list[int]) -> bytes:
    return b"".join(value.to_bytes(4, "little") for value in values)


def _nz(value: int) -> int:
    return (int(bool(value & 0x8000_0000)) << 31) | (int(value == 0) << 30)


def _operand_value(operand: dict[str, Any] | None, gprs: tuple[int, ...]) -> int | None:
    if operand is None:
        return None
    if operand.get("type") == "immediate":
        return int(operand.get("value", 0)) & 0xFFFF_FFFF
    index = _register_index(operand.get("name"))
    return gprs[index] & 0xFFFF_FFFF if index is not None else None


def _register_index(value: Any) -> int | None:
    name = {"sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12"}.get(
        str(value).lower(), str(value).lower()
    )
    if name.startswith("r") and name[1:].isdigit():
        index = int(name[1:])
        if 0 <= index <= 14:
            return index
    return None


def _register_writes(effects: tuple[dict[str, Any], ...]) -> frozenset[int]:
    return frozenset(
        index
        for effect in effects
        for name in effect.get("register_writes", ())
        for index in (_register_index(name),)
        if index is not None
    )
