"""Fail-closed executable ARM32 flag repairs for Mproj AArch64 units."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_verification_ir import MprojVerificationUnit


MPROJ_SEMANTIC_REPAIR_SCHEMA_VERSION = 1
MPROJ_SEMANTIC_REPAIR_VERSION = "arm32-nzcv-executable-sidecar-v6-compare-chains"

_FLAG_NEUTRAL = frozenset({
    "adc", "add", "addhs", "and", "asr", "bfc", "bfi", "bic", "dmb",
    "eor", "ldr", "lsl", "lsr", "mla", "mls", "mov", "moveq", "movge",
    "movhi", "movhs", "movlo", "movls", "movlt", "movne", "movt", "movw", "rsbmi",
    "mul", "mvn", "orr", "rsb", "sbc", "sbfx", "smlabb", "smmul",
    "smulbb", "smull", "str", "sub", "sxth", "ubfx", "uxtab", "uxtb",
    "uxth", "umull", "vadd.f32", "vadd.f64", "vcmpe.f32", "vcvt.f32.f64",
    "vcvt.f32.s32", "vcvt.f32.u32", "vcvt.s32.f32", "vdiv.f32", "vmov",
    "vmov.f32", "vmov.f64", "vmov.i32", "vmul.f32", "vneg.f32",
    "vsub.f32",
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
                "subs": "ARM32 32-bit subtraction NZCV with C meaning no borrow",
                "rsbs": "ARM32 reverse subtraction NZCV with C meaning no borrow",
                "cmn": "ARM32 32-bit comparison addition NZCV",
                "cmp": "ARM32 32-bit comparison subtraction NZCV with C meaning no borrow",
                "logical": "ARM32 logical result writes N/Z, derives C from shifter carry, and preserves V",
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
        else:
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
) -> MprojNzcvRepairPlan | None:
    """Return a general semantic plan only for completely understood shapes."""

    effects = tuple(
        item for item in unit.normalized_effects if item.get("side") == "arm32_source"
    )
    mnemonics = tuple(str(item.get("mnemonic", "")).lower() for item in effects)
    if effects and all(mnemonic in _FLAG_NEUTRAL for mnemonic in mnemonics):
        return _plan(unit, "preserve", None, None, None, None, 0xF000_0000, 0)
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
    writer_indices = [
        index for index, mnemonic in enumerate(mnemonics) if mnemonic in _FLAG_WRITERS
    ]
    if not writer_indices:
        return None
    index = writer_indices[-1]
    if any(mnemonic not in _FLAG_NEUTRAL for mnemonic in mnemonics[index + 1:]):
        return None
    if any(mnemonic in _FLAG_DEPENDENT for mnemonic in mnemonics[index + 1:]):
        # A boundary postlude cannot repair a flag value after a later source
        # instruction has already consumed that value.
        return None
    effect = effects[index]
    mnemonic = mnemonics[index]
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
    if len(writer_indices) != 1:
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
                    left_register is None
                    or left_register in trailing_writes
                    or right_register in trailing_writes
                ):
                    return None
                return _plan(unit, "logical", effect, None, left, right, 0x3000_0000, 0)
            if (
                destination is not None
                and destination not in trailing_writes
                and right_register not in trailing_writes
            ):
                return _plan(unit, "logical", effect, destination, None, right, 0x3000_0000, 0)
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
) -> MprojExecutableNzcvRepair | None:
    """Construct hash-bound executable bytes for one admitted repair plan."""

    plan = plan_mproj_nzcv_repair(unit)
    if plan is None or not original_cache_bytes:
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
        if mnemonic in _FLAG_NEUTRAL:
            if last_writer is not None and mnemonic in _FLAG_DEPENDENT:
                return None
            if last_writer is not None and any(
                str(candidate.get("mnemonic", "")).lower() in _FLAG_WRITERS
                for candidate in effects[effect_index + 1:]
            ):
                return None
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


def _load_initial_nzcv(
    state_address: int, *, destination: int, address_register: int
) -> list[int]:
    return [
        *_mov_imm64(address_register, state_address),
        0xF9400000 | (address_register << 5) | destination,
    ]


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


def _ubfx32(destination: int, source: int, lsb: int, width: int) -> int:
    return 0x53000000 | (lsb << 16) | ((lsb + width - 1) << 10) | (source << 5) | destination


def _lsl64(destination: int, source: int, shift: int) -> int:
    return 0xD3400000 | ((64 - shift) << 16) | ((63 - shift) << 10) | (source << 5) | destination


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
