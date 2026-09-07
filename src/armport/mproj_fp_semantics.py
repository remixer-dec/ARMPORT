"""Closed source-opcode boundary for Mproj VFP/NEON verification units."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass


MPROJ_FP_SEMANTICS_VERSION = "arm32-vfp-neon-source-boundary-v2-exact-vmrs"
MPROJ_FP_EXTENDED_PRECISIONS_VERSION = "arm32-vfp-source-boundary-v3-scalar-precisions"
MPROJ_FP_F64_ACCUMULATES_VERSION = "arm32-vfp-source-boundary-v4-f64-accumulates"
MPROJ_FP_CONVERSIONS_FUSED_VERSION = "arm32-vfp-source-boundary-v5-half-fixed-fused"
MPROJ_FP_ORDERED_ACCUMULATES_VERSION = "arm32-vfp-source-boundary-v6-ordered-accumulates"
MPROJ_FP_PREDICATED_CONVERSION_VERSION = (
    "arm32-vfp-source-boundary-v7-predicated-conversion"
)
_F64_ACCUMULATES = frozenset({"vmla.f64", "vmls.f64", "vnmla.f64", "vnmls.f64"})
_EXTENDED_PRECISIONS = frozenset({
    "vabs.f64", "vneg.f64", "vnmul.f64", "vsqrt.f32", "vcmp.f64", "vcmpe.f64",
})

_CONDITIONS = frozenset({
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl",
    "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
})
_SIMPLE_BASES = {
    "vldr": "scalar_memory",
    "vstr": "scalar_memory",
    "vmrs": "fpscr_transfer",
}
_TYPED_BASES = {
    "vabs": ("arithmetic", frozenset({"f32", "f64"})),
    "vadd": ("arithmetic", frozenset({"f32", "f64"})),
    "vdiv": ("arithmetic", frozenset({"f32", "f64"})),
    "vfma": ("fused_accumulate", frozenset({"f32", "f64"})),
    "vfms": ("fused_accumulate", frozenset({"f32", "f64"})),
    "vfnma": ("fused_accumulate", frozenset({"f32", "f64"})),
    "vfnms": ("fused_accumulate", frozenset({"f32", "f64"})),
    "vmla": ("accumulate", frozenset({"f32", "f64"})),
    "vmls": ("accumulate", frozenset({"f32", "f64"})),
    "vmul": ("arithmetic", frozenset({"f32", "f64"})),
    "vneg": ("arithmetic", frozenset({"f32", "f64"})),
    "vnmla": ("accumulate", frozenset({"f32", "f64"})),
    "vnmls": ("accumulate", frozenset({"f32", "f64"})),
    "vnmul": ("arithmetic", frozenset({"f32", "f64"})),
    "vsqrt": ("arithmetic", frozenset({"f32", "f64"})),
    "vsub": ("arithmetic", frozenset({"f32", "f64"})),
    "vcmp": ("compare", frozenset({"f32", "f64"})),
    "vcmpe": ("compare", frozenset({"f32", "f64"})),
    "vdup": ("move", frozenset({"32"})),
    "vld1": ("neon_memory", frozenset({"8", "32", "64"})),
    "vst1": ("neon_memory", frozenset({"8", "32", "64"})),
    "vmov": ("move", frozenset({"32", "f32", "f64", "i32"})),
}
_CONVERSION_PAIRS = frozenset({
    ("f32", "f64"),
    ("f64", "f32"),
    ("f32", "s32"),
    ("f32", "u32"),
    ("f64", "s32"),
    ("s32", "f32"),
    ("s32", "f64"),
    ("u32", "f32"),
    ("u32", "f64"),
})
_HALF_CONVERSION_PAIRS = frozenset({
    # F16<->F64 requires an ARMv8 source backend; the current ARMv7 runner
    # faults on those instructions. Do not statically admit them.
    ("f16", "f32"), ("f32", "f16"),
})
_FIXED_CONVERSION_PAIRS = frozenset(
    pair for floating in ("f32", "f64") for fixed in ("s16", "u16", "s32", "u32")
    for pair in ((floating, fixed), (fixed, floating))
)
_KNOWN_BASES = frozenset({*_SIMPLE_BASES, *_TYPED_BASES, "vcvt", "vcvtb", "vcvtt"})


@dataclass(frozen=True, slots=True)
class MprojFpSourceOpcode:
    mnemonic: str
    base: str
    condition: str | None
    type_suffix: str | None
    family: str


def normalize_mproj_fp_mnemonic(mnemonic: str) -> tuple[str, str | None, str | None]:
    """Split one ARM condition code and type suffix without guessing aliases."""

    normalized = str(mnemonic).strip().lower()
    stem, separator, type_suffix = normalized.partition(".")
    condition = (
        stem[-2:]
        if stem not in _KNOWN_BASES
        and len(stem) > 2
        and stem[-2:] in _CONDITIONS
        else None
    )
    if condition is not None:
        stem = stem[:-2]
    return stem, condition, type_suffix if separator else None


def classify_mproj_fp_source_mnemonic(
    mnemonic: str,
) -> MprojFpSourceOpcode | None:
    """Recognize the complete source-opcode boundary supported by the runner."""

    base, condition, type_suffix = normalize_mproj_fp_mnemonic(mnemonic)
    family = _SIMPLE_BASES.get(base)
    if family is not None:
        if type_suffix is not None:
            return None
    elif base == "vmov" and type_suffix is None:
        family = "move"
    elif base in {"vcvt", "vcvtb", "vcvtt"}:
        pieces = tuple((type_suffix or "").split("."))
        pairs = (_HALF_CONVERSION_PAIRS if base != "vcvt"
                 else _CONVERSION_PAIRS | _FIXED_CONVERSION_PAIRS)
        if len(pieces) != 2 or pieces not in pairs:
            return None
        family = "conversion"
    else:
        typed = _TYPED_BASES.get(base)
        if typed is None or type_suffix not in typed[1]:
            return None
        family = typed[0]
    return MprojFpSourceOpcode(
        mnemonic=str(mnemonic).lower(),
        base=base,
        condition=condition,
        type_suffix=type_suffix,
        family=family,
    )


def mproj_fp_unit_source_opcodes(
    effects: Iterable[Mapping[str, object]],
) -> tuple[MprojFpSourceOpcode, ...] | None:
    """Return supported FP opcodes, or fail closed on any unknown V* opcode."""

    result: list[MprojFpSourceOpcode] = []
    for effect in effects:
        if effect.get("side") != "arm32_source":
            continue
        mnemonic = str(effect.get("mnemonic", "")).lower()
        if not mnemonic.startswith("v"):
            continue
        opcode = classify_mproj_fp_source_mnemonic(mnemonic)
        if opcode is None or (
            opcode.base == "vmrs" and not is_exact_vmrs_nzcv_transfer(effect)
        ):
            return None
        result.append(opcode)
    return tuple(result)


def mproj_fp_semantics_version(effects: Iterable[Mapping[str, object]]) -> str:
    """Keep legacy plan identities stable outside the extended source boundary."""
    effects = tuple(effects)
    written: set[int] = set()

    def vector_bytes(name: object) -> range:
        name = str(name).lower()
        width = {"s": 4, "d": 8, "q": 16}.get(name[:1])
        if width is None or not name[1:].isdigit():
            return range(0)
        index = int(name[1:])
        if index >= (16 if width == 16 else 32):
            return range(0)
        return range(index * width, (index + 1) * width)

    for effect in effects:
        if effect.get("side") != "arm32_source":
            continue
        base, condition, _ = normalize_mproj_fp_mnemonic(
            str(effect.get("mnemonic", ""))
        )
        if base == "vcvt" and condition is not None:
            return MPROJ_FP_PREDICATED_CONVERSION_VERSION
        if base in {"vmla", "vmls", "vnmla", "vnmls"} and any(
            byte in written
            for operand in (effect.get("operands") or ())
            if isinstance(operand, Mapping) and operand.get("type") == "register"
            for byte in vector_bytes(operand.get("name", ""))
        ):
            return MPROJ_FP_ORDERED_ACCUMULATES_VERSION
        for name in (effect.get("register_writes") or ()):
            written.update(vector_bytes(name))
    version = MPROJ_FP_SEMANTICS_VERSION
    for effect in effects:
        if effect.get("side") != "arm32_source":
            continue
        base, _, precision = normalize_mproj_fp_mnemonic(
            str(effect.get("mnemonic", ""))
        )
        if base in {"vcvtb", "vcvtt", "vfma", "vfms", "vfnma", "vfnms"} or (
            base == "vcvt" and len(effect.get("operands") or ()) == 3
        ):
            return MPROJ_FP_CONVERSIONS_FUSED_VERSION
        if f"{base}.{precision}" in _F64_ACCUMULATES:
            version = MPROJ_FP_F64_ACCUMULATES_VERSION
        if f"{base}.{precision}" in _EXTENDED_PRECISIONS or (
            base in {"vcmp", "vcmpe"}
            and any(
                isinstance(item, Mapping) and item.get("type") == "floating_point"
                for item in (effect.get("operands") or ())
            )
        ):
            if version == MPROJ_FP_SEMANTICS_VERSION:
                version = MPROJ_FP_EXTENDED_PRECISIONS_VERSION
    return version


def is_exact_vmrs_nzcv_transfer(effect: Mapping[str, object]) -> bool:
    """Recognize only the admitted ``VMRS APSR_nzcv, FPSCR`` shape."""

    writes = {str(item).lower() for item in effect.get("register_writes", ())}
    reads = {str(item).lower() for item in effect.get("register_reads", ())}
    operands = tuple(effect.get("operands") or ())
    operand_names = tuple(
        str(item.get("name", "")).lower()
        for item in operands
        if isinstance(item, Mapping)
        and str(item.get("type", "")).lower() == "register"
    )
    return (
        str(effect.get("mnemonic", "")).lower() == "vmrs"
        and len(operands) == 2
        and len(operand_names) == 2
        and operand_names == ("apsr_nzcv", "fpscr")
        and "cpsr" in writes
        and bool(reads & {"fpscr", "fpscr_nzcv"})
    )


def validate_mproj_fp_source_shapes(effects: Iterable[Mapping[str, object]]) -> None:
    """Check operand semantics before either static mapping or execution."""
    from .mproj_bridge import MprojCacheError

    for effect in effects:
        if effect.get("side") != "arm32_source":
            continue
        mnemonic = str(effect.get("mnemonic", "")).lower()
        if not mnemonic.startswith("v"):
            continue
        opcode = classify_mproj_fp_source_mnemonic(mnemonic)
        operands = tuple(effect.get("operands") or ())
        valid = opcode is not None and bool(operands) and all(
            isinstance(item, Mapping) for item in operands
        )
        if valid:
            assert opcode is not None
            # Cache admission separately proves the exact native guard.
            valid = opcode.condition is None or opcode.base in {
                "vmov", "vldr", "vstr", "vcvt",
            }
            if opcode.base == "vmrs":
                valid = valid and is_exact_vmrs_nzcv_transfer(effect)
            elif opcode.family in {"arithmetic", "accumulate", "fused_accumulate", "compare", "conversion"}:
                types = (opcode.type_suffix or "").split(".")
                fixed = opcode.base == "vcvt" and len(operands) == 3
                arity = (2 if opcode.base in {
                    "vabs", "vneg", "vsqrt", "vcmp", "vcmpe", "vcvt", "vcvtb", "vcvtt"
                } else 3)
                if fixed:
                    arity = 3
                    fixed_type = next((t for t in types if t in {"s16", "u16", "s32", "u32"}), "")
                    scale = operands[-1].get("value")
                    valid = valid and (
                        tuple(types) in _FIXED_CONVERSION_PAIRS
                        and operands[-1].get("type") == "immediate"
                        and type(scale) is int and 1 <= scale <= int(fixed_type[1:] or 0)
                        and operands[0].get("name") == operands[1].get("name")
                    )
                elif opcode.base == "vcvt":
                    valid = valid and tuple(types) in _CONVERSION_PAIRS
                valid = valid and len(operands) == arity
                for index, operand in enumerate(operands):
                    if fixed and index == 2:
                        continue
                    if (opcode.family == "compare" and index == 1
                            and operand.get("type") in {"immediate", "floating_point"}):
                        valid = valid and operand.get("value") == 0
                        continue
                    precision = (next(t for t in types if t.startswith("f")) if fixed
                                 else types[index] if opcode.family == "conversion" and index < 2 else types[0])
                    prefix = "d" if precision == "f64" else "s"
                    name = str(operand.get("name", "")).lower()
                    valid = valid and (
                        operand.get("type") == "register"
                        and name.startswith(prefix) and name[1:].isdigit()
                        and 0 <= int(name[1:]) < 32
                        and operand.get("vector_index", -1) in {None, -1}
                    )
            elif opcode.family in {"scalar_memory", "neon_memory"}:
                valid = valid and sum(item.get("type") == "memory" for item in operands) == 1
                valid = valid and any(item.get("type") == "register" for item in operands)
        if not valid:
            raise MprojCacheError("MPROJ_FP_SHAPE: unsupported source operands or predication")


def mproj_unit_has_future_exit(unit: object) -> bool:
    """Recognize typed Future boundaries without inspecting corpus addresses."""

    return any(
        str(getattr(paired, "exit_kind", "")).lower().endswith("future_entry")
        or str(getattr(getattr(paired, "cache_cutpoint", None), "kind", ""))
        .lower()
        .endswith("future_entry")
        for paired in getattr(unit, "paired_exits", ())
    )
