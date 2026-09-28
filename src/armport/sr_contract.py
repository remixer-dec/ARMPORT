"""Frozen semantic contract for the SR FASTPATH AArch32-to-AArch64 route.

The contract is deliberately one JSON-compatible document with one identity at
its artifact boundary.  Later SR artifacts bind to ``sr_contract_id``; fields
inside this document do not acquire independent identities.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from typing import Any

from .errors import InputError
from .io import stable_digest


SR_CONTRACT_SCHEMA = "armport_sr_contract_v1"
SR_CONTRACT_VERSION = 1
SR_INITIAL_FPSCR = 0x6000_0000
SR_WINDOW_GRANULE = 0x1_0000
SR_WINDOW_BYTES = 1 << 32


def _core_register_map() -> dict[str, str]:
    pairs = (
        (("r0", "r1", "r2", "r3"), ("w0", "w1", "w2", "w3")),
        (
            ("r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"),
            ("w19", "w20", "w21", "w22", "w23", "w24", "w25", "w26"),
        ),
        (("r12", "r13", "r14"), ("w9", "w27", "w10")),
    )
    return {
        guest: host
        for guest_group, host_group in pairs
        for guest, host in zip(guest_group, host_group, strict=True)
    }


_SR_CONTRACT_BODY: dict[str, Any] = {
    "schema": SR_CONTRACT_SCHEMA,
    "contract_version": SR_CONTRACT_VERSION,
    "initial_fpscr": SR_INITIAL_FPSCR,
    "register_map": {
        "guest_core": _core_register_map(),
        "dedicated_host": {
            "window_base": "x28",
            "thread_context": "x15",
        },
        "thread_context_contents": [
            "fpscr_image",
            "q_flag",
            "ge_bits",
            "tpidruro",
            "exclusive_monitor",
            "errno_slot_address",
            "shadow_stack_pointer",
        ],
        "host_frame": ["x29", "x30", "sp"],
        "integer_scratch": [
            "x4",
            "x5",
            "x6",
            "x7",
            "x8",
            "x11",
            "x12",
            "x13",
            "x14",
            "x16",
            "x17",
        ],
        "call_clobbered_scratch": ["x16", "x17"],
        "struct_return_scratch": "x8",
        "forbidden": ["x18"],
        "integer_width": {
            "guest_arithmetic": "w32",
            "guest_write_upper_bits": "zero",
            "address_extension": "uxtw",
        },
        "flags": {
            "host": "NZCV",
            "guest": ["N", "Z", "C", "V"],
            "liveness": "across_templates",
            "clobber_policy": "save_restore_when_guest_flags_live",
        },
        "guest_vectors": {
            "host": [f"V{number}" for number in range(16)],
            "guest": [f"Q{number}" for number in range(16)],
            "aliases": {
                "D2n": "Vn.d[0]",
                "D2n_plus_1": "Vn.d[1]",
                "S4n_plus_k": "Vn.s[k]",
            },
        },
        "fp_scratch": [f"V{number}" for number in range(16, 32)],
        "host_call_vector_preservation": {
            "save_restore_full": ["V4", "V5", "V6", "V7"],
            "never_rely_on_host_q_preservation": True,
        },
    },
    "fp_lane_rules": {
        "scalar_result": "compute_in_fp_scratch_then_insert_destination_lane",
        "scalar_insert": ["mov Vn.s[k]", "mov Vn.d[j]"],
        "nonzero_lane_read": "move_lane_to_scalar_scratch",
        "preserve_unwritten_guest_lanes": True,
    },
    "flag_rules": {
        "native_arithmetic": [
            "adds",
            "subs",
            "cmp",
            "cmn",
            "adcs",
            "sbcs",
            "rsbs_operands_swapped",
        ],
        "logical_s": {
            "instructions": [
                "ands",
                "orrs",
                "eors",
                "bics",
                "mvns",
                "movs",
                "tst",
                "teq",
            ],
            "n_z": "result",
            "c": "arm32_shifter_carry_out",
            "v": "unchanged",
            "emission": "rebuild_nzcv_explicitly",
        },
        "short_multiply_s": {
            "instructions": ["muls", "mlas"],
            "n_z": "result",
            "c_v": "unchanged",
        },
        "long_multiply_s": {
            "instructions": ["smulls", "umulls", "similar_long_multiplies"],
            "n_z": "64_bit_result",
            "c_v": "unchanged",
        },
        "q_ge": {
            "storage": "thread_context",
            "access": "owning_instructions_and_apsr_mrs_msr_only",
        },
        "fp_compare": {
            "source_pair": "vcmp_or_vcmpe_then_vmrs_APSR_nzcv_fpscr",
            "emission": "fcmp_or_fcmpe",
            "outcomes": {
                "equal": "0110",
                "less": "1000",
                "greater": "0010",
                "unordered": "0011",
            },
            "fusion_requires_same_block": True,
            "fusion_forbids_intervening_fpscr_reader": True,
            "update_context_fpscr_nzcv": True,
        },
    },
    "fpcr_policy": {
        "vfp": {
            "source": "guest_fpscr",
            "fields": ["RMode", "FZ", "DN"],
            "mirror_on": ["thread_entry", "guest_vmsr_fpscr"],
        },
        "neon": {
            "rounding": "nearest",
            "fz": True,
            "dn": True,
            "restore_host_fpcr_after_operation": True,
        },
        "non_fused": {
            "guest": ["vmla", "vmls", "vnmla", "vnmls"],
            "host": "fmul_then_fadd_or_fsub",
            "forbidden_host": "fmadd",
        },
        "fused": {
            "guest": ["vfma", "vfms"],
            "host": ["fmadd", "fmsub"],
        },
        "cumulative_exception_bits": ["IOC", "DZC", "OFC", "UFC", "IXC", "IDC"],
        "inexact_form_requires_explicit_ledger_waiver": True,
    },
    "window": {
        "address_bits": 32,
        "base_register": "x28",
        "granule": SR_WINDOW_GRANULE,
        "host_guard_bytes": SR_WINDOW_GRANULE,
        "regions": [
            {"name": "null_guard", "start": 0x0000_0000, "end": 0x0001_0000},
            {"name": "boundary", "start": 0x0001_0000, "end": 0x0100_0000},
            {"name": "host_process_gap", "start": 0x0100_0000, "end": 0x1000_0000},
            {"name": "guest_images", "start": 0x1000_0000, "end": 0x1800_0000},
            {"name": "thread_stack_tls", "start": 0x1800_0000, "end": 0x2000_0000},
            {"name": "host_mirror_staging", "start": 0x2000_0000, "end": 0x2800_0000},
            {"name": "guest_heap", "start": 0x2800_0000, "end": 0xFFF0_0000},
            {"name": "high_guard", "start": 0xFFF0_0000, "end": 0x1_0000_0000},
        ],
        "boundary_objects": [
            "trampoline_slots_8_bytes_never_executed",
            "__sF[3]",
            "__stack_chk_guard",
            "_ctype_",
            "_tolower_tab_",
            "JNINativeInterface",
            "JNIInvokeInterface",
            "guest_ANativeActivity_copies",
            "per_thread_errno_slots",
        ],
        "guest_images": [
            {
                "name": "libMBExpMobile.so",
                "base": 0x1000_0000,
                "measured_span": 0x0278_D8CC,
                "reserved_end": 0x1400_0000,
            },
            {
                "name": "libfmodex.so",
                "base": 0x1400_0000,
                "measured_span": 0x0013_C474,
                "reserved_end": 0x1600_0000,
            },
            {
                "name": "sr_guest_support",
                "base": 0x1600_0000,
                "measured_span": None,
                "reserved_end": 0x1800_0000,
                "span_status": "measured_by_SR_C1_before_admission",
            },
        ],
        "thread_stack": {
            "default_bytes": 0x0010_0000,
            "guard_below_bytes": SR_WINDOW_GRANULE,
        },
        "test_heap": {"start": 0x2800_0000, "end": 0x2C00_0000},
        "device_reproducible_segments": [
            {"start": 0x0001_0000, "end": 0x0100_0000},
            {"start": 0x1000_0000, "end": 0x2C00_0000},
        ],
        "reservation_policy": {
            "process": "fresh_single_thread_child",
            "capability_test": "occupied_page_MAP_FIXED_NOREPLACE",
            "supported_mode": "fixed_noreplace",
            "unsupported_mode": "verified_hint",
            "verified_hint_requires_exact_start": True,
            "reserve_segments_simultaneously": True,
            "map_fixed_over_unowned_address": False,
        },
        "image_mapping": {
            "initial_protection": "read_write",
            "guest_code_executable_by_host": False,
            "whole_guest_rx_page_read_only": "optional_hardening",
        },
        "addressing": {
            "folded_form": "add xT, x28, wBase, uxtw",
            "wrap_deviation": "base_plus_immediate_at_least_2pow32_faults_in_high_guard",
        },
        "alignment_waiver": {
            "excluded_misaligned_forms": [
                "ldrd",
                "strd",
                "ldm",
                "stm",
                "vldr",
                "aligned_vld1",
            ],
            "unaligned_legal_forms": ["ldr", "str", "ldrh", "strh"],
        },
    },
    "frame": {
        "entry_patch_instruction": "nop",
        "entry_patch_applies_to": ["function_entry", "alternate_entry_stub"],
        "entry_patch_rewritten_by_fastpath": False,
        "frame_size": 32,
        "stack_alignment": 16,
        "prologue": ["stp x29, x30, [sp, #-32]!", "mov x29, sp"],
        "slots": {
            "expected_guest_return": {"base": "x29", "offset": 16, "source": "r14"},
            "shadow_stack_link": {"base": "x29", "offset": 24},
        },
        "return_mismatch_trap": "SR_RET_MISMATCH",
        "return_check_policy": "enabled_until_M5_evidence",
    },
    "control_transfer": {
        "direct_call": {
            "set_guest_lr": "exact_guest_return_address_with_thumb_bit",
            "translated_target": "bl sr_f_<guest>",
            "import_target": "bl sr_thunk_<import>",
            "resolve_plt_statically": True,
        },
        "register_call": {"target_register": "w16", "helper": "sr_dispatch_call"},
        "returns": {
            "recognized": ["bx_lr", "pop_pc", "ldm_sp_pc", "ldr_pc_post4", "mov_pc_lr"],
            "action": "guest_loads_then_expected_return_check_then_restore_frame_ret",
        },
        "direct_tail": "restore_frame_then_branch_sr_f_<guest>",
        "register_jump": "sr_dispatch_jump_tail_semantics",
        "unwinder_register_restore": "sr_resume",
        "jump_table": {
            "emission": "local_host_label_table_plus_br",
            "range_trap": "SR_JT_RANGE",
        },
        "predication": {
            "single_destination_alu": "compute_to_scratch_then_csel",
            "other": "inverse_condition_skip_branch",
            "flag_setting": "inverse_condition_skip_branch",
        },
        "pc_reads": {
            "arm": "instruction_address_plus_8",
            "thumb": "instruction_address_plus_4",
            "thumb_literal_adr": "align_pc_4",
        },
        "alternate_entry": "uniform_frame_then_branch_body_label",
        "unowned_target_trap": "SR_UNOWNED",
        "dispatch": {
            "key": ["guest_address_without_bit0", "isa_from_architectural_pc_write"],
            "table_order": "sorted",
            "entries": [
                "function_entries",
                "alternate_entries",
                "trampoline_slots",
                "landing_pads",
                "owned_R_ARM_RELATIVE_targets",
                "owned_R_ARM_ABS32_targets",
            ],
            "miss_trap": "SR_INDIRECT_MISS",
            "isa_mismatch_trap": "SR_ISA_MISMATCH",
            "bx_load_write_pc_isa": "target_bit0",
            "thumb_branch_write_pc_isa": "thumb_ignore_target_bit0",
        },
    },
    "non_local_control": {
        "eh_resume": {
            "landing_pad_owner_action": "register_host_catch_point_on_shadow_stack",
            "selection": "newest_function_and_restored_guest_sp_match",
            "resume_steps": ["longjmp", "load_guest_registers", "branch_per_function_pad_table"],
            "across_host_frame_trap": "SR_EH_ACROSS_HOST",
        },
        "returns_twice": {
            "setjmp_symbols": ["sigsetjmp", "setjmp", "_setjmp"],
            "lowering": "inline_host_catch_point_in_caller_frame",
            "longjmp_symbols": ["siglongjmp", "longjmp"],
            "resume_helper": "sr_resume",
            "ordinary_thunk": False,
        },
    },
    "traps": {
        "registry": [
            "SR_UNSUPPORTED_INSTANCE",
            "SR_UNOWNED",
            "SR_INDIRECT_MISS",
            "SR_ISA_MISMATCH",
            "SR_RET_MISMATCH",
            "SR_JT_RANGE",
            "SR_EH_ACROSS_HOST",
            "SR_IMPORT_UNIMPLEMENTED",
            "SR_HANDLE_INVALID",
            "SR_WINDOW_RANGE",
            "SR_SIGNAL_UNSUPPORTED",
            "SR_SYSCALL_UNSUPPORTED",
        ],
        "report": {
            "fields": [
                "trap_code",
                "guest_pc",
                "guest_r0_r15",
                "nzcv",
                "guest_q0_q15",
                "fpscr",
                "guest_backtrace",
                "thread_shadow_stack",
            ],
            "guest_pc_source": "embedded_host_pc_to_guest_pc_map",
            "backtrace_source": "guest_ARM_exidx",
        },
    },
    "boundary": {
        "exactly_one_class_per_import_export_callback": True,
        "classes": {
            "G2G": "prelinked_guest_image_target",
            "DATA": "runtime_provided_guest_object",
            "WEAK_ABSENT": "guest_address_zero",
            "HLE_DIRECT": "host_call_per_argument_conversion_only",
            "HLE_MARSHAL": "struct_handle_or_side_table_conversion",
            "HLE_NATIVE": "runtime_implemented_semantics",
            "INLINE": "lowered_at_call_site",
            "EXPORT": "host_to_guest_export_reverse_thunk",
            "CALLBACK": "host_to_guest_callback_reverse_thunk",
        },
        "direct_conversions": [
            "int32",
            "int64_pair",
            "softfp_float_or_double_to_host_fp_register",
            "guest_pointer_to_window_plus_guest_with_range_check",
            "return_conversion",
        ],
        "width_sensitive_types": [
            "long",
            "unsigned long",
            "size_t",
            "ssize_t",
            "off_t",
            "time_t",
            "clock_t",
            "pointer_sized_typedef",
            "struct_containing_width_sensitive_type",
        ],
        "width_sensitive_requires_explicit_32_bit_rule": True,
    },
    "output_layout": {
        "abi_directory": "lib/arm64-v8a/",
        "libraries": {
            "libarmport_sr.so": {
                "role": "runtime_translated_code_guest_blobs_dispatch_maps_thunks",
                "constructor": "reserve_window_and_map_images_only",
            },
            "libMBExpMobile.so": {
                "role": "ANativeActivity_onCreate_facade",
                "needed": "libarmport_sr.so",
            },
            "libfmodex.so": {
                "role": "jni_native_facade_optional_JNI_OnLoad",
                "needed": "libarmport_sr.so",
            },
        },
        "guest_initializer_trigger": "first_export_entry",
        "guest_initializer_order": ["sr_guest_support", "libfmodex.so", "libMBExpMobile.so"],
        "guest_initializers_under_host_loader_lock": False,
        "max_page_size": 0x4000,
        "apk_native_library_alignment": 0x4000,
        "apk_native_libraries_uncompressed": True,
        "preserve_armeabi_v7a_libraries_byte_for_byte": True,
        "arm64_gate": "primaryCpuAbi=arm64-v8a",
        "manifest_modified": False,
    },
}


def _physical_integer(register: str) -> str:
    if register == "sp":
        return register
    if len(register) >= 2 and register[0] in {"w", "x"} and register[1:].isdigit():
        return "x" + register[1:]
    raise InputError(f"invalid SR host integer register {register!r}")


def _require_list(value: Any, *, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise InputError(f"SR contract {label} must be a list")
    return value


def _validate_registers(body: Mapping[str, Any]) -> None:
    registers = body.get("register_map")
    if not isinstance(registers, Mapping):
        raise InputError("SR contract register_map must be an object")
    guest_core = registers.get("guest_core")
    if not isinstance(guest_core, Mapping) or set(guest_core) != {
        f"r{number}" for number in range(15)
    }:
        raise InputError("SR contract must pin guest r0-r14 exactly once")
    pinned_values = list(guest_core.values())
    dedicated = registers.get("dedicated_host")
    if not isinstance(dedicated, Mapping):
        raise InputError("SR contract dedicated_host must be an object")
    pinned_values.extend(dedicated.values())
    scratch_values = _require_list(
        registers.get("integer_scratch"), label="integer_scratch"
    )
    pinned = {_physical_integer(str(item)) for item in pinned_values}
    scratch = {_physical_integer(str(item)) for item in scratch_values}
    if len(pinned) != len(pinned_values):
        raise InputError("SR pinned integer registers alias each other")
    if len(scratch) != len(scratch_values):
        raise InputError("SR integer scratch registers alias each other")
    overlap = pinned & scratch
    if overlap:
        raise InputError("SR pinned and scratch integer register sets overlap")
    forbidden = {
        _physical_integer(str(item))
        for item in _require_list(registers.get("forbidden"), label="forbidden")
    }
    used = pinned | scratch | {
        _physical_integer(str(item))
        for item in _require_list(registers.get("host_frame"), label="host_frame")
    }
    if "x18" not in forbidden or forbidden & used:
        raise InputError("SR contract must forbid x18 and never assign it")
    guest_vectors = registers.get("guest_vectors")
    if not isinstance(guest_vectors, Mapping):
        raise InputError("SR contract guest_vectors must be an object")
    vector_pinned = set(_require_list(guest_vectors.get("host"), label="guest vectors"))
    vector_scratch = set(
        _require_list(registers.get("fp_scratch"), label="FP scratch")
    )
    if len(vector_pinned) != 16 or len(vector_scratch) != 16:
        raise InputError("SR contract must define sixteen guest and sixteen scratch vectors")
    if vector_pinned & vector_scratch:
        raise InputError("SR pinned and scratch FP register sets overlap")


def _validate_window(body: Mapping[str, Any]) -> None:
    window = body.get("window")
    if not isinstance(window, Mapping):
        raise InputError("SR contract window must be an object")
    granule = window.get("granule")
    if type(granule) is not int or granule <= 0:
        raise InputError("SR window granule must be positive")
    regions = _require_list(window.get("regions"), label="window regions")
    previous_end = 0
    names: set[str] = set()
    for region in regions:
        if not isinstance(region, Mapping):
            raise InputError("SR window region must be an object")
        name = region.get("name")
        start = region.get("start")
        end = region.get("end")
        if not isinstance(name, str) or not name or name in names:
            raise InputError("SR window region names must be unique non-empty strings")
        names.add(name)
        if type(start) is not int or type(end) is not int or start >= end:
            raise InputError(f"SR window region {name!r} has an invalid range")
        if start % granule or end % granule:
            raise InputError(f"SR window region {name!r} is not 64 KiB-aligned")
        if start != previous_end:
            raise InputError("SR window regions must be contiguous and non-overlapping")
        previous_end = end
    if previous_end != SR_WINDOW_BYTES:
        raise InputError("SR window regions must cover the complete 32-bit guest window")

    image_region = next(
        (item for item in regions if item["name"] == "guest_images"), None
    )
    if image_region is None:
        raise InputError("SR window must reserve a guest_images region")
    intervals: list[tuple[int, int, str]] = []
    for image in _require_list(window.get("guest_images"), label="guest images"):
        if not isinstance(image, Mapping):
            raise InputError("SR guest image must be an object")
        name = image.get("name")
        base = image.get("base")
        span = image.get("measured_span")
        reserved_end = image.get("reserved_end")
        if not isinstance(name, str) or type(base) is not int or type(reserved_end) is not int:
            raise InputError("SR guest image name, base, and reserved end are required")
        if base % granule or reserved_end % granule or not base < reserved_end:
            raise InputError(f"SR guest image {name!r} reservation is invalid")
        if not image_region["start"] <= base < reserved_end <= image_region["end"]:
            raise InputError(f"SR guest image {name!r} lies outside the image region")
        if span is None:
            continue
        if type(span) is not int or span <= 0 or base + span > reserved_end:
            raise InputError(f"SR guest image {name!r} measured span exceeds its reservation")
        intervals.append((base, base + span, name))
    intervals.sort()
    for left, right in zip(intervals, intervals[1:]):
        if left[1] > right[0]:
            raise InputError(
                f"SR guest image measured spans overlap: {left[2]!r} and {right[2]!r}"
            )

    segments = _require_list(
        window.get("device_reproducible_segments"),
        label="device reproducible segments",
    )
    expected = [(0x0001_0000, 0x0100_0000), (0x1000_0000, 0x2C00_0000)]
    if not all(isinstance(item, Mapping) for item in segments):
        raise InputError("SR device-reproducible segment must be an object")
    actual = [(item.get("start"), item.get("end")) for item in segments]
    if actual != expected:
        raise InputError("SR contract device-reproducible segments differ from SR-0.1")


def _validate_registry(body: Mapping[str, Any]) -> None:
    traps = body.get("traps")
    if not isinstance(traps, Mapping):
        raise InputError("SR contract traps must be an object")
    registry = _require_list(traps.get("registry"), label="trap registry")
    if len(registry) != len(set(registry)) or not all(
        isinstance(item, str) and item.startswith("SR_") for item in registry
    ):
        raise InputError("SR trap registry must contain unique SR_ codes")
    boundary = body.get("boundary")
    classes = boundary.get("classes") if isinstance(boundary, Mapping) else None
    if not isinstance(classes, Mapping) or set(classes) != {
        "G2G",
        "DATA",
        "WEAK_ABSENT",
        "HLE_DIRECT",
        "HLE_MARSHAL",
        "HLE_NATIVE",
        "INLINE",
        "EXPORT",
        "CALLBACK",
    }:
        raise InputError("SR boundary class registry is incomplete")
    referenced_traps = {
        item
        for key, item in _walk_scalars(body)
        if key != "registry" and isinstance(item, str) and item.startswith("SR_")
    }
    missing = referenced_traps - set(registry)
    if missing:
        raise InputError("SR contract references an unregistered trap code")


def _walk_scalars(value: Any, *, parent_key: str = ""):
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield from _walk_scalars(item, parent_key=str(key))
    elif isinstance(value, list):
        for item in value:
            yield from _walk_scalars(item, parent_key=parent_key)
    else:
        yield parent_key, value


def _validate_frame_and_output(body: Mapping[str, Any]) -> None:
    frame = body.get("frame")
    if not isinstance(frame, Mapping):
        raise InputError("SR contract frame must be an object")
    frame_size = frame.get("frame_size")
    alignment = frame.get("stack_alignment")
    slots = frame.get("slots")
    if (
        type(frame_size) is not int
        or type(alignment) is not int
        or frame_size <= 0
        or alignment <= 0
        or frame_size % alignment
        or not isinstance(slots, Mapping)
    ):
        raise InputError("SR frame size, alignment, or slots are invalid")
    for slot in slots.values():
        if (
            not isinstance(slot, Mapping)
            or type(slot.get("offset")) is not int
            or not 0 <= slot["offset"] < frame_size
        ):
            raise InputError("SR frame slot lies outside the host frame")
    output = body.get("output_layout")
    if not isinstance(output, Mapping):
        raise InputError("SR contract output_layout must be an object")
    if (
        output.get("max_page_size") != 0x4000
        or output.get("apk_native_library_alignment") != 0x4000
    ):
        raise InputError("SR output libraries must use 16 KiB alignment")


def validate_sr_contract_body(body: Mapping[str, Any]) -> None:
    """Validate generalized structural invariants of an SR contract body."""

    required = {
        "schema",
        "contract_version",
        "initial_fpscr",
        "register_map",
        "fp_lane_rules",
        "flag_rules",
        "fpcr_policy",
        "window",
        "frame",
        "control_transfer",
        "non_local_control",
        "traps",
        "boundary",
        "output_layout",
    }
    if set(body) != required:
        raise InputError("SR contract body fields do not match contract v1")
    if body.get("schema") != SR_CONTRACT_SCHEMA:
        raise InputError("unsupported SR contract schema")
    if body.get("contract_version") != SR_CONTRACT_VERSION:
        raise InputError("unsupported SR contract version")
    initial_fpscr = body.get("initial_fpscr")
    if type(initial_fpscr) is not int or not 0 <= initial_fpscr <= 0xFFFF_FFFF:
        raise InputError("SR initial FPSCR must be a uint32")
    _validate_registers(body)
    _validate_window(body)
    _validate_registry(body)
    _validate_frame_and_output(body)


validate_sr_contract_body(_SR_CONTRACT_BODY)
SR_CONTRACT_ID = stable_digest(_SR_CONTRACT_BODY)
sr_contract_id = SR_CONTRACT_ID
SR_CONTRACT: dict[str, Any] = {
    **copy.deepcopy(_SR_CONTRACT_BODY),
    "sr_contract_id": SR_CONTRACT_ID,
}


def get_sr_contract() -> dict[str, Any]:
    """Return an isolated copy of the frozen SR contract document."""

    return {
        **copy.deepcopy(_SR_CONTRACT_BODY),
        "sr_contract_id": SR_CONTRACT_ID,
    }


def validate_sr_contract(
    value: Mapping[str, Any], *, require_frozen: bool = True
) -> dict[str, Any]:
    """Validate a contract document and, by default, require frozen v1 content."""

    if not isinstance(value, Mapping):
        raise InputError("SR contract document must be an object")
    body = {
        key: copy.deepcopy(item)
        for key, item in value.items()
        if key != "sr_contract_id"
    }
    validate_sr_contract_body(body)
    identity = value.get("sr_contract_id")
    if not isinstance(identity, str) or identity != stable_digest(body):
        raise InputError("SR contract identity does not match its content")
    if require_frozen and identity != SR_CONTRACT_ID:
        raise InputError("SR contract v1 content differs from the frozen contract")
    return {**body, "sr_contract_id": identity}


def require_sr_environment_contract_inputs(value: Mapping[str, Any]) -> None:
    """Bind the frozen values to a ready SR-0.1 environment report."""

    if value.get("status") != "ready" or not isinstance(value.get("gate"), Mapping):
        raise InputError("SR-0.1 environment report is not ready")
    if value["gate"].get("decision") != "READY_FOR_SR_0_2":
        raise InputError("SR-0.1 environment report did not admit SR-0.2")
    inputs = value.get("contract_inputs")
    if not isinstance(inputs, Mapping) or inputs.get("initial_fpscr") != SR_INITIAL_FPSCR:
        raise InputError("SR-0.1 initial FPSCR differs from the frozen contract")
    device_range = inputs.get("device_reproducible_range")
    if not isinstance(device_range, Mapping):
        raise InputError("SR-0.1 device range evidence is missing")
    segments = device_range.get("segments")
    expected = SR_CONTRACT["window"]["device_reproducible_segments"]
    expected_regions = sum(
        (item["end"] - item["start"]) // SR_WINDOW_GRANULE for item in expected
    )
    if (
        segments != expected
        or device_range.get("status") != "fully_mappable"
        or device_range.get("granule") != SR_WINDOW_GRANULE
        or device_range.get("mapping_mode") not in {"fixed_noreplace", "verified_hint"}
        or device_range.get("regions_checked") != expected_regions
        or device_range.get("reservation_errno") != 0
        or device_range.get("unmappable_region_count") != 0
        or device_range.get("unmappable_region_samples") != []
    ):
        raise InputError("SR-0.1 device ranges differ from the frozen contract")


def serialize_sr_contract(value: Mapping[str, Any] | None = None) -> bytes:
    """Return deterministic JSON bytes for the artifact-boundary document."""

    document = get_sr_contract() if value is None else validate_sr_contract(value)
    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8") + b"\n"
