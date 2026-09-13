from __future__ import annotations

import hashlib
import tempfile
from dataclasses import replace
from pathlib import Path

from armport.mproj_bridge import MprojBindingProfile, parse_mproj_cache
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import (
    MprojConcreteState,
    MprojUnicornBoundaryRunner,
)
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_runtime_contracts import build_immutable_literal_contracts
from armport.mproj_unit_prioritization import (
    admit_mproj_fp_semantics_units,
    prioritize_mproj_verification_units,
)
from tests.helpers import write_arm_elf
from tests.mproj_support.states import _concrete_state
from tests.mproj_support.units import _verification_unit
from tests.test_milestone_k import _write_portable_cache


_VECTOR_PATTERNS_FOR_TEST = {
    "zero",
    "signed_zero",
    "infinity",
    "nan",
    "denormal",
    "lane",
    "random",
}


def _run_synthetic_fp_unit(
    case,
    *,
    source_code: bytes,
    cache_code: bytes,
    effects: tuple[dict[str, object], ...],
    memory_accesses: tuple[dict[str, object], ...] = (),
    binding_profile_raw: bytes | None = None,
    vector_image: bytes | None = None,
    gprs: dict[int, int] | None = None,
    cpsr: int = 0x10,
    fpscr: int = 0,
    guest_data_patches: tuple[tuple[int, bytes], ...] = (),
    validate_admission: bool = False,
    source_exit_pc: int | None = None,
    attach_literal_contracts: bool = False,
) -> tuple[MprojConcreteState, MprojConcreteState]:
    """Execute one synthetic ARM/V8 FP unit through the real runners."""

    source_exit_pc = len(source_code) if source_exit_pc is None else source_exit_pc
    if bytes.fromhex("1eff2fe1") not in source_code[:source_exit_pc]:
        raise AssertionError("synthetic ARM unit must exit through BX LR")
    if not cache_code.endswith(bytes.fromhex("c0035fd6")):
        raise AssertionError("synthetic cache unit must end in RET")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        source = root / "fp-unit.o"
        cache_path = root / "fp-unit.mproj"
        write_arm_elf(source, text=source_code)
        _write_portable_cache(cache_path, source, native_code=cache_code)
        cache = parse_mproj_cache(cache_path)
        raw = bytearray(48)
        raw[32:36] = (1).to_bytes(4, "little")
        if binding_profile_raw is not None:
            raw[:] = binding_profile_raw
        cache = replace(
            cache,
            fragments=(replace(cache.fragments[0], code=cache_code),),
            binding_profiles=(MprojBindingProfile(bytes(raw)),),
        )
        runner = MprojUnicornBoundaryRunner(
            cache=cache,
            source_path=source,
            runtime_sha256="c" * 64,
        )
        unit_effects = effects
        if attach_literal_contracts:
            unit_effects = (
                *effects,
                *(
                    contract.as_record()
                    for contract in build_immutable_literal_contracts(
                        source_path=source,
                        source_sha256=runner.source_sha256,
                        effects=effects,
                    )
                ),
            )
        unit = _verification_unit(
            source_pc=0,
            cache_start=4,
            exit_pc=source_exit_pc,
            cache_sha256=cache.sha256,
            source_sha256=runner.source_sha256,
            cache_size=len(cache_code) - 4,
            cache_exit_offset=len(cache_code),
            normalized_effects=unit_effects,
            memory_accesses=memory_accesses,
        )
        automaton = MprojPairedExitAutomaton(unit)
        if validate_admission:
            admission = admit_mproj_fp_semantics_units(
                units=(unit,),
                candidate_priority_plan=prioritize_mproj_verification_units(units=(unit,)),
                cache=cache,
            )
            case.assertEqual(admission["rejection_counts"], {})
            case.assertEqual(admission["selected_units"], 1)
        key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
        state = _concrete_state(
            key, r0=(gprs or {}).get(0, 0), guest_lr=len(source_code)
        )
        registers = list(state.boundary.gpr_r0_r14)
        for index, value in (gprs or {}).items():
            registers[index] = value & 0xFFFF_FFFF
        image = bytes(256) if vector_image is None else vector_image
        memory = list(state.memory)
        if guest_data_patches:
            data = bytearray(memory[0].data)
            for offset, value in guest_data_patches:
                data[offset:offset + len(value)] = value
            memory[0] = replace(memory[0], data=bytes(data))
        boundary = replace(
            state.boundary,
            gpr_r0_r14=tuple(registers),
            cpsr=cpsr,
            fpscr=fpscr,
            vector_registers_sha256=hashlib.sha256(image).hexdigest(),
            memory=tuple(item.state_record() for item in memory),
        )
        state = replace(
            state,
            boundary=boundary,
            vector_image=image,
            memory=tuple(memory),
        )
        target = runner.dispatcher.require(key)
        source_run = runner.run_arm(
            target=target,
            state=state,
            paired_exit_automaton=automaton,
        )
        cache_run = runner.run_cache(
            target=target,
            state=state,
            paired_exit_automaton=automaton,
        )
    return source_run.final_state, cache_run.final_state

