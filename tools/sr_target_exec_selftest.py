#!/usr/bin/env python3
"""Run the SR-A2 100k-vector identity and trap gate."""

from __future__ import annotations

import argparse
import tempfile
from pathlib import Path

from armport.sr_target_exec import (
    NativeTargetExecutor,
    assemble_template,
    build_native_executor,
    deterministic_selftest_state,
    observation_stream,
)
from armport.sr_template_core import (
    TemplateContext,
    TemplateInstance,
    emit_identity,
    emit_unsupported_trap,
    trap_immediate,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vectors", type=int, default=100_000)
    args = parser.parse_args()
    if args.vectors < 10_000:
        parser.error("--vectors must preserve the >=10,000 batch contract")
    instance = TemplateInstance(
        isa="A32",
        encoding=bytes.fromhex("0000a0e1"),
        it_cond=None,
        form_key={"isa": "A32", "base_mnemonic": "nop"},
        library="selftest",
    )
    context = TemplateContext.create(0xA200_0001)
    states = tuple(deterministic_selftest_state(index) for index in range(args.vectors))
    with tempfile.TemporaryDirectory(prefix="armport-sr-a2-") as temporary:
        library = build_native_executor(Path(temporary) / "libsr_form_exec.so")
        executor = NativeTargetExecutor(library)
        identity_template = assemble_template(emit_identity(instance, context))
        identity_first = executor.execute(
            identity_template, states, guest_pc=0x1000_0000, guest_instruction_size=4
        )
        identity_second = executor.execute(
            identity_template, states, guest_pc=0x1000_0000, guest_instruction_size=4
        )
        identity_differences = sum(
            item.core[:15] != state.core
            or item.nzcv != state.nzcv
            or item.fpscr != state.fpscr
            or item.q_flag != state.q_flag
            or item.ge_bits != state.ge_bits
            or item.vectors != state.vectors
            or item.outcome != 1
            or item.guest_pc != 0x1000_0004
            for state, item in zip(states, identity_first, strict=True)
        )
        deterministic = observation_stream(identity_first) == observation_stream(identity_second)

        trap_template = assemble_template(emit_unsupported_trap(instance, context))
        trap_first = executor.execute(
            trap_template, states, guest_pc=0x1400_0000, guest_instruction_size=4
        )
        trap_second = executor.execute(
            trap_template, states, guest_pc=0x1400_0000, guest_instruction_size=4
        )
        expected_trap = trap_immediate("SR_UNSUPPORTED_INSTANCE", context.contract)
        trap_differences = sum(
            item.core[:15] != state.core
            or item.nzcv != state.nzcv
            or item.fpscr != state.fpscr
            or item.q_flag != state.q_flag
            or item.ge_bits != state.ge_bits
            or item.vectors != state.vectors
            or item.outcome != 2
            or item.trap_code != expected_trap
            or item.instance_id != context.instance_id
            or item.guest_pc != 0x1400_0000
            for state, item in zip(states, trap_first, strict=True)
        )
        deterministic = deterministic and observation_stream(trap_first) == observation_stream(trap_second)
    differences = identity_differences + trap_differences
    decision = "READY_FOR_SR_A3" if differences == 0 and deterministic else "STOP_SR_A2"
    print(
        f"sr-a2 decision={decision} vectors={args.vectors} "
        f"identity_differences={identity_differences} trap_differences={trap_differences} "
        f"byte_identical={str(deterministic).lower()}"
    )
    return 0 if decision == "READY_FOR_SR_A3" else 2


if __name__ == "__main__":
    raise SystemExit(main())
