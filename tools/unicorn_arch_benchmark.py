#!/usr/bin/env python3
"""Compare raw Unicorn execution speed for equivalent ARM32 and AArch64 loops.

The timed section contains only ``Uc.emu_start``.  Register setup and code
mapping are outside the timed section so this measures the emulator's guest
instruction execution rather than Python-side setup. The guest workload is
intentionally larger than a branch-only loop: every iteration performs 16
arithmetic/logical instructions and eight guest-memory operations.
"""

from __future__ import annotations

import argparse
import statistics
import time
from dataclasses import dataclass
from typing import Any

import unicorn
from unicorn import arm64_const, arm_const


PAGE_SIZE = 0x1000
ARM32_CODE = 0x0010_0000
AARCH64_CODE = 0x0020_0000
ARM32_DATA = 0x0011_0000
AARCH64_DATA = 0x0021_0000
RETURN_OFFSET = 0x100
BODY_INSTRUCTIONS = 16
LOOP_INSTRUCTIONS = BODY_INSTRUCTIONS + 2
DATA_IMAGE = bytes.fromhex("1234567800000000000000000000000000000000")

# Both programs perform the same 16-instruction body. It mixes register
# arithmetic/logical operations with a load/store chain through four words of
# guest memory, followed by a decrement and conditional backward branch.
ARM32_LOOP = bytes.fromhex(
    "003092e5"  # ldr r3, [r2]
    "030080e0"  # add r0, r0, r3
    "040020e0"  # eor r0, r0, r4
    "040082e5"  # str r0, [r2, #4]
    "043092e5"  # ldr r3, [r2, #4]
    "030080e0"  # add r0, r0, r3
    "050020e0"  # eor r0, r0, r5
    "080082e5"  # str r0, [r2, #8]
    "083092e5"  # ldr r3, [r2, #8]
    "030080e0"  # add r0, r0, r3
    "060020e0"  # eor r0, r0, r6
    "0c0082e5"  # str r0, [r2, #12]
    "0c3092e5"  # ldr r3, [r2, #12]
    "030080e0"  # add r0, r0, r3
    "070020e0"  # eor r0, r0, r7
    "100082e5"  # str r0, [r2, #16]
    "011051e2"  # subs r1, r1, #1
    "edffff1a"  # bne 0x00100000
    "1eff2fe1"  # bx lr
)
AARCH64_LOOP = bytes.fromhex(
    "430040b9"  # ldr w3, [x2]
    "0000030b"  # add w0, w0, w3
    "0000044a"  # eor w0, w0, w4
    "400400b9"  # str w0, [x2, #4]
    "430440b9"  # ldr w3, [x2, #4]
    "0000030b"  # add w0, w0, w3
    "0000054a"  # eor w0, w0, w5
    "400800b9"  # str w0, [x2, #8]
    "430840b9"  # ldr w3, [x2, #8]
    "0000030b"  # add w0, w0, w3
    "0000064a"  # eor w0, w0, w6
    "400c00b9"  # str w0, [x2, #12]
    "430c40b9"  # ldr w3, [x2, #12]
    "0000030b"  # add w0, w0, w3
    "0000074a"  # eor w0, w0, w7
    "401000b9"  # str w0, [x2, #16]
    "21040071"  # subs w1, w1, #1
    "e1fdff54"  # b.ne 0x00200000
    "c0035fd6"  # ret
)


@dataclass(frozen=True)
class Sample:
    elapsed_ns: int
    result: int
    memory_result: int


def _positive(value: str) -> int:
    parsed = int(value, 0)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def _make_arm32_engine(iterations: int) -> tuple[Any, int]:
    engine = getattr(unicorn, "Uc")(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    engine.mem_map(ARM32_CODE, PAGE_SIZE, unicorn.UC_PROT_ALL)
    engine.mem_map(ARM32_DATA, PAGE_SIZE, unicorn.UC_PROT_ALL)
    engine.mem_write(ARM32_CODE, ARM32_LOOP)
    engine.reg_write(arm_const.UC_ARM_REG_LR, ARM32_CODE + RETURN_OFFSET)
    return engine, ARM32_CODE + RETURN_OFFSET


def _make_aarch64_engine(iterations: int) -> tuple[Any, int]:
    engine = getattr(unicorn, "Uc")(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
    engine.mem_map(AARCH64_CODE, PAGE_SIZE, unicorn.UC_PROT_ALL)
    engine.mem_map(AARCH64_DATA, PAGE_SIZE, unicorn.UC_PROT_ALL)
    engine.mem_write(AARCH64_CODE, AARCH64_LOOP)
    engine.reg_write(arm64_const.UC_ARM64_REG_X30, AARCH64_CODE + RETURN_OFFSET)
    return engine, AARCH64_CODE + RETURN_OFFSET


def _run_arm32(engine: Any, return_address: int, iterations: int) -> Sample:
    engine.reg_write(arm_const.UC_ARM_REG_R0, 0)
    engine.reg_write(arm_const.UC_ARM_REG_R1, iterations)
    engine.reg_write(arm_const.UC_ARM_REG_R2, ARM32_DATA)
    for index, value in enumerate(
        (0x13579BDF, 0x2468ACE0, 0x0F0F0F0F, 0xF0F0F0F0)
    ):
        engine.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index + 4}"), value)
    engine.mem_write(ARM32_DATA, DATA_IMAGE)
    start = time.perf_counter_ns()
    engine.emu_start(
        ARM32_CODE,
        return_address,
        count=LOOP_INSTRUCTIONS * iterations,
    )
    elapsed_ns = time.perf_counter_ns() - start
    return Sample(
        elapsed_ns,
        int(engine.reg_read(arm_const.UC_ARM_REG_R0)),
        int.from_bytes(engine.mem_read(ARM32_DATA + 16, 4), "little"),
    )


def _run_aarch64(engine: Any, return_address: int, iterations: int) -> Sample:
    engine.reg_write(arm64_const.UC_ARM64_REG_W0, 0)
    engine.reg_write(arm64_const.UC_ARM64_REG_W1, iterations)
    engine.reg_write(arm64_const.UC_ARM64_REG_X2, AARCH64_DATA)
    for index, value in enumerate(
        (0x13579BDF, 0x2468ACE0, 0x0F0F0F0F, 0xF0F0F0F0)
    ):
        engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_W{index + 4}"), value)
    engine.mem_write(AARCH64_DATA, DATA_IMAGE)
    start = time.perf_counter_ns()
    engine.emu_start(
        AARCH64_CODE,
        return_address,
        count=LOOP_INSTRUCTIONS * iterations,
    )
    elapsed_ns = time.perf_counter_ns() - start
    return Sample(
        elapsed_ns,
        int(engine.reg_read(arm64_const.UC_ARM64_REG_W0)),
        int.from_bytes(engine.mem_read(AARCH64_DATA + 16, 4), "little"),
    )


def _benchmark(
    *, iterations: int, repetitions: int, warmup: int
) -> tuple[tuple[Sample, ...], tuple[Sample, ...]]:
    arm32, arm32_return = _make_arm32_engine(iterations)
    aarch64, aarch64_return = _make_aarch64_engine(iterations)

    for _ in range(warmup):
        _run_arm32(arm32, arm32_return, iterations)
        _run_aarch64(aarch64, aarch64_return, iterations)

    arm_samples = []
    aarch64_samples = []
    for _ in range(repetitions):
        arm_samples.append(_run_arm32(arm32, arm32_return, iterations))
        aarch64_samples.append(_run_aarch64(aarch64, aarch64_return, iterations))
    return tuple(arm_samples), tuple(aarch64_samples)


def _print_architecture(
    name: str, samples: tuple[Sample, ...], guest_instructions: int
) -> None:
    elapsed = [sample.elapsed_ns for sample in samples]
    median_ns = statistics.median(elapsed)
    mean_ns = statistics.mean(elapsed)
    throughput = guest_instructions / (median_ns / 1_000_000_000)
    ns_per_instruction = median_ns / guest_instructions
    print(
        f"{name}: median={median_ns / 1_000_000:.3f} ms "
        f"mean={mean_ns / 1_000_000:.3f} ms "
        f"throughput={throughput:,.0f} guest-insns/s "
        f"cost={ns_per_instruction:.2f} ns/guest-insn "
        f"result={samples[-1].result} "
        f"memory_result={samples[-1].memory_result}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Benchmark equivalent raw ARM32 and AArch64 guest loops in Unicorn"
        )
    )
    parser.add_argument(
        "--iterations",
        type=_positive,
        default=10_000_000,
        help="guest loop iterations per emu_start call (default: 10000000)",
    )
    parser.add_argument(
        "--repetitions",
        type=_positive,
        default=5,
        help="timed emu_start calls per architecture (default: 5)",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=1,
        help="untimed paired calls before measurement (default: 1)",
    )
    args = parser.parse_args()
    if args.warmup < 0:
        parser.error("--warmup must be zero or positive")

    arm_samples, aarch64_samples = _benchmark(
        iterations=args.iterations,
        repetitions=args.repetitions,
        warmup=args.warmup,
    )
    guest_instructions = LOOP_INSTRUCTIONS * args.iterations
    arm_median = statistics.median(sample.elapsed_ns for sample in arm_samples)
    aarch64_median = statistics.median(
        sample.elapsed_ns for sample in aarch64_samples
    )

    version = getattr(unicorn, "__version__", "unknown")
    api_version = getattr(unicorn, "uc_version")()
    print(f"unicorn={version} api={list(api_version)}")
    print(
        f"workload: {args.iterations:,} guest-loop iterations/call, "
        f"{guest_instructions:,} instructions/call, {args.repetitions} timed calls"
    )
    print(
        f"loop: {BODY_INSTRUCTIONS} body instructions including 8 memory ops, "
        "then counter decrement and conditional backward branch"
    )
    print(f"ARM32 code @ 0x{ARM32_CODE:x}: {ARM32_LOOP.hex()}")
    print(f"AArch64 code @ 0x{AARCH64_CODE:x}: {AARCH64_LOOP.hex()}")
    _print_architecture("ARM32", arm_samples, guest_instructions)
    _print_architecture("AArch64", aarch64_samples, guest_instructions)
    print(
        f"ARM32/AArch64 median slowdown: "
        f"{arm_median / aarch64_median:.3f}x"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
