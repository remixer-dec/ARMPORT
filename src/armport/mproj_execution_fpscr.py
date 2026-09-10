"""FPSCR conversion helpers shared by ARM32 and AArch64 execution."""

from __future__ import annotations


def guest_fpscr_to_aarch64(fpscr: int) -> tuple[int, int]:
    """Split shared ARM FPSCR control/status bits into AArch64 registers."""

    control_mask = (0b11 << 22) | (0b111 << 24) | (0xFF << 8)
    status_mask = 0x0800_009F
    return fpscr & control_mask, fpscr & status_mask


def aarch64_to_guest_fpscr(
    *, fpcr: int, fpsr: int, nzcv: int, original: int
) -> int:
    control_mask = (0b11 << 22) | (0b111 << 24) | (0xFF << 8)
    status_mask = 0x0800_009F
    nzcv_mask = 0xF000_0000
    shared_mask = control_mask | status_mask | nzcv_mask
    return (
        (original & ~shared_mask)
        | (fpcr & control_mask)
        | (fpsr & status_mask)
        | (nzcv & nzcv_mask)
    ) & 0xFFFF_FFFF
