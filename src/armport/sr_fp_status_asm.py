"""Shared assembly for the guest floating-point status merge."""


def restore_guest_fpscr(source: str) -> tuple[str, ...]:
    """Load host control and status from the stored guest FPSCR image."""
    return (
        f"and w12, {source}, #0x07ffff00",
        "msr fpcr, x12",
        "movz w12, #0x009f",
        "movk w12, #0x0800, lsl #16",
        f"and w12, {source}, w12",
        "msr fpsr, x12",
    )


def fp_status_lines() -> tuple[str, ...]:
    """Merge AArch64 cumulative FPSR fields into the guest FPSCR image."""

    return (
        "mrs x11, fpsr",
        "ldr w12, [x15, #0]",
        "movz w13, #0x009f",
        "movk w13, #0x0800, lsl #16",
        "and w11, w11, w13",
        "bic w12, w12, w13",
        "orr w12, w12, w11",
        "str w12, [x15, #0]",
    )


def neon_fpcr_enter() -> tuple[str, ...]:
    """Select the Advanced SIMD standard FPSCR value; x14 keeps the guest mode."""

    return (
        "mrs x14, fpcr",
        "movz w11, #0",
        "movk w11, #0x03c0, lsl #16",
        "bic w12, w14, w11",
        "movz w13, #0",
        "movk w13, #0x0300, lsl #16",
        "orr w12, w12, w13",
        "msr fpcr, x12",
    )


def neon_fpcr_leave() -> tuple[str, ...]:
    return ("msr fpcr, x14",)
