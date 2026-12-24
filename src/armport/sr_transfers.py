"""Host frames and control transfers of one guest function.

``sr_function`` lists which guest transfer becomes which host transfer. This
module binds them: entry stubs, frame exits, the trap stubs a transfer
branches to, and the exception pad table. It reads packet facts and the
library's entry map; nothing here looks at instruction bodies.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from typing import Any, Final

from .errors import InputError
from .sr_jump_tables import LINEAR_JUMP_TABLE_MAX_TARGETS, balanced_jump_dispatch
from .sr_private_frames import _SETJMP_MASK, uses_private_call_frame
from .sr_program import _Function, _Pc, _Resolver, continuation_symbol, entry_symbol, thunk_symbol
from .sr_template_core import TemplateResult, trap_immediate
from .sr_templates_ctl import ControlTemplate, bind_control

# Extraction proofs with a lowering of their own.
RESTORE_PROOFS: Final = frozenset({"exact_libgcc_a32_restore_core_regs_v1", "exact_mono_a32_restore_context_v1"})
LINKED_JUMP: Final = "terminal_a32_linked_jump_with_inline_argument"
CONTEXT_RETURN: Final = "terminal_a32_caller_context_return"

FRAME_LINES: Final = (
    "nop",
    "stp x29, x30, [sp, #-32]!",
    "mov x29, sp",
    "str w10, [x29, #16]",
)
FRAME_LOAD: Final = "ldp x29, x30, [sp], #32"

RETURN_CHECK: Final = (
    "ldr w17, [x29, #16]",
    "eor w17, w17, w16",
)
# Catch-point registration (SR-C4).  The record lives at [x29, #-48]; its
# layout is the runtime ABI ``struct sr_shadow_record`` and x15 + 48 is the
# context's shadow-stack head.  Only x17 is used, so NZCV and every guest
# register stay intact; the record links the previous head and becomes the
# new head last, so a signal never observes a half-built record as head.
SHADOW_RECORD_BYTES: Final = 48
SHADOW_KIND_CATCH: Final = 1
CATCH_POP_LINES: Final = (
    "ldur x17, [x29, #-48]",
    "str x17, [x15, #48]",
    "mov sp, x29",
)


def catch_push_lines(descriptor: str) -> tuple[str, ...]:
    return (
        f"sub sp, sp, #{SHADOW_RECORD_BYTES}",
        "ldr x17, [x15, #48]",
        "str x17, [sp]",
        f"mov w17, #{SHADOW_KIND_CATCH}",
        "stp w17, w27, [sp, #8]",
        f"adrp x17, {descriptor}",
        f"add x17, x17, :lo12:{descriptor}",
        "str x17, [sp, #16]",
        "mov x17, sp",
        "stp x17, x29, [sp, #24]",
        "str xzr, [sp, #40]",
        "str x17, [x15, #48]",
    )


def entry_stubs(resolver: _Resolver, function: _Function) -> list[str]:
    """One framed entry per declared entry, then per call target inside the owner."""
    labels = {pc.rva for pc in function.pcs}
    entries = [rva for rva, _mode, _kind in function.entries]
    entries += [rva for rva in sorted(resolver.extra_entries.get(function.ordinal, ()))
                if rva not in resolver.entries]
    frame = (
        *FRAME_LINES,
        *(("str w27, [x29, #20]",) if uses_private_call_frame(resolver, function) else ()),
        *(catch_push_lines(pad_descriptor(function)) if function.catch_owner else ()),
    )
    lines = []
    for index, rva in enumerate(entries):
        if rva not in labels:
            raise InputError(f"SR_EMIT_ENTRY: entry 0x{rva:x} is not an instruction PC")
        name = entry_symbol(resolver.guest(rva))
        # The final stub falls through when its target is the first body
        # PC. The hook-owned entry NOP and frame words stay unchanged.
        falls_through = index == len(entries) - 1 and rva == function.pcs[0].rva
        lines += [f".globl {name}", f".type {name}, %function", f"{name}:", *frame,
                  *(() if falls_through else (f"b .Lg_{rva:08x}",))]
        if index:
            lines.append(f".size {name}, .-{name}")
    return lines


def pad_descriptor(function: _Function) -> str:
    return f".Lsr_eh_{function.entries[0][0]:08x}"


def pad_table(resolver: _Resolver, function: _Function) -> list[str]:
    """``struct sr_eh_function`` and its ``struct sr_eh_pad`` array."""
    descriptor = pad_descriptor(function)
    thumb = int(function.mode == "thumb")
    labels = {pc.rva for pc in function.pcs}
    low = min(labels)
    high = max(pc.rva + pc.size for pc in function.pcs)
    pads = sorted(function.catch_pads)
    for pad in pads:
        if pad not in labels:
            raise InputError(f"SR_EMIT_PAD: 0x{pad:x} is not an instruction PC")
    return [
        '.section .data.rel.ro.sr_eh,"aw",%progbits',
        ".p2align 3",
        f"{descriptor}:",
        f".word 0x{resolver.guest(low):08x}, 0x{resolver.guest(high):08x}, {len(pads)}, 0",
        f".xword {descriptor}_pads",
        f"{descriptor}_pads:",
        *(line for pad in pads for line in (
            f".word 0x{resolver.guest(pad) | thumb:08x}, 0",
            f".xword .Lg_{pad:08x}",
        )),
        ".text",
    ]


class ControlTransfers:
    """Bind the control transfers of one function.

    Transfers record what other functions must provide (``resolver`` entries
    and continuations, the function's own catch pads) and collect the trap
    stubs they branch to in ``trailer``.
    """

    def __init__(
        self,
        resolver: _Resolver,
        function: _Function,
        contract: Any,
        *,
        long_branches: bool = False,
        trusted_returns: bool = False,
        compact_dispatch: bool = False,
        local_subroutines: frozenset[int] | set[int] = frozenset(),
        noreturn_calls: frozenset[int] = frozenset(),
    ):
        self.resolver = resolver
        self.function = function
        self.contract = contract
        self.long_branches = long_branches
        self.trusted_returns = trusted_returns
        self.compact_dispatch = compact_dispatch
        self.local_subroutines = local_subroutines
        # Proved non-returning local targets: a branch with the guest link value set.
        self.noreturn_calls = noreturn_calls
        # rva -> proved indirect call target (image-words).
        self.image_calls: dict[int, Any] = {}
        self.labels = {pc.rva for pc in function.pcs}
        self.trailer: list[str] = []

    def restart(self, *, long_branches: bool) -> None:
        self.long_branches = long_branches
        self.trailer = []

    def trap_lines(self, code: str, guest: int) -> tuple[str, ...]:
        return (f"brk #{trap_immediate(code, self.contract)}", f".word 0x{guest:08x}")

    def trap_stub(self, code: str, guest: int) -> str:
        label = f".Lsr_trap_{code.lower()}_{guest:08x}"
        if f"{label}:" not in self.trailer:
            self.trailer += [f"{label}:", *self.trap_lines(code, guest)]
        return label

    def drop_return_mismatch(self, rva: int) -> None:
        """Remove the mismatch stub of a return whose body no longer uses it."""
        at = self.trailer.index(f".Lsr_ret_mismatch_{rva:08x}:")
        del self.trailer[at:at + 3]

    def frame_exit(self) -> tuple[str, ...]:
        return CATCH_POP_LINES if self.function.catch_owner else ()

    def leave(self, transfer: str) -> tuple[str, ...]:
        """Drop the host frame, then ``transfer``."""
        return (*self.frame_exit(), FRAME_LOAD, transfer)

    def falls_into_other_owner(self, pc: _Pc, template: ControlTemplate) -> bool:
        """The transfer goes to the next instruction, which this packet does not own."""
        return template.elided and pc.rva + pc.size not in self.labels

    def fallthrough_call(self, pc: _Pc, template: ControlTemplate) -> bool:
        return (template.links and template.condition is None
                and self.falls_into_other_owner(pc, template))

    def bind(self, pc: _Pc, guest: int, template: ControlTemplate,
             mnemonic: str) -> tuple[TemplateResult, str]:
        """The complete body of one control PC and its transfer kind."""
        transfer, kind = self.transfer(pc, guest, template)
        boundary_branch = not template.links and self.falls_into_other_owner(pc, template)
        result = bind_control(
            # Both outcomes of B{cond} to next reach the same source PC.
            # Across owners that PC needs an explicit host transfer.
            replace(template, condition=None, register_branch=None) if boundary_branch else template,
            transfer,
            skip_label=f".Lsr_cond_skip_{guest:08x}",
            elide_fallthrough=not boundary_branch,
            # A non-local conditional target has no assembly-time distance
            # guarantee even in a small function. Large functions use the
            # long form for local targets as well.
            long_form=self.long_branches or kind != "local",
        )
        if self.fallthrough_call(pc, template):
            # bl to the next instruction where this packet ends: the
            # fall-through is another function's entry, so bind it as the
            # call it is instead of falling into the packet-end trap.
            call, kind = self.static_transfer(pc, guest, template)
            if kind != "call":
                raise InputError(
                    f"SR_EMIT_FALLTHROUGH_CALL: 0x{pc.rva:x} next instruction is not an entry"
                )
            return (replace(result, lines=(*template.value, *call), control_kind="call"),
                    "call_fallthrough_entry")
        if kind == "image_call" and mnemonic == "ldr":
            # The proved PC load reads an immutable word: nothing but the
            # call is left of it (no address, alignment check or dispatch).
            result = replace(result, lines=transfer)
        return result, kind

    def discover(self, pc: _Pc, guest: int, template: ControlTemplate) -> None:
        """Record only what other functions must provide for this transfer."""
        self.transfer(pc, guest, template)
        if self.fallthrough_call(pc, template):
            self.static_transfer(pc, guest, template)

    def transfer(self, pc: _Pc, guest: int, template: ControlTemplate) -> tuple[tuple[str, ...], str]:
        if template.elided and (template.links or pc.rva + pc.size in self.labels):
            return (), "elided"
        if template.static_target is not None:
            return self.static_transfer(pc, guest, template)
        return self.dynamic_transfer(pc, guest, template)

    def static_transfer(self, pc: _Pc, guest: int, template: ControlTemplate) -> tuple[tuple[str, ...], str]:
        resolver = self.resolver
        assert template.static_target is not None
        target_guest = template.static_target & ~1
        target_rva = (target_guest - resolver.library.image_base) & 0xFFFF_FFFF
        target_thumb = bool(template.static_target & 1)
        target_isa_ok = resolver.pc_isa.get(target_rva) is not None and (
            (resolver.pc_isa[target_rva] != "A32") == target_thumb
        )
        is_call = template.links or pc.rva in self.function.call_branches
        instruction = "bl" if is_call else "b"
        if target_rva in resolver.plt and not target_thumb:
            imported = resolver.plt[target_rva]
            if imported in _SETJMP_MASK:
                return self.setjmp_transfer(pc, guest, imported, is_call)
            name = thunk_symbol(imported)
            if is_call:
                return (f"bl {name}",), "call_import"
            return self.leave(f"b {name}"), "tail_import"
        if not target_isa_ok:
            code = "SR_UNOWNED" if target_rva not in resolver.pc_isa else "SR_ISA_MISMATCH"
            label = self.trap_stub(code, guest)
            return (f"{instruction} {label}",), f"trap:{code}"
        if is_call:
            if target_rva in self.noreturn_calls:
                return (f"b .Lg_{target_rva:08x}",), "local_noreturn_call"
            if target_rva not in resolver.entries:
                owner = resolver.sole_owner(target_rva)
                if owner is None:
                    label = self.trap_stub("SR_UNOWNED", guest)
                    return (f"bl {label}",), "trap:SR_UNOWNED"
                resolver.extra_entries[owner].add(target_rva)
            if target_rva in self.local_subroutines:
                resume = f".Lsr_local_call_return_{pc.rva:08x}"
                return (
                    "sub sp, sp, #16",
                    "stp w10, w27, [sp]",
                    f"adrp x17, {resume}",
                    f"add x17, x17, :lo12:{resume}",
                    "str x17, [sp, #8]",
                    f"b .Lg_{target_rva:08x}",
                    f"{resume}:",
                ), "local_call"
            return (f"bl {entry_symbol(resolver.guest(target_rva))}",), "call"
        if target_rva in self.labels:
            return (f"b .Lg_{target_rva:08x}",), "local"
        status = self.function.tail_edges.get(pc.rva)
        if status == "function_entry" and target_rva in resolver.entries:
            return self.leave(f"b {entry_symbol(resolver.guest(target_rva))}"), "tail"
        owner = resolver.sole_owner(target_rva)
        if owner is None:
            label = self.trap_stub("SR_UNOWNED", guest)
            return (f"b {label}",), "trap:SR_UNOWNED"
        resolver.continuations[owner].add(target_rva)
        # A continuation runs under this host frame and leaves through the
        # target's ordinary epilogue, which knows no catch record.
        return (
            *self.frame_exit(),
            f"b {continuation_symbol(resolver.guest(target_rva))}",
        ), "continuation"

    def setjmp_transfer(
        self, pc: _Pc, guest: int, imported: str, is_call: bool,
    ) -> tuple[tuple[str, ...], str]:
        if not is_call:
            # A returns_twice tail call would register its catch point in a
            # frame that no longer exists.
            return (f"b {self.trap_stub('SR_IMPORT_UNIMPLEMENTED', guest)}",), \
                "trap:SR_IMPORT_UNIMPLEMENTED"
        pad = pc.rva + pc.size
        if pad not in self.labels:
            raise InputError(
                f"SR_EMIT_SETJMP: return PC 0x{pad:x} of 0x{pc.rva:x} is not an instruction "
                f"of {self.function.function_id}"
            )
        if self.resolver.in_shared_tail(pc.rva) or self.resolver.in_shared_tail(pad):
            raise InputError(f"SR_EMIT_SETJMP: 0x{pc.rva:x} is in a shared tail")
        previous = self.function.catch_pads.setdefault(pad, "setjmp")
        if previous != "setjmp":
            raise InputError(f"SR_EMIT_SETJMP: 0x{pad:x} is already an LSDA landing pad")
        mask = _SETJMP_MASK[imported]
        return (
            *(() if mask is None else (f"mov w1, #{mask}",)),
            "bl sr_setjmp",
        ), "setjmp"

    def dynamic_transfer(self, pc: _Pc, guest: int, template: ControlTemplate) -> tuple[tuple[str, ...], str]:
        function = self.function
        proof = function.terminal_indirect.get(pc.rva)
        if proof == LINKED_JUMP:
            return self.leave("b sr_dispatch_jump"), "dispatch_jump"
        if proof == CONTEXT_RETURN:
            # LR is the interrupted caller's; the activation's own link was an argument.
            return self.leave("ret"), "return"
        if template.links or pc.rva in function.indirect_call_idioms:
            image_call = self.image_call(pc)
            if image_call is not None:
                return image_call, "image_call"
            return ("bl sr_dispatch_call",), "dispatch_call"
        if pc.rva in function.returns:
            if uses_private_call_frame(self.resolver, function):
                return self.local_subroutine_return(pc, guest), "local_subroutine_return"
            if self.trusted_returns:
                # trusted-returns: no SR_RET_MISMATCH check (mod-breaking).
                return self.leave("ret"), "return"
            label = f".Lsr_ret_mismatch_{pc.rva:08x}"
            if self.long_branches:
                ok = f".Lsr_ret_ok_{pc.rva:08x}"
                return (
                    *RETURN_CHECK,
                    f"cbz w17, {ok}",
                    *self.trap_lines("SR_RET_MISMATCH", guest),
                    f"{ok}:",
                    *self.leave("ret"),
                ), "return"
            self.trailer += [f"{label}:", *self.trap_lines("SR_RET_MISMATCH", guest)]
            return (
                *RETURN_CHECK,
                f"cbnz w17, {label}",
                *self.leave("ret"),
            ), "return"
        if pc.rva in function.jump_tables:
            return self.jump_table(pc, guest, function.jump_tables[pc.rva]), "jump_table"
        if proof in RESTORE_PROOFS:
            return ("b sr_resume",), "resume"
        # A coalesced packet or a cross-owner continuation can contain an
        # epilogue absent from the primary entry's static return facts. The
        # exact saved guest return binds it to this host activation; every
        # other target still passes through the normal dispatch admission.
        # Compare without changing guest NZCV, including the ISA low bit.
        if uses_private_call_frame(self.resolver, function):
            return self.local_subroutine_return(pc, guest, proved=False), "local_jump_dispatch_or_return"
        other = f".Lsr_jump_dispatch_{pc.rva:08x}"
        return (
            *RETURN_CHECK,
            f"cbnz w17, {other}",
            *self.leave("ret"),
            f"{other}:",
            *self.leave("b sr_dispatch_jump"),
        ), "dispatch_jump_or_return"

    def image_call(self, pc: _Pc) -> tuple[str, ...] | None:
        """A direct call for a proved image-word target that is a product entry."""
        proof = self.image_calls.get(pc.rva)
        if proof is None or pc.ownership != 'owned_packet':
            return None
        resolver = self.resolver
        target_rva = ((proof.target & ~1) - resolver.library.image_base) & 0xFFFF_FFFF
        if (target_rva not in resolver.entries or target_rva in resolver.plt
                or (resolver.pc_isa.get(target_rva) != "A32") != bool(proof.target & 1)):
            return None
        return (f"bl {entry_symbol(resolver.guest(target_rva))}",)

    def local_subroutine_return(self, pc: _Pc, guest: int, *, proved: bool = True) -> tuple[str, ...]:
        """Return only through a dynamically active, stack-matched local call.

        Private records occupy aligned 16-byte slots below the owner's ordinary
        32-byte frame. Root return drops them only after restoring guest SP;
        an inner/ancestor local return must match both its saved guest link and
        guest SP. Every host destination was captured by the emitted call site.
        All checks preserve guest NZCV and registers. An exit without a return
        proof that matches no record leaves through the dispatcher.
        """
        root = f".Lsr_local_root_return_{pc.rva:08x}"
        scan = f".Lsr_local_return_scan_{pc.rva:08x}"
        next_record = f".Lsr_local_return_next_{pc.rva:08x}"
        fail = f".Lsr_local_return_mismatch_{pc.rva:08x}"
        return (
            *RETURN_CHECK,
            "mov x12, sp",
            f"cbnz w17, {scan}",
            "eor x17, x12, x29",
            f"cbz x17, {root}",
            "ldr w17, [x29, #20]",
            "eor w17, w17, w27",
            f"cbnz w17, {fail}",
            f"{root}:",
            "mov sp, x29",
            FRAME_LOAD,
            "ret",
            f"{scan}:",
            "sub x17, x29, x12",
            f"cbz x17, {fail}",
            f"tbnz x17, #63, {fail}",
            "ldr w17, [x12]",
            "eor w17, w17, w16",
            f"cbnz w17, {next_record}",
            "ldr w17, [x12, #4]",
            "eor w17, w17, w27",
            f"cbnz w17, {next_record}",
            "ldr x17, [x12, #8]",
            "add sp, x12, #16",
            "br x17",
            f"{next_record}:",
            "add x12, x12, #16",
            f"b {scan}",
            f"{fail}:",
            *(self.trap_lines("SR_RET_MISMATCH", guest) if proved
              else ("mov sp, x29", FRAME_LOAD, "b sr_dispatch_jump")),
        )

    def jump_table(self, pc: _Pc, guest: int, targets: Sequence[int]) -> tuple[str, ...]:
        resolver = self.resolver
        thumb = self.function.mode == "thumb"
        unique = sorted(set(targets))
        for target in unique:
            if target not in self.labels:
                raise InputError(
                    f"SR_EMIT_JUMP_TABLE: target 0x{target:x} is outside function "
                    f"{self.function.function_id}"
                )
        if len(unique) > LINEAR_JUMP_TABLE_MAX_TARGETS:
            return balanced_jump_dispatch(
                [(resolver.guest(target) | int(thumb), target) for target in unique],
                prefix=f'.Lsr_jt_{pc.rva:08x}',
                failure=self.trap_stub('SR_JT_RANGE', guest),
                compact=self.compact_dispatch,
            )
        lines: list[str] = []
        for index, target in enumerate(unique):
            value = resolver.guest(target) | int(thumb)
            lines += [
                f"movz w17, #0x{value & 0xFFFF:x}",
                f"movk w17, #0x{value >> 16:x}, lsl #16",
                "sub w13, w16, w17",
            ]
            if self.long_branches:
                next_label = f".Lsr_jt_next_{pc.rva:08x}_{index:04x}"
                lines += [
                    f"cbnz w13, {next_label}",
                    f"b .Lg_{target:08x}",
                    f"{next_label}:",
                ]
            else:
                lines.append(f"cbz w13, .Lg_{target:08x}")
        if self.long_branches:
            lines += self.trap_lines("SR_JT_RANGE", guest)
        else:
            lines.append(f"b {self.trap_stub('SR_JT_RANGE', guest)}")
        return tuple(lines)
