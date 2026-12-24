"""Closed-owner proofs for private, non-AAPCS subroutine frames."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from .errors import InputError
from .sr_contract import get_sr_contract
from .sr_decode import UnsupportedEncoding
from .sr_program import _Function, _Pc, _Resolver
from .sr_template_core import TemplateContext, TemplateInstance
from .sr_templates_ctl import ControlUnsupported, control_template


PRIVATE_CALL_FRAME_POLICY: Final = "decoded-continuation-closure-v2"


def require_current_frame_policy(summary: Mapping[str, Any]) -> None:
    """Artifact integrity alone cannot establish compiler ABI compatibility."""
    if summary.get('private_call_frame_policy') != PRIVATE_CALL_FRAME_POLICY:
        raise InputError('SR_EMIT_FRAME_POLICY: source-bound reconstruction required')


# Guest symbols lowered inline by the caller (contract returns_twice); the
# value is the signal-mask flag bionic passes for the alias, None = keep r1.
_SETJMP_MASK: Final = {"sigsetjmp": None, "setjmp": 1, "_setjmp": 0}


def _stack_change(pc: _Pc) -> int:
    """Bytes a push, pop or SP adjustment adds to SP, 0 for any other instruction."""
    raw = int.from_bytes(pc.encoding, "little")
    if pc.isa == "A32":
        if raw & 0x0FFF0000 in (0x092D0000, 0x08BD0000):
            size = 4 * (raw & 0xFFFF).bit_count()
            return size if raw & 0x0FFF0000 == 0x08BD0000 else -size
        if raw & 0x0FFF0FFF in (0x052D0004, 0x049D0004):
            return 4 if raw & 0x0FFF0FFF == 0x049D0004 else -4
        if raw & 0x0FFFF000 in (0x028DD000, 0x024DD000):
            turn = 2 * (raw >> 8 & 15)
            value = ((raw & 0xFF) >> turn | (raw & 0xFF) << (32 - turn)) & 0xFFFF_FFFF
            return value if raw & 0x0FFFF000 == 0x028DD000 else -value
        return 0
    if len(pc.encoding) == 2:
        if raw & 0xF600 == 0xB400:
            size = 4 * (raw & 0x1FF).bit_count()
            return size if raw & 0x0800 else -size
        if raw & 0xFF00 == 0xB000:
            return -4 * (raw & 0x7F) if raw & 0x80 else 4 * (raw & 0x7F)
        return 0
    first, second = raw & 0xFFFF, raw >> 16
    if first in (0xE92D, 0xE8BD):
        size = 4 * second.bit_count()
        return size if first == 0xE8BD else -size
    return 0


def _pops_pc(pc: _Pc) -> bool:
    raw = int.from_bytes(pc.encoding, "little")
    if pc.isa == "A32":
        return raw & 0x0FFF8000 == 0x08BD8000 or raw & 0x0FFFFFFF == 0x049DF004
    if len(pc.encoding) == 2:
        return raw & 0xFF00 == 0xBD00
    return raw & 0xFFFF == 0xE8BD and bool(raw >> 31)


def _runs_from(target: int, by_rva: Mapping[int, _Pc],
               flow: Mapping[int, tuple[int | None, bool]]) -> tuple[set[int], bool]:
    """The PCs a called fragment runs in this owner, and whether it returns past its caller.

    A fragment that pops its caller's frame and return address ends the
    caller's activation too. ``flow`` maps each control PC to its target in
    this owner, or None, and to whether the next PC can follow it.
    """
    pending, seen, past = [(target, 0)], set(), False
    while pending and len(seen) < 65536:
        rva, height = pending.pop()
        pc = by_rva.get(rva)
        if pc is None or (rva, height) in seen:
            continue
        seen.add((rva, height))
        after = height + _stack_change(pc)
        if not _pops_pc(pc):
            height = after
        elif after > 0:
            past = True
        jump, follows = flow.get(rva, (None, True))
        if jump is not None:
            pending.append((jump, height))
        if follows:
            pending.append((rva + pc.size, height))
    return {rva for rva, _height in seen}, past


def _detached_code(resolver: _Resolver, function: _Function) -> set[int]:
    """PCs no proved path reaches that never run while a private call is active.

    Extraction proves no exits for such code, which would reject its whole
    owner. It leaves through ordinary checks, so an owner whose helpers return
    past their caller can still use private records. Other owners stay
    rejected: ordinary frames are right for them.
    """
    unproved = {pc.rva for pc in function.pcs if pc.ownership != 'owned_packet'}
    if not unproved:
        return set()
    by_rva = {pc.rva: pc for pc in function.pcs}
    flow: dict[int, tuple[int | None, bool]] = {}
    calls: dict[int, bool] = {}  # target -> called by proved code; the rest may be data
    for pc in function.pcs:
        guest = resolver.guest(pc.rva)
        instance = TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {})
        try:
            context = TemplateContext(guest, get_sr_contract(), guest_pc=guest, decoded=pc.decoded)
            if context.decode(instance).control is None:
                continue
            template = control_template(instance, context)
        except (UnsupportedEncoding, ControlUnsupported):
            flow[pc.rva] = (None, False)
            continue
        target = None
        if template.static_target is not None:
            target = ((template.static_target & ~1) - resolver.library.image_base) & 0xffffffff
            target = target if target in by_rva else None
        is_call = template.links or pc.rva in function.call_branches or pc.rva in function.indirect_call_idioms
        if is_call and target is not None and target not in resolver.entries:
            calls[target] = calls.get(target, False) or pc.rva not in unproved
        flow[pc.rva] = (None if is_call else target, is_call or template.condition is not None)
    active, past = set(), False
    for target, proved in calls.items():
        reached, returns_past = _runs_from(target, by_rva, flow)
        active |= reached
        past |= proved and returns_past
    return unproved - active if past else set()


_NORETURN_FRAGMENT_PCS: Final = 64


def noreturn_local_targets(resolver: _Resolver, function: _Function) -> frozenset[int]:
    """Local call targets (noreturn-local-calls) whose code never returns to its caller.

    Mono's throw blocks are reached by BL<cond> and end in a call to the
    throwing helper followed by data. Every path from such a target stays in
    this owner and ends in a call whose next PC is not decoded code, so no
    return frame is needed: the caller branches there with the guest link
    value set. Any return, exit, indirect or nested local call rejects the
    target. The proof uses decoded control flow only.
    """
    if not resolver.noreturn_local_calls or function.catch_owner or function.terminal_indirect:
        return frozenset()
    cached = resolver.noreturn_calls.get(function.ordinal)
    if cached is not None:
        return cached
    by_rva = {pc.rva: pc for pc in function.pcs}
    contract = get_sr_contract()
    flow: dict[int, tuple[int, ...] | None] = {}  # control PC -> successors, None = rejects
    candidates: set[int] = set()
    for pc in function.pcs:
        guest = resolver.guest(pc.rva)
        instance = TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {})
        try:
            context = TemplateContext(guest, contract, guest_pc=guest, decoded=pc.decoded)
            if context.decode(instance).control is None:
                continue
            template = control_template(instance, context)
        except (UnsupportedEncoding, ControlUnsupported):
            flow[pc.rva] = None
            continue
        after = pc.rva + pc.size
        is_call = template.links or pc.rva in function.call_branches or pc.rva in function.indirect_call_idioms
        if template.elided:
            flow[pc.rva] = (after,) if not is_call and after in by_rva else None
            continue
        if template.static_target is None:
            flow[pc.rva] = None
            continue
        target = ((template.static_target & ~1) - resolver.library.image_base) & 0xffffffff
        if is_call:
            if target in by_rva:
                isa = resolver.pc_isa.get(target)
                if (isa is not None and (isa != 'A32') == bool(template.static_target & 1)
                        and target not in resolver.entries
                        and resolver.sole_owner(target) == function.ordinal):
                    candidates.add(target)
                flow[pc.rva] = None
            elif resolver.plt.get(target) in _SETJMP_MASK:
                # Discovery adds its catch pad later: keep the owner's proof stable.
                resolver.noreturn_calls[function.ordinal] = frozenset()
                return frozenset()
            else:
                # Its return, if any, falls into the next PC or off the code.
                flow[pc.rva] = (after,) if after in by_rva else ()
        elif target in by_rva:
            flow[pc.rva] = (target, after) if template.condition is not None else (target,)
        else:
            flow[pc.rva] = None
    proved = set()
    for target in candidates:
        pending, seen = [target], set()
        while pending and len(seen) <= _NORETURN_FRAGMENT_PCS:
            rva = pending.pop()
            if rva in seen:
                continue
            seen.add(rva)
            if rva not in flow:
                following = rva + by_rva[rva].size
                if following not in by_rva:
                    break
                pending.append(following)
                continue
            successors = flow[rva]
            if successors is None or any(next_rva not in by_rva for next_rva in successors):
                break
            pending.extend(successors)
        else:
            if not pending:
                proved.add(target)
    result = frozenset(proved)
    resolver.noreturn_calls[function.ordinal] = result
    return result


def local_subroutine_targets(resolver: _Resolver, function: _Function, *,
                            diagnostics: dict[str, Any] | None = None) -> set[int]:
    """Prove a closed owner for private, non-AAPCS static subroutine calls.

    Only calls into uniquely owned code outside declared function entries
    qualify. Non-call exits must remain inside a closed decoded continuation
    graph, declared returns or local jump tables. Every owner reached under
    private records uses the same frame/return ABI, including leaf fragments.
    Catch/resume owners retain their separate frame contract. This
    proof depends on source control flow, never symbols or instruction positions.
    """
    def reject(reason, owner, rva=None):
        if diagnostics is not None:
            diagnostics.update(reason=reason, symbol=owner.symbol, rva=rva)
        return set()

    if function.catch_owner or function.terminal_indirect:
        return reject('catch_or_restore_frame',function)
    targets = set()
    noreturn = noreturn_local_targets(resolver, function)
    detached = _detached_code(resolver, function)
    contract = get_sr_contract()
    pending, visited = [function], set()
    while pending:
        current = pending.pop()
        if current.ordinal in visited:
            continue
        visited.add(current.ordinal)
        if current.catch_owner or current.terminal_indirect:
            return reject('continuation_catch_or_restore_frame',current)
        labels = {pc.rva for pc in current.pcs}
        for pc in current.pcs:
            instance = TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {})
            guest = resolver.guest(pc.rva)
            try:
                context = TemplateContext(guest, contract, guest_pc=guest, decoded=pc.decoded)
                decoded = context.decode(instance)
                if decoded.control is None:
                    continue
                template = control_template(instance, context)
            except (UnsupportedEncoding, ControlUnsupported):
                if current is function and pc.rva in detached:
                    continue
                return reject('unsupported_control',current,pc.rva)
            if template.elided and pc.rva + pc.size in labels:
                continue
            is_call = template.links or pc.rva in current.call_branches or pc.rva in current.indirect_call_idioms
            if current is function and pc.rva in detached and not is_call:
                continue
            if template.static_target is not None:
                target = ((template.static_target & ~1) - resolver.library.image_base) & 0xffffffff
                isa = resolver.pc_isa.get(target)
                same_mode = isa is not None and ((isa != 'A32') == bool(template.static_target & 1))
                if is_call:
                    if resolver.plt.get(target) in _SETJMP_MASK:
                        return reject('returns_twice_call',current,pc.rva)
                    if (current is function and same_mode and target in labels
                            and target not in resolver.entries and target not in noreturn
                            and resolver.sole_owner(target) == function.ordinal):
                        targets.add(target)
                elif not same_mode:
                    return reject('unowned_or_wrong_isa_exit',current,pc.rva)
                elif target not in labels:
                    owner = resolver.sole_owner(target)
                    destination = resolver.functions_by_ordinal.get(owner)
                    # A public entry has its own activation. Only an exact
                    # decoded interior continuation may share private records.
                    if (destination is None or current.tail_edges.get(pc.rva) == 'function_entry'
                            or any(rva == target and kind != 'direct_control_entry'
                                   for rva, _mode, kind in destination.entries)):
                        return reject('public_or_unowned_continuation',current,pc.rva)
                    pending.append(destination)
            elif not is_call:
                if pc.rva in current.returns:
                    continue
                if pc.rva not in current.jump_tables or not set(current.jump_tables[pc.rva]) <= labels:
                    return reject('unresolved_indirect_exit',current,pc.rva)
    if targets:
        resolver.private_frame_owners.update(visited)
    return targets


def uses_private_call_frame(resolver: _Resolver, function: _Function) -> bool:
    return not function.catch_owner and function.ordinal in resolver.private_frame_owners


def require_compatible_private_continuations(resolver: _Resolver, function: _Function) -> None:
    """Do not compile an unproved inner wrapper into a private return scanner.

    A rejected closure proof must remain a construction error when its ordinary
    local wrapper can enter the other frame ABI. It cannot silently fall back
    to an activation whose saved guest link belongs to a different call.
    """
    if uses_private_call_frame(resolver,function):
        return
    labels={pc.rva for pc in function.pcs}
    ordinary_inner_call=False
    private_continuation=False
    for pc in function.pcs:
        guest=resolver.guest(pc.rva)
        instance=TemplateInstance(pc.isa,pc.encoding,pc.it_cond,{})
        try:
            context = TemplateContext(guest, get_sr_contract(), guest_pc=guest, decoded=pc.decoded)
            decoded = context.decode(instance)
            if decoded.control is None:
                continue
            template = control_template(instance, context)
        except (UnsupportedEncoding,ControlUnsupported):
            continue
        if template.static_target is None or template.elided:continue
        target=((template.static_target&~1)-resolver.library.image_base)&0xffffffff
        is_call=template.links or pc.rva in function.call_branches or pc.rva in function.indirect_call_idioms
        if is_call:
            ordinary_inner_call |= target in labels and target not in resolver.entries
        elif target not in labels and function.tail_edges.get(pc.rva)!='function_entry':
            private_continuation |= resolver.sole_owner(target) in resolver.private_frame_owners
    if ordinary_inner_call and private_continuation:
        raise InputError('SR_EMIT_FRAME_CONFLICT: unproved local wrapper/private continuation ABI')
