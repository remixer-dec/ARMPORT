"""Closed-owner proofs for private, non-AAPCS subroutine frames."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from .errors import InputError
from .sr_contract import get_sr_contract
from .sr_decode import UnsupportedEncoding
from .sr_program import _Function, _Resolver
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
                return reject('unsupported_control',current,pc.rva)
            if template.elided and pc.rva + pc.size in labels:
                continue
            is_call = template.links or pc.rva in current.call_branches or pc.rva in current.indirect_call_idioms
            if template.static_target is not None:
                target = ((template.static_target & ~1) - resolver.library.image_base) & 0xffffffff
                isa = resolver.pc_isa.get(target)
                same_mode = isa is not None and ((isa != 'A32') == bool(template.static_target & 1))
                if is_call:
                    if resolver.plt.get(target) in _SETJMP_MASK:
                        return reject('returns_twice_call',current,pc.rva)
                    if (current is function and same_mode and target in labels
                            and target not in resolver.entries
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
