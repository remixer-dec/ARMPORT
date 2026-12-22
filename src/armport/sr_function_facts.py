"""Library source facts of one function and the body rewrites they allow.

The guest pre-pass proves which flags and registers are live at each PC and
which words of the image never change. A rewrite here needs one PC and those
facts only. Passes that look across PCs are in ``sr_engine_lowering``.
"""
from __future__ import annotations

from dataclasses import replace

from .errors import InputError
from .sr_contract import GUEST_INDEX_TO_HOST_W
from .sr_engine_compare import apsr_observer
from .sr_guest_flags import _decode, flag_effects
from .sr_guest_optimizations import (
    COMPARE_FORWARD_RULE,
    CONSTANT_RULE,
    FLAG_RULE,
    FPSCR_FLAG_RULE,
    HOST_STATE_DEFINER,
    HOST_STATE_RELIED_IN,
    drop_dead_flag_save,
    forward_compare,
    forwarded_observer,
)
from .sr_guest_registers import NAMES
from .sr_image_constants import fold_function, fold_lines, lower_patch_safe_constant
from .sr_template_core import TemplateResult

ALL_FLAGS = 15


class FunctionFacts:
    def __init__(self, resolver, function, guest_facts, *, patchable):
        self.resolver, self.function = resolver, function
        own = guest_facts.get('functions', {}).get(function.ordinal) or {}
        # Each holds (live-in, live-out) masks per PC, or None when unproved.
        self.flag_live = own.get('flags')
        self.fpscr_live = own.get('fpscr_flags')
        self.register_live = own.get('registers')
        # A patchable owner's code may change: its folded words are not facts.
        self.image_words = None if patchable else guest_facts.get('image_words')
        # image-words: AAPCS facts across calls and proved indirect call targets.
        self.aapcs_calls = bool(guest_facts.get('aapcs_calls'))
        self.patch_safe_image_constants = bool(guest_facts.get('patch_safe_image_constants'))
        self.folds, self.relied, self.image_calls = {}, None, {}
        self.compare_pairs, self.forwarded, self.fpscr_relied = {}, set(), frozenset()

    def analyze(self, roots, reached):
        """Fold image words and pair compares before the bodies are emitted.

        ``roots`` are the PCs entered from outside the function; ``reached``
        adds its own indirect transfer targets.
        """
        if self.image_words is not None:
            # T6: external entries start without facts; edges carry them.
            if self.aapcs_calls:
                # Every product entry inside this owner starts without facts;
                # B2 derives the same roots from the published entries.
                entries = roots | {pc.rva for pc in self.function.pcs
                                   if pc.rva in self.resolver.entries}
                self.folds, *relied, calls = fold_function(
                    self.function, self.resolver, self.image_words, entries=entries,
                    aapcs_calls=True)
                self.image_calls = {self.function.pcs[i].rva: target
                                    for i, target in calls.items()}
            else:
                self.folds, *relied = fold_function(
                    self.function, self.resolver, self.image_words, entries=roots)
            self.relied = tuple(relied)
        self.compare_pairs, self.forwarded = self._compare_pairs(reached), set()
        # A dropped FPSCR.NZCV store leaves the context image stale where
        # liveness proves it unread. New patch edges must not reach a reader.
        self.fpscr_relied = (frozenset(i for i, mask in enumerate(self.fpscr_live[0]) if mask)
                             if any(self.compare_pairs.values()) else frozenset())

    def _compare_pairs(self, reached):
        """VCMP index -> whether its FPSCR.NZCV store is dead, for forwarding.

        An unconditional VFP compare forwards its flags in host NZCV to the
        directly following unconditional VMRS APSR_nzcv when APSR is dead
        across the compare and nothing else reaches the VMRS: it is no entry,
        continuation, pad, local subroutine or transfer target.
        """
        if self.flag_live is None or self.fpscr_live is None:
            return {}
        resolver, function = self.resolver, self.function
        image_base = resolver.library.image_base
        reached = reached | set(resolver.entries)
        # The same decode as the flag analysis: prepared, or decoded here.
        decoded = [_decode(pc, image_base) for pc in function.pcs]
        for instruction in decoded:
            if instruction is not None and instruction.control is not None:
                if instruction.control.target is not None:
                    reached.add((instruction.control.target.address - image_base) & 0xFFFF_FFFF)
        spans = resolver.library.patchable_spans
        pairs = {}
        for i, (pc, following) in enumerate(zip(function.pcs, function.pcs[1:])):
            compare, observer = decoded[i], decoded[i + 1]
            if (compare is None or compare.mnemonic not in {'vcmp', 'vcmpe'}
                    or compare.conditional or not apsr_observer(observer)
                    or following.rva != pc.rva + pc.size or following.rva in reached
                    or pc.ownership != 'owned_packet' or following.ownership != 'owned_packet'
                    or self.flag_live[0][i] or self.flag_live[1][i]
                    or any(start <= rva < start + size for start, size in spans
                           for rva in (pc.rva, following.rva))):
                continue
            pairs[i] = not self.fpscr_live[1][i + 1]
        return pairs

    def live_flags(self, index):
        """(live-in, live-out) NZCV masks at one PC."""
        if self.flag_live is None or index is None:
            return ALL_FLAGS, ALL_FLAGS
        return self.flag_live[0][index], self.flag_live[1][index]

    def call_dead(self):
        """Clobbers dead after each PC under the AAPCS register and flag facts."""
        if self.register_live is None or self.flag_live is None:
            return None
        dead = {}
        for index, pc in enumerate(self.function.pcs):
            live = self.register_live[1][index]
            names = {name for name, bit in NAMES.items() if not live & bit}
            if not self.flag_live[1][index]:
                names.add('nzcv')
            dead[pc.rva] = frozenset(names)
        return dead

    def record_relied(self, record, index):
        """Registers whose constant values this PC's body or its folds rely on."""
        if self.relied is not None and index is not None:
            relied = (self.relied[0][index] << 16) | self.relied[1][index]
            if relied:
                record['fact_regs'] = relied

    def record_liveness(self, record, index):
        """Publish the facts patch admission must preserve at this PC."""
        if self.flag_live is not None:
            live_in, live_out = self.live_flags(index)
            record['nzcv_live'] = (live_in << 4) | live_out
        if index is None:
            return
        if self.register_live is not None:
            record['core_live'] = (self.register_live[0][index] << 8) | self.register_live[1][index]
        if self.fpscr_live is not None:
            record['fpscr_nzcv_live'] = (self.fpscr_live[0][index] << 4) | self.fpscr_live[1][index]
            # A forwarded observer takes its input from host NZCV: no patch
            # may enter it or rewrite either PC of the pair.
            forwarded = index in self.forwarded
            relied = ((HOST_STATE_RELIED_IN if forwarded or index in self.fpscr_relied else 0)
                      | (HOST_STATE_DEFINER if forwarded or index in self.compare_pairs else 0))
            if relied:
                record['fact_regs'] = record.get('fact_regs', 0) | relied

    def rewrite(self, result, decoded, index, context, rules, record):
        """(body, template identity) of a non-control PC; extends ``rules``."""
        forwarded = self._forward_compare(result, decoded, index, rules)
        if forwarded is not None:
            return forwarded, forwarded
        owned = index is not None and self.function.pcs[index].ownership == 'owned_packet'
        fold = self.folds.get(index) if owned else None
        if fold is not None and result.trap_code is None:
            destination = (GUEST_INDEX_TO_HOST_W[fold.register] if fold.kind == 'core'
                           else f'{fold.kind}{fold.register}')
            folded = TemplateResult(lines=fold_lines(fold), writes=frozenset({destination}))
            rules.append(CONSTANT_RULE)
            if fold.words:
                record['folded_words'] = list(fold.words)
            # Keep the canonical template identity used by existing maps.
            return replace(folded, lines=fold_lines(fold, shorten=True)), folded
        if self.patch_safe_image_constants and owned and result.trap_code is None:
            lowered = lower_patch_safe_constant(result, self.function.pcs[index], decoded, context)
            if lowered is not None and lowered.lines != result.lines:
                rules.append(CONSTANT_RULE)
                return lowered, lowered
        if (self.flag_live is not None and decoded is not None and not decoded.conditional
                and not any(self.live_flags(index)) and flag_effects(decoded) == (0, 0)):
            lines, changed = drop_dead_flag_save(result.lines)
            if changed:
                if FLAG_RULE not in rules:
                    rules.append(FLAG_RULE)
                result = replace(result, lines=tuple(lines))
        return result, result

    def _forward_compare(self, result, decoded, index, rules):
        """Fused VCMP/VMRS APSR_nzcv bodies, or None for other PCs."""
        if index in self.forwarded:
            lines = forwarded_observer(result.lines)
            if lines is None:
                # The compare already left its flags only in host NZCV.
                raise InputError(f'SR_COMPARE_FORWARD: 0x{self.function.pcs[index].rva:x}: '
                                 'observer body differs')
            rules.append(COMPARE_FORWARD_RULE)
            return replace(result, lines=lines)
        if index not in self.compare_pairs or result.trap_code is not None:
            return None
        forwarded = forward_compare(decoded, result.lines, self.compare_pairs[index])
        if forwarded is None:
            return None
        lines, saved, dropped = forwarded
        if saved and FLAG_RULE not in rules:
            rules.append(FLAG_RULE)
        rules.append(COMPARE_FORWARD_RULE)
        if dropped:
            rules.append(FPSCR_FLAG_RULE)
        self.forwarded.add(index + 1)
        return replace(result, lines=lines)
