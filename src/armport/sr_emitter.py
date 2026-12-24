"""Emit one guest function: a labelled host body and a map record per guest PC.

``FunctionEmitter`` runs the steps in order and owns the choice of template
for each PC. The steps themselves live elsewhere: control transfers in
``sr_transfers``, single-PC rewrites from source facts in
``sr_function_facts``, region lowering in ``sr_engine_lowering``, and the
final size and layout rewrites in ``sr_body_finish``.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Final

from .errors import InputError
from .sr_body_finish import BodyFinisher
from .sr_decode import UnsupportedEncoding
from .sr_engine_ir import Lowering
from .sr_engine_labels import CONDITIONAL_BRANCH_REACH, relax_cold_conditional_branches
from .sr_engine_lowering import lower_regions
from .sr_engine_outline import size_bound
from .sr_fp_liveness import lower_lazy_status
from .sr_function_facts import ALL_FLAGS, FunctionFacts
from .sr_guest_optimizations import (
    FLAG_RULE,
    STACK_RULE,
    drop_stack_alignment,
    flag_rewrite_candidate,
    stack_word_aligned,
)
from .sr_map_records import OwnerRecords
from .sr_memory_alignment import memory_alignment_guard
from .sr_private_frames import (local_subroutine_targets, noreturn_local_targets,
                               require_compatible_private_continuations)
from .sr_program import _Function, _Pc, _Resolver, _census_instance, continuation_symbol, entry_symbol
from .sr_range_optimizer import count_instructions, legacy_optimizer_keywords, optimize_template
from .sr_size_rewrites import (
    IMAGE_CALL_RULE,
    TRUSTED_RETURN_RULE,
    ends_without_fallthrough,
    referenced_labels,
)
from .sr_template_core import (
    TemplateContext,
    TemplateRegistry,
    TemplateResult,
    emit_unsupported_trap,
)
from .sr_template_lint import TemplateLinter
from .sr_templates_ctl import ControlUnsupported, control_template, harness_binding
from .sr_templates_mem import (
    PAIRED_STACK_RULE,
    PAIRED_TRANSFER_RULE,
    pair_block_transfers,
    pair_stack_transfers,
)
from .sr_transfers import ControlTransfers, entry_stubs, pad_table
from .sr_vfp_alignment import relax_vfp_alignment
from .sr_vfp_layout import EMISSION_LAYOUT, PACKED, require_layout

# AArch64 conditional and compare-and-branch instructions reach only +/-1 MiB.
# Use their inverted-skip long forms once a function owns this much guest code.
# The rule is fixed before emission and therefore cannot vary with assembler
# diagnostics, worker count, or output layout.
LONG_BRANCH_GUEST_BYTES: Final = 16 * 1024
_ISA_CODES: Final = {"A32": 1, "T16": 2, "T32": 3}
_SKIP_LABEL: Final = re.compile(r"\.Lsr_cond_skip_[0-9a-f]{8}")


def progress_due(completed: int, total: int) -> bool:
    """Limit remote updates to about twenty per phase plus both boundaries."""

    if completed in {0, total}:
        return True
    return completed % max(1, (total + 19) // 20) == 0


@dataclass(slots=True)
class Emitted:
    text: str
    records: list[dict[str, Any]] | OwnerRecords
    symbol: str
    counters: Counter[str]
    engine_counts: dict[str, int] = field(default_factory=dict)
    # Set when a parallel worker already wrote ``text`` to <symbol>.s and
    # cleared it; the import thunks it references, in text order.
    imports: tuple[str, ...] | None = None


class FunctionEmitter:
    @legacy_optimizer_keywords
    def __init__(
        self,
        resolver: _Resolver,
        function: _Function,
        census: Mapping[tuple[str, str, str | None], Mapping[str, Any]],
        registry: TemplateRegistry,
        contract: Mapping[str, Any],
        range_optimizer_version: str | None = None,
        template_linter: TemplateLinter | None = None,
        engine_lowering_version: str | None = None,
        engine_intrinsic_contracts: Mapping | None = None,
        fp_status_liveness: bool = False,
        vfp_alignment: str = 'strict',
        fp_status_unobserved: bool = False,
        guest_facts: Mapping | None = None,
        discover_only: bool = False,
    ):
        if engine_intrinsic_contracts and engine_lowering_version is None:
            raise InputError('SR_ENGINE_LOWERING: intrinsic contracts require engine lowering')
        if vfp_alignment not in {'strict', 'host'}:
            raise InputError('SR_VFP_ALIGNMENT: unsupported policy')
        if (fp_status_unobserved or guest_facts) and engine_lowering_version != 'region-v2':
            raise InputError('SR_GUEST_OPT: source-fact rewrites require region-v2 lowering')
        self.resolver = resolver
        self.function = function
        self.census = census
        self.registry = registry
        self.contract = contract
        self.template_linter = template_linter or TemplateLinter(contract)
        self.range_optimizer_version = range_optimizer_version
        self.engine_lowering_version = engine_lowering_version
        self.region_v2 = engine_lowering_version == 'region-v2'
        self.engine_intrinsic_contracts = engine_intrinsic_contracts
        self.fp_status_liveness = fp_status_liveness
        # T2: no cumulative FP status anywhere (library reader proof PROVED).
        self.fp_status_unobserved = bool(fp_status_unobserved and fp_status_liveness)
        self.vfp_alignment = vfp_alignment

        options = guest_facts or {}
        spans = resolver.library.patchable_spans
        self.patchable_pcs = frozenset(i for i, pc in enumerate(function.pcs)
            if any(start < pc.rva+pc.size and pc.rva < start+size for start, size in spans)) if spans else frozenset()
        # Rewrites that rely on this owner's exact code stay off when it can be patched.
        fixed = not self.patchable_pcs
        self.dead_writes = fixed and bool(options.get('dead_writes'))
        self.reentrant_regions = fixed and bool(options.get('reentrant_regions'))
        self.pair_block_transfers = bool(options.get('pair_block_transfers'))
        # T7: AAPCS word-aligned SP (opt-in, qualified at function level).
        self.stack_alignment = bool(options.get('stack_alignment'))
        self.size_options = frozenset(options.get('size_options', ()))
        self.vfp_layout = require_layout(options.get('vfp_layout', PACKED))
        self.facts = FunctionFacts(resolver, function, options, patchable=not fixed)
        self.transfers = ControlTransfers(
            resolver, function, contract,
            long_branches=self._needs_long_branches(),
            trusted_returns=fixed and 'trusted-returns' in self.size_options,
            compact_dispatch=self.region_v2,
            local_subroutines=(frozenset() if discover_only
                               else local_subroutine_targets(resolver, function)),
            noreturn_calls=noreturn_local_targets(resolver, function),
        )

        self.engine_results = {}
        self.engine_decoded = {}
        # Status transparency is PC-local. Keeping the bound fallback template
        # here does not admit it into any cross-PC allocation/qualification run.
        self.fp_status_bindings = {}
        self.fp_status_entries: set[int] = set()
        self.counters: Counter[str] = Counter()

    def _needs_long_branches(self) -> bool:
        return sum(pc.size for pc in self.function.pcs) >= LONG_BRANCH_GUEST_BYTES

    def discover(
        self,
        progress_callback: Callable[[int, int], object] | None = None,
    ) -> None:
        """Resolve control transfers only, recording entries other functions need."""

        total = len(self.function.pcs)
        for completed, pc in enumerate(self.function.pcs, 1):
            guest = self.resolver.guest(pc.rva)
            instance = _census_instance(self.census, pc)
            try:
                template = control_template(instance, TemplateContext(guest, self.contract, guest_pc=guest, decoded=pc.decoded))
            except (UnsupportedEncoding, ControlUnsupported):
                pass
            else:
                self.transfers.discover(pc, guest, template)
            if progress_callback is not None and progress_due(completed, total):
                progress_callback(completed, total)

    def emit(
        self,
        progress_callback: Callable[[int, int], object] | None = None,
    ) -> Emitted:
        # Large owners first use direct local branches. They are kept only
        # when the function's code bound fits the conditional-branch range;
        # otherwise the whole owner is re-emitted in the long form.
        emitted = self._emit_once(progress_callback, long_branches=False)
        if not self._needs_long_branches() or emitted.records and all(
                record.get('branch_form') == 'short' for record in emitted.records):
            return emitted
        return self._emit_once(progress_callback, long_branches=True)

    def _emit_once(self, progress_callback, *, long_branches: bool) -> Emitted:
        resolver, function, transfers = self.resolver, self.function, self.transfers
        require_compatible_private_continuations(resolver, function)
        self.counters = Counter()
        transfers.restart(long_branches=long_branches)
        pcs = function.pcs
        guests = [resolver.guest(pc.rva) for pc in pcs]
        stubs = [".arch armv8-a", ".text", ".p2align 2", *entry_stubs(resolver, function)]

        # Every PC another function or the runtime may enter.
        external = {rva for rva, _mode, _kind in function.entries}
        external.update(resolver.extra_entries.get(function.ordinal, ()))
        external.update(resolver.continuations.get(function.ordinal, ()))
        external.update(function.catch_pads)
        # Opaque entries are enumerated by discovery or reject in dispatch.
        indirect = external.union(*function.jump_tables.values())
        roots = external | transfers.local_subroutines | transfers.noreturn_calls
        self.facts.analyze(roots, roots | indirect)
        transfers.image_calls = self.facts.image_calls

        bodies, records = [], []
        for index, (pc, guest) in enumerate(zip(pcs, guests)):
            body, record = self.emit_pc(pc, guest, index=index)
            bodies.append(body)
            records.append(record)
            if progress_callback is not None and progress_due(index + 1, len(pcs)):
                progress_callback(index + 1, len(pcs))

        # Region lowering and the baseline layout split at direct targets.
        # CFG allocation may retain proved local edges, but independently
        # callable entries remain guards.
        entries = frozenset((indirect | self.fp_status_entries) & transfers.labels)
        lowering = self._lower_regions(bodies, entries, frozenset(indirect & transfers.labels))
        finisher = BodyFinisher(
            pcs, guests, bodies, records, lowering, size_options=self.size_options,
            vfp_layout=self.vfp_layout, engine_version=self.engine_lowering_version,
            fp_status_unobserved=self.fp_status_unobserved, linter=self.template_linter,
            counters=self.counters)
        final = finisher.hot(entries=entries, outside=(*stubs, *transfers.trailer))
        shared_tails = finisher.share_return_tails(final, transfers)
        # Bodies are in their final layout; stubs and trap stubs never name a home.
        finisher.require_layout_text((*stubs, *transfers.trailer))

        lines, fall_off = self._hot_text(stubs, final)
        lines += transfers.trailer
        lines += shared_tails
        lines += finisher.cold()
        self._place_fall_off_traps(lines, fall_off)
        lines = self._relax_cold_branches(lines, guests, records)

        symbol = entry_symbol(resolver.guest(function.entries[0][0]))
        lines.append(f".size {symbol}, .-{symbol}")
        if function.catch_owner:
            lines += pad_table(resolver, function)
        lines += _map_section(symbol, records)
        lines.append('.section .note.GNU-stack,"",%progbits')
        return Emitted("\n".join(lines) + "\n", records, symbol, self.counters, lowering.counts)

    def _lower_regions(self, bodies, entries, allocation_entries) -> Lowering:
        if self.engine_lowering_version is None:
            return Lowering(tuple(bodies), ((),) * len(bodies), {})
        status = self.fp_status_liveness and not self.fp_status_unobserved
        # Re-entry recipes must survive the layout rewrite (sr_vfp_layout).
        layout_token = EMISSION_LAYOUT.set(self.vfp_layout)
        try:
            lowering = lower_regions(
                self.function.pcs, bodies, self.engine_results, entries=entries,
                allocation_entries=allocation_entries,
                patchable_pcs=self.patchable_pcs,
                version=self.engine_lowering_version, decoded=self.engine_decoded,
                intrinsic_contracts=self.engine_intrinsic_contracts,
                call_dead=self.facts.call_dead(),
                fp_status_liveness=status,
                fp_status_unobserved=self.fp_status_unobserved,
                fp_status_call_boundaries=status and self.region_v2,
                status_bindings=self.fp_status_bindings,
                outline_cold=self.region_v2,
                reentrant=self.reentrant_regions, dead_writes=self.dead_writes)
        finally:
            EMISSION_LAYOUT.reset(layout_token)
        if 'dead_guest_writes' in lowering.counts:
            self.counters['dead_guest_writes'] += lowering.counts['dead_guest_writes']
        return lowering

    def _hot_text(self, stubs, final):
        """Stubs and labelled bodies; {line: (end label, trap)} of unreachable traps."""
        resolver, pcs = self.resolver, self.function.pcs
        continuations = resolver.continuations.get(self.function.ordinal, ())
        drop_unreachable = 'unreachable-fall-off-traps' in self.size_options
        lines, fall_off = list(stubs), {}
        for index, (pc, body) in enumerate(zip(pcs, final, strict=True)):
            end = pc.rva + pc.size
            lines.append(f".Lg_{pc.rva:08x}:")
            if pc.rva in continuations:
                name = continuation_symbol(resolver.guest(pc.rva))
                lines += [f".globl {name}", f"{name}:"]
            lines += body
            lines.append(f".Lge_{pc.rva:08x}:")
            if index + 1 == len(pcs) or pcs[index + 1].rva != end:
                # The guest would fall into bytes this function does not own.
                # Without a fall-through, only a branch to the end label can.
                trap = self.transfers.trap_lines("SR_UNOWNED", resolver.guest(end))
                if drop_unreachable and ends_without_fallthrough(body):
                    fall_off[len(lines)] = (f".Lge_{pc.rva:08x}", trap)
                else:
                    lines += trap
        return lines, fall_off

    def _place_fall_off_traps(self, lines, fall_off) -> None:
        """Put back the traps whose end label some line of the whole text names."""
        if not fall_off:
            return
        referenced = referenced_labels(lines)
        for at in sorted(fall_off, reverse=True):
            label, trap = fall_off[at]
            if label in referenced:
                lines[at:at] = trap
            else:
                self.counters['fall_off_traps_dropped'] += 1

    def _relax_cold_branches(self, lines, guests, records):
        text_bytes = size_bound(lines)
        primary = self.resolver.guest(self.function.entries[0][0])
        lines, relaxed = relax_cold_conditional_branches(lines, primary)
        self.counters['cold_conditional_branches_relaxed'] += relaxed
        if (not self.transfers.long_branches and text_bytes is not None
                and self._needs_long_branches()
                and text_bytes + 8 * relaxed <= CONDITIONAL_BRANCH_REACH):
            # B2 regenerates control lines from this recorded, bounded form.
            for record in records:
                record['branch_form'] = 'short'
        return lines

    # -- one PC --------------------------------------------------------------

    def emit_pc(self, pc: _Pc, guest: int, index: int | None = None) -> tuple[list[str], dict[str, Any]]:
        """The body and map record of one PC before any rewrite that crosses PCs."""
        instance = _census_instance(self.census, pc)
        context = TemplateContext(guest, self.contract, guest_pc=guest, decoded=pc.decoded)
        record: dict[str, Any] = {
            "function": self.function.function_id,
            "rva": pc.rva,
            "guest_pc": guest,
            "isa": pc.isa,
            "size": pc.size,
            "encoding": pc.encoding.hex(),
            "ownership": pc.ownership,
            "shared_tail": len(self.resolver.owners.get(pc.rva, ())) > 1,
        }
        try:
            decoded = context.decode(instance)
        except UnsupportedEncoding:
            decoded = None
        control = decoded is not None and decoded.control is not None
        owned = pc.ownership == 'owned_packet'
        rules: list[str] = []

        bound = self._bind_control(pc, guest, instance, context, decoded, rules, record) if control else None
        if bound is not None:
            result, identity, kind = bound
            self.facts.record_relied(record, index)
            record["instruction"] = decoded.mnemonic
        else:
            result = self._value_template(instance, context, decoded, index, rules)
            identity = result
            kind = "trap:" + result.trap_code if result.trap_code else "template"
            record["instruction"] = (
                decoded.mnemonic if decoded is not None
                else str(instance.form_key.get("base_mnemonic", "unknown"))
            )

        result = self._relax_alignment(result, decoded, context, rules, record)
        if self.pair_block_transfers and owned:
            result = _apply_lines(result, pair_block_transfers(result, decoded, context),
                                  PAIRED_TRANSFER_RULE, rules)
        if self.range_optimizer_version is not None:
            result = self._optimize_range(result, instance, context, control, record)
        if not control:
            self.facts.record_relied(record, index)
            result, identity = self.facts.rewrite(result, decoded, index, context, rules, record)
        if self.region_v2 and owned:
            result = _apply_lines(result, pair_stack_transfers(result, decoded, context),
                                  PAIRED_STACK_RULE, rules)
        self.facts.record_liveness(record, index)
        self._lint_template(pc, instance, identity, record)
        self.counters[kind] += 1

        if self.fp_status_liveness and not self.fp_status_unobserved and not self.region_v2:
            lines, rule = lower_lazy_status(pc, result.lines, result, decoded, transfer=kind)
            if rule:
                result = replace(result, lines=lines, fp_status_commit=())
                record['fp_status_liveness'] = rule
        self._admit_to_lowering(pc, result, decoded, kind)
        record["transfer"] = kind
        if kind == 'jump_table' and self.region_v2:
            rules.insert(0, 'compact-dispatch-planner')
        if rules:
            record['engine_lowering'] = {'version': self.engine_lowering_version, 'rules': rules}
        record["template_hash"] = template_identity_hash(identity, guest)
        return list(result.lines), record

    def _bind_control(self, pc, guest, instance, context, decoded, rules, record):
        """(body, template identity, transfer kind), or None without a control template."""
        if self.engine_lowering_version is not None and decoded.control.target is not None:
            self.fp_status_entries.add(
                (decoded.control.target.address - self.resolver.library.image_base) & 0xffff_ffff)
        try:
            template = control_template(instance, context)
        except ControlUnsupported:
            return None
        result, kind = self.transfers.bind(pc, guest, template, decoded.mnemonic)
        if kind == "return" and self.transfers.trusted_returns:
            rules.append(TRUSTED_RETURN_RULE)
        if kind == "image_call":
            rules.append(IMAGE_CALL_RULE)
            if words := self.transfers.image_calls[pc.rva].words:
                record['folded_words'] = list(words)
        return result, harness_binding(template, guest)[0], kind

    def _value_template(self, instance, context, decoded, index, rules) -> TemplateResult:
        if decoded is not None and decoded.control is not None:
            return emit_unsupported_trap(instance, context)
        result = self.registry.emit(instance, context)
        live_out = self.facts.live_flags(index)[1]
        if result.trap_code is None and live_out != ALL_FLAGS and flag_rewrite_candidate(decoded):
            # T3: C and V need no merge when dead after this PC.
            live = self.registry.emit(instance, replace(context, guest_nzcv_live=live_out))
            return _apply_lines(result, live.lines, FLAG_RULE, rules, changed=live)
        return result

    def _relax_alignment(self, result, decoded, context, rules, record) -> TemplateResult:
        if self.vfp_alignment == 'host':
            result, relaxed = relax_vfp_alignment(result, decoded, context)
            if relaxed:
                record['vfp_alignment'] = 'host'
        if self.stack_alignment and stack_word_aligned(decoded):
            lines, dropped = drop_stack_alignment(result.lines, memory_alignment_guard(4, context))
            if dropped:
                result = replace(result, lines=tuple(lines))
                rules.append(STACK_RULE)
        return result

    def _optimize_range(self, result, instance, context, control, record) -> TemplateResult:
        if control:
            changed, shape, applied, immediates = False, "control", (), ()
            before = after = count_instructions(result.lines)
        else:
            outcome = optimize_template(
                result, instance, context, version=self.range_optimizer_version,
            )
            result, changed = outcome.result, outcome.changed
            shape, applied, immediates = outcome.shape, outcome.rules, outcome.pc_derived_immediates
            before, after = outcome.instructions_before, outcome.instructions_after
        record["peephole"] = {
            "version": self.range_optimizer_version,
            "rewritten": changed,
            "rules": list(applied),
            "shape": shape,
            "instructions_before": before,
            "instructions_after": after,
            "pc_derived_immediates": list(immediates),
        }
        return result

    def _lint_template(self, pc, instance, identity, record) -> None:
        issues = self.template_linter.lint(identity)
        if identity.internal_error is not None:
            record["template_internal_error"] = {
                "form": instance.form_key,
                "exception": identity.internal_error,
            }
            issues = tuple(issue for issue in issues if issue.reason_code != 'SR_TEMPLATE_INTERNAL_ERROR')
        if issues:
            raise InputError(
                f"SR_EMIT_LINT: 0x{pc.rva:x}: {issues[0].reason_code}: {issues[0].label}"
            )

    def _admit_to_lowering(self, pc, result, decoded, kind) -> None:
        if self.fp_status_liveness:
            self.fp_status_bindings[pc.rva] = (result, decoded, kind)
        # A9 deliberately holds fallback PCs outside executable qualification.
        # They must also terminate any cross-instruction optimization run.
        if ((self.engine_lowering_version is not None or self.fp_status_liveness)
                and pc.ownership == 'owned_packet'
                and decoded is not None
                and (not decoded.conditional or self.region_v2 or self.fp_status_liveness)):
            self.engine_results[pc.rva] = result
            self.engine_decoded[pc.rva] = decoded


def _apply_lines(result, lines, rule, rules, *, changed=None) -> TemplateResult:
    """``result`` with new ``lines`` (or ``changed``), recording ``rule`` if they differ."""
    if lines == result.lines:
        return result
    rules.append(rule)
    return replace(result, lines=lines) if changed is None else changed


def _map_section(symbol, records) -> list[str]:
    lines = [".section .sr_map,\"\",%progbits", ".p2align 2"]
    for record in records:
        rva = record["rva"]
        lines += [
            f".word 0x{record['guest_pc']:08x}",
            f".byte {_ISA_CODES[record['isa']]}, {record['size']}, 0, 0",
            f".word .Lg_{rva:08x} - {symbol}",
            f".word .Lge_{rva:08x} - {symbol}",
            f".word 0x{record['template_hash'][:8]}",
        ]
    return lines


def template_identity_hash(result: TemplateResult, instance_id: int) -> str:
    """Hash template text independent of the instance/PC identity it embeds."""

    marker = f"{instance_id:08x}"
    lines = []
    previous = ""
    for line in result.lines:
        text = _SKIP_LABEL.sub(".Lsr_cond_skip_ID", line)
        if previous.startswith("brk #") and line == f".word 0x{marker}":
            text = ".word ID"
        lines.append(text)
        previous = line
    return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()
