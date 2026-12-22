"""Last rewrites of one function's PC bodies: size rules, VFP layout, lint.

Everything here runs after region lowering has chosen the hot and cold bodies.
Each applied rule is recorded on its PC's map record, from which the
structural verifier (B2) regenerates the same text.
"""
from __future__ import annotations

from .errors import InputError
from .sr_engine_outline import cold_falls_through
from .sr_engine_remat import reentry_recipes
from .sr_fp_liveness import FP_STATUS_LIVENESS_RULES
from .sr_guest_optimizations import FP_UNOBSERVED_RULE, strip_fp_status
from .sr_size_rewrites import (
    CROSS_PC_PAIR_RULE,
    MAPPED_TRAP_RULE,
    SHARED_RETURN_RULE,
    apply_body_rules,
    enabled_body_rules,
    pair_cross_pc_transfers,
    share_return_tails,
)
from .sr_vfp_layout import (
    PACKED,
    RULE as VFP_LAYOUT_RULE,
    VfpLayoutRefused,
    fold_region_members,
    map_recipe_rows,
    require_layout_text,
    scalar_lanes,
)


class BodyFinisher:
    """Finish the bodies of one lowered function.

    ``bodies`` and ``records`` are the emitted PC bodies and their map
    records; ``lowering`` holds the region plan that replaces some of them.
    """

    def __init__(self, pcs, guests, bodies, records, lowering, *, size_options, vfp_layout,
                 engine_version, fp_status_unobserved, linter, counters):
        self.pcs, self.guests = pcs, guests
        self.original, self.records, self.lowering = bodies, records, lowering
        self.size_options = size_options
        self.enabled = enabled_body_rules(size_options)
        self.vfp_layout = vfp_layout
        self.engine_version = engine_version
        self.fp_status_unobserved = fp_status_unobserved
        self.linter = linter
        self.counters = counters

    def record_rules(self, index, applied):
        if not applied:
            return
        lowering = self.records[index].setdefault(
            'engine_lowering', {'version': self.engine_version, 'rules': []})
        lowering['rules'] = [*lowering['rules'],
                             *(rule for rule in applied if rule not in lowering['rules'])]

    def hot(self, *, entries, outside):
        """The final hot bodies. ``outside`` is all other text of the function."""
        outside = (*outside, *(line for body in self.lowering.cold_bodies.values()
                               for line in body))
        final = [self._hot_body(index) for index in range(len(self.pcs))]
        final = self._hot_layout(final, entries=entries, outside=outside)
        final = self._cross_pc_pairs(final, entries=entries, outside=outside)
        self._map_reentry_recipes(final)
        return final

    def _hot_body(self, index):
        lowering, record = self.lowering, self.records[index]
        body, rules = self.original[index], lowering.rules[index]
        if rules:
            body = lowering.bodies[index]
            record['engine_lowering'] = {
                'version': self.engine_version,
                'rules': [*record.get('engine_lowering', {}).get('rules', ()), *rules],
            }
        if index in lowering.regions:
            record['engine_region'] = lowering.regions[index]
        if index in lowering.reentry:
            record['engine_reentry'] = lowering.reentry[index]
        for rule in rules:
            if rule in FP_STATUS_LIVENESS_RULES:
                record['fp_status_liveness'] = rule
        if self.fp_status_unobserved:
            # T2: after lowering, so every pass saw ordinary eager bodies.
            body, changed = strip_fp_status(body)
            if changed:
                record['fp_status_liveness'] = FP_UNOBSERVED_RULE
        body = self._size_rules(index, body)
        self._lint(index, body, "hot")
        return body

    def cold(self):
        """Every outlined cold body, in the text order their fall-through needs."""
        lines = []
        indices = sorted(self.lowering.cold_bodies)
        for index, following in zip(indices, (*indices[1:], None)):
            body = self.lowering.cold_bodies[index]
            # Cold fallthrough enters the next PC's cold entry. That body
            # must be emitted immediately after this one.
            if following != index + 1 and cold_falls_through(body):
                raise InputError('SR_ENGINE_OUTLINE: cold fallthrough has no adjacent cold entry')
            if self.fp_status_unobserved:
                body = strip_fp_status(body)[0]
            body = self._size_rules(index, body, cold=True)
            self._lint(index, body, "cold")
            lines += self._layout(index, body, cold=True)
        return lines

    def _size_rules(self, index, body, *, cold=False):
        rules = self._allowed_rules(index)
        if not rules:
            return body
        # Region members may carry scratch values into the next PC.
        body, applied = apply_body_rules(
            body, self.guests[index], rules, cold=cold,
            independent=self.records[index].get('engine_region') is None)
        self.record_rules(index, applied)
        return body

    def _allowed_rules(self, index):
        """Size rewrites allowed on this PC's final hot and cold bodies."""
        if (not self.enabled or self.pcs[index].ownership != 'owned_packet'
                # Patch re-entry recipes are derived from these exact hot bodies,
                # and the re-entry verifier executes them without a host map.
                or index in self.lowering.reentry):
            return frozenset()
        if 'observation_offset' in (self.records[index].get('engine_region') or {}):
            # Two guest PCs share this body: a trap word names which one.
            return frozenset(self.enabled) - {MAPPED_TRAP_RULE}
        return frozenset(self.enabled)

    def _lint(self, index, body, layout):
        kind = self.records[index]["transfer"]
        control = kind != "template" and not kind.startswith("trap:")
        issues = self.linter.lint_lowered(
            body, bound_control=self.original[index] if control else (),
        )
        if issues:
            raise InputError(
                f"SR_EMIT_LINT: 0x{self.pcs[index].rva:x}: {layout} body: "
                f"{issues[0].reason_code}: {issues[0].label}"
            )

    # -- VFP layout --------------------------------------------------------

    def _layout(self, index, body, *, cold=False):
        """The body in the library's VFP layout (sr_vfp_layout), recording the rule.

        Hot region and re-entry members are mapped line by line: their
        scratch values and recipes cross PCs. Independent bodies, and the
        outlined cold copies of value templates (independent PCs), also read
        and write the standalone homes directly. Control bodies keep the
        mapped form B2 regenerates.
        """
        if self.vfp_layout == PACKED:
            return body
        record = self.records[index]
        if cold:
            optimize = record['transfer'] == 'template'
        else:
            optimize = 'engine_region' not in record and 'engine_reentry' not in record
        mapped, changed = scalar_lanes(body, optimize=optimize)
        if changed:
            self.record_rules(index, (VFP_LAYOUT_RULE,))
        return list(mapped)

    def _hot_layout(self, bodies, *, entries, outside):
        """Hot bodies in the library layout; eligible region members fold together."""
        if self.vfp_layout == PACKED:
            return bodies
        final, changed = fold_region_members(
            [self._layout(index, body) for index, body in enumerate(bodies)], self.records,
            [(pc.rva, pc.size) for pc in self.pcs], entries=entries, outside=outside)
        for index in changed:
            self.record_rules(index, (VFP_LAYOUT_RULE,))
        self.counters['vfp_layout_region_folds'] += len(changed)
        return final

    def _map_reentry_recipes(self, final):
        """Move re-entry recipes with the homes; B2 re-derives them from ``final``."""
        if self.vfp_layout == PACKED:
            return
        records, groups = self.records, {}
        for index, record in enumerate(records):
            if 'engine_reentry' in record:
                groups.setdefault(record['engine_reentry']['entry_rva'], []).append(index)
        for members in groups.values():
            rows = map_recipe_rows([records[index]['engine_reentry']['recipes']
                                    for index in members])
            last = records[members[-1]]['rva']
            derived = reentry_recipes([final[index] for index in members], f'.Lge_{last:08x}')
            if rows is None or derived is None or tuple(map(tuple, derived)) != rows:
                raise VfpLayoutRefused('re-entry recipes', f'0x{records[members[0]]["rva"]:x}')
            for index, row in zip(members, rows, strict=True):
                records[index]['engine_reentry'] = {**records[index]['engine_reentry'],
                                                    'recipes': [list(item) for item in row]}

    def require_layout_text(self, lines):
        """Text outside the bodies must not name a home the layout moved."""
        if self.vfp_layout != PACKED:
            require_layout_text(lines)

    # -- rewrites across PCs -----------------------------------------------

    def _cross_pc_pairs(self, final, *, entries, outside):
        """cross-pc-pairs: merge transfers that straddle two hot region members."""
        if 'cross-pc-pairs' not in self.size_options:
            return final
        final, pairs = pair_cross_pc_transfers(
            final, self.records, [(pc.rva, pc.size) for pc in self.pcs],
            entries=entries, outside=outside)
        for index in pairs:
            self.record_rules(index, (CROSS_PC_PAIR_RULE,))
            self.record_rules(index + 1, (CROSS_PC_PAIR_RULE,))
        self.counters['cross_pc_pairs'] += len(pairs)
        return final

    def share_return_tails(self, final, transfers):
        """shared-return-tails: replace grouped return bodies in ``final``; tail lines."""
        if 'shared-return-tails' not in self.size_options or transfers.long_branches:
            return ()
        candidates = {
            index: (final[index], pc.rva, self.guests[index])
            for index, pc in enumerate(self.pcs)
            # A cold copy keeps its own epilogue and mismatch trap.
            if (self.records[index].get('transfer') == 'return' and pc.ownership == 'owned_packet'
                and index not in self.lowering.reentry and index not in self.lowering.cold_bodies)
        }
        replaced, tails, unused = share_return_tails(candidates)
        for index, body in replaced.items():
            final[index] = body
            self.record_rules(index, (SHARED_RETURN_RULE,))
        for rva in unused:
            transfers.drop_return_mismatch(rva)
        self.counters['shared_return_pcs'] += len(replaced)
        return tails
