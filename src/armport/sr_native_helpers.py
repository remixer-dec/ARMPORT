"""Static, bounded native composition for call-bearing source CFG cycles.

Only owners in independently validated source artifacts are eligible.
Imports, unknown targets and acyclic calls keep the existing opaque contract.
The selector does not consult execution outcomes or mutate source fixtures.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from types import SimpleNamespace

from .errors import InputError
from .sr_b3 import _LINK_BRANCH

NATIVE_HELPER_POLICY = "qualified-cycle-composed-observations-v10"
MAX_NATIVE_OWNERS = 128
_BRANCH = re.compile(r"^b(?P<condition>eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(?:\.[nw])?$")
_LOCAL = re.compile(r"^\.Lsrc_([0-9a-fA-F]+)$")


def helper_eligibility(qualified, candidates, target_maps, *, include_unchanged=False):
    """Select helpers before execution, independently of the promotion cohort.

    An affected-function plan validates both complete source artifacts before
    identifying changed owners. Its unchanged owners can therefore participate
    in source/target composition too; they receive no separate promotion.
    The caller must validate that complete plan before enabling this option.
    Live unwind owners still require an activation the isolated runner lacks.
    Reuse the per-run map index rather than scanning the emitted maps again.
    Other plan scopes retain their explicitly qualified membership.
    """
    qualified = frozenset(qualified)
    if not qualified <= candidates.keys():
        raise InputError('SR_NATIVE_HELPERS: qualified owner is outside candidates')
    if not include_unchanged:
        return qualified
    eligible = set()
    for key in candidates:
        library, owner = key
        index = target_maps.get(library)
        if index is None or not index.mapped_pc_values.get(owner):
            raise InputError('SR_NATIVE_HELPERS: complete owner map required')
        if not any(item.transfer == 'resume' for item in index.transfers.get(owner, ())):
            eligible.add(key)
    if not qualified <= eligible:
        raise InputError('SR_NATIVE_HELPERS: qualified owner needs live unwind context')
    return frozenset(eligible)


def cyclic_call_offsets(packet: Mapping, synthetic_calls=()) -> frozenset[int]:
    """O(instructions + CFG edges), iterative SCCs (no recursion depth limit)."""
    instructions = packet.get("instructions", ())
    nodes = {item["offset"]: item for item in instructions}
    if len(nodes) != len(instructions):
        raise InputError("SR_NATIVE_HELPERS: duplicate source instruction offset")
    graph, reverse, calls = {}, {offset: [] for offset in nodes}, {}
    for offset, item in nodes.items():
        mnemonic = str(item.get("mnemonic", "")).lower()
        targets = [operand.get("label", "") for operand in item.get("operands", ())
                   if operand.get("type") == "target"]
        link = _LINK_BRANCH.fullmatch(mnemonic) is not None or offset in synthetic_calls
        branch = _BRANCH.fullmatch(mnemonic)
        compare_branch = mnemonic in {'cbz', 'cbnz', 'cbz.n', 'cbnz.n'}
        edges = []
        fallthrough = offset + item["size"]
        if not link and (branch or compare_branch):
            if len(targets) == 1 and (local := _LOCAL.fullmatch(targets[0])):
                destination = int(local[1], 16)
                if destination not in nodes:
                    raise InputError("SR_NATIVE_HELPERS: local branch is not an instruction")
                edges.append(destination)
            if (compare_branch or branch["condition"] not in (None, "al")) and fallthrough in nodes:
                edges.append(fallthrough)
        elif link or "pc" not in item.get("registers_written", ()):
            if fallthrough in nodes:
                edges.append(fallthrough)
        # Unknown PC-writing transfers are not invented CFG edges. A call
        # through a register has a return edge but no statically admitted owner.
        graph[offset] = tuple(edges)
        for destination in edges:
            reverse[destination].append(offset)
        if link:
            calls[offset] = True
    visited, finished = set(), []
    for root in graph:
        if root in visited:
            continue
        visited.add(root)
        stack = [(root, iter(graph[root]))]
        while stack:
            node, children = stack[-1]
            child = next(children, None)
            if child is None:
                finished.append(node)
                stack.pop()
            elif child not in visited:
                visited.add(child)
                stack.append((child, iter(graph[child])))
    visited.clear()
    offsets = set()
    for root in reversed(finished):
        if root in visited:
            continue
        component, pending = [], [root]
        visited.add(root)
        while pending:
            node = pending.pop()
            component.append(node)
            for parent in reverse[node]:
                if parent not in visited:
                    visited.add(parent)
                    pending.append(parent)
        if len(component) > 1 or root in graph[root]:
            offsets.update(node for node in component if node in calls)
    return frozenset(offsets)


def cyclic_call_labels(packet: Mapping) -> frozenset[str]:
    offsets = cyclic_call_offsets(packet)
    return frozenset(operand['label'] for item in packet.get('instructions', ())
        if item['offset'] in offsets for operand in item.get('operands', ())
        if operand.get('type') == 'target' and not _LOCAL.fullmatch(operand.get('label', '')))


def baseline_loaded_entries(packet, candidate, contents, *, call_returns=None, call_offsets=None):
    """Predeclare possible helpers from concrete source-image address loads.

    Reuse the decoded must-constant analysis, with the frozen input image as
    its word provider. These are composition candidates, not folded code or
    assumptions about memory after a call. Guest dispatch still selects the
    actual destination; both source and target execute every selected helper.
    Include loads outside the cycle: a saved register can carry a GOT target
    into the cycle even though ordinary calls invalidate analysis facts.
    Unsupported Thumb/IT shapes retain the existing opaque call contract.
    """
    from .sr_image_constants import baseline_call_targets
    from .sr_b3 import source_call_returns
    if str(packet.get('source_isa', 'arm')).lower() not in {'arm', 'a32'}:
        return frozenset()

    class Words:
        def read(self, address, size, signed=False):
            if size not in (1, 2, 4, 8) or address % min(size, 4):
                return None
            page = contents.get(address & ~4095)
            offset = address & 4095
            if page is None or offset + size > len(page):
                return None
            return int.from_bytes(page[offset:offset+size], 'little', signed=signed)

    words = Words()
    pcs = []
    returns = (frozenset(source_call_returns(candidate, packet, synthetic_call_links=True))
               if call_returns is None else call_returns)
    synthetic = set()
    for item in packet.get('instructions', ()):
        address = candidate.entry + item['offset']
        if item['size'] != 4 or address % 4:
            return frozenset()
        raw = words.read(address, 4)
        if raw is None:
            return frozenset()
        pcs.append(SimpleNamespace(rva=address, size=4, isa='A32',
                                   encoding=raw.to_bytes(4, 'little'), it_cond=None))
        if address + 4 in returns:
            synthetic.add(address)
    if not pcs:
        return frozenset()
    if call_offsets is None:
        call_offsets = cyclic_call_offsets(packet, {address-candidate.entry for address in synthetic})
    function = SimpleNamespace(pcs=pcs, call_branches=set(),
        indirect_call_idioms=synthetic, jump_tables={})
    resolver = SimpleNamespace(library=SimpleNamespace(image_base=0))
    return baseline_call_targets(function, resolver, words, entries={candidate.entry},
                                 call_sites={candidate.entry+offset for offset in call_offsets})


class NativeHelperIndex:
    """Per-run indexed eligibility and deterministic bounded dependency worklist."""

    def __init__(self, eligible, packets, *, candidates=None, contents=None,
                 boundary_keys=None, executable_pages=None):
        self.eligible = frozenset(eligible)
        self.packets = packets
        symbols = {}
        for library, owner in sorted(self.eligible):
            symbol = packets[owner].get("symbol")
            if not symbol:
                continue
            key = (library, symbol)
            if key in symbols and symbols[key] != owner:
                raise InputError("SR_NATIVE_HELPERS: ambiguous qualified symbol")
            symbols[key] = owner
        self.dependencies = {
            (library, owner): tuple(sorted({symbols[(library, label)]
                for label in cyclic_call_labels(packets[owner])
                if (library, label) in symbols}))
            for library, owner in sorted(self.eligible)
        }
        # Direct-control entries belong to an already validated owner body.
        # A branch into such a continuation carries the caller's live frame
        # and scratch LR; treating it as an opaque AAPCS callee is invalid.
        # Primary entries, ambiguous aliases and mismatched ISA stay opaque.
        continuations = {}
        for library, owner in sorted(self.eligible):
            packet = packets[owner]
            offsets = {item['offset'] for item in packet.get('instructions', ())}
            mode = packet.get('source_isa', 'arm')
            for entry in packet.get('extraction_evidence', {}).get('ownership', {}).get('entries', ()):
                label = entry.get('name')
                if (entry.get('kind') == 'direct_control_entry'
                        and entry.get('exported') is False
                        and entry.get('mode') == mode
                        and entry.get('offset') in offsets
                        and 'direct_branch_state' in entry.get('seed_sources', ())
                        and label and (library, label) not in symbols):
                    continuations.setdefault((library, label, mode), set()).add(owner)
        for library, owner in sorted(self.eligible):
            packet = packets[owner]
            helpers = set(self.dependencies[(library, owner)])
            for instruction in packet.get('instructions', ()):
                if not _BRANCH.fullmatch(str(instruction.get('mnemonic', '')).lower()):
                    continue
                for operand in instruction.get('operands', ()):
                    matches = continuations.get((library, operand.get('label'),
                                                  packet.get('source_isa', 'arm')), ())
                    if operand.get('type') == 'target' and len(matches) == 1:
                        helpers.update(matches)
            helpers.discard(owner)
            self.dependencies[(library, owner)] = tuple(sorted(helpers))
        if (candidates is None) != (contents is None):
            raise InputError('SR_NATIVE_HELPERS: source candidates and image must be paired')
        if (boundary_keys is None) != (executable_pages is None):
            raise InputError('SR_NATIVE_HELPERS: boundary catalogue and executable pages must be paired')
        if boundary_keys is not None and candidates is None:
            raise InputError('SR_NATIVE_HELPERS: boundary admission requires source candidates')
        self.unadmitted_helpers = frozenset()
        if candidates is not None:
            from .sr_b3 import source_call_returns
            entries = {}
            for library, owner in sorted(self.eligible):
                candidate = candidates[(library, owner)]
                thumb = str(packets[owner].get('source_isa', 'arm')).lower().startswith('thumb')
                key = (library, candidate.entry | int(thumb))
                entries.setdefault(key, set()).add(owner)
            for library, owner in sorted(self.eligible):
                candidate, packet = candidates[(library, owner)], packets[owner]
                returns = frozenset(source_call_returns(candidate, packet, synthetic_call_links=True))
                synthetic = {item['offset'] for item in packet.get('instructions', ())
                    if candidate.entry + item['offset'] + item['size'] in returns}
                cyclic = cyclic_call_offsets(packet, synthetic)
                if not cyclic:
                    continue
                helpers = set(self.dependencies[(library, owner)])
                for target in baseline_loaded_entries(packet, candidate, contents,
                                                      call_returns=returns, call_offsets=cyclic):
                    matches = entries.get((library, target), ())
                    # Ambiguous aliases cannot establish an executable owner.
                    if len(matches) == 1:
                        helpers.update(matches)
                self.dependencies[(library, owner)] = tuple(sorted(helpers))
            if boundary_keys is not None:
                # A helper can call an acyclic wrapper whose decoded body in
                # turn reaches executable bytes absent from the validated
                # boundary catalogue. Composing that wrapper would silently
                # escape the declared owner closure on the original CPU and
                # fail dispatch on the translated CPU. Keep it opaque instead.
                # Check each nominated owner once, before any execution, and
                # retain qualified roots so no promotion cohort is filtered.
                nominated = {(library, helper)
                    for (library, _), helpers in self.dependencies.items()
                    for helper in helpers}
                unsafe = set()
                for library, owner in sorted(nominated):
                    candidate, packet = candidates[(library, owner)], packets[owner]
                    returns = frozenset(source_call_returns(candidate, packet,
                                                           synthetic_call_links=True))
                    calls = {item['offset'] for item in packet.get('instructions', ())
                        if candidate.entry + item['offset'] + item['size'] in returns}
                    if not calls:
                        continue
                    targets = baseline_loaded_entries(packet, candidate, contents,
                        call_returns=returns, call_offsets=calls)
                    if any((target & ~4095) in executable_pages
                           and (target & ~1, 2 if target & 1 else 1) not in boundary_keys
                           for target in targets):
                        unsafe.add((library, owner))
                self.unadmitted_helpers = frozenset(unsafe)
                self.dependencies = {key: tuple(helper for helper in helpers
                    if (key[0], helper) not in unsafe)
                    for key, helpers in self.dependencies.items()}
        self._closures = {}

    def owners(self, library, owner):
        if (library, owner) in self.unadmitted_helpers:
            label = self.packets[owner].get('symbol', 'unnamed root')
            raise InputError(f'SR_NATIVE_HELPERS: root has an unadmitted executable call target: {label}')
        key = (library, owner)
        if key not in self.eligible:
            raise InputError("SR_NATIVE_HELPERS: root is not in the qualified plan")
        if key not in self._closures:
            active, pending = {owner}, [owner]
            while pending:
                current = pending.pop()
                for helper in self.dependencies[(library, current)]:
                    if helper in active:
                        continue
                    active.add(helper)
                    if len(active) > MAX_NATIVE_OWNERS:
                        label = self.packets[owner].get('symbol', 'unnamed root')
                        raise InputError(f"SR_NATIVE_HELPERS: bounded closure exceeds owner limit for {label}")
                    pending.append(helper)
            self._closures[key] = tuple(sorted(active))
        return self._closures[key]
