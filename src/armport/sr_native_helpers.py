"""Static, bounded native composition for call-bearing source CFG cycles.

Only owners in the independently validated complete function plan are eligible.
Imports, unknown targets and acyclic calls keep the existing opaque contract.
The selector does not consult execution outcomes or mutate source fixtures.
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from .errors import InputError
from .sr_b3 import _LINK_BRANCH

NATIVE_HELPER_POLICY = "qualified-cycle-callees-v1"
MAX_NATIVE_OWNERS = 128
_BRANCH = re.compile(r"^b(?P<condition>eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(?:\.[nw])?$")
_LOCAL = re.compile(r"^\.Lsrc_([0-9a-fA-F]+)$")


def cyclic_call_labels(packet: Mapping) -> frozenset[str]:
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
        link = _LINK_BRANCH.fullmatch(mnemonic) is not None
        branch = _BRANCH.fullmatch(mnemonic)
        compare_branch = mnemonic in {'cbz', 'cbnz', 'cbz.n', 'cbnz.n'}
        edges = []
        fallthrough = offset + item["size"]
        if branch or compare_branch:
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
        if link and len(targets) == 1 and not _LOCAL.fullmatch(targets[0]):
            calls[offset] = targets[0]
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
    labels = set()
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
            labels.update(calls[node] for node in component if node in calls)
    return frozenset(labels)


class NativeHelperIndex:
    """Per-run indexed eligibility and deterministic bounded dependency worklist."""

    def __init__(self, eligible, packets):
        self.eligible = frozenset(eligible)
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
        self._closures = {}

    def owners(self, library, owner):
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
                        raise InputError("SR_NATIVE_HELPERS: bounded closure exceeds owner limit")
                    pending.append(helper)
            self._closures[key] = tuple(sorted(active))
        return self._closures[key]
