#!/usr/bin/env python3
"""Inspect compiled module terrain queries and their static script callers.

Only declared statement blocks are decoded. UI reachability is a candidate
caller, not proof that the UI executed a query without a scene. Dynamic script
calls remain unresolved. This diagnostic does not promote translated PCs.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Block:
    label: str
    context: str
    operations: tuple[tuple[int, tuple[int, ...]], ...]


class Tokens:
    def __init__(self, path):
        self.words = path.read_text(encoding='latin1').split()
        self.index = 0

    def take(self):
        if self.index >= len(self.words):
            raise ValueError('truncated module table')
        word = self.words[self.index]
        self.index += 1
        return word

    def count(self):
        value = int(self.take())
        if not 0 <= value <= 1_000_000:
            raise ValueError('invalid record/statement count')
        return value

    def skip(self, n):
        for _ in range(n):
            self.take()

    def block(self, label, context):
        operations = []
        for _ in range(self.count()):
            word = int(self.take())
            if not -(1 << 31) <= word < 1 << 32:
                raise ValueError('opcode word out of range')
            argc = self.count()
            if argc > 17:
                raise ValueError('operand capacity exceeded')
            operations.append((word & 0x0fffffff, tuple(int(self.take()) for _ in range(argc))))
        return Block(label, context, tuple(operations))


def read_table(path):
    t = Tokens(path)
    kind = path.name
    headers = {'scripts.txt': 'scriptsfile', 'mission_templates.txt': 'missionsfile',
               'menus.txt': 'menusfile', 'presentations.txt': 'presentationsfile',
               'triggers.txt': 'triggersfile', 'simple_triggers.txt': 'simple_triggers_file'}
    if kind != 'tableau_materials.txt':
        if [t.take(), t.take(), t.take()] != [headers[kind], 'version', '1']:
            raise ValueError('unsupported table version')
    blocks = []
    for index in range(t.count()):
        if kind == 'scripts.txt':
            name = t.take()
            t.skip(1)
            blocks.append(t.block(name, 'script'))
        elif kind == 'mission_templates.txt':
            name = t.take()
            t.skip(4)
            for _ in range(t.count()):
                t.skip(5)
                t.skip(t.count())
            for trigger in range(t.count()):
                event = float(t.take())
                t.skip(2)
                context = 'pre-scene' if event == -19 else 'mission'
                for part in ('condition', 'body'):
                    blocks.append(t.block(f'{name}:trigger{trigger}:{event:g}:{part}', context))
        elif kind == 'menus.txt':
            name = t.take()
            t.skip(3)
            blocks.append(t.block(name + ':enter', 'ui'))
            for _ in range(t.count()):
                option = t.take()
                blocks.append(t.block(name + ':' + option + ':condition', 'ui'))
                t.skip(1)
                blocks.append(t.block(name + ':' + option + ':body', 'ui'))
                t.skip(1)  # door label (usually '.', but may contain text)
        elif kind == 'presentations.txt':
            name = t.take()
            t.skip(2)
            for trigger in range(t.count()):
                event = t.take()
                blocks.append(t.block(f'{name}:trigger{trigger}:{event}', 'ui'))
        elif kind == 'tableau_materials.txt':
            name = t.take()
            t.skip(8)
            blocks.append(t.block(name, 'ui'))
        elif kind == 'triggers.txt':
            t.skip(3)
            for part in ('condition', 'body'):
                blocks.append(t.block(f'trigger{index}:{part}', 'global-trigger'))
        else:
            event = t.take()
            blocks.append(t.block(f'simple-trigger{index}:{event}', 'global-trigger'))
    if t.index != len(t.words):
        raise ValueError('trailing module table tokens')
    return blocks


def audit(root):
    names = ('scripts.txt', 'mission_templates.txt', 'menus.txt', 'presentations.txt',
             'tableau_materials.txt', 'triggers.txt', 'simple_triggers.txt')
    tables = {name: read_table(root / name) for name in names if (root / name).is_file()}
    scripts = tables.get('scripts.txt', [])
    if not scripts:
        raise ValueError('scripts.txt required for call resolution')
    reverse = defaultdict(list)
    unresolved = 0

    def callees(block):
        nonlocal unresolved
        out = []
        for code, args in block.operations:
            if code != 1 or not args:
                continue
            value = args[0]
            index = value & 0xffffffff
            if value >> 56 in (0, 13) and index < len(scripts):
                out.append(index)
            else:
                unresolved += 1
        return sorted(set(out))

    all_blocks = [block for blocks in tables.values() for block in blocks]
    calls = {block: callees(block) for block in all_blocks}
    paths = {}
    pending = deque()
    for index, block in enumerate(scripts):
        for child in calls[block]:
            reverse[child].append(index)
        query = next((code for code, _ in block.operations if code in (791, 793)), None)
        if query is not None:
            paths[index] = (block.label, str(query))
            pending.append(index)
    while pending:
        child = pending.popleft()
        for parent in reverse[child]:
            if parent not in paths:
                paths[parent] = (scripts[parent].label,) + paths[child]
                pending.append(parent)
    candidates = []
    for block in all_blocks:
        if block.context == 'script':
            continue
        direct = next((code for code, _ in block.operations if code in (791, 793)), None)
        routes = [(str(direct),)] if direct is not None else []
        routes += [paths[child] for child in calls[block] if child in paths]
        if routes:
            candidates.append((block.context, block.label, min(routes, key=lambda p: (len(p), p))))
    histogram = Counter(code for block in all_blocks for code, _ in block.operations if code in (791, 792, 793))
    priority = {'pre-scene': 0, 'ui': 1, 'global-trigger': 2, 'mission': 3}
    return tables, histogram, unresolved, sorted(candidates, key=lambda row: (priority[row[0]], row[1], row[2]))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('module', type=Path)
    p.add_argument('--limit', type=int, default=8)
    args = p.parse_args()
    if args.limit < 0:
        p.error('limit must be nonnegative')
    try:
        tables, queries, unresolved, candidates = audit(args.module)
    except (OSError, ValueError, KeyError) as error:
        p.exit(1, f'STOP module parse: {error}\n')
    counts = Counter(context for context, _, _ in candidates)
    print('tables=%d scripts=%d terrain_statements=%s dynamic_or_unknown_calls=%d' % (
        len(tables), len(tables['scripts.txt']), ','.join(f'{k}:{v}' for k, v in sorted(queries.items())), unresolved))
    print('reachable_roots=' + (','.join(f'{k}:{v}' for k, v in sorted(counts.items())) or 'none') +
          ' exact_PC_promotion=0; UI reachability does not prove missing scene')
    for context, label, path in candidates[:args.limit]:
        print(context + ' ' + label + ' -> ' + ' -> '.join(path))
    if len(candidates) > args.limit:
        print(f'additional_roots={len(candidates) - args.limit}')


if __name__ == '__main__':
    main()
