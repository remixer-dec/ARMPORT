"""Window-base caching in patch-deoptimizable straight-line regions.

Only unchanged guest bases and unused host temporaries participate. Guards
prove every folded address stays in the guest's unsigned 32-bit domain;
otherwise the complete original region runs, with original fault PCs.
"""
from collections import Counter
import re

from .sr_memory_alignment import SR_MEMORY_ALIGNMENT_BRK
from .sr_range_optimizer import count_instructions

_ADDRESS = re.compile(r'(add|sub) w8, (w(?:[0-9]|1[09]|2[0-7])), #(0x[0-9a-f]+|[0-9]+)$')
_DIRECT = re.compile(r'add x12, x28, (w(?:[0-9]|1[09]|2[0-7])), uxtw$')
_COPY = re.compile(r'mov w8, (w(?:[0-9]|1[09]|2[0-7]))$')
_MEMORY = re.compile(r'(ldr|str|ldrb|strb|ldrh|strh|ldrsb|ldrsh|ldrsw) '
                     r'([sdqwx])(\d+), \[x12(?:, #(-?0x[0-9a-f]+|-?\d+))?\]$')
_LANE_MEMORY = re.compile(r'(ld1|st1) \{v([0-9]+)\.([sd])\}\[([0-9]+)\], \[x12\]$')


def _fold_accesses(tail, cached, offset):
    """Fold every use only when x12 is solely an unchanged memory base."""
    output = list(tail)
    found = False
    for index, line in enumerate(tail):
        if not re.search(r'\b[wx]12\b', line):
            continue
        lane = _LANE_MEMORY.fullmatch(line)
        if lane is not None:
            # Lane transfers have a base-only encoding. Zero-offset cached
            # bases can be used directly; nonzero offsets keep their complete
            # address producer rather than inventing an invalid immediate.
            if (offset or not 0 <= int(lane[2]) < 32
                    or not 0 <= int(lane[4]) < (4 if lane[3] == 's' else 2)):
                return None
            output[index] = line.replace('[x12]', f'[{cached}]')
            found = True
            continue
        match = _MEMORY.fullmatch(line)
        if match is None:
            return None
        op, kind, number, displacement = match.groups()
        if kind in 'wx' and number == '12':
            return None
        size = (1 if op.endswith('b') else 2 if op.endswith('h')
                else 4 if op == 'ldrsw' else {'s':4,'w':4,'d':8,'x':8,'q':16}[kind])
        value = offset+int(displacement or '0', 0)
        if value >= 0 and value % size == 0 and value//size <= 4095:
            output[index] = f'{op} {kind}{number}, [{cached}, #{value}]'
        elif -256 <= value <= 255:
            unscaled = ('ldur'+op[3:]) if op.startswith('ldr') else ('stur'+op[3:])
            output[index] = f'{unscaled} {kind}{number}, [{cached}, #{value}]'
        else:
            return None
        found = True
    return tuple(output) if found else None
_GUEST = {**{f'w{i}': f'r{i}' for i in range(4)},
          **{f'w{i+15}': f'r{i}' for i in range(4, 12)},
          'w9': 'r12', 'w27': 'r13', 'w10': 'r14'}


def _word_alignment_guard(lines):
    """Recognize the complete exact check, including its private label."""
    if len(lines) < 5:
        return False
    check = re.fullmatch(r'and (x(?:16|17)), x12, #3', lines[0])
    branch = re.fullmatch(r'cbz (x(?:16|17)), (\.Lsr_alignment_ok_[A-Za-z0-9_]+)', lines[1])
    return bool(check and branch and check[1] == branch[1]
                and lines[2] == f'brk #{SR_MEMORY_ALIGNMENT_BRK}'
                and re.fullmatch(r'\.word 0x[0-9a-fA-F]{8}', lines[3])
                and lines[4] == branch[2]+':'
                and not any(branch[2] in line for line in lines[5:]))


def cache_region_addresses(rewritten, results, pcs, cold_label):
    uses, locations = Counter(), {}
    for index, lines in rewritten.items():
        for at, line in enumerate(lines):
            match = _ADDRESS.fullmatch(line)
            copy = _COPY.fullmatch(line)
            direct = _DIRECT.fullmatch(line)
            if (match is not None and match[2] in _GUEST and at+1<len(lines)
                    and lines[at+1]=='add x12, x28, w8, uxtw'
                    and not any(re.search(r'\b[wx]8\b', rest) for rest in lines[at+2:])):
                base, consumed = match[2], 2
                offset = int(match[3], 0) * (-1 if match[1] == 'sub' else 1)
            elif (copy is not None and copy[1] in _GUEST and at+1<len(lines)
                    and lines[at+1]=='add x12, x28, w8, uxtw'
                    and not any(re.search(r'\b[wx]8\b',rest) for rest in lines[at+2:])):
                base, consumed, offset = copy[1], 2, 0
            elif direct is not None and direct[1] in _GUEST:
                base, consumed, offset = direct[1], 1, 0
            else:
                continue
            if not -4095 <= offset <= 4095:
                continue
            locations[index] = at, base, offset, consumed
            uses[base] += 1
            break
    writes = set().union(*(results[pcs[index].rva].writes for index in rewritten))
    free = [f'x{i}' for i in range(4, 8) if not any(
        re.search(rf'\b[wx]{i}\b', line) for lines in rewritten.values() for line in lines)]
    output, setup, saved = dict(rewritten), [], 0
    for base in sorted(uses, key=lambda key: (-uses[key], key)):
        # Integer templates name host destinations; other producers may name
        # architectural registers. Accept either vocabulary conservatively.
        aliases = {base, base.replace('w', 'x'), _GUEST[base]}
        aliases.update({'sp'} if base == 'w27' else {'lr'} if base == 'w10' else ())
        if not free or aliases & writes:
            continue
        members = [(index, at, offset, consumed) for index, (at, reg, offset, consumed)
                   in locations.items() if reg == base]
        checked = [(index, offset) for index, at, offset, consumed in members
                   if _word_alignment_guard(output[index][at+consumed:])]
        residues = {(-offset) & 3 for _, offset in checked}
        alignment_guard = []
        if len(residues) == 1:
            residue = next(iter(residues))
            alignment_guard = [f'and w11, {base}, #3']
            if residue:
                alignment_guard.append(f'eor w11, w11, #{residue}')
            alignment_guard.append(f'cbnz w11, {cold_label}')
        # The entry check does not raise a signal or move a fault ahead of a
        # guest effect. A misaligned base runs the entire exact cold region.
        hoist_alignment = bool(checked and alignment_guard
                               and 3*len(checked) > len(alignment_guard))
        low, high = min(off for _, _, off, _ in members), max(off for _, _, off, _ in members)
        guard = []
        if low < 0:
            guard += [f'uxtw x11, {base}', f'sub x11, x11, #{-low}',
                      f'tbnz x11, #63, {cold_label}']
        if high > 0:
            guard += [f'uxtw x11, {base}', f'add x11, x11, #{high}',
                      'lsr x11, x11, #32', f'cbnz x11, {cold_label}']
        # A zero-extended guest host register is part of the SR ABI. No guard
        # modifies NZCV. The cached base is never an architectural guest home.
        cached = free[0]
        candidate_setup = [*guard, f'add {cached}, x28, {base}, uxtw']
        if hoist_alignment:
            candidate_setup.extend(alignment_guard)
        checked_indices = {index for index, _ in checked} if hoist_alignment else set()
        replacements = {}
        for index, at, offset, consumed in members:
            lines = output[index]
            address = (f'add x12, {cached}, #{offset}' if offset >= 0
                       else f'sub x12, {cached}, #{-offset}')
            tail = list(lines[at+consumed:])
            if index in checked_indices:
                tail = tail[5:]
            folded = _fold_accesses(tail, cached, offset)
            replacements[index] = (*lines[:at],*folded) if folded is not None else (*lines[:at],address,*tail)
        # Charge the complete setup and every retained address instruction.
        # Small groups can still pay for themselves by hoisting alignment or
        # folding several transfers; a minimum-use heuristic misses those.
        delta = sum(count_instructions(output[i])-count_instructions(lines)
                    for i,lines in replacements.items())-len(candidate_setup)
        if delta > 0:
            free.pop(0)
            setup.extend(candidate_setup)
            output.update(replacements)
            saved += delta
    return output, tuple(setup), saved
