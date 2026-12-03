"""Clone private labels and resolve local conditional branch reach."""
from collections.abc import Sequence
import re

_TOKEN = re.compile(r'(?<![A-Za-z0-9_.$])\.L[A-Za-z0-9_.$]+')
_DEFINITION = re.compile(r'(\.L[A-Za-z0-9_.$]+):')
_NAMED_LABEL = re.compile(r'([A-Za-z_.$][A-Za-z0-9_.$]*):')
_DATA_WIDTHS = {'.word': 4, '.quad': 8, '.xword': 8, '.hword': 2, '.byte': 1}


def clone_private_labels(lines, suffix):
    """Return a fresh local scope, or reject labels without a private name.

    Only labels defined within this fragment are renamed. Branches leaving
    the fragment retain their original destinations. Numeric and public
    label definitions cannot safely be duplicated by this lowering.
    """
    labels = {}
    for line in lines:
        code = line.partition('//')[0].strip()
        if not code.endswith(':'):
            continue
        definition = _DEFINITION.fullmatch(code)
        if definition is None or definition[1] in labels:
            return None
        labels[definition[1]] = definition[1] + suffix
    return tuple(_TOKEN.sub(lambda match: labels.get(match[0], match[0]), line)
                 for line in lines)


_COLD_BRANCH_TARGET = re.compile(
    r"(?:\.Lsr_[A-Za-z0-9_]*cold_[0-9a-f]{8}|sr_region_cold_[0-9a-f]{8})"
)
_COLD_BRANCH_INVERSE = {
    "cbz": "cbnz", "cbnz": "cbz", "tbz": "tbnz", "tbnz": "tbz",
    "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs", "mi": "pl",
    "pl": "mi", "vs": "vc", "vc": "vs", "hi": "ls", "ls": "hi",
    "ge": "lt", "lt": "ge", "gt": "le", "le": "gt",
}


def cold_branch(line):
    if not line.lstrip().startswith(('cb', 'tb', 'b.')):
        return None
    text = line.strip()
    match = re.fullmatch(r"(cbz|cbnz)\s+([wx](?:[0-9]|[12][0-9]|3[01])),\s*(\S+)", text)
    if match and _COLD_BRANCH_TARGET.fullmatch(match[3]):
        opcode, register, target = match.groups()
        inverse = f"{_COLD_BRANCH_INVERSE[opcode]} {register},"
    else:
        match = re.fullmatch(
            r"(tbz|tbnz)\s+([wx](?:[0-9]|[12][0-9]|3[01])),\s*(#[0-9]+),\s*(\S+)",
            text,
        )
        if match and _COLD_BRANCH_TARGET.fullmatch(match[4]):
            opcode, register, bit, target = match.groups()
            inverse = f"{_COLD_BRANCH_INVERSE[opcode]} {register}, {bit},"
        else:
            match = re.fullmatch(r"b\.(eq|ne|cs|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)\s+(\S+)", text)
            if not match or not _COLD_BRANCH_TARGET.fullmatch(match[2]):
                return None
            condition, target = match.groups()
            inverse = f"b.{_COLD_BRANCH_INVERSE[condition]}"
    return inverse, target


# Reach of direct conditional branches, minus one word for the far end.
TEST_BRANCH_REACH = (1 << 15) - 4
CONDITIONAL_BRANCH_REACH = (1 << 20) - 4


def line_size(line):
    """Conservative byte width of a generated instruction or data directive."""
    code = line.partition('//')[0].strip()
    if not code or code.endswith(':'):
        return 0
    if not code.startswith('.'):
        return 4
    directive, _, value = code.partition(' ')
    if directive in {'.arch', '.text', '.globl', '.type', '.size'}:
        return 0
    if directive in _DATA_WIDTHS and value:
        return _DATA_WIDTHS[directive] * (value.count(',') + 1)
    if directive == '.p2align' and value.isdigit() and int(value) <= 4:
        return (1 << int(value)) - 1
    if directive == '.zero' and value.isdigit():
        return int(value)
    return None


def _cold_branch_positions(lines, branches):
    """Index upper-bound distances in contiguous, understood text layouts."""
    labels, positions, global_symbols = {}, {}, set()
    section = 0
    offset, residue = 0, 0
    text = True
    for i, line in enumerate(lines):
        code = line.partition('//')[0].strip()
        if match := _NAMED_LABEL.fullmatch(code):
            name = match[1]
            labels[name] = ((section, offset, residue) if text and name not in labels
                            else None)
            continue
        directive, _, arguments = code.partition(' ') if code.startswith('.') else ('', '', '')
        if directive in {'.globl', '.global', '.weak'}:
            global_symbols.update(arguments.replace(',', ' ').split())
            continue
        if directive in {'.arch', '.type', '.size'}:
            continue
        if directive in {'.text', '.section', '.data', '.bss', '.pushsection',
                         '.popsection', '.previous', '.subsection'}:
            text = code == '.text'
            section += 1
            offset, residue = 0, 0
            continue
        if not text:
            continue
        if i in branches:
            positions[i] = section, offset, residue
            offset += 8
            continue
        width = line_size(code)
        if width is None:
            # Unknown directives can change the layout or section. A later
            # explicit .text starts a new span, with its own offset proof.
            text = False
            continue
        if directive == '.p2align':
            alignment = width + 1
            if alignment > 4:
                # All relaxations differ by a multiple of four bytes.
                width = (-residue % 4) + alignment - 4
            else:
                width = -residue % alignment
        offset += width
        residue = (residue + width) % 4
    for symbol in global_symbols & labels.keys():
        labels[symbol] = None
    return labels, positions


def relax_cold_conditional_branches(lines: Sequence[str], guest_pc: int) -> tuple[list[str], int]:
    """Keep local cold branches short when their final reach can be proved.

    The distance bound includes every other possible expansion in this text.
    Layouts with inserted code must run this again after their final insertion.
    """
    branches = {i: branch for i, line in enumerate(lines) if (branch := cold_branch(line))}
    if not branches:
        return list(lines), 0
    labels, positions = _cold_branch_positions(lines, branches)
    output: list[str] = []
    relaxed = 0
    for line_number, line in enumerate(lines):
        branch = branches.get(line_number)
        if branch is None:
            output.append(line)
            continue
        inverse, target = branch
        origin = positions.get(line_number)
        destination = labels.get(target)
        if origin is not None and destination is not None:
            section, offset, residue = origin
            target_section, target_offset, target_residue = destination
            if section == target_section and residue == target_residue == 0:
                displacement = target_offset - offset
                if displacement > 0:
                    displacement -= 4  # This branch itself stays short.
                reach = 1 << (15 if inverse.startswith(('tbz ', 'tbnz ')) else 20)
                if -reach <= displacement < reach:
                    output.append(line)
                    continue
        indent = line[:len(line) - len(line.lstrip())]
        skip = f".Lsr_far_cold_skip_{guest_pc:08x}_{line_number:06x}"
        while skip in labels:
            skip += '_'
        output.extend((f"{indent}{inverse} {skip}", f"{indent}b {target}", f"{skip}:"))
        relaxed += 1
    return output, relaxed
