"""Clone private labels and resolve local conditional branch reach."""
from collections.abc import Sequence
import re

from .sr_a64 import INVERSE, Imm, is_gpr, parse, rename_labels

_DATA_WIDTHS = {'.word': 4, '.quad': 8, '.xword': 8, '.hword': 2, '.byte': 1}


def clone_private_labels(lines, suffix):
    """Return a fresh local scope, or reject labels without a private name.

    Only labels defined within this fragment are renamed. Branches leaving
    the fragment retain their original destinations. Numeric and public
    label definitions cannot safely be duplicated by this lowering.
    """
    labels = {}
    for line in lines:
        inst = parse(line)
        if not inst.code.endswith(':'):
            continue
        if inst.label is None or not inst.label.startswith('.L') or inst.label in labels:
            return None
        labels[inst.label] = inst.label + suffix
    return tuple(rename_labels(line, labels) for line in lines)


_COLD_BRANCH_TARGET = re.compile(
    r"(?:\.Lsr_[A-Za-z0-9_]*cold_[0-9a-f]{8}|sr_region_cold_[0-9a-f]{8})"
)
_INVERSE_TEST = {"cbz": "cbnz", "cbnz": "cbz", "tbz": "tbnz", "tbnz": "tbz"}


def cold_branch(line):
    """(inverse branch without its target, target) of a conditional branch to cold code."""
    inst = parse(line)
    if not inst.args or not _COLD_BRANCH_TARGET.fullmatch(target := inst.args[-1].text):
        return None
    if inst.op in {"cbz", "cbnz"}:
        if len(inst.args) != 2 or not is_gpr(inst.args[0]):
            return None
        return f"{_INVERSE_TEST[inst.op]} {inst.args[0].text},", target
    if inst.op in {"tbz", "tbnz"}:
        if len(inst.args) != 3 or not is_gpr(inst.args[0]) or type(inst.args[1]) is not Imm:
            return None
        return f"{_INVERSE_TEST[inst.op]} {inst.args[0].text}, {inst.args[1].text},", target
    if inst.op.startswith("b.") and len(inst.args) == 1 and inst.op[2:] in INVERSE:
        return f"b.{INVERSE[inst.op[2:]]}", target
    return None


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
        inst = parse(line)
        code = inst.code
        if (name := inst.label) is not None:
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
