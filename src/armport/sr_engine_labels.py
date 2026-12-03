"""Clone private assembly labels without rebinding external branch targets."""
from collections.abc import Sequence
import re

_TOKEN = re.compile(r'(?<![A-Za-z0-9_.$])\.L[A-Za-z0-9_.$]+')
_DEFINITION = re.compile(r'(\.L[A-Za-z0-9_.$]+):')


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


def relax_cold_conditional_branches(lines: Sequence[str], guest_pc: int, *,
                                    text_bytes: int | None = None) -> tuple[list[str], int]:
    """Give conditional branches to outlined cold bodies an in-range landing.

    AArch64 test branches have a short fixed range (TBZ/TBNZ: +/-32 KiB;
    CBZ/CBNZ and B.cond: +/-1 MiB). Region guards can be far from the cold
    copies appended after a large function. Invert the test to a local skip,
    then use the wider-range unconditional B for the cold transfer.

    `text_bytes` is an upper bound on the function's code bytes (None when
    unmeasurable). Branches whose range covers the whole bound stay direct;
    relaxed TBZ/TBNZ growth is added before CBZ/B.cond are decided.
    """
    def relax(line):
        branch = cold_branch(line)
        if branch is None:
            return False
        if text_bytes is None:
            return True
        test = line.lstrip().startswith('tb')
        return text_bytes + (8 * tests if not test else 0) > (
            TEST_BRANCH_REACH if test else CONDITIONAL_BRANCH_REACH)

    tests = 0 if text_bytes is None else sum(
        1 for line in lines if line.lstrip().startswith('tb') and cold_branch(line)
        and text_bytes > TEST_BRANCH_REACH)
    output: list[str] = []
    relaxed = 0
    for line_number, line in enumerate(lines):
        if not relax(line):
            output.append(line)
            continue
        inverse, target = cold_branch(line)
        indent = line[:len(line) - len(line.lstrip())]
        skip = f".Lsr_far_cold_skip_{guest_pc:08x}_{line_number:06x}"
        output.extend((f"{indent}{inverse} {skip}", f"{indent}b {target}", f"{skip}:"))
        relaxed += 1
    return output, relaxed
