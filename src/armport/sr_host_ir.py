"""Structured view of the AArch64 assembly emitted by SR."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

# Keep register aliases as spelled. Passes choose their own physical-register
# mapping and must keep conservative behavior for unfamiliar operations.
_REGISTER = re.compile(
    r'(?<![a-zA-Z0-9_])([wxvsdqbh])(\d+)(?![a-zA-Z0-9_])'
)
_SYMBOL = re.compile(r'[.$A-Za-z_][.$A-Za-z_0-9]*')
_OPCODE = re.compile(r'[a-z][a-z0-9]*(?:\.[a-z0-9]+)*')


def numbered_registers(text: str) -> tuple[tuple[str, int], ...]:
    return tuple((match[1], int(match[2])) for match in _REGISTER.finditer(text))


@dataclass(frozen=True, slots=True)
class HostOp:
    kind: str
    op: str
    operands: tuple[str, ...]
    leading: str
    separator: str
    trailing: str
    comment: str

    @property
    def label(self) -> str | None:
        return self.op[:-1] if self.kind == 'label' else None


def _operand_parts(text: str) -> tuple[str, ...]:
    if not text:
        return ()
    brackets = []
    operands = []
    start = 0
    for index, character in enumerate(text):
        if character in '[{(':
            brackets.append(character)
        elif character in ']})':
            if not brackets or brackets.pop() != {']': '[', '}': '{', ')': '('}[character]:
                raise ValueError('unbalanced assembly operand')
        elif character == ',' and not brackets:
            operands.append(text[start:index])
            start = index + 1
    if brackets:
        raise ValueError('unbalanced assembly operand')
    operands.append(text[start:])
    if any(not operand.strip() for operand in operands):
        raise ValueError('empty assembly operand')
    return tuple(operands)


@lru_cache(maxsize=32768)
def parse_line(line: str) -> HostOp:
    """Split one assembly line and retain spelling for byte-exact rendering."""
    if '\n' in line or '\r' in line:
        raise ValueError('expected one assembly line')
    body, marker, comment = line.partition('//')
    code = body.strip()
    leading = body[:len(body) - len(body.lstrip())]
    trailing = body[len(body.rstrip()):] if code else ''
    if not code:
        return HostOp('empty', '', (), leading, '', trailing, marker + comment)
    if code.endswith(':') and _SYMBOL.fullmatch(code[:-1]):
        return HostOp('label', code, (), leading, '', trailing, marker + comment)
    op, *parts = code.split(maxsplit=1)
    tail = parts[0] if parts else ''
    separator = code[len(op):len(code) - len(tail)] if tail else ''
    if op.startswith('.') and _SYMBOL.fullmatch(op):
        # Directives can quote arbitrary text. The assembler validates it.
        return HostOp('directive', op, (tail,) if tail else (), leading,
                      separator, trailing, marker + comment)
    if not _OPCODE.fullmatch(op):
        raise ValueError(f'unsupported assembly opcode {op!r}')
    return HostOp('instruction', op, _operand_parts(tail), leading,
                  separator, trailing, marker + comment)


def print_op(operation: HostOp) -> str:
    return (operation.leading + operation.op + operation.separator
            + ','.join(operation.operands) + operation.trailing + operation.comment)
