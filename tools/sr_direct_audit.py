#!/usr/bin/env python3
"""Audit direct hook code against the recompiled calling contract.

A direct hook (android-mod-starter modframework/direct_hook.h) is entered
straight from recompiled code and continues the game by a tail branch, so its
instructions must leave the recompiled code's state alone: integer registers
only (no FP/SIMD, so V4-V7 and FPCR stay), never x10 (ARM32 lr) or x15 (thread
context) or x18 (platform), no calls (a callee would not keep that contract),
no system registers. Input: `llvm-objdump -dr --no-show-raw-insn -j
sr_direct_text` of the unit's object. Branches stay inside the section; a
relocated branch is a call out.
"""
import argparse
import re
import sys

INSTRUCTION = re.compile(r'^\s*[0-9a-f]+:\s+([a-z][a-z0-9.]*)\s*(.*)$')
RELOCATION = re.compile(r'^\s*[0-9a-f]+:\s+(R_AARCH64_\w+)\s+(\S+)')
FORBIDDEN_MNEMONICS = {'bl', 'blr', 'blraa', 'blraaz', 'blrab', 'blrabz', 'svc', 'hvc', 'smc',
                       'msr', 'mrs', 'sys', 'sysl', 'eret'}
BRANCH_RELOCATIONS = {'R_AARCH64_CALL26', 'R_AARCH64_JUMP26'}
RESERVED = {'x10', 'w10', 'x15', 'w15', 'x18', 'w18'}
VECTOR = re.compile(r'^[vqdshbz][0-9]+(\.[0-9]*[bhsdq])?(\[[0-9]+\])?$')


def operand_tokens(operands):
    operands = re.sub(r'<[^>]*>', '', operands.split('//')[0])
    return [token for token in re.split(r'[\s,\[\]{}!]+', operands) if token]


def audit(text):
    """The contract violations in the disassembly, empty when it holds."""
    violations, instructions = [], 0
    for line in text.splitlines():
        relocation = RELOCATION.match(line)
        if relocation:
            if relocation.group(1) in BRANCH_RELOCATIONS:
                violations.append('call out: %s %s' % relocation.groups())
            continue
        instruction = INSTRUCTION.match(line)
        if not instruction:
            continue
        instructions += 1
        mnemonic, operands = instruction.groups()
        if mnemonic in FORBIDDEN_MNEMONICS:
            violations.append('forbidden instruction: ' + line.strip())
            continue
        for token in operand_tokens(operands):
            if token in RESERVED:
                violations.append('reserved register %s: %s' % (token, line.strip()))
            elif VECTOR.match(token):
                violations.append('FP/SIMD register %s: %s' % (token, line.strip()))
    if not instructions:
        violations.append('no direct hook code')
    return violations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('disassembly', help='llvm-objdump -dr output of the sr_direct_text section')
    args = parser.parse_args()
    with open(args.disassembly) as stream:
        violations = audit(stream.read())
    for violation in violations:
        print(violation)
    return 1 if violations else 0


if __name__ == '__main__':
    sys.exit(main())
