"""Share NEON FP environments across source-ordered straight-line regions.

Guest NEON mode differs from scalar VFP mode. Never bridge a scalar operation,
FPSCR observer or FPCR write. Each original PC keeps its fast/cold fragments,
including memory faults. Enabled traps retain the complete original templates.
"""
from collections import Counter
import re

from .sr_range_optimizer import count_instructions
from .sr_templates_fp import _fp_status_lines

_GPR = re.compile(r'\b([wx])(14|16)\b')
_LOCAL = re.compile(r'\.L[A-Za-z0-9_]+')


def _constant(lines, at, register):
    """Read a complete immediate definition, including folded MOVZ forms."""
    value = None
    while at < len(lines):
        match = re.fullmatch(r'(movz|movk) '+register+r', #(0x[0-9a-f]+|[0-9]+)(?:, lsl #(0|16))?', lines[at])
        if match is None or (value is None) != (match[1] == 'movz'):
            break
        word, shift = int(match[2], 0), int(match[3] or 0)
        if word > 65535:
            return None
        value = ((0 if value is None else value) & ~(65535 << shift)) | (word << shift)
        at += 1
    return None if value is None else (value, at)


def _environment(lines):
    """Recognize the entire NEON mode transition by its register data flow."""
    first = next((code for line in lines if (code := line.partition('//')[0].strip())), None)
    if first != 'mrs x14, fpcr':
        return None
    lines = tuple(code for line in lines if (code := line.partition('//')[0].strip()))
    clear = _constant(lines, 1, 'w11')
    if clear is None or clear[0] != 0x03c00000:
        return None
    at = clear[1]
    if lines[at:at+1] != ('bic w12, w14, w11',):
        return None
    fixed = _constant(lines, at+1, 'w13')
    if fixed is None or fixed[0] != 0x03000000:
        return None
    at = fixed[1]
    if lines[at:at+2] != ('orr w12, w12, w13', 'msr fpcr, x12'):
        return None
    at += 2
    tail = (*_fp_status_lines(), 'msr fpcr, x14')
    if lines[-len(tail):] != tail or at >= len(lines)-len(tail):
        return None
    core = lines[at:-len(tail)]
    if any(_GPR.search(line) or 'fpcr' in line or 'fpsr' in line for line in core):
        return None
    return lines[:at], core


def _independent(lines):
    output = []
    for line in lines:
        code, marker, comment = line.partition('//')
        if 'fpcr' in code or 'fpsr' in code:
            return None
        # Vector/scalar arithmetic could consume the current FP environment.
        # Integer vector opcodes and memory transfers are independent of it.
        if re.match(r'\s*f[a-z0-9]+\s', code):
            return None
        used = {int(match[2]) for match in _GPR.finditer(code)}
        if {14, 16} <= used:
            return None
        output.append(_GPR.sub(lambda m: m[1]+'16' if m[2] == '14' else m[0], code)+marker+comment)
    # A scratch value can span multiple instructions of the same PC body.
    used = {int(match[2]) for line in lines for match in _GPR.finditer(line.partition('//')[0])}
    return None if {14, 16} <= used else tuple(output)


def lower_neon(pcs, bodies, results, decoded, entries, protected):
    output, rules, counts = list(bodies), {}, Counter()
    environments = {index: value for index, body in enumerate(bodies)
                    if index not in protected and (value := _environment(body)) is not None}
    if len(environments) < 2:
        return tuple(output), rules, dict(counts)
    run, previous = [], None
    status = _fp_status_lines()

    def finish():
        arithmetic = [position for position, (_index, environment, _body) in enumerate(run)
                      if environment is not None]
        if len(arithmetic) < 2:
            run.clear()
            return
        members = run[arithmetic[0]:arithmetic[-1]+1]
        first, last = members[0][0], members[-1][0]
        setup = members[0][1][0]
        before = sum(count_instructions(bodies[index]) for index, _, _ in members)
        after = (4+count_instructions(setup)+2+len(status)+1+1+len(members)
                 +sum(count_instructions(body) for _index, _env, body in members))
        if after >= before:
            run.clear()
            return
        def label(index, cold=False):
            return f'.Lsr_neon_{"cold_" if cold else ""}{pcs[index].rva:08x}'
        for offset, (index, _environment, body) in enumerate(members):
            fast = tuple(_LOCAL.sub(lambda m: m[0]+'_neon', line) for line in body)
            cold = tuple(bodies[index])
            guard = () if index != first else (
                'mrs x11, fpcr', 'movz w12, #0x9f00', 'and w11, w11, w12',
                f'cbnz w11, {label(first, True)}',
                'mov w11, #1', 'str w11, [x15, #12]', *setup)
            if index == last:
                fast = (*fast, *status, 'msr fpcr, x14', 'str wzr, [x15, #12]',
                        f'b .Lge_{pcs[last].rva:08x}')
            else:
                following = members[offset+1][0]
                fast = (*fast, f'b {label(following)}')
                cold = (*cold, f'b {label(following, True)}')
            output[index] = (*guard, label(index)+':', *fast, label(index, True)+':', *cold)
            rules[index] = ('shared-neon-environment',)
        counts.update(neon_environment_regions=1, neon_environment_pcs=len(members),
            neon_status_commits_removed=len(arithmetic)-1,
            neon_environment_transitions_removed=len(arithmetic)-1,
            neon_common_path_saved=before-after)
        run.clear()

    for index, pc in enumerate(pcs):
        result, instruction = results.get(pc.rva), decoded.get(pc.rva)
        eligible = (index not in protected and result is not None and instruction is not None
            and not instruction.conditional and instruction.control is None
            and result.control_kind == 'fallthrough' and result.trap_code is None
            and result.memory_effects <= {'none', 'read', 'write'})
        environment = environments.get(index) if eligible else None
        independent = (None if not eligible or 'fpscr' in result.reads | result.writes
                       else _independent(bodies[index]))
        body = environment[1] if environment is not None else independent
        if body is None or pc.rva != previous or pc.rva in entries or len(run) >= 4096:
            finish()
        if body is not None:
            run.append((index, environment, body))
        previous = pc.rva+pc.size
    finish()
    return tuple(output), rules, dict(counts)
