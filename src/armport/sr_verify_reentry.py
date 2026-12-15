"""Execute hot-only region suffixes from exact but unrelated guest states."""
from collections import Counter
from struct import pack

from .sr_engine_remat import reentry_assembly
from .errors import InputError
from .sr_fp_liveness import materialize_status
from .sr_target_exec import AssembledTemplate, assemble_template_group
from .sr_template_core import TemplateResult


def _templates(members, text):
    # Poison every scratch GPR and vector, then rebuild only the published
    # live-ins. The object slice itself stays byte-identical. B2 checks that
    # transfers in the slice are local to the region.
    poison = tuple(f'movn x{register}, #{register}' for register in
                   (4, 5, 6, 7, 8, 11, 12, 13, 14, 16, 17))
    poison += tuple(f'movi v{register}.16b, #0xa5' for register in range(16, 32))
    prefixes = [TemplateResult(lines=(*poison, *reentry_assembly(row['engine_reentry']['recipes'])))
                for row in members]
    suffix = TemplateResult(lines=materialize_status('.Lsr_reentry_observation'))
    assembled = assemble_template_group([*prefixes, suffix])
    first, last = members[0]['host_start'], members[-1]['host_end']
    for member, prefix in zip(members, assembled[:-1], strict=True):
        # Keep the full object range so a loop entered at an interior PC
        # retains the original targets of its backward branches.
        offset = member['host_start'] - first
        if offset % 4 or not 0 <= offset < (1 << 27)-4:
            raise InputError('SR_VERIFY_REENTRY: invalid member offset')
        branch = pack('<I', 0x14000000 | (1 + offset//4))
        code = prefix.code[:prefix.template_size] + branch + text[first:last]
        yield AssembledTemplate(code + assembled[-1].code, len(code) + assembled[-1].template_size)


def check_region(executor, members, text, source_bytes, states, pages=(), *, vfp_layout='packed'):
    """Compare each A32 member through the same region exit.

    The caller supplies one structurally verified region, the object text,
    its consecutive ARM32 bytes, and predeclared states and data pages.
    This checker accepts completed executions. Directed fault fixtures have
    their own exact fault checks. Every member counts once, including those
    whose recipe row is empty. ``vfp_layout`` is the emission's guest VFP
    layout: states enter as its host image and results compare as guest views.
    """
    from dataclasses import replace
    from .sr_vfp_layout import comparable_view, guest_view, host_image
    from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
    from unicorn import arm_const as arm

    if not members or not states or len(source_bytes) != 4 * len(members):
        raise InputError('SR_VERIFY_REENTRY: incomplete region or inputs')
    pages = sorted(pages, key=lambda page: page.guest_address)
    start = members[0]['guest_pc']
    stop = start + len(source_bytes)
    code_page = start & ~4095
    arm32 = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    arm32.mem_map(code_page, ((stop + 4095) & ~4095) - code_page)
    arm32.mem_write(start, source_bytes)
    for page in pages:
        permissions = (UC_PROT_READ if page.readable else 0) | (UC_PROT_WRITE if page.writable else 0)
        arm32.mem_map(page.guest_address, len(page.contents), permissions)
    core = tuple(getattr(arm, f'UC_ARM_REG_R{index}') for index in range(15))
    vectors = tuple(getattr(arm, f'UC_ARM_REG_Q{index}') for index in range(16))
    failures = Counter()
    passed = 0
    for member, target in zip(members, _templates(members, text), strict=True):
        pc = member['guest_pc']
        hosted = [replace(state, vectors=host_image(state.vectors, vfp_layout)) for state in states]
        observed = executor.execute(target, hosted, guest_pc=pc, guest_instruction_size=4, pages=pages)
        member_reasons = set()
        for state, actual in zip(states, observed, strict=True):
            for page in pages:
                arm32.mem_write(page.guest_address, page.contents)
            arm32.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | state.nzcv << 28
                            | state.q_flag << 27 | state.ge_bits << 16)
            arm32.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
            arm32.reg_write(arm.UC_ARM_REG_FPSCR, state.fpscr)
            for register, value in zip(core, state.core, strict=True):
                arm32.reg_write(register, value)
            for index, register in enumerate(vectors):
                arm32.reg_write(register, int.from_bytes(state.vectors[16*index:16*(index+1)], 'little'))
            try:
                arm32.emu_start(pc, stop, count=32*len(members))
            except UcError:
                member_reasons.add('source-fault')
                continue
            if arm32.reg_read(arm.UC_ARM_REG_PC) != stop or actual.outcome != 1:
                member_reasons.add('control')
                continue
            if actual.core[:15] != tuple(arm32.reg_read(register) for register in core):
                member_reasons.add('core')
            cpsr = arm32.reg_read(arm.UC_ARM_REG_CPSR)
            if (actual.nzcv, actual.q_flag, actual.ge_bits, actual.fpscr) != (
                    cpsr >> 28, (cpsr >> 27) & 1, (cpsr >> 16) & 15, arm32.reg_read(arm.UC_ARM_REG_FPSCR)):
                member_reasons.add('flags')
            expected = b''.join(arm32.reg_read(register).to_bytes(16, 'little') for register in vectors)
            if (comparable_view(guest_view(actual.vectors, vfp_layout), vfp_layout)
                    != comparable_view(expected, vfp_layout)):
                member_reasons.add('vectors')
            memory_delta = tuple((page.guest_address + offset, value)
                                 for page in pages
                                 for offset, value in enumerate(arm32.mem_read(page.guest_address, len(page.contents)))
                                 if value != page.contents[offset])
            if tuple(actual.memory_delta) != memory_delta:
                member_reasons.add('memory')
        passed += not member_reasons
        failures.update(member_reasons)
    return dict(decision='PASS' if passed == len(members) else 'FAIL',
                numerator=passed, denominator=len(members), reasons=dict(sorted(failures.items())))
