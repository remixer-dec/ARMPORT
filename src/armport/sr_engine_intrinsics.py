"""Native helper and fixed-size memory lowering behind source ABI contracts.

Contracts belong to the future source-qualification artifact, never symbol
names alone. The caller must also kill every omitted guest clobber before a
control edge, memory observation or alternate entry. Patched entry NOPs always
take the original call, preserving mod hooks.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from pathlib import Path
from elftools.elf.elffile import ELFFile

from .sr_a64 import flags_restored, flags_saved, parse
from .sr_engine_ir import patchable_region_guard, patchable_region_metadata
from .errors import InputError
from .io import read_json, read_jsonl
from .sr_contract import GUEST_CORE_INDEX, GUEST_INDEX_TO_HOST_W
from .sr_decode import Imm, Mem, Reg, RegList, Shifted
from .sr_guest_flags import ALL, flag_effects

OPERATIONS = frozenset({'sdiv32', 'udiv32', 'srem32', 'urem32',
                        'sdivmod32', 'udivmod32',
                        's64-to-f32', 'u64-to-f32', 's32-to-f64', 's64-to-f64',
                        'memcpy', 'memmove', 'memset', 'memclr'})
# Semantic names for audit/predeclaration only. This table never authorizes a
# substitution: canonical entries, source identity and replay remain required.
ABI_OPERATIONS = {
    '__aeabi_idiv': 'sdiv32', '__aeabi_uidiv': 'udiv32',
    '__aeabi_idivmod': 'sdivmod32', '__aeabi_uidivmod': 'udivmod32',
    '__aeabi_l2f': 's64-to-f32', '__aeabi_ul2f': 'u64-to-f32',
    '__aeabi_i2d': 's32-to-f64', '__aeabi_l2d': 's64-to-f64',
    '__aeabi_memcpy': 'memcpy', '__aeabi_memcpy4': 'memcpy', '__aeabi_memcpy8': 'memcpy',
    '__aeabi_memmove': 'memmove', '__aeabi_memmove4': 'memmove', '__aeabi_memmove8': 'memmove',
    '__aeabi_memset': 'memset', '__aeabi_memset4': 'memset', '__aeabi_memset8': 'memset',
    '__aeabi_memclr': 'memclr', '__aeabi_memclr4': 'memclr', '__aeabi_memclr8': 'memclr',
}
_CALL = re.compile(r'bl (sr_f_[0-9a-f]{8}|sr_thunk_[A-Za-z0-9_.$]+)$')


@dataclass(frozen=True)
class StackWrite:
    offset: int
    source: str | int

    def __post_init__(self):
        if type(self.offset) is not int or not -256 <= self.offset <= -4 or self.offset % 4:
            raise InputError('SR_ENGINE_INTRINSIC: unsupported entry-relative stack write')
        register = isinstance(self.source, str) and re.fullmatch(r'r(?:[0-9]|1[0-2])|sp|lr', self.source)
        constant = type(self.source) is int and 0 <= self.source <= 0xffffffff
        if not register and not constant:
            raise InputError('SR_ENGINE_INTRINSIC: stack value is not an entry register or constant')


@dataclass(frozen=True)
class IntrinsicContract:
    operation: str
    symbol: str
    omitted_clobbers: frozenset[str]
    size_register: int = 2
    value_register: int = 1
    source_bound: bool = False
    stack_writes: tuple[StackWrite, ...] = ()
    preserved_clobbers: frozenset[str] = frozenset()

    def __post_init__(self):
        if self.operation not in OPERATIONS or not re.fullmatch(r'sr_f_[0-9a-f]{8}', self.symbol):
            raise InputError('SR_ENGINE_INTRINSIC: invalid source contract')
        if not self.omitted_clobbers <= {'r0', 'r1', 'r2', 'r3', 'r12', 'nzcv'}:
            raise InputError('SR_ENGINE_INTRINSIC: unsupported guest clobbers')
        if self.size_register not in {1, 2} or self.value_register not in {1, 2}:
            raise InputError('SR_ENGINE_INTRINSIC: invalid memory argument mapping')
        if self.operation == 'memset' and self.size_register == self.value_register:
            raise InputError('SR_ENGINE_INTRINSIC: memset size and value arguments overlap')
        if len(self.stack_writes) > 64 or any(not isinstance(write, StackWrite) for write in self.stack_writes):
            raise InputError('SR_ENGINE_INTRINSIC: unsupported stack contract')
        written = ({'r0', 'r1'} if 'divmod' in self.operation
                   or self.operation.endswith('-to-f64') else {'r0'})
        possible = {'r0', 'r1', 'r2', 'r3', 'r12', 'nzcv'}-written
        # A source contract must account for each caller-saved home, either
        # by preserving its entry value or requiring a caller-side kill. ABI
        # caller-saved status alone is not evidence of an actual source write.
        # The old conservative contract remains valid without this optional
        # preservation declaration. Independent source replay must prove it.
        if (not self.preserved_clobbers <= possible
                or self.preserved_clobbers & self.omitted_clobbers
                or not possible <= self.omitted_clobbers | self.preserved_clobbers):
            raise InputError('SR_ENGINE_INTRINSIC: incomplete caller-clobber contract')


def load_intrinsic_contracts(path, libraries):
    """Load a PREDECLARED construction input, never an acceptance certificate.

    One source-image identity binds each library at the replay boundary. Rows
    declare semantics to prove in independent replay; names do not prove them.
    Imported calls additionally require an explicit source-bound G2G binding.
    No automatic symbol-name substitution is available.
    """
    value = read_json(Path(path))
    if (value.get('schema') != 'armport_sr_engine_intrinsics_v1'
            or value.get('decision') != 'PREDECLARED'):
        raise InputError('SR_ENGINE_INTRINSIC: predeclared source contract required')
    images = value.get('source_images', {})
    if set(images) != set(libraries):
        raise InputError('SR_ENGINE_INTRINSIC: source library cohort differs')
    executable, exports, entry_indexes = {}, {}, {}
    targets = {row['target_library'] for row in value.get('contracts', [])}
    for name, library in libraries.items():
        if hashlib.sha256(Path(library.source).read_bytes()).hexdigest() != images[name]:
            raise InputError('SR_ENGINE_INTRINSIC: source image differs: '+name)
        with Path(library.source).open('rb') as handle:
            elf = ELFFile(handle)
            executable[name] = [(int(segment['p_vaddr']), int(segment['p_vaddr'])+int(segment['p_filesz']))
                for segment in elf.iter_segments() if segment['p_type'] == 'PT_LOAD'
                and int(segment['p_flags']) & 1]
            dynamic = elf.get_section_by_name('.dynsym')
            exports[name] = {symbol.name: int(symbol['st_value'])
                for symbol in dynamic.iter_symbols() if symbol['st_shndx'] != 'SHN_UNDEF'} if dynamic else {}
            if name in targets:
                sections = {index: int(section['sh_addr']) for index, section in enumerate(elf.iter_sections())}
                entries = set()
                # Index canonical recovered entries once per target image;
                # an address in executable bytes alone is not an entry proof.
                for packet in read_jsonl(library.packets):
                    evidence = packet['extraction_evidence']
                    boundary = evidence['boundary']
                    start = sections[int(boundary['section_index'])]+int(boundary['section_offset'])
                    entries.update(start+int(entry['offset']) for entry in evidence['ownership']['entries'])
                entry_indexes[name] = entries
    bindings, imports, product = {}, {}, None
    if any(row['call_symbol'].startswith('sr_thunk_') for row in value.get('contracts', [])):
        from .sr_boundary import load_boundary_ledger
        from .sr_product import load_product_profile
        if not value.get('source_binding_ledger') or not value.get('product_profile'):
            raise InputError('SR_ENGINE_INTRINSIC: imported calls require the canonical source binding ledger and product profile')
        def bound_path(name):
            item = Path(value[name])
            return item if item.is_absolute() else Path(path).resolve().parent/item
        ledger = load_boundary_ledger(bound_path('source_binding_ledger'))
        bound_sources = {item['name']: item['source_sha256'] for item in ledger['sources']}
        # Product construction also carries generated support images, which
        # are not original-source members of the boundary ledger. Require
        # the complete ledger cohort here; check each imported edge below.
        if any(images.get(name) != identity for name, identity in bound_sources.items()):
            raise InputError('SR_ENGINE_INTRINSIC: binding ledger source cohort differs')
        bindings = {row['symbol']: row for row in ledger['bindings']}
        imports = {row['symbol']: set(row['images']) for row in ledger['entries'] if row['kind'] == 'import'}
        product = load_product_profile(bound_path('product_profile'))
    result = {}
    for row in value.get('contracts', []):
        owner, target = row['caller_library'], row['target_library']
        if owner not in images or target not in images:
            raise InputError('SR_ENGINE_INTRINSIC: unbound source library')
        call = row['call_symbol']
        if _CALL.fullmatch('bl '+call) is None or call in result.setdefault(owner, {}):
            raise InputError('SR_ENGINE_INTRINSIC: invalid or duplicate call binding')
        stack_writes = tuple(StackWrite(item['offset'], item['source']) for item in row.get('stack_writes', []))
        expected_stack = 'entry-values' if stack_writes else 'none'
        if (row.get('guest_stack_effect') != expected_stack
                or row.get('preserved_guest_state') != 'all-except-declared-outputs'
                or row.get('exceptional_inputs') != 'source-fallback'):
            raise InputError('SR_ENGINE_INTRINSIC: incomplete helper semantics declaration')
        if call.startswith('sr_thunk_') and row.get('binding_kind') != 'frozen-source-g2g':
            raise InputError('SR_ENGINE_INTRINSIC: imported call requires frozen G2G binding')
        contract = IntrinsicContract(row['operation'], row['target_symbol'],
            frozenset(row['omitted_clobbers']), row.get('size_register', 2),
            row.get('value_register', 1), True, stack_writes,
            frozenset(row.get('preserved_caller_clobbers', [])))
        rva = int(contract.symbol.removeprefix('sr_f_'), 16)-libraries[target].image_base
        if not any(low <= rva < high for low, high in executable[target]):
            raise InputError('SR_ENGINE_INTRINSIC: target is outside source executable bytes')
        if rva not in entry_indexes[target]:
            raise InputError('SR_ENGINE_INTRINSIC: target is not a canonical recovered source entry')
        if call.startswith('sr_f_') and call != contract.symbol:
            raise InputError('SR_ENGINE_INTRINSIC: direct target differs')
        if call.startswith('sr_thunk_'):
            from .sr_module import _g2g_requires_dispatch
            name = call.removeprefix('sr_thunk_')
            binding = bindings.get(name, {})
            target_name = binding.get('target_symbol')
            exported = exports[target].get(target_name)
            resolved = None if exported is None else 'sr_f_%08x' % (
                (libraries[target].image_base+(exported & ~1)) & 0xffffffff)
            if (owner not in bound_sources or target not in bound_sources
                    or binding.get('class') != 'G2G' or binding.get('target_image') != target
                    or owner not in imports.get(name, set()) or resolved != contract.symbol
                    or _g2g_requires_dispatch(owner, target, product)):
                raise InputError('SR_ENGINE_INTRINSIC: source G2G binding does not permit direct lowering')
        result[owner][call] = contract
    return result


def _entry_guard(symbol, slow):
    return (f'adrp x11, :got:{symbol}', f'ldr x11, [x11, :got_lo12:{symbol}]',
            'ldr w11, [x11]', 'movz w12, #0x201f', 'movk w12, #0xd503, lsl #16',
            'eor w11, w11, w12', f'cbnz w11, {slow}')


def _accessible(register, size, writable, slow):
    """Check one 4-KiB page and its acquire-loaded 64-KiB permission bit."""
    return (f'and w11, {register}, #0xfff', f'add w11, w11, #{size-1}',
            f'tbnz w11, #12, {slow}',
            'adrp x11, :got:sr_rt_window_permissions',
            'ldr x11, [x11, :got_lo12:sr_rt_window_permissions]',
            f'ldr x11, [x11, #{8 if writable else 0}]',
            f'lsr w12, {register}, #22', 'add x11, x11, w12, uxtw #3',
            'ldar x11, [x11]', f'lsr w12, {register}, #16',
            'lsrv x11, x11, x12', f'tbz x11, #0, {slow}')


def _memory(contract, count, slow, *, before_access=()):
    if not 0 <= count <= 256:
        return None
    if count == 0:
        return tuple(before_access)
    lines = [*_accessible('w0', count, True, slow)]
    if contract.operation not in {'memset', 'memclr'}:
        lines.extend(_accessible('w1', count, False, slow))
    if contract.operation == 'memcpy':
        # memcpy's concrete implementation need not act like memmove for
        # overlapping pointers. Preserve that source behavior by falling back.
        lines.extend(('sub w11, w0, w1', f'sub x11, x11, #{count}', f'tbnz x11, #63, {slow}',
                      'sub w11, w1, w0', f'sub x11, x11, #{count}', f'tbnz x11, #63, {slow}'))
    lines.extend(before_access)
    lines.append('add x13, x28, w0, uxtw')
    pieces, offset = [], 0
    if count >= 16:
        while count-offset >= 16:
            pieces.append((offset, 'q', 16+len(pieces)))
            offset += 16
        if offset != count:
            # An overlapping final vector keeps every access in range and
            # bounds scratch usage to sixteen registers even for 255 bytes.
            pieces.append((count-16, 'q', 16+len(pieces)))
    else:
        for width, kind in ((8, 'd'), (4, 's'), (2, 'h'), (1, 'b')):
            if count-offset >= width:
                pieces.append((offset, kind, 16+len(pieces)))
                offset += width
    if contract.operation in {'memset', 'memclr'}:
        source = 'wzr' if contract.operation == 'memclr' else f'w{contract.value_register}'
        lines.append(f'dup v16.16b, {source}')
        for offset, kind, _ in pieces:
            lines.append(f'str {kind}16, [x13, #{offset}]')
    else:
        lines.append('add x14, x28, w1, uxtw')
        # All reads precede writes. This is also correct for overlapping
        # memmove ranges; inaccessible ranges retain the source call/faults.
        for offset, kind, scratch in pieces:
            lines.append(f'ldr {kind}{scratch}, [x14, #{offset}]')
        for offset, kind, scratch in pieces:
            lines.append(f'str {kind}{scratch}, [x13, #{offset}]')
    return tuple(lines)


def _stack_effects(writes, slow):
    if not writes:
        return ()
    low, high = min(write.offset for write in writes), max(write.offset for write in writes)+4
    lines = [f'sub w13, w27, #{-low}', 'and w11, w13, #3', f'cbnz w11, {slow}',
             *_accessible('w13', high-low, True, slow), 'add x13, x28, w13, uxtw']
    for write in writes:
        if type(write.source) is int:
            lines.extend((f'movz w14, #{write.source & 0xffff}',
                          f'movk w14, #{write.source >> 16}, lsl #16'))
            source = 'w14'
        else:
            source = GUEST_INDEX_TO_HOST_W[GUEST_CORE_INDEX[write.source]]
        lines.append(f'str {source}, [x13, #{write.offset-low}]')
    return tuple(lines)


def _division_guard(operation, slow, suffix='normal'):
    lines = [f'cbz w1, {slow}']
    if operation.startswith('s'):
        lines.extend(('movz w11, #0', 'movk w11, #0x8000, lsl #16',
            'eor w11, w11, w0', f'cbnz w11, {slow}_{suffix}',
            'add w11, w1, #1', f'cbz w11, {slow}', f'{slow}_{suffix}:'))
    return tuple(lines)


def _conversion_guard(slow):
    return ('ldr w12, [x15, #0]', 'movz w14, #0x9f00',
            'movk w14, #0x00c0, lsl #16', 'and w14, w12, w14', f'cbnz w14, {slow}')


def _primitive_body(contract, *, count=None, slow, division_checked=False,
                    conversion_checked=False):
    operation = contract.operation
    if operation in {'memcpy', 'memmove', 'memset', 'memclr'}:
        return _memory(contract, count, slow) if type(count) is int else None
    if operation in {'sdiv32', 'udiv32', 'srem32', 'urem32', 'sdivmod32', 'udivmod32'}:
        signed = operation.startswith('s')
        instruction = 'sdiv' if signed else 'udiv'
        lines = [] if division_checked else list(_division_guard(operation, slow))
        if 'divmod' in operation:
            lines.extend((f'{instruction} w11, w0, w1', 'msub w1, w11, w1, w0', 'mov w0, w11'))
        elif 'rem' in operation:
            lines.extend((f'{instruction} w11, w0, w1', 'msub w0, w11, w1, w0'))
        else:
            lines.append(f'{instruction} w0, w0, w1')
        return tuple(lines)
    # The soft helpers round to nearest/even and leave guest status unchanged.
    # Other rounding modes or enabled traps retain the source call. Avoid a
    # temporary FPCR mode: an intervening guest signal can replace FPCR on
    # return, which would make a mid-conversion mode override unsafe.
    conversion = 'ucvtf' if operation == 'u64-to-f32' else 'scvtf'
    guard = () if conversion_checked else _conversion_guard(slow)
    integer = (() if operation == 's32-to-f64' else
               ('mov w11, w0', 'mov w14, w1', 'orr x11, x11, x14, lsl #32'))
    convert = ((f'{conversion} d16, '+('w0' if operation == 's32-to-f64' else 'x11'),
                'fmov x11, d16', 'mov w0, w11', 'lsr x11, x11, #32', 'mov w1, w11')
               if operation.endswith('-to-f64') else
               (f'{conversion} s16, x11', 'fmov w0, s16'))
    return (*guard, 'mrs x13, fpsr', *integer, *convert, 'msr fpsr, x13')


def native_body(contract, *, count=None, slow):
    if not contract.stack_writes:
        return _primitive_body(contract, count=count, slow=slow)
    if contract.operation in {'memcpy', 'memmove', 'memset', 'memclr'}:
        return (_memory(contract, count, slow, before_access=_stack_effects(contract.stack_writes, slow))
                if type(count) is int else None)
    # Exceptional inputs take the source path before its own ordered stores.
    # These guards are flag-preserving and leave every entry register intact.
    division = contract.operation in {'sdiv32', 'udiv32', 'srem32', 'urem32', 'sdivmod32', 'udivmod32'}
    conversion = '-to-f' in contract.operation
    guards = _division_guard(contract.operation, slow) if division else ()
    if conversion:
        # Soft helpers may return zero before their stack save. Retain that
        # path rather than inventing stores below SP. Mode fallback must also
        # happen before any speculative stack effect.
        zero = ((f'cbz w0, {slow}',) if contract.operation == 's32-to-f64' else
                ('orr w11, w0, w1', f'cbz w11, {slow}'))
        guards = (*zero, *_conversion_guard(slow))
    primitive = _primitive_body(contract, count=count, slow=slow,
                                division_checked=division, conversion_checked=conversion)
    return (*guards, *_stack_effects(contract.stack_writes, slow), *primitive)


INTRINSIC_COUNT_KEYS = (
    'native_intrinsic_calls', 'native_intrinsic_candidates',
    'native_intrinsic_rejected_by_memory', 'native_intrinsic_rejected_by_read',
    'native_intrinsic_rejected_by_boundary', 'native_intrinsic_rejected_by_body',
    'native_intrinsic_dead_by_liveness',
)


def _is_opaque(line):
    """A trap, call or system-register access other than saving or restoring the flags."""
    if line.startswith(('brk ', 'bl ')):
        return True
    if not line.startswith(('mrs ', 'msr ')):
        return False
    inst = parse(line)
    return flags_saved(inst) is None and flags_restored(inst) is None


def _clobber_rejection(pcs, results, decoded, start, entries, clobbers):
    pending = set(clobbers)
    previous = pcs[start].rva + pcs[start].size
    for index in range(start + 1, len(pcs)):
        if not pending:
            return None
        pc = pcs[index]
        result = results.get(pc.rva)
        instruction = decoded.get(pc.rva)
        if (pc.rva != previous or pc.rva in entries or result is None or instruction is None
                or result.control_kind != 'fallthrough' or result.trap_code is not None
                or instruction.control is not None or instruction.unpredictable is not None):
            return 'boundary'
        if result.memory_effects != frozenset({'none'}):
            return 'memory'
        if pending & result.reads or any(map(_is_opaque, result.lines)):
            return 'read'

        # The semantic decoder independently accounts for reads through
        # predicates, carry, and RRX. A partial flag write is never a full kill.
        if 'nzcv' in pending:
            flag_reads, flag_writes = flag_effects(instruction)
            if flag_reads:
                return 'read'
            if flag_writes == ALL and 'nzcv' in result.writes:
                pending.remove('nzcv')
        if not instruction.conditional:
            pending.difference_update(result.writes - {'nzcv'})
        previous = pc.rva + pc.size
    return 'boundary' if pending else None


def lower_calls(pcs, bodies, results, decoded, contracts, entries, *, region_metadata=None,
                counts=None, call_dead=None):
    """Return changed bodies and rules for source-bound calls with dead clobbers.

    ``call_dead`` maps a call rva to the clobbers source liveness proves dead
    after it (aapcs-core-register-liveness-v1 and the APSR flag contract).
    Without that proof each clobber must be overwritten in straight-line code
    before anything could observe it.
    """
    output = [tuple(body) for body in bodies]
    rules = {}
    constants = {}
    previous = None
    for index, pc in enumerate(pcs):
        if pc.rva in entries or pc.rva != previous:
            constants.clear()
        previous = pc.rva+pc.size
        instruction = decoded.get(pc.rva)
        result = results.get(pc.rva)
        call = _CALL.fullmatch(output[index][-1]) if output[index] else None
        if call is not None and call[1] in contracts:
            contract = contracts[call[1]]
            if not isinstance(contract, IntrinsicContract) or not contract.source_bound:
                raise InputError('SR_ENGINE_INTRINSIC: source-bound construction contract required')
            if counts is not None:
                counts['native_intrinsic_candidates'] = counts.get('native_intrinsic_candidates', 0) + 1
            dead = (call_dead or {}).get(pc.rva, frozenset())
            if contract.omitted_clobbers <= dead:
                rejection = None
                if counts is not None:
                    counts['native_intrinsic_dead_by_liveness'] = (
                        counts.get('native_intrinsic_dead_by_liveness', 0) + 1)
            else:
                rejection = _clobber_rejection(pcs, results, decoded, index, entries,
                                               contract.omitted_clobbers)
            if rejection is None:
                label = f'.Lsr_intrinsic_{pc.rva:08x}'
                body = native_body(contract, count=constants.get(contract.size_register), slow=label+'_scalar')
                if body is not None:
                    if region_metadata is None:
                        output[index] = (*output[index][:-1], *_entry_guard(contract.symbol, label+'_scalar'),
                            *body, f'b {label}_done', f'{label}_scalar:', output[index][-1], f'{label}_done:')
                    else:
                        # Complete cold body: SDK patches can independently
                        # enter it without relying on caller scratch state.
                        metadata = patchable_region_metadata(pc, pc, pc)
                        prefix=tuple(line.replace('.Lsr_fp_observe_', '.Lsr_intrinsic_fp_observe_')
                                     for line in output[index][:-1])
                        guard=patchable_region_guard(pc.rva)
                        output[index]=(*guard,*prefix,*_entry_guard(contract.symbol,label+'_scalar'),
                            *body,f'b .Lge_{pc.rva:08x}',metadata['cold_symbol']+':',f'{label}_scalar:',*output[index])
                        region_metadata[index]=metadata
                    rules[pc.rva] = contract.operation
                else:
                    rejection = 'body'
            if counts is not None and rejection is not None:
                key = 'native_intrinsic_rejected_by_' + rejection
                counts[key] = counts.get(key, 0) + 1
        before = dict(constants)
        if result is None or result.control_kind != 'fallthrough':
            constants.clear()
            continue
        for name in result.writes:
            if re.fullmatch(r'r\d+', name):
                constants.pop(int(name[1:]), None)
        if instruction is None or instruction.conditional:
            constants.clear()
            continue
        operands = instruction.operands
        # Metadata is deliberately coarse for some flag-setting instructions.
        # Invalidate even read operands rather than retain a stale constant
        # after an incompletely described core-register write or writeback.
        for operand in operands:
            if isinstance(operand, Reg):
                constants.pop(operand.n, None)
            elif isinstance(operand, RegList):
                for register in operand.regs:
                    constants.pop(register, None)
            elif isinstance(operand, Mem) and operand.wback:
                constants.pop(operand.base, None)
            elif isinstance(operand, Shifted):
                constants.pop(operand.reg, None)
        if len(operands) == 2 and isinstance(operands[0], Reg) and isinstance(operands[1], Imm):
            register, value = operands[0].n, operands[1].value
            if instruction.mnemonic in {'mov', 'movw'}:
                constants[register] = value & 0xffffffff
            elif instruction.mnemonic == 'movt' and register in before:
                constants[register] = (before[register] & 0xffff) | ((value & 0xffff) << 16)
        elif (len(operands) == 2 and instruction.mnemonic == 'mov'
                and all(isinstance(operand, Reg) for operand in operands)
                and operands[1].n in before):
            constants[operands[0].n] = before[operands[1].n]
        elif (len(operands) == 3 and isinstance(operands[0], Reg)
                and isinstance(operands[1], Reg) and isinstance(operands[2], Imm)
                and operands[1].n in before and instruction.mnemonic in {'add', 'sub'}):
            left, right = before[operands[1].n], operands[2].value
            constants[operands[0].n] = (left+right if instruction.mnemonic == 'add' else left-right) & 0xffffffff
    return tuple(output), rules
