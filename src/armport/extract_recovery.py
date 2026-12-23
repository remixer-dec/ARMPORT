"""Scoped recovery of a source-call entry, not reinterpretation of ELF exports.

Some patched images retain stale STT_FUNC names, sizes and low bits. An exact
accepted direct call proves its own destination ISA; it does not establish the
exported symbol's ABI. Keep the failed exported interpretation separate, bound
the recovered private entry by the existing extraction extent, and quarantine
any unreachable bytes using the ordinary extraction ownership contract.
"""
from __future__ import annotations

from typing import Any, Sequence
from bisect import bisect_left

from .errors import InputError
from .extract_decode import _decode_reachable
from .extract_elf import (
    _arm_architecture_contract, _collect_address_relocations, _collect_exidx_seeds,
    _collect_relocated_code_pointer_seeds, _collect_relocations, _collect_symbols, _executable_sections,
    _hidden_name, _load_dependencies, collect_plt_symbols,
)
from .extract_function import _admit_reachable_with_deferred_unreachable, _extract_function
from .extract_instructions import _a32_immediate_control_target, _thumb_immediate_control_target
from .extract_models import _Symbol
from .io import stable_digest


class DirectCallRecoveryIndex:
    """One source/ownership index shared by every rejected private entry.

    Index only accepted source instructions. ELF symbol state remains a separate
    contract; a source BL/BLX never repairs an exported symbol's ABI.
    """
    def __init__(self, elf, module_id):
        if elf.elfclass != 32 or elf.header['e_machine'] != 'EM_ARM' or not elf.little_endian:
            raise InputError('DIRECT_CALL_RECOVERY: source must be little-endian ELF32 ARM')
        self.elf, self.module_id = elf, module_id
        self.capstone, self.arm_const, self.types = _load_dependencies()
        self.sections = {i: (int(s['sh_addr']), s.data())
                         for i, s in enumerate(elf.iter_sections()) if int(s['sh_flags']) & 4}
        self.incoming, self.known_entries, self.ids, self.spans = {}, set(), set(), []
        self._metadata = None
        self.failures = {}

    def add_packet(self, packet):
        if packet.get('module_id') != self.module_id:
            raise InputError('DIRECT_CALL_RECOVERY: packet source binding differs')
        if packet['function_id'] in self.ids:
            raise InputError('DIRECT_CALL_RECOVERY: duplicate packet identity')
        self.ids.add(packet['function_id'])
        evidence = packet['extraction_evidence']
        boundary = evidence['boundary']
        si, offset, extent = (int(boundary[k]) for k in ('section_index', 'section_offset', 'size'))
        if si not in self.sections:
            raise InputError('DIRECT_CALL_RECOVERY: caller section is not executable')
        base, data = self.sections[si]
        if offset < 0 or extent <= 0 or offset + extent > len(data):
            raise InputError('DIRECT_CALL_RECOVERY: caller extent is outside source bytes')
        start = base + offset
        self.known_entries.add(start)
        self.known_entries.update(start + int(e['offset'])
            for e in evidence.get('ownership', {}).get('entries', ()))
        for region in evidence.get('regions', ()):
            if region['kind'] in {'code', 'data', 'padding'}:
                low = start + int(region['offset'])
                self.spans.append((low, low + int(region['size'])))
        mode = packet.get('source_isa')
        if mode not in {'arm', 'thumb', 'thumb2'}:
            return
        for instruction in packet['instructions']:
            relative, width = int(instruction['offset']), int(instruction['size'])
            if relative < 0 or width not in {2, 4} or relative + width > extent:
                raise InputError('DIRECT_CALL_RECOVERY: caller instruction is outside its extent')
            pc = start + relative
            raw = data[offset + relative:offset + relative + width]
            target = (_a32_immediate_control_target(raw, pc) if mode == 'arm'
                      else _thumb_immediate_control_target(raw, pc))
            if target is None:
                continue
            # Jump destinations also protect dead tails from quarantine.
            self.known_entries.add(target[0])
            if width != 4:
                continue
            word = int.from_bytes(raw, 'little')
            if mode == 'arm':
                is_call = (word & 0xFE000000 == 0xFA000000 or
                           word >> 28 != 15 and word & 0x0F000000 == 0x0B000000)
            else:
                first, second = int.from_bytes(raw[:2], 'little'), int.from_bytes(raw[2:], 'little')
                is_call = first & 0xF800 == 0xF000 and second & 0xC000 == 0xC000
            if is_call:
                self.incoming.setdefault((target[0], 'thumb' if target[1] else 'arm'), []).append(
                    dict(pc=pc, caller=packet['function_id'], target_mode='thumb' if target[1] else 'arm'))

    def _prepare(self, rejected):
        extents = {}
        for record in rejected:
            if record.get('module_id') != self.module_id:
                raise InputError('DIRECT_CALL_RECOVERY: rejection source binding differs')
            evidence = record.get('entry_evidence') or {}
            b = evidence.get('boundary') or {}
            si = b.get('section_index')
            if si not in self.sections:
                continue
            start = self.sections[si][0] + int(b.get('section_offset', -1))
            self.known_entries.add(start)
            self.known_entries.update(start + int(e['offset'])
                for e in evidence.get('ownership', {}).get('entries', ()))
            if b.get('source') in {'sized_symbol', 'next_entry_point'}:
                extents.setdefault(start, set()).add((si, int(b['size'])))
        if self._metadata is None:
            _, st, rt = self.types
            symbols, zero, mappings, names = _collect_symbols(self.elf, st)
            known_names = {**names, **collect_plt_symbols(self.elf, rt, st)}
            relocations = _collect_relocations(self.elf, rt, st)
            addresses = _collect_address_relocations(self.elf, rt, st)
            unwind, _ = _collect_exidx_seeds(self.elf, rt, st, mappings)
            pointers = _collect_relocated_code_pointer_seeds(self.elf, addresses, mappings)
            self.known_entries.update(s.address for s in (*symbols, *zero, *unwind, *pointers))
            self._metadata = mappings, names, known_names, relocations, addresses
        # Prefix maxima support overlapping ownership intervals in O(log n).
        self._starts, self._ends = [], []
        for low, high in sorted(self.spans):
            self._starts.append(low)
            self._ends.append(max(high, self._ends[-1] if self._ends else high))
        self._sorted_entries = sorted(self.known_entries)
        self._extents = extents

    def _owned(self, low, high):
        from bisect import bisect_right
        i = bisect_right(self._starts, high - 1) - 1
        return i >= 0 and self._ends[i] > low

    def _recover(self, address, mode):
        if mode not in {'arm', 'thumb'}:
            raise InputError('DIRECT_CALL_RECOVERY: invalid requested ISA')
        incoming = self.incoming.get((address, mode), ())
        if self._owned(address, address + 1):
            raise InputError('DIRECT_CALL_RECOVERY: requested entry already has ownership')
        if not incoming:
            raise InputError('DIRECT_CALL_RECOVERY: absent requested direct-call ISA evidence')
        extents = self._extents.get(address, ())
        if len(extents) != 1:
            raise InputError('DIRECT_CALL_RECOVERY: no unique pre-existing rejected extent')
        si, size = next(iter(extents))
        mappings, names, known_names, relocations, addresses = self._metadata
        offset = address - self.sections[si][0]
        symbol = _Symbol(_hidden_name(self.elf.get_section(si).name, offset), si, address, size,
            mode == 'thumb', False, identity_source='hidden',
            boundary_source='rejected_direct_call_extent', seed_sources=('direct_call',), section_offset=offset)
        decoded = _decode_reachable(elf=self.elf, symbol=symbol, mappings=mappings.get(si, []),
            relocations=relocations.get(si, {}), address_relocations=addresses, address_names=names,
            capstone=self.capstone, arm_const=self.arm_const, executable_sections=_executable_sections(self.elf),
            symbol_by_address=known_names, architecture=_arm_architecture_contract(self.elf))
        for region in decoded.evidence.get('regions', ()):
            low = address + int(region['offset'])
            high = low + int(region['size'])
            if region.get('kind') == 'unexplained':
                i = bisect_left(self._sorted_entries, low)
                if i < len(self._sorted_entries) and self._sorted_entries[i] < high:
                    raise InputError('DIRECT_CALL_RECOVERY: unreachable gap has independent entry evidence')
            elif region.get('kind') in {'code', 'data', 'padding'} and self._owned(low, high):
                raise InputError('DIRECT_CALL_RECOVERY: recovered extent overlaps existing ownership')
        decoded = _admit_reachable_with_deferred_unreachable(
            symbol=symbol, decoded=decoded, mappings=mappings.get(si, []))
        if decoded.error:
            raise InputError('DIRECT_CALL_RECOVERY: ' + decoded.error)
        packet = _extract_function(elf=self.elf, module_id=self.module_id, symbol=symbol,
            mappings=mappings.get(si, []), relocations=relocations.get(si, {}),
            address_relocations=addresses, address_names=names, symbol_by_address=known_names,
            capstone=self.capstone, arm_const=self.arm_const, duplicate_symbol_names=set(), decoded=decoded).to_dict()
        if packet['function_id'] in self.ids:
            raise InputError('DIRECT_CALL_RECOVERY: recovered identity already exists')
        proof = dict(method='accepted_source_direct_call_entry_v1', address=address, mode=mode,
            incoming=sorted(incoming, key=lambda r: r['pc']),
            unrecovered_other_isa_edges=len(self.incoming.get((address, 'arm' if mode == 'thumb' else 'thumb'), ())),
            rejected_interpretations_preserved=True, exported_symbol_repaired=False)
        packet['extraction_evidence']['direct_call_recovery'] = proof
        return packet, proof

    def recover_one(self, rejected, address, mode):
        self._prepare(rejected)
        return self._recover(address, mode)

    def recover(self, rejected):
        self._prepare(rejected)
        recovered = []
        # Candidates are selected statically, before any execution results.
        for address, mode in sorted(self.incoming):
            if address not in self._extents or self._owned(address, address + 1):
                continue
            try:
                packet, _ = self._recover(address, mode)
            except InputError as error:
                reason = str(error).removeprefix('DIRECT_CALL_RECOVERY: ')
                self.failures[reason] = self.failures.get(reason, 0) + 1
                continue
            recovered.append(packet)
            self.add_packet(packet)
            self._prepare(rejected)
        return recovered


def recover_rejected_direct_call_entry(elf: Any, *, module_id: str, packets: Sequence[dict],
                                       rejected: Sequence[dict], address: int, mode: str) -> tuple[dict, dict]:
    """Explicit single-entry API, sharing the ordinary extraction index."""
    index = DirectCallRecoveryIndex(elf, module_id)
    for packet in packets:
        index.add_packet(packet)
    return index.recover_one(rejected, address, mode)


def audit_recoverable_unowned_calls(elf, packets, rejected, rows):
    """Reject release of direct calls our existing source rules can recover.

    This is a read-only closure check, not acceptance of unresolved controls.
    It uses original source bytes and keeps every rejected interpretation.
    """
    if not rows:
        return dict(decision='PASS', unowned_calls=0, recoverable_calls=0,
                    recoverable_entries=0, unresolved_reasons={})
    index = DirectCallRecoveryIndex(elf, packets[0]['module_id'])
    for packet in packets:
        index.add_packet(packet)
    index._prepare(rejected)
    calls = {}
    reasons = {}
    for row in rows:
        raw = bytes.fromhex(row['encoding'])
        pc = row['rva']
        if not any(base <= pc and pc+len(raw) <= base+len(data)
                   and data[pc-base:pc-base+len(raw)] == raw
                   for base, data in index.sections.values()):
            raise InputError('DIRECT_CALL_CLOSURE: source instruction bytes differ')
        target = (_a32_immediate_control_target(raw, pc) if row['isa'] == 'A32'
                  else _thumb_immediate_control_target(raw, pc))
        key = None if target is None else (target[0], 'thumb' if target[1] else 'arm')
        if key is None or not any(r['pc'] == pc and r['caller'] == row['function']
                                  for r in index.incoming.get(key, ())):
            reasons['not_proved_direct_call'] = reasons.get('not_proved_direct_call', 0)+1
            continue
        calls[key] = calls.get(key, 0)+1
    recovered, count = 0, 0
    for (address, mode), sites in sorted(calls.items()):
        try:
            index._recover(address, mode)
        except InputError as error:
            reason = str(error).removeprefix('DIRECT_CALL_RECOVERY: ')
            reasons[reason] = reasons.get(reason, 0)+sites
        else:
            recovered += 1
            count += sites
    return dict(decision='STOP' if recovered else 'PASS', unowned_calls=len(rows),
                recoverable_calls=count, recoverable_entries=recovered,
                unresolved_reasons=reasons)


def refresh_recovered_scope(scope, exact, packet, *, address, source_identity, inventory_ordinal):
    """Replace only unowned interpretations overlapping recovered code bytes.

    This is a new frozen structural scope, never a rewrite of historical evidence.
    All records outside newly proved code stay byte-for-byte equivalent. Exact
    scope keys must agree before changing them; unreachable tails stay untouched.
    """
    if type(inventory_ordinal) is not int or inventory_ordinal < 0:
        raise InputError('DIRECT_CALL_SCOPE: invalid recovered inventory ordinal')
    body = {k: v for k, v in scope.items() if k != 'scope_id'}
    if scope.get('source_sha256') != source_identity or scope.get('scope_id') != stable_digest(body):
        raise InputError('DIRECT_CALL_SCOPE: frozen scope source or identity differs')
    before = {(int(r['rva']), str(r['mode']), int(r['size'])) for r in exact}
    if len(before) != len(exact) or before != {tuple(r) for r in scope['eligible_source_instructions']}:
        raise InputError('DIRECT_CALL_SCOPE: exact-PC stream differs from frozen scope')
    proof = packet['extraction_evidence'].get('direct_call_recovery')
    if proof is None:
        proof = packet['extraction_evidence'].get('activity_callback_recovery', {})
        stores = proof.get('stores', ())
        mode = proof.get('mode')
        pointer = address | (mode == 'thumb')
        if (proof.get('method') != 'native_activity_source_abi_pointer_stores_v1'
                or proof.get('source_symbol') != 'ANativeActivity_onCreate'
                or not isinstance(stores, list) or not stores
                or any(not isinstance(row, dict) or type(row.get('pointer')) is not int
                       or row['pointer'] != pointer or type(row.get('slot')) is not int
                       or not 0 <= row['slot'] < 16 for row in stores)):
            raise InputError('DIRECT_CALL_SCOPE: callback entry lacks source ABI store proof')
    if proof.get('address') != address or proof.get('mode') not in {'arm', 'thumb'}:
        raise InputError('DIRECT_CALL_SCOPE: packet is not a proved recovered entry')
    mode = proof['mode']
    instructions = packet['instructions']
    new = [(address + int(r['offset']), mode, int(r['size'])) for r in instructions]
    if len({pc for pc, _, _ in new}) != len(new):
        raise InputError('DIRECT_CALL_SCOPE: recovered instruction PCs repeat')
    # Byte membership is bounded by this one recovered entry, not whole-image
    # hashing/indexing. Instruction intervals are small and non-overlapping.
    covered = set()
    for pc, isa, size in new:
        if isa == 'arm' and (size != 4 or pc % 4) or isa == 'thumb' and (size not in {2,4} or pc % 2):
            raise InputError('DIRECT_CALL_SCOPE: invalid recovered instruction width')
        region = set(range(pc, pc+size))
        if covered & region:
            raise InputError('DIRECT_CALL_SCOPE: recovered instructions overlap')
        covered.update(region)
    kept = [r for r in exact if not any(pc in covered for pc in range(int(r['rva']), int(r['rva'])+int(r['size'])))]
    for r in exact:
        region = set(range(int(r['rva']), int(r['rva'])+int(r['size'])))
        if region & covered and not region <= covered:
            raise InputError('DIRECT_CALL_SCOPE: old interpretation crosses recovered code boundary')
    boundary = packet['extraction_evidence']['boundary']
    for pc, isa, size in new:
        kept.append(dict(schema_version=1, rva=pc, mode=isa, size=size,
            section=packet['section'], section_index=int(boundary['section_index']),
            section_offset=int(boundary['section_offset'])+pc-address,
            inventory_ordinal=inventory_ordinal, qualification='accepted_packet'))
    kept.sort(key=lambda r: (int(r['rva']), str(r['mode']), int(r['size'])))
    body['eligible_source_instructions'] = [[r['rva'],r['mode'],r['size']] for r in kept]
    return {**body, 'scope_id': stable_digest(body)}, kept
