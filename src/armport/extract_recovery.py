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
from itertools import chain

from .errors import InputError
from .extract import (
    _a32_immediate_control_target, _thumb_immediate_control_target,
    _admit_reachable_with_deferred_unreachable, _arm_architecture_contract,
    _collect_address_relocations, _executable_sections, _extract_function,
    _hidden_name, _load_dependencies, _collect_relocated_code_pointer_seeds,
)
from .extract_decode import _decode_reachable
from .extract_elf import _collect_relocations, _collect_symbols, _collect_exidx_seeds
from .extract_models import _Symbol
from .io import stable_digest


def recover_rejected_direct_call_entry(
    elf: Any, *, module_id: str, packets: Sequence[dict],
    rejected: Sequence[dict], address: int, mode: str,
) -> tuple[dict, dict]:
    """Recover exactly one requested unowned entry; never change old packets.

    Calls are decoded from source bytes, not operand labels. The requested
    (address, ISA) is a distinct entry contract; other ISA edges are not repaired.
    Accepted ownership, mapping conflicts, ambiguous extents,
    reachable decode failures and independently addressed gaps all fail closed.
    The caller must first validate the ELF against its inventory identity.
    """
    if mode not in {'arm', 'thumb'}:
        raise InputError('DIRECT_CALL_RECOVERY: invalid requested ISA')
    if elf.elfclass != 32 or elf.header['e_machine'] != 'EM_ARM' or not elf.little_endian:
        raise InputError('DIRECT_CALL_RECOVERY: source must be little-endian ELF32 ARM')
    requested_mode = mode
    capstone, arm_const, types = _load_dependencies()
    _, symbol_type, relocation_type = types
    sections = {i: (int(s['sh_addr']), s.data())
                for i, s in enumerate(elf.iter_sections()) if int(s['sh_flags']) & 4}
    incoming = []
    call_entries = set()
    for packet in packets:
        if packet.get('module_id') != module_id:
            raise InputError('DIRECT_CALL_RECOVERY: packet source binding differs')
        boundary = packet['extraction_evidence']['boundary']
        si = int(boundary['section_index'])
        if si not in sections:
            raise InputError('DIRECT_CALL_RECOVERY: caller section is not executable')
        base, data = sections[si]
        section_offset = int(boundary['section_offset'])
        extent = int(boundary['size'])
        if section_offset < 0 or extent <= 0 or section_offset + extent > len(data):
            raise InputError('DIRECT_CALL_RECOVERY: caller extent is outside source bytes')
        start = base + section_offset
        for region in packet['extraction_evidence'].get('regions', ()):
            low = start + int(region['offset'])
            if region['kind'] in {'code', 'data', 'padding'} and low <= address < low + int(region['size']):
                raise InputError('DIRECT_CALL_RECOVERY: requested entry already has ownership')
        mode = packet.get('source_isa')
        if mode not in {'arm', 'thumb', 'thumb2'}:
            continue
        for instruction in packet['instructions']:
            relative = int(instruction['offset'])
            width = int(instruction['size'])
            if relative < 0 or width not in {2,4} or relative + width > extent:
                raise InputError('DIRECT_CALL_RECOVERY: caller instruction is outside its extent')
            if width != 4:
                continue
            pc = start + relative
            offset = pc - base
            raw = data[offset:offset + 4]
            if mode == 'arm':
                word = int.from_bytes(raw, 'little')
                # B proves a jump, not a returning callee. BL/BLX only.
                if not (word & 0xFE000000 == 0xFA000000 or
                        word >> 28 != 15 and word & 0x0F000000 == 0x0B000000):
                    continue
                target = _a32_immediate_control_target(raw, pc)
            else:
                target = _thumb_immediate_control_target(raw, pc)
            if target is not None:
                call_entries.add(target[0])
                if target[0] == address:
                    incoming.append(dict(pc=pc, caller=packet['function_id'],
                                         target_mode='thumb' if target[1] else 'arm'))
    other_mode_edges = sum(edge['target_mode'] != requested_mode for edge in incoming)
    incoming = [edge for edge in incoming if edge['target_mode'] == requested_mode]
    if not incoming:
        raise InputError('DIRECT_CALL_RECOVERY: absent requested direct-call ISA evidence')
    extents = set()
    for record in rejected:
        if record.get('module_id') != module_id:
            raise InputError('DIRECT_CALL_RECOVERY: rejection source binding differs')
        boundary = (record.get('entry_evidence') or {}).get('boundary') or {}
        si = boundary.get('section_index')
        if si in sections and sections[si][0] + int(boundary.get('section_offset', -1)) == address:
            if boundary.get('source') in {'sized_symbol', 'next_entry_point'}:
                extents.add((si, int(boundary['size'])))
    if len(extents) != 1:
        raise InputError('DIRECT_CALL_RECOVERY: no unique pre-existing rejected extent')
    si, size = next(iter(extents))
    section = elf.get_section(si)
    offset = address - int(section['sh_addr'])
    symbols, zero_sized, mappings, names = _collect_symbols(elf, symbol_type)
    known_names = dict(names)
    from .extract import _collect_plt_symbols
    known_names.update(_collect_plt_symbols(elf, relocation_type, symbol_type))
    symbol = _Symbol(
        _hidden_name(section.name, offset), si, address, size,
        requested_mode == 'thumb', False, identity_source='hidden',
        boundary_source='rejected_direct_call_extent', seed_sources=('direct_call',),
        section_offset=offset,
    )
    relocations = _collect_relocations(elf, relocation_type, symbol_type)
    address_relocations = _collect_address_relocations(elf, relocation_type, symbol_type)
    unwind_entries, _ = _collect_exidx_seeds(elf, relocation_type, symbol_type, mappings)
    pointer_entries = _collect_relocated_code_pointer_seeds(elf, address_relocations)
    known_entries = call_entries | {
        item.address for item in (*symbols, *zero_sized, *unwind_entries, *pointer_entries)
    }
    for record, evidence_key in chain(
        ((p, 'extraction_evidence') for p in packets),
        ((r, 'entry_evidence') for r in rejected),
    ):
        evidence = record.get(evidence_key) or {}
        boundary = evidence.get('boundary') or {}
        section_index = boundary.get('section_index')
        if section_index in sections:
            start = sections[section_index][0] + int(boundary.get('section_offset', -1))
            known_entries.add(start)
            for entry in evidence.get('ownership', {}).get('entries', ()):
                known_entries.add(start + int(entry['offset']))
    sorted_entries = sorted(known_entries)
    decoded = _decode_reachable(
        elf=elf, symbol=symbol, mappings=mappings.get(si, []),
        relocations=relocations.get(si, {}), address_relocations=address_relocations,
        address_names=names, capstone=capstone, arm_const=arm_const,
        executable_sections=_executable_sections(elf), symbol_by_address=known_names,
        architecture=_arm_architecture_contract(elf),
    )
    for region in decoded.evidence.get('regions', ()):
        if region.get('kind') != 'unexplained':
            continue
        low = address + int(region['offset'])
        index = bisect_left(sorted_entries, low)
        if index < len(sorted_entries) and sorted_entries[index] < low + int(region['size']):
            raise InputError('DIRECT_CALL_RECOVERY: unreachable gap has independent entry evidence')
    decoded = _admit_reachable_with_deferred_unreachable(
        symbol=symbol, decoded=decoded, mappings=mappings.get(si, []))
    if decoded.error:
        raise InputError('DIRECT_CALL_RECOVERY: ' + decoded.error)
    packet = _extract_function(
        elf=elf, module_id=module_id, symbol=symbol, mappings=mappings.get(si, []),
        relocations=relocations.get(si, {}), address_relocations=address_relocations,
        address_names=names, symbol_by_address=known_names, capstone=capstone,
        arm_const=arm_const, duplicate_symbol_names=set(), decoded=decoded,
    ).to_dict()
    if any(p['function_id'] == packet['function_id'] for p in packets):
        raise InputError('DIRECT_CALL_RECOVERY: recovered identity already exists')
    proof = dict(method='accepted_source_direct_call_entry_v1', address=address,
                 mode=requested_mode, incoming=sorted(incoming, key=lambda r: r['pc']),
                 unrecovered_other_isa_edges=other_mode_edges,
                 rejected_interpretations_preserved=True, exported_symbol_repaired=False)
    packet['extraction_evidence']['direct_call_recovery'] = proof
    return packet, proof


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
