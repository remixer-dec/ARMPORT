"""Recover escaped A32 callbacks using source bytes and bounded ownership.

PIC escape evidence alone also describes data. A branch veneer is an
unconditional, state-preserving branch in executable, unowned bytes. Its target
must have unique A32 ownership or pass the ordinary reachable extraction in a
gap bounded by existing ownership and the predeclared veneer cohort. A gap
upper bound may include unrelated bytes: reachable code and referenced literals
can establish a complete prefix, with the suffix remaining unowned. Any other
escaped, word-aligned address in such a gap is a callback candidate: it becomes
a function only when the ordinary extraction decodes it completely within the
gap; anything else is left as data. Old packet identities and historical
coverage evidence are never changed.
"""
from bisect import bisect_left, bisect_right
from dataclasses import replace
from types import SimpleNamespace

from .errors import InputError
from .sr_address_taken_entries import pic_pointer_escapes


def decoded_extent(decoded):
    """End offset of decoded code and literals when only trailing bytes are unexplained."""
    # Boundary refinement applies only to unclassified bytes, never to a
    # control-flow, ISA, mapping or literal failure.
    if not decoded.error or 'unexplained range at offset' not in decoded.error:
        return None
    regions = decoded.evidence.get('regions') or ()
    known = [r for r in regions if r.get('kind') != 'unexplained']
    if not known:
        return None
    end = max(int(r['offset']) + int(r['size']) for r in known)
    if any(r.get('kind') == 'unexplained' and int(r['offset']) < end for r in regions):
        return None
    return end


def a32_branch_target(raw, address):
    """Only an unconditional B, excluding BL, predication and interworking."""
    if len(raw) != 4 or address % 4:
        return None
    word = int.from_bytes(raw, 'little')
    if word & 0xff000000 != 0xea000000:
        return None
    displacement = word & 0xffffff
    if displacement & 0x800000:
        displacement -= 0x1000000
    return (address + 8 + displacement * 4) & 0xffffffff


class CallbackRecoveryIndex:
    """Compact streaming index: source PCs, ownership spans and escape proofs."""

    def __init__(self, elf, module_id):
        if elf.elfclass != 32 or elf.header['e_machine'] != 'EM_ARM' or not elf.little_endian:
            raise InputError('SR_CALLBACK_RECOVERY: little-endian ELF32 ARM required')
        self.elf, self.module_id = elf, module_id
        self.sections = {i: (int(s['sh_addr']), s.data(), int(s['sh_flags']))
                         for i, s in enumerate(elf.iter_sections())}
        self.owners, self.spans, self.escapes, self.names = {}, [], {}, {}

    def read_word(self, address):
        for base, data, _ in self.sections.values():
            offset = address - base
            if address % 4 == 0 and 0 <= offset <= len(data) - 4:
                return int.from_bytes(data[offset:offset+4], 'little')
        return None

    def add_packet(self, packet):
        if packet['module_id'] != self.module_id:
            raise InputError('SR_CALLBACK_RECOVERY: packet source binding differs')
        evidence = packet['extraction_evidence']
        boundary = evidence['boundary']
        si, offset, size = (int(boundary[k]) for k in ('section_index', 'section_offset', 'size'))
        base, data, flags = self.sections[si]
        if not flags & 4 or offset < 0 or size <= 0 or offset + size > len(data):
            raise InputError('SR_CALLBACK_RECOVERY: packet extent outside executable source')
        start = base + offset
        mode = 'arm' if packet['source_isa'] == 'arm' else 'thumb'
        self.names[start] = packet['symbol']
        pcs = []
        for row in packet['instructions']:
            relative, width = int(row['offset']), int(row['size'])
            if relative < 0 or width not in (2, 4) or relative + width > size:
                raise InputError('SR_CALLBACK_RECOVERY: instruction outside source extent')
            address = start + relative
            isa = 'A32' if mode == 'arm' else 'T16' if width == 2 else 'T32'
            pcs.append(SimpleNamespace(rva=address, isa=isa,
                                      encoding=data[offset+relative:offset+relative+width]))
            self.owners.setdefault(address, []).append((mode, packet['function_id']))
        for region in evidence.get('regions', ()):
            if region['kind'] in ('code', 'data', 'padding'):
                low = start + int(region['offset'])
                self.spans.append((low, low + int(region['size'])))
        indirect = {start + int(row['branch_instruction_offset'])
                    for row in evidence.get('direct_call_idioms', ())
                    if row['kind'] == 'a32_mov_lr_pc_indirect_load_call'}
        for proof in pic_pointer_escapes(pcs, self.read_word, indirect):
            self.escapes.setdefault(proof['pointer'], []).append(
                dict(proof, caller=packet['function_id']))

    def recover(self):
        from .extract import (_arm_architecture_contract, _collect_address_relocations,
                              _collect_plt_symbols, _executable_sections,
                              _extract_function, _hidden_name, _load_dependencies)
        from .extract_decode import _decode_reachable
        from .extract_elf import _collect_relocations, _collect_symbols
        from .extract_models import _DecodeRejected, _Symbol

        spans = sorted(self.spans)
        starts, ends = [], []
        for low, high in spans:
            starts.append(low)
            ends.append(max(high, ends[-1] if ends else high))

        def overlaps(low, high):
            index = bisect_left(starts, high) - 1
            return index >= 0 and ends[index] > low

        def executable(address):
            matches = [si for si, (base, data, flags) in self.sections.items()
                       if flags & 4 and base <= address and address + 4 <= base + len(data)]
            if len(matches) != 1:
                raise InputError('SR_CALLBACK_RECOVERY: target has no unique executable section')
            return matches[0]

        # Freeze the complete eligible cohort before decoding any new owner.
        veneers, callbacks = {}, []
        for address in sorted(self.escapes):
            if address in self.owners or overlaps(address, address + 4):
                continue
            if not any(flags & 4 and base <= address < base + len(data)
                       for base, data, flags in self.sections.values()):
                continue
            word = self.read_word(address)
            target = a32_branch_target(b'' if word is None else word.to_bytes(4, 'little'), address)
            if target is None:
                if address % 4 == 0:
                    callbacks.append(address)
                continue
            executable(address)
            executable(target)
            if target == address:
                raise InputError('SR_CALLBACK_RECOVERY: self-loop is not a callable veneer')
            veneers[address] = target
        if not veneers and not callbacks:
            return []

        capstone, arm, types = _load_dependencies()
        _, symbol_type, relocation_type = types
        _, _, mappings, names = _collect_symbols(self.elf, symbol_type)
        known_names = {**names, **_collect_plt_symbols(self.elf, relocation_type, symbol_type), **self.names}
        pending = dict.fromkeys(veneers)
        for target in veneers.values():
            owned = self.owners.get(target, ())
            if owned:
                if len(owned) != 1 or owned[0][0] != 'arm':
                    raise InputError('SR_CALLBACK_RECOVERY: branch target ISA/ownership differs')
            else:
                if overlaps(target, target + 4):
                    raise InputError('SR_CALLBACK_RECOVERY: branch target overlaps owned non-code')
                pending[target] = None
        def extent(address, boundaries):
            si = executable(address)
            base, data, _ = self.sections[si]
            high = base + len(data)
            index = bisect_right(starts, address)
            if index < len(starts):
                high = min(high, starts[index])
            index = bisect_right(boundaries, address)
            if index < len(boundaries):
                high = min(high, boundaries[index])
            if address in veneers:
                high = min(high, address + 4)
            return si, base, high

        def symbol(address, si, base, high, boundary, seed):
            name = _hidden_name(self.elf.get_section(si).name, address - base)
            return _Symbol(name, si, address, high-address, False, False, identity_source='hidden',
                           boundary_source=boundary, seed_sources=(seed,), section_offset=address-base)

        symbols = []
        boundaries = sorted(pending)
        for address in boundaries:
            si, base, high = extent(address, boundaries)
            if high <= address or overlaps(address, high):
                raise InputError('SR_CALLBACK_RECOVERY: no disjoint bounded extraction extent')
            symbols.append(symbol(address, si, base, high, 'source_callback_branch_gap',
                                  'a32_state_preserving_branch_stub' if address in veneers
                                  else 'direct_branch_state'))
            known_names[address] = symbols[-1].name
        # Candidates bound each other, but never the veneer cohort's extents.
        candidates = sorted({*pending, *callbacks})
        for address in callbacks:
            if address in pending:
                continue
            si, base, high = extent(address, candidates)
            if high > address and not overlaps(address, high):
                symbols.append(symbol(address, si, base, high, 'source_callback_pic_gap',
                                      'pc_relative_a32_code_pointer'))

        relocations = _collect_relocations(self.elf, relocation_type, symbol_type)
        address_relocations = _collect_address_relocations(self.elf, relocation_type, symbol_type)
        architecture = _arm_architecture_contract(self.elf)
        def decode(symbol):
            return _decode_reachable(elf=self.elf, symbol=symbol,
                mappings=mappings.get(symbol.section_index, []),
                relocations=relocations.get(symbol.section_index, {}),
                address_relocations=address_relocations, address_names=names,
                symbol_by_address=known_names, capstone=capstone, arm_const=arm,
                executable_sections=_executable_sections(self.elf), architecture=architecture)

        recovered, claimed = [], []
        for symbol in symbols:
            callback = symbol.boundary_source == 'source_callback_pic_gap'
            if callback:
                # Named only while it is decoded, so a rejected candidate never
                # changes how other code is read.
                if any(low <= symbol.address < high for low, high in claimed):
                    continue
                known_names[symbol.address] = symbol.name
            decoded = decode(symbol)
            original_size = symbol.size
            if decoded.error:
                # Both a directly escaped entry and a veneer target have only
                # a provisional gap bound. Reachable code and its referenced
                # literals establish a prefix; a fresh decode must prove it
                # complete. The suffix acquires no ownership or data claim.
                end = decoded_extent(decoded)
                if end is not None and end < symbol.size:
                    symbol = replace(symbol, size=end)
                    decoded = decode(symbol)
            # Do not quarantine unexplained source bytes to force admission.
            # A callback candidate that does not decode completely is data.
            if decoded.error:
                if callback:
                    del known_names[symbol.address]
                    continue
                raise InputError('SR_CALLBACK_RECOVERY: ' + decoded.error)
            try:
                packet = _extract_function(elf=self.elf, module_id=self.module_id, symbol=symbol,
                    mappings=mappings.get(symbol.section_index, []),
                    relocations=relocations.get(symbol.section_index, {}),
                    address_relocations=address_relocations, address_names=names,
                    symbol_by_address=known_names, capstone=capstone, arm_const=arm,
                    duplicate_symbol_names=set(), decoded=decoded, architecture=architecture).to_dict()
            except _DecodeRejected:
                if callback:
                    del known_names[symbol.address]
                    continue
                raise
            if callback:
                incoming = [dict(target=symbol.address, escapes=self.escapes[symbol.address])]
                method = 'source_pic_escape_a32_function_entry_v1'
            else:
                incoming = [dict(veneer=veneer, target=target, escapes=self.escapes[veneer])
                            for veneer, target in veneers.items()
                            if symbol.address in (veneer, target)]
                method = 'source_pic_escape_unconditional_a32_branch_v1'
            packet['extraction_evidence']['callback_branch_recovery'] = dict(
                method=method, address=symbol.address, mode='arm', incoming=incoming)
            if symbol.size < original_size:
                packet['extraction_evidence']['callback_branch_recovery']['extent_refinement'] = dict(
                    method='reachable_code_and_literals_prefix_v1',
                    provisional_size=original_size, admitted_size=symbol.size,
                    unowned_suffix_size=original_size-symbol.size)
            claimed.append((symbol.address, symbol.address + symbol.size))
            recovered.append(packet)
        return recovered


def recover_callback_branches(elf, *, module_id, packets):
    index = CallbackRecoveryIndex(elf, module_id)
    for packet in packets:
        index.add_packet(packet)
    return index.recover()
