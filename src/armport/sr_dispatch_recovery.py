"""Recover exact A32 dispatch stubs reached by source-proved calls.

A rejected enclosing ELF function does not erase an independently addressed
instruction inside it. Recover only one unconditional, non-writeback LDR PC
when owned caller bytes prove LR := PC followed by B and an owned return site.
The enclosing rejected interpretation and all existing packets stay intact.
"""
from bisect import bisect_right

from .errors import InputError
from .extract_decode import _decode_reachable
from .extract_elf import (
    _arm_architecture_contract, _collect_address_relocations, _collect_relocations, _collect_symbols,
    _executable_sections, _hidden_name, _load_dependencies, collect_plt_symbols,
)
from .extract_function import _extract_function
from .extract_idioms import _a32_indirect_load_call_target, _a32_pc_to_lr_call_predecessor
from .extract_instructions import _a32_immediate_control_target, _thumb_immediate_control_target
from .extract_models import _Entry, _Symbol


class DispatchRecoveryIndex:
    def __init__(self, elf, module_id):
        if elf.elfclass != 32 or elf['e_machine'] != 'EM_ARM' or not elf.little_endian:
            raise InputError('SR_DISPATCH_RECOVERY: little-endian ELF32 ARM required')
        self.elf, self.module_id = elf, module_id
        self.sections = {i: (int(s['sh_addr']), s.data())
            for i, s in enumerate(elf.iter_sections()) if int(s['sh_flags']) & 4}
        self.spans, self.incoming, self.calls, self.ids = [], set(), {}, set()
        self.cs, self.arm, self.types = _load_dependencies()
        self.decoder = self.cs.Cs(self.cs.CS_ARCH_ARM, self.cs.CS_MODE_ARM)
        self.decoder.detail = True

    def add_packet(self, packet):
        if packet['module_id'] != self.module_id or packet['function_id'] in self.ids:
            raise InputError('SR_DISPATCH_RECOVERY: duplicate packet or source binding differs')
        self.ids.add(packet['function_id'])
        evidence = packet['extraction_evidence']
        b = evidence['boundary']
        si, offset, size = (int(b[k]) for k in ('section_index', 'section_offset', 'size'))
        if si not in self.sections:
            raise InputError('SR_DISPATCH_RECOVERY: non-executable caller section')
        base, data = self.sections[si]
        if offset < 0 or size <= 0 or offset + size > len(data):
            raise InputError('SR_DISPATCH_RECOVERY: caller extent outside source')
        start = base + offset
        for region in evidence.get('regions', ()):
            if region['kind'] in ('code', 'data', 'padding'):
                low = start + int(region['offset'])
                self.spans.append((low, low + int(region['size'])))
        for entry in evidence['ownership']['entries']:
            self.incoming.add(start + int(entry['offset']))
        owned = {int(i['offset']) for i in packet['instructions'] if i['size'] == 4}
        for ins in packet['instructions']:
            relative, width = int(ins['offset']), int(ins['size'])
            if relative < 0 or width not in (2, 4) or relative + width > size:
                raise InputError('SR_DISPATCH_RECOVERY: instruction outside source extent')
            address = start + relative
            raw = data[offset+relative:offset+relative+width]
            target = (_a32_immediate_control_target(raw, address) if packet['source_isa'] == 'arm'
                else _thumb_immediate_control_target(raw, address))
            if target is not None:
                self.incoming.add(target[0])
            if (packet['source_isa'] != 'arm' or width != 4
                    or int.from_bytes(raw, 'little') & 0xff000000 != 0xea000000
                    or relative-4 not in owned or relative+4 not in owned):
                continue
            previous = next(self.decoder.disasm(data[offset+relative-4:offset+relative], address-4), None)
            branch = next(self.decoder.disasm(raw, address), None)
            if previous is None or branch is None:
                raise InputError('SR_DISPATCH_RECOVERY: owned call bytes do not decode')
            entries = [_Entry(address-4,4,'instruction','arm',previous),
                       _Entry(address,4,'instruction','arm',branch)]
            if _a32_pc_to_lr_call_predecessor(entries=entries, branch_address=address,
                    arm_const=self.arm) is not None:
                source = 'a32_mov_lr_pc_direct_call' if previous.mnemonic == 'mov' else 'a32_pc_to_lr_direct_call'
                self.calls.setdefault(target[0], []).append(dict(pc=address,
                    caller=packet['function_id'], return_address=address+4, source=source))

    def recover(self, rejected):
        spans = sorted(self.spans)
        starts, ends = [], []
        for low, high in spans:
            starts.append(low)
            ends.append(max(high, ends[-1] if ends else high))
        def overlaps(address):
            i = bisect_right(starts, address+3)-1
            return i >= 0 and ends[i] > address
        # Require the frozen rejection's independently proved exact ARM entry.
        missing = {}
        for record in rejected:
            if record['module_id'] != self.module_id:
                raise InputError('SR_DISPATCH_RECOVERY: rejection source binding differs')
            evidence = record.get('entry_evidence') or {}
            b = evidence.get('boundary') or {}
            if b.get('section_index') not in self.sections:
                continue
            si = b['section_index']
            start = self.sections[si][0] + b['section_offset']
            for entry in (evidence.get('ownership') or {}).get('entries', ()):
                address = start + entry['offset']
                if (entry.get('mode') == 'arm' and entry.get('kind') == 'direct_control_entry'
                        and 'direct_branch_state' in entry.get('seed_sources', ())
                        and address in self.calls and not overlaps(address)):
                    missing[address] = si
        _, symbol_type, relocation_type = self.types
        _, _, mappings, names = _collect_symbols(self.elf, symbol_type)
        relocations = _collect_relocations(self.elf, relocation_type, symbol_type)
        addresses = _collect_address_relocations(self.elf, relocation_type, symbol_type)
        known_names = {**names, **collect_plt_symbols(self.elf, relocation_type, symbol_type)}
        recovered = []
        for address, si in sorted(missing.items()):
            calls = [c for c in self.calls[address] if c['pc'] not in self.incoming]
            if not calls or address % 4:
                continue
            base, data = self.sections[si]
            offset = address-base
            raw = data[offset:offset+4]
            ins = next(self.decoder.disasm(raw, address), None)
            if ins is None or _a32_indirect_load_call_target(instruction=ins, entries=[],
                    function_start=address, arm_const=self.arm) is None:
                continue
            symbol = _Symbol(_hidden_name(self.elf.get_section(si).name, offset), si,
                address, 4, False, False, identity_source='hidden',
                boundary_source='source_direct_dispatch_entry',
                seed_sources=tuple(sorted({c['source'] for c in calls})), section_offset=offset)
            decoded = _decode_reachable(elf=self.elf, symbol=symbol,
                mappings=mappings.get(si, []), relocations=relocations.get(si, {}),
                address_relocations=addresses, address_names=names, capstone=self.cs,
                arm_const=self.arm, executable_sections=_executable_sections(self.elf),
                symbol_by_address=known_names, architecture=_arm_architecture_contract(self.elf))
            if decoded.error:
                raise InputError('SR_DISPATCH_RECOVERY: source dispatch decode rejected: '+decoded.error)
            packet = _extract_function(elf=self.elf, module_id=self.module_id, symbol=symbol,
                mappings=mappings.get(si, []), relocations=relocations.get(si, {}),
                address_relocations=addresses, address_names=names, symbol_by_address=known_names,
                capstone=self.cs, arm_const=self.arm, duplicate_symbol_names=set(), decoded=decoded).to_dict()
            if packet['function_id'] in self.ids:
                raise InputError('SR_DISPATCH_RECOVERY: recovered identity already exists')
            packet['extraction_evidence']['dispatch_recovery'] = dict(
                policy='source-owned-a32-call-dispatch-instruction-v1',
                incoming=sorted(calls, key=lambda c: c['pc']),
                enclosing_rejection_preserved=True, source_pcs=1)
            recovered.append(packet)
        return recovered
