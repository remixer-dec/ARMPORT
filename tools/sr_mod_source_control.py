"""Carry accepted bounded A32 switch proofs into native patch admission.

The qualified packet owns the control-flow proof. Freeze its protected source
words and table bytes in the release boundary; native patches may not change
them while relying on the finite target set. Unknown forms remain unknown.
"""
from armport.sr_patch import _Elf


def source_controls(packets, source, guest_base):
    elf = _Elf(source, machine='EM_ARM', bits=32)
    controls = {}
    for packet in packets:
        if packet['source_isa'] != 'arm':
            continue
        boundary = packet['extraction_evidence']['boundary']
        section = elf.elf.get_section(boundary['section_index'])
        start = int(section['sh_addr']) + boundary['section_offset']
        end = start + boundary['size']
        for table in packet['extraction_evidence'].get('jump_tables', ()):
            if table.get('kind') != 'a32_relative_offset_table':
                continue
            if (table.get('bounds_proof') != 'unsigned_guard_and_unclobbered_index' or
                    table.get('target_proof') != 'relative_word_table_plus_exact_base'):
                raise ValueError('ACCEPTED_SWITCH_PROOF_REQUIRED')
            pc = start + table['instruction_offset']
            base, count = table['table_address'], table['entry_count']
            if (table['entry_width'] != 4 or not 0 < count <= 65536 or
                    table['table_size'] != 4 * count or base % 4 or
                    not start <= pc < end or not start <= base < base+4*count <= end):
                raise ValueError('BOUNDED_SOURCE_SWITCH_REQUIRED')
            words = {}
            def freeze(low, high):
                if low % 4 or high % 4 or not start <= low < high <= end:
                    raise ValueError('OWNED_SOURCE_SWITCH_PROOF_REQUIRED')
                for at in range(low, high, 4):
                    words[guest_base+at] = int.from_bytes(elf.read(at, 4), 'little')
            ranges = table.get('protected_ranges')
            if not ranges:
                # Older packets lack a complete protected-word inventory.
                # Keep those indirect PCs conservative in the native index.
                continue
            for span in ranges:
                freeze(span['start'], span['end'])
            # protected_ranges describes forbidden alternate entries after
            # a guard. The guard and its defining prefix must stay immutable
            # too: protected_start is just after the A32 chain's first word.
            freeze(table['protected_start']-4, table['protected_end']+4)
            freeze(pc, pc+4)
            freeze(base, base+4*count)
            targets = [(base + int.from_bytes(elf.read(base+4*i,4),'little')) & 0xffffffff
                       for i in range(count)]
            if (targets != table['targets'] or
                    any(t % 4 or not start <= t < end or base <= t < base+4*count for t in targets)):
                raise ValueError('SOURCE_SWITCH_TARGETS_DIFFER')
            control = dict(pc=guest_base+pc, word=words[guest_base+pc],
                           words=sorted(words.items()), targets=sorted({guest_base+t for t in targets}))
            if controls.setdefault(control['pc'], control) != control:
                raise ValueError('CONFLICTING_SOURCE_SWITCH_PROOF')
    return [controls[pc] for pc in sorted(controls)]
