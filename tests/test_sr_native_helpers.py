from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_native_helpers import (NativeHelperIndex, cyclic_call_labels,
    cyclic_call_offsets, baseline_loaded_entries, helper_eligibility, MAX_NATIVE_OWNERS)


def ins(offset, mnemonic, label=None, writes=()):
    return dict(offset=offset, size=4, mnemonic=mnemonic, registers_written=list(writes),
                operands=[] if label is None else [dict(type='target', label=label)])


def loop(symbol, callee, shift=0):
    return dict(symbol=symbol, instructions=[ins(shift, 'bl', callee, ('pc', 'lr')),
        ins(shift+4, 'cmp'), ins(shift+8, 'ble', f'.Lsrc_{shift:04x}', ('pc',)),
        ins(shift+12, 'bx', writes=('pc',))])


class NativeHelperTests(unittest.TestCase):
    def test_shared_continuations_compose_for_conditional_and_unconditional_branches(self):
        for branch in ('b', 'bne', 'beq', 'bhi'):
            packets = {
                'root': dict(symbol='Root', source_isa='arm',
                             instructions=[ins(0, branch, 'shared', ('pc',))]),
                'helper': dict(symbol='Helper', source_isa='arm',
                    instructions=[ins(0, 'mov'), ins(4, 'pop', writes=('pc',))],
                    extraction_evidence=dict(ownership=dict(entries=[dict(
                        name='shared', kind='direct_control_entry', mode='arm',
                        offset=4, exported=False, seed_sources=['direct_branch_state'])])))
            }
            index = NativeHelperIndex({('lib', name) for name in packets}, packets)
            self.assertEqual(index.owners('lib', 'root'), ('helper', 'root'))

    def test_shared_continuation_requires_unique_decoded_same_isa_nonpublic_entry(self):
        import copy
        entry = dict(name='shared', kind='direct_control_entry', mode='arm',
                     offset=4, exported=False, seed_sources=['direct_branch_state'])
        for change in (dict(mode='thumb'), dict(offset=8), dict(exported=True),
                       dict(kind='primary_function_entry'), dict(seed_sources=[])):
            packets = {
                'root': dict(symbol='Root', source_isa='arm', instructions=[ins(0, 'b', 'shared', ('pc',))]),
                'helper': dict(symbol='Helper', source_isa='arm', instructions=[ins(4, 'pop', writes=('pc',))],
                    extraction_evidence=dict(ownership=dict(entries=[dict(entry, **change)])))
            }
            index = NativeHelperIndex({('lib', name) for name in packets}, packets)
            self.assertEqual(index.owners('lib', 'root'), ('root',))
        packets['helper']['extraction_evidence']['ownership']['entries'] = [entry]
        packets['alias'] = copy.deepcopy(packets['helper'])
        packets['alias']['symbol'] = 'Alias'
        index = NativeHelperIndex({('lib', name) for name in packets}, packets)
        self.assertEqual(index.owners('lib', 'root'), ('root',))

    def test_helpers_with_known_unadmitted_executable_calls_remain_opaque(self):
        from tests.test_sr_guest_optimizations import assemble_arm
        root_address, helper_address, target = 0x10000000, 0x10001000, 0x10002100
        root_code = assemble_arm(['ldr r4, 2f', '1: blx r4', 'cmp r0, #0',
                                  'bne 1b', 'bx lr', f'2: .word {helper_address}'])
        helper_code = assemble_arm(['ldr r4, 1f', 'blx r4', 'bx lr', f'1: .word {target}'])
        root = dict(symbol='Root', source_isa='arm', instructions=[
            ins(0,'ldr',writes=('r4',)), ins(4,'blx',writes=('lr','pc')),
            ins(8,'cmp'), ins(12,'bne','.Lsrc_0004',writes=('pc',)),
            ins(16,'bx',writes=('pc',))])
        helper = dict(symbol='Helper', source_isa='arm', instructions=[
            ins(0,'ldr',writes=('r4',)), ins(4,'blx',writes=('lr','pc')),
            ins(8,'bx',writes=('pc',))])
        candidates = {('lib','root'):SimpleNamespace(entry=root_address,code_size=len(root_code)),
            ('lib','helper'):SimpleNamespace(entry=helper_address,code_size=len(helper_code))}
        contents = {root_address:root_code+bytes(4096-len(root_code)),
                    helper_address:helper_code+bytes(4096-len(helper_code))}
        base_keys = frozenset({(root_address,1), (helper_address,1)})
        for admitted, executable in ((False,True), (True,True), (False,False)):
            with self.subTest(admitted=admitted,executable=executable):
                index = NativeHelperIndex(candidates, {'root':root,'helper':helper},
                    candidates=candidates, contents=contents,
                    boundary_keys=base_keys | ({(target,1)} if admitted else set()),
                    executable_pages={target & ~4095} if executable else set())
                self.assertEqual(index.owners('lib','root'),
                    ('root',) if executable and not admitted else ('helper','root'))
                if executable and not admitted:
                    self.assertEqual(index.unadmitted_helpers,{('lib','helper')})
                    # A qualified root is never silently removed from the
                    # cohort merely because it fails helper admission.
                    with self.assertRaisesRegex(InputError,'unadmitted executable call target'):
                        index.owners('lib','helper')
                else:
                    self.assertEqual(index.unadmitted_helpers,set())
        with self.assertRaisesRegex(InputError,'must be paired'):
            NativeHelperIndex(candidates, {'root':root,'helper':helper},
                candidates=candidates, contents=contents, boundary_keys=base_keys)

    def test_changed_roots_compose_unchanged_helpers_without_promoting_or_admitting_unwind_owners(self):
        packets = {'root': loop('Root', 'Helper'),
                   'helper': loop('Helper', 'Unwind'),
                   'unwind': loop('Unwind', 'Root')}
        candidates = {('lib', owner): SimpleNamespace(entry=4096+i*64, code_size=16)
                      for i, owner in enumerate(packets)}
        maps = {'lib': SimpleNamespace(
            mapped_pc_values={owner: (candidate.entry,)
                              for (_, owner), candidate in candidates.items()},
            transfers={'unwind': (SimpleNamespace(transfer='resume'),)})}
        qualified = {('lib', 'root')}
        eligible = helper_eligibility(qualified, candidates, maps, include_unchanged=True)
        self.assertEqual(eligible, {('lib', 'root'), ('lib', 'helper')})
        index = NativeHelperIndex(eligible, packets)
        self.assertEqual(index.owners('lib', 'root'), ('helper', 'root'))
        self.assertEqual(qualified, {('lib', 'root')})
        # A sampled/S-tier plan cannot authorize arbitrary unchanged owners.
        eligible = helper_eligibility(qualified, candidates, maps)
        self.assertEqual(NativeHelperIndex(eligible, packets).owners('lib', 'root'), ('root',))
        for invalid in ({}, {'lib': SimpleNamespace(mapped_pc_values={}, transfers={})}):
            with self.assertRaisesRegex(InputError, 'complete owner map'):
                helper_eligibility(qualified, candidates, invalid, include_unchanged=True)
        with self.assertRaisesRegex(InputError, 'live unwind'):
            helper_eligibility({('lib', 'unwind')}, candidates, maps, include_unchanged=True)
        with self.assertRaisesRegex(InputError, 'outside candidates'):
            helper_eligibility({('lib', 'missing')}, candidates, maps, include_unchanged=True)

    def test_register_and_source_proved_calls_participate_in_cycles(self):
        for offset in (0, 24, 400):
            packet = loop('root', 'helper', offset)
            packet['instructions'][0]['operands'] = [dict(type='register', name='r6')]
            packet['instructions'][0]['mnemonic'] = 'blx'
            self.assertEqual(cyclic_call_offsets(packet), {offset})
            self.assertEqual(cyclic_call_labels(packet), set())
            packet['instructions'][0]['mnemonic'] = 'ldr'
            self.assertEqual(cyclic_call_offsets(packet), set())
            self.assertEqual(cyclic_call_offsets(packet, {offset}), {offset})

    def test_snapshot_loaded_helpers_require_same_library_unique_qualified_entry(self):
        packets = {'a': loop('A', 'external'), 'b': loop('B', 'external'),
                   'c': dict(symbol='C', instructions=[ins(0, 'bx', writes=('pc',))])}
        candidates = {(lib, owner): SimpleNamespace(entry=entry, code_size=16)
            for lib, owner, entry in (('lib', 'a', 4096), ('lib', 'b', 8192),
                                      ('other', 'c', 12288))}
        for packet in packets.values():
            packet['source_isa'] = 'arm'
        with patch('armport.sr_native_helpers.baseline_loaded_entries', return_value={8192,12288,16384}):
            index = NativeHelperIndex(candidates, packets, candidates=candidates, contents={})
        self.assertEqual(index.owners('lib', 'a'), ('a', 'b'))
        self.assertEqual(index.owners('other', 'c'), ('c',))
        with self.assertRaises(InputError):
            NativeHelperIndex(candidates, packets, candidates=candidates)

    def test_decoded_got_loads_recover_helpers_without_assuming_call_effects(self):
        from tests.test_sr_guest_optimizations import assemble_arm
        for saved, displacement in (('r6', 64), ('r9', 128)):
            code = assemble_arm(['ldr r8, 2f', f'ldr {saved}, [r8, #{displacement}]',
                f'1: blx {saved}', 'cmp r0, #0', 'bne 1b', 'bx lr',
                '2: .word 0x20000000'])
            page = code + bytes(4096-len(code))
            got = bytearray(4096)
            got[displacement:displacement+4] = (0x30000000).to_bytes(4, 'little')
            packet = dict(source_isa='arm', instructions=[dict(offset=i*4, size=4,
                mnemonic=m, registers_written=w, operands=[]) for i,m,w in (
                (0,'ldr',['r8']), (1,'ldr',[saved]), (2,'blx',['lr','pc']),
                (3,'cmp',[]), (4,'bne',['pc']), (5,'bx',['pc']))])
            packet['instructions'][4]['operands'] = [dict(type='target',label='.Lsrc_0008')]
            candidate = SimpleNamespace(entry=0x10000000, code_size=len(code))
            contents = {candidate.entry:page, 0x20000000:bytes(got)}
            self.assertIn(0x30000000, baseline_loaded_entries(packet,candidate,contents))
            helper = dict(source_isa='arm',symbol='helper',instructions=[ins(0,'bx',writes=('pc',))])
            candidates = {('lib','root'):candidate,
                          ('lib','helper'):SimpleNamespace(entry=0x30000000,code_size=4)}
            index = NativeHelperIndex(candidates, {'root':packet,'helper':helper},
                                      candidates=candidates,contents=contents)
            self.assertEqual(index.owners('lib','root'), ('helper','root'))
            self.assertNotIn(0x30000000, baseline_loaded_entries(packet,candidate,{candidate.entry:page}))
            packet['source_isa'] = 'thumb'
            self.assertEqual(baseline_loaded_entries(packet,candidate,contents), set())

    def test_snapshot_target_with_multiple_eligible_owners_stays_opaque(self):
        packets = {'root':loop('Root', 'external'),
                   'left':dict(symbol='Left', instructions=[ins(0,'bx',writes=('pc',))]),
                   'right':dict(symbol='Right', instructions=[ins(0,'bx',writes=('pc',))])}
        for packet in packets.values():
            packet['source_isa'] = 'arm'
        candidates = {('lib',name):SimpleNamespace(entry=4096 if name == 'root' else 8192,
                                                  code_size=16) for name in packets}
        with patch('armport.sr_native_helpers.baseline_loaded_entries', return_value={8192}):
            index = NativeHelperIndex(candidates, packets, candidates=candidates, contents={})
        self.assertEqual(index.owners('lib','root'), ('root',))

    def test_loop_carried_got_calls_load_pc_without_folding_translation(self):
        from tests.test_sr_guest_optimizations import assemble_arm
        from armport.sr_image_constants import fold_function
        for base, offset, displacement in (('r6', 'r9', 64), ('r8', 'r11', 128),
                                            ('r0', 'r1', 64)):
            code = assemble_arm([f'ldr {base}, 2f', f'mov {offset}, #{displacement}',
                '1: mov lr, pc', f'ldr pc, [{base}, {offset}]',
                'cmp r0, #0', 'bne 1b', 'bx lr', '2: .word 0x20000000'])
            got = bytearray(4096)
            got[displacement:displacement+4] = (0x21000000).to_bytes(4, 'little')
            packet = dict(source_isa='arm', symbol='root', instructions=[
                dict(offset=i*4, size=4, mnemonic=m, registers_written=w, operands=[])
                for i, m, w in ((0,'ldr',[base]), (1,'mov',[offset]),
                    (2,'mov',['lr']), (3,'ldr',['pc']), (4,'cmp',[]),
                    (5,'bne',['pc']), (6,'bx',['pc']))])
            packet['instructions'][5]['operands'] = [dict(type='target', label='.Lsrc_0008')]
            packet['extraction_evidence'] = dict(direct_call_idioms=[dict(
                kind='a32_mov_lr_pc_indirect_load_call', producer_instruction_offset=8,
                branch_instruction_offset=12, return_instruction_offset=16)])
            candidate = SimpleNamespace(entry=0x10000000, code_size=len(code))
            contents = {candidate.entry: code+bytes(4096-len(code)), 0x20000000: bytes(got)}
            targets = baseline_loaded_entries(packet, candidate, contents)
            # Caller-saved facts do not survive the loop's return edge.
            self.assertEqual(0x21000000 in targets, base != 'r0')
            self.assertNotIn(0x21000000, baseline_loaded_entries(packet, candidate,
                {candidate.entry: contents[candidate.entry]}))
            helper = dict(symbol='helper', source_isa='arm',
                          instructions=[ins(0, 'bx', writes=('pc',))])
            candidates = {('lib','root'):candidate,
                ('lib','helper'):SimpleNamespace(entry=0x21000000, code_size=4)}
            index = NativeHelperIndex(candidates, {'root':packet, 'helper':helper},
                candidates=candidates, contents=contents)
            self.assertEqual(index.owners('lib','root'),
                             ('helper','root') if base != 'r0' else ('root',))
            # A PC load without a source-proved return edge must not invent a
            # cyclic call or authorize helpers just because its image word fits.
            unproved = dict(packet, extraction_evidence={})
            index = NativeHelperIndex(candidates, {'root':unproved, 'helper':helper},
                candidates=candidates, contents=contents)
            self.assertEqual(index.owners('lib','root'), ('root',))
            function = SimpleNamespace(pcs=[SimpleNamespace(rva=candidate.entry+i*4,
                isa='A32', size=4, encoding=code[4*i:4*i+4], it_cond=None) for i in range(7)],
                indirect_call_idioms={candidate.entry+12}, call_branches=set(), jump_tables={})
            resolver = SimpleNamespace(library=SimpleNamespace(image_base=0))
            def read(address, size, signed=False):
                page = contents.get(address & ~4095)
                offset = address & 4095
                return (int.from_bytes(page[offset:offset+size], 'little', signed=signed)
                        if page is not None and offset+size <= len(page) else None)
            words = SimpleNamespace(read=read)
            folds, _, _ = fold_function(function, resolver, words, entries={function.pcs[0].rva})
            self.assertEqual(folds[0].value, 0x20000000)
            self.assertNotIn(3, folds)

    def test_snapshot_discovery_ignores_unrelated_loads_and_acyclic_calls(self):
        from tests.test_sr_guest_optimizations import assemble_arm
        code = assemble_arm(['ldr r8, 2f', 'ldr r7, [r8]', 'ldr r6, [r8, #4]',
            'mov lr, pc', 'ldr pc, [r8, #8]', '1: blx r6',
            'cmp r0, #0', 'bne 1b', 'bx lr', '2: .word 0x20000000'])
        packet = dict(source_isa='arm', instructions=[ins(i*4, m, writes=w)
            for i, m, w in ((0,'ldr',['r8']), (1,'ldr',['r7']), (2,'ldr',['r6']),
                (3,'mov',['lr']), (4,'ldr',['pc']), (5,'blx',['lr','pc']),
                (6,'cmp',[]), (7,'bne',['pc']), (8,'bx',['pc']))],
            extraction_evidence=dict(direct_call_idioms=[dict(
                kind='a32_mov_lr_pc_indirect_load_call', producer_instruction_offset=12,
                branch_instruction_offset=16, return_instruction_offset=20)]))
        packet['instructions'][7]['operands'] = [dict(type='target', label='.Lsrc_0014')]
        got = b''.join(n.to_bytes(4, 'little') for n in (0x21000000, 0x21001000, 0x21002000))
        candidate = SimpleNamespace(entry=0x10000000, code_size=len(code))
        contents = {candidate.entry:code+bytes(4096-len(code)),
                    0x20000000:got+bytes(4096-len(got))}
        self.assertEqual(baseline_loaded_entries(packet, candidate, contents), {0x21001000})

    def test_selects_semantic_cycles_independent_of_offsets_and_predicates(self):
        for shift in (0, 16, 400):
            packet = loop('root', 'helper', shift)
            self.assertEqual(cyclic_call_labels(packet), frozenset({'helper'}))
            packet['instructions'][0]['mnemonic'] = 'blxeq.w'
            self.assertEqual(cyclic_call_labels(packet), frozenset({'helper'}))
            packet['instructions'][2]['mnemonic'] = 'cbnz'
            self.assertEqual(cyclic_call_labels(packet), frozenset({'helper'}))

    def test_acyclic_import_unknown_and_nonlink_near_misses_remain_opaque(self):
        packets = {'root': loop('root', 'unknown'), 'helper': loop('helper', 'malloc')}
        index = NativeHelperIndex((('lib', owner) for owner in packets), packets)
        self.assertEqual(index.owners('lib', 'root'), ('root',))
        self.assertEqual(index.owners('lib', 'helper'), ('helper',))
        packet = dict(instructions=[ins(0, 'bl', 'helper'), ins(4, 'bx', writes=('pc',))])
        self.assertEqual(cyclic_call_labels(packet), frozenset())
        packet = loop('root', 'helper')
        packet['instructions'][0]['mnemonic'] = 'ble'
        self.assertEqual(cyclic_call_labels(packet), frozenset())

    def test_nested_cycles_recursion_deterministic_and_qualified_only(self):
        packets = {'a': loop('A', 'B'), 'b': loop('B', 'A'), 'c': loop('C', 'A')}
        index = NativeHelperIndex((('lib', 'a'), ('lib', 'b')), packets)
        self.assertEqual(index.owners('lib', 'a'), ('a', 'b'))
        self.assertEqual(index.owners('lib', 'b'), ('a', 'b'))
        with self.assertRaises(InputError):
            index.owners('lib', 'c')
        index = NativeHelperIndex((('lib', 'a'), ('other', 'b')), packets)
        self.assertEqual(index.owners('lib', 'a'), ('a',))

    def test_ambiguous_symbols_invalid_cfg_and_oversize_closure_fail_closed(self):
        with self.assertRaises(InputError):
            NativeHelperIndex((('lib', 'a'), ('lib', 'b')), {'a':loop('X','X'), 'b':loop('X','X')})
        packet = loop('A', 'B')
        packet['instructions'][2]['operands'][0]['label'] = '.Lsrc_0002'
        with self.assertRaises(InputError):
            cyclic_call_labels(packet)
        packets = {str(i):loop(f'S{i}', f'S{i+1}') for i in range(MAX_NATIVE_OWNERS+1)}
        index = NativeHelperIndex((('lib', owner) for owner in packets), packets)
        with self.assertRaises(InputError):
            index.owners('lib', '0')
        last = str(MAX_NATIVE_OWNERS)
        self.assertEqual(index.owners('lib', last), (last,))

    def test_iterative_cfg_handles_large_linear_input(self):
        packet = dict(instructions=[ins(i*4, 'mov') for i in range(20000)])
        self.assertEqual(cyclic_call_labels(packet), frozenset())
