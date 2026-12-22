from __future__ import annotations

import gzip
import contextlib
import struct
from dataclasses import replace
import io
import json
import os
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from argparse import Namespace
from unittest.mock import patch

from armport.sr_b3 import (
    SrSourceInterceptIndex,
    SrTargetTransfer,
    source_call_returns,
    plan_function_stack, STACK_LOW, STACK_HIGH,
    build_source_intercept_index,
    load_target_boundaries,
    load_target_pc_map,
    source_fault_alignments,
    load_target_references,
    load_target_transfers,
)
from armport.sr_function_abi import (
    SR_FUNCTION_INTERCEPT_FUNCTION, SR_FUNCTION_INTERCEPT_IMPORT, SR_FUNCTION_INTERCEPT_SVC,
)
from armport.sr_verify_fn import load_function_candidates
from armport.errors import InputError
from tools.sr_function_pilot_run import execute_remote_batches, summarize_scope
from tools import sr_function_pilot_run as pilot_runner
from tools import sr_function_alignment_canary as alignment_runner


class SrSelfEntryTests(unittest.TestCase):
    def _bindings(self, input_contract):
        from types import SimpleNamespace
        entry = SimpleNamespace(host_address=0x4000, guest_address=0x10a383ac, isa=1)
        image = SimpleNamespace(configure=lambda *a, **k: None,
            primary_by_function={'f': SimpleNamespace(symbol='f', host_address=0x4000)},
            entries_by_function={'f': (entry,)})
        context = {'native_reference_index': {('lib', 'f'): {}}, 'candidates': {('lib', 'f'): None},
                   'packets': {'f': None}, 'target_boundaries': {'lib': ()},
                   'target_maps': {'lib': SimpleNamespace(transfers={})},
                   'input_contract': input_contract}
        with patch.object(pilot_runner, 'target_bindings', return_value=(None, ())):
            return pilot_runner.composed_target_bindings(
                context, image, 'lib', 'f', ('f',), (), None, None)

    def test_tested_function_entry_resolves_natively_for_recursion(self) -> None:
        _, _, entries = self._bindings({'self_entry_policy': pilot_runner.SELF_ENTRY_POLICY})
        self.assertEqual([(e.guest_address, e.isa) for e in entries], [(0x10a383ac, 1)])

    def test_without_policy_no_native_entries(self) -> None:
        self.assertEqual(self._bindings({})[2], ())


class SrB3PreparationTests(unittest.TestCase):
    def test_coverage_snapshot_budget_charges_writable_bytes_and_final_snapshot(self):
        mib = 1024**2
        pages = (
            SimpleNamespace(byte_count=4 * mib, permissions=3, guard=False),
            SimpleNamespace(byte_count=2 * mib, permissions=1, guard=False),
            SimpleNamespace(byte_count=8 * mib, permissions=3, guard=True),
        )
        budget = pilot_runner.coverage_snapshot_event_limit
        self.assertEqual(budget(pages, 32768, 64), (15, 4 * mib))
        self.assertEqual(budget(pages, 4, 64), (4, 4 * mib))
        self.assertEqual(budget(pages[1:], 32768, 64), (32768, 0))
        with self.assertRaisesRegex(InputError, 'scan the writable fixture twice'):
            budget(pages, 32768, 7)
        for invalid in (0, True, 3.5):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(InputError, 'positive MiB'):
                budget(pages, 32768, invalid)

    def test_entry_r0_sized_stack_follows_registers_frame_slots_and_paths(self):
        def reg(name, **shift):
            return dict(type='register', name=name, **shift)

        def imm(value):
            return dict(type='immediate', value=value)

        def mem(base, displacement=0):
            return dict(type='memory', base=base, displacement=displacement, index=None)

        def ins(offset, mnemonic, *operands, writes=()):
            return dict(offset=offset, mnemonic=mnemonic, operands=operands, registers_written=writes)

        def sized(*body):
            return pilot_runner.entry_r0_sized_stack({'instructions': tuple(
                ins(index * 4, *item[:-1], writes=item[-1]) for index, item in enumerate(body))})

        prologue = (('push', reg('r4'), reg('fp'), reg('lr'), ('sp',)),
                    ('add', reg('fp'), reg('sp'), imm(8), ('fp',)),
                    ('sub', reg('sp'), reg('sp'), imm(0x2c), ('sp',)))
        epilogue = (('sub', reg('sp'), reg('fp'), imm(8), ('sp',)),
                    ('pop', reg('r4'), reg('fp'), reg('pc'), ('sp', 'r4', 'fp', 'pc')))
        # hidden_39d1b582a901: the count is spilled, reloaded and scaled.
        spilled = (('str', reg('r0'), mem('fp', -0x58), ()),
                   ('ldr', reg('ip'), mem('fp', -0x58), ('ip',)),
                   ('bl', dict(type='target', label='memset'), ('r0', 'r1', 'r2', 'r3', 'ip', 'lr')),
                   ('ldr', reg('ip'), mem('fp', -0x58), ('ip',)),
                   ('lsl', reg('r1'), reg('ip', shift_type=2, shift_value=1), ('r1',)),
                   ('add', reg('r1'), reg('r1'), imm(14), ('r1',)),
                   ('bic', reg('r1'), reg('r1'), imm(7), ('r1',)),
                   ('sub', reg('sp'), reg('sp'), reg('r1'), ('sp',)))
        self.assertTrue(sized(*prologue, *spilled, *epilogue))
        # hidden_e2b68f895272: a callee-saved copy scaled by a shifted operand.
        self.assertTrue(sized(*prologue, ('mov', reg('r7'), reg('r0'), ('r7',)),
                              ('rsb', reg('r2'), reg('r7'), reg('r7', shift_type=2, shift_value=8), ('r2',)),
                              ('sub', reg('sp'), reg('sp'), reg('r2'), ('sp',)), *epilogue))
        clobbered = list(spilled)
        clobbered[0] = ('str', reg('r1'), mem('fp', -0x58), ())
        for near_miss in (
            clobbered,  # r1 is already bounded
            [spilled[2], ('lsl', reg('r1'), reg('r0', shift_type=2, shift_value=1), ('r1',)), spilled[-1]],
            [('umull', reg('r0'), reg('r3'), reg('r3'), reg('r2'), ('r0', 'r3')),
             ('sub', reg('sp'), reg('sp'), reg('r0'), ('sp',))],
            [('str', reg('r0'), mem('fp', -0x58), ()), ('ldr', reg('r3'), mem('fp', -0x54), ('r3',)),
             ('sub', reg('sp'), reg('sp'), reg('r3'), ('sp',))],
            [('mov', reg('r3'), reg('r0'), ('r3',)), ('sub', reg('sp'), reg('sp'), imm(16), ('sp',))],
        ):
            with self.subTest(near_miss=near_miss[0]):
                self.assertFalse(sized(*prologue, *near_miss, *epilogue))
        # A conditional overwrite keeps r0 as a possible origin; a branch
        # around the copy joins both paths.
        self.assertTrue(sized(('movne', reg('r3'), imm(4), ('r3',)), ('moveq', reg('r3'), reg('r0'), ('r3',)),
                              ('sub', reg('sp'), reg('sp'), reg('r3'), ('sp',))))
        self.assertTrue(sized(('mov', reg('r3'), imm(4), ('r3',)),
                              ('beq', dict(type='target', label='.Lsrc_000c'), ()),
                              ('mov', reg('r3'), reg('r0'), ('r3',)),
                              ('sub', reg('sp'), reg('sp'), reg('r3'), ('sp',))))
        self.assertFalse(sized(('mov', reg('r3'), imm(4), ('r3',)),
                               ('b', dict(type='target', label='.Lsrc_000c'), ()),
                               ('mov', reg('r3'), reg('r0'), ('r3',)),
                               ('sub', reg('sp'), reg('sp'), reg('r3'), ('sp',))))

    def test_entry_adapter_batch_enters_through_a32_copy_page(self):
        from armport.sr_function_abi import (
            SR_FUNCTION_ENTRY_ADAPTER_ADDRESS, SR_FUNCTION_INTERCEPT_SENTINEL,
            SrFunctionIntercept, SrFunctionPage,
        )
        from armport.sr_verify_fn import SrFunctionBatch, encode_function_batch
        code = SrFunctionPage(0x1400_1000, bytes(4096), permissions=5)
        batch = SrFunctionBatch(
            function_id=1, function_entry=0x1400_1001, function_low=0x1400_1000, function_high=0x1400_1008,
            return_sentinel=0x10000, vector_seed=1, first_vector_index=0, vector_count=1,
            pages=(SrFunctionPage(0x10000, bytes(4096), permissions=5), code,
                   SrFunctionPage(0x1801_0000, None, size=4096), SrFunctionPage(0x2800_0000, None, size=4096)),
            intercepts=(SrFunctionIntercept(0x10000, 1, SR_FUNCTION_INTERCEPT_SENTINEL, 0x10000),),
            call_returns=(), stack_low=0x1801_0000, stack_high=0x1801_1000,
            heap_low=0x2800_0000, heap_high=0x2800_1000, input_profile='bounded-arguments-v1')
        plain = encode_function_batch(batch)
        adapted = encode_function_batch(replace(batch, entry_argument_adapter=True))
        header, adapted_header = struct.unpack_from('<16I', plain), struct.unpack_from('<16I', adapted)
        self.assertEqual(header[8:11], (0x1400_1001, 0x1400_1000, 0x1400_1008))
        self.assertEqual(adapted_header[8:11], (SR_FUNCTION_ENTRY_ADAPTER_ADDRESS, 0x1400_1000,
                                                SR_FUNCTION_ENTRY_ADAPTER_ADDRESS + 12))
        self.assertEqual((header[13], adapted_header[13]), (4, 5))
        rows = [struct.unpack_from('<4I', adapted, 128 + 16 * index) for index in range(5)]
        self.assertEqual([row[0] for row in rows], [0x10000, 0x1400_1000, 0x1801_0000, 0x2800_0000,
                                                    SR_FUNCTION_ENTRY_ADAPTER_ADDRESS])
        self.assertEqual(rows[4][2], 5)
        self.assertEqual(struct.unpack_from('<3I', adapted, rows[4][3]), (0xE1A00001, 0xE51FF004, 0x1400_1001))
        self.assertEqual(plain, encode_function_batch(batch))
        with self.assertRaisesRegex(InputError, 'adapter page is not free'):
            replace(batch, entry_argument_adapter=True,
                    pages=(*batch.pages, SrFunctionPage(0x2BFF_D000, None, size=8192)))

    def test_copy_range_fixture_selects_from_the_source_loop_shape(self):
        def reg(name):
            return dict(type='register', name=name)

        def target(label):
            return dict(type='target', label=label)

        def instruction(offset, mnemonic, *operands, writes=()):
            return dict(offset=offset, mnemonic=mnemonic, operands=operands,
                        registers_written=writes)

        sequence = (
            instruction(12, 'bl', target('__aeabi_memcpy')),
            instruction(16, 'add', reg('r7'), reg('r7'), reg('r6'), writes=('r7',)),
            instruction(20, 'cmp', reg('fp'), reg('r7'), writes=('cpsr',)),
            instruction(24, 'nop'),
            instruction(28, 'bne', target('.Lsrc_000c')),
        )
        policy = pilot_runner.RANGE_MIXED_INPUT_POLICY
        select = pilot_runner.function_input_policy
        self.assertEqual(select(policy, {'instructions': sequence}), 'bounded-arguments-v1')
        immediate = instruction(16, 'add', reg('r7'), reg('r7'),
                                dict(type='immediate', value=72), writes=('r7',))
        self.assertEqual(select(policy, {'instructions': (sequence[0], immediate, *sequence[2:])}),
                         'bounded-arguments-v1')
        for near_miss in (
            (instruction(12, 'bl', target('opaque_call')), *sequence[1:]),
            (*sequence[:-1], instruction(28, 'blo', target('.Lsrc_000c'))),
            (*sequence[:3], instruction(24, 'tst', reg('r0'), reg('r0'), writes=('cpsr',)), sequence[4]),
            (*sequence[:3], instruction(24, 'mov', reg('r11'), reg('r0'), writes=('r11',)), sequence[4]),
        ):
            self.assertEqual(select(policy, {'instructions': near_miss}), 'mixed-arguments-v1')
        self.assertEqual(select(pilot_runner.FP_MIXED_INPUT_POLICY, {'instructions': sequence}),
                         'mixed-arguments-v1')

    def test_loaded_bound_call_loop_uses_bounded_fixture(self):
        def reg(name):
            return dict(type='register', name=name)

        def target(label):
            return dict(type='target', label=label)

        def instruction(offset, mnemonic, *operands, writes=()):
            return dict(offset=offset, mnemonic=mnemonic, operands=operands,
                        registers_written=writes)

        sequence = (
            instruction(32, 'mov', reg('r0'), reg('r4'), writes=('r0',)),
            instruction(36, 'bl', target('free')),
            instruction(40, 'ldr.w', reg('r2'), dict(type='memory', base='r6'), writes=('r2',)),
            instruction(44, 'cmp', reg('r2'), reg('r4'), writes=('cpsr',)),
            instruction(48, 'mov', reg('r4'), reg('r1'), writes=('r4',)),
            instruction(52, 'bgt.w', target('.Lsrc_0020')),
        )
        policy = pilot_runner.LOOP_MIXED_INPUT_POLICY
        select = pilot_runner.function_input_policy
        self.assertEqual(select(policy, {'instructions': sequence}), 'bounded-arguments-v1')
        for near_miss in (
            (sequence[0], *sequence[2:]),
            (*sequence[:3], instruction(42, 'mov', reg('r2'), reg('r3'), writes=('r2',)), *sequence[3:]),
            (*sequence[:-1], instruction(52, 'bgt', target('.Lsrc_0038'))),
            (*sequence[:2], instruction(40, 'ldr', reg('r2'), dict(type='memory', base='pc'),
                                        writes=('r2',)), *sequence[3:]),
        ):
            self.assertEqual(select(policy, {'instructions': near_miss}), 'mixed-arguments-v1')
        self.assertEqual(select(pilot_runner.RANGE_MIXED_INPUT_POLICY, {'instructions': sequence}),
                         'mixed-arguments-v1')

    def test_coverage_variants_preserve_relocated_words(self):
        from armport.sr_function_abi import SrFunctionPage
        base = 0x14000000
        pages = (SrFunctionPage(base, b'x' * 4096),
                 SrFunctionPage(base + 4096, b'y' * 4096))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'sr-c2-summary.json').write_text(json.dumps({
                'images': [{'library': 'lib.so', 'guest_base': base}]}))
            with gzip.open(root/'lib.so.relocations.jsonl.gz', 'wt') as audit:
                audit.write(json.dumps({'library': 'lib.so', 'offset': 4094}) + '\n')
            slices = pilot_runner.prelinked_relocation_slices(root)
        variants = pilot_runner.coverage_variant_pages
        self.assertIs(variants(pages, base, 0, slices), pages)
        self.assertEqual(variants(pages, base, 1, slices)[0].contents, bytes(4094) + b'xx')
        self.assertEqual(variants(pages, base, 2, slices)[1].contents, b'yy' + bytes(4094))

    def test_coverage_allowance_requires_fixed_counter_and_straight_line_loop(self):
        def reg(name):
            return dict(type='register', name=name)

        def imm(value):
            return dict(type='immediate', value=value)

        def target(label):
            return dict(type='target', label=label)

        def op(offset, mnemonic, *operands, writes=()):
            return dict(offset=offset, mnemonic=mnemonic, operands=operands,
                        registers_written=writes)

        loop = [op(0, 'mov', reg('r4'), imm(2), writes=('r4',)),
                op(4, 'b', target('.Lsrc_000c'), writes=('pc',)),
                op(8, 'bl', target('cos'), writes=('pc', 'lr')),
                op(12, 'add', reg('r4'), reg('r4'), imm(1), writes=('r4',)),
                op(16, 'cmp', reg('r4'), imm(4096), writes=('cpsr',)),
                op(20, 'bne', target('.Lsrc_0008'), writes=('pc',)),
                op(24, 'bx', reg('lr'), writes=('pc',))]
        exits = {'control_exit_summary': {'return_instruction_offsets': [24]}}

        def allowance(instructions):
            return pilot_runner.fixed_call_loop_events(dict(
                instructions=instructions, extraction_evidence=exits))

        self.assertEqual(allowance(loop), 4095)
        for index, near_miss in (
            (1, op(4, 'b', target('.Lsrc_0010'), writes=('pc',))),
            (2, op(8, 'blx', reg('r0'), writes=('pc', 'lr'))),
            (3, op(12, 'addeq', reg('r4'), reg('r4'), imm(1), writes=('r4',))),
            (4, op(16, 'cmp', reg('r4'), reg('r5'), writes=('cpsr',))),
        ):
            self.assertEqual(allowance([*loop[:index], near_miss, *loop[index+1:]]), 0)

    def test_packet_string_sharing_preserves_content_and_container_ownership(self):
        from armport.sr_b3 import packet_index
        instruction = dict(mnemonic='load_shared_value', operands=[
            dict(type='register', name='r11')], registers_written=['r11'])
        records = [dict(function_id='owner_%d' % n, instructions=[instruction],
                        assembly='unique assembly %d' % n) for n in range(2)]
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'packets.jsonl'
            path.write_text(''.join(json.dumps(r)+'\n' for r in records))
            by_path = {}
            loaded = packet_index((path,), by_path=by_path)
        self.assertEqual(list(loaded.values()), records)
        self.assertEqual(by_path[path], tuple(loaded.values()))
        left, right = (r['instructions'][0] for r in loaded.values())
        self.assertIs(left['mnemonic'], right['mnemonic'])
        self.assertIs(next(iter(left)), next(iter(right)))
        self.assertIsNot(left, right)
        self.assertIsNot(left['operands'], right['operands'])
        left['operands'][0]['name'] = 'changed'
        self.assertEqual(right['operands'][0]['name'], 'r11')

    def test_shipped_product_bindings_require_the_complete_static_library_set(self):
        libraries = {'libMBExpMobile.so', 'libfmodex.so'}
        valid = ['libMBExpMobile.so=/build/mb.so', 'libfmodex.so=/build/fm.so']
        self.assertEqual(set(pilot_runner.shipped_product_paths(valid, libraries)), libraries)
        self.assertEqual(pilot_runner.shipped_product_paths([], libraries), {})
        for values in (valid[:1], valid+valid[:1], ['=missing'], ['libMBExpMobile.so='],
                       valid+['libsr_guest_support.so=/build/support.so']):
            with self.subTest(values=len(values)), self.assertRaises(InputError):
                pilot_runner.shipped_product_paths(values, libraries)

    def test_source_reproduced_resource_input_is_preserved_but_never_promoted(self):
        from unittest.mock import Mock
        from armport.sr_coverage_fn import SrCoverageUnavailable
        batch = SimpleNamespace(vector_count=1,vector_seed=55,first_vector_index=7,writable_page_variant=0)
        encoded = bytes(128)+b'exact-input'
        for status in (5,6):
            result = SimpleNamespace(status=status,vector_runs=0,failure_vector_index=7)
            client = Mock();client.execute.return_value = result,False,1.5
            with tempfile.TemporaryDirectory() as raw:
                output = Path(raw)
                rejected = pilot_runner.screen_coverage_resource_input(result,batch,encoded,
                    output,{},client,attempt=2)
                self.assertEqual(rejected,SrCoverageUnavailable(status))
                from armport.sr_coverage_fn import load_retained_coverage_input
                self.assertEqual(load_retained_coverage_input(output/'coverage-rejections/b00002.json'),encoded)
                record = json.loads((output/'coverage-rejections/b00002.json').read_text())
                self.assertEqual(record['exact_pcs_promoted'],0)
                self.assertEqual(record['decision'],'REJECTED_INPUT')
                self.assertFalse((output/'failure-coverage.json').exists())
            self.assertTrue(client.execute.call_args.kwargs['force_fresh'])

    def test_cutoff_requires_one_vector_cut_off_with_a_recorded_prefix(self):
        batch = SimpleNamespace(vector_count=1, first_vector_index=7)
        good = dict(status=6, vector_runs=0, failure_vector_index=7, partial_events=(object(),))
        self.assertTrue(pilot_runner.is_cutoff(SimpleNamespace(**good), batch))
        for change in (dict(status=0), dict(status=5), dict(vector_runs=1),
                       dict(failure_vector_index=8), dict(partial_events=())):
            with self.subTest(change=change):
                self.assertFalse(pilot_runner.is_cutoff(SimpleNamespace(**{**good, **change}), batch))
        self.assertFalse(pilot_runner.is_cutoff(SimpleNamespace(**good),
                                                SimpleNamespace(vector_count=2, first_vector_index=7)))

    def test_endless_inputs_retry_the_seeded_fixture_only_after_the_bounded_one(self):
        retry = pilot_runner.endless_retry_profile
        self.assertEqual(retry('bounded-arguments-v1', False), 'seeded')
        # An r0-sized stack fits only the bounded fixture; mixed includes both.
        self.assertIsNone(retry('bounded-arguments-v1', True))
        self.assertIsNone(retry('mixed-arguments-v1', False))
        self.assertIsNone(retry('seeded', False))

    def test_endless_event_limit_keeps_every_event_before_the_silent_loop(self):
        for events in (0, 1, 2, 3, 4, 5, 8, 9, 100, 4096, 5000):
            for maximum in (1, 2, 7, 64, 4096):
                probes = []

                def reaches(limit):
                    self.assertTrue(1 <= limit <= maximum)
                    probes.append(limit)
                    return events > limit

                with self.subTest(events=events, maximum=maximum):
                    self.assertEqual(pilot_runner.endless_event_limit(reaches, maximum),
                                     max(0, min(events - 1, maximum)))
                    self.assertLessEqual(len(probes), 2 * maximum.bit_length() + 1)

    def test_source_resource_admission_rejects_unsupported_near_misses(self):
        from unittest.mock import Mock
        batch = SimpleNamespace(vector_count=1,vector_seed=55,first_vector_index=7,writable_page_variant=0)
        target = SimpleNamespace(status=6,vector_runs=0,failure_vector_index=7)
        for status, runs, index, hit in ((0,1,7,False),(7,0,7,False),(5,0,7,False),
                                       (6,0,8,False),(6,1,7,False),(6,0,7,True)):
            client = Mock()
            client.execute.return_value = SimpleNamespace(status=status,vector_runs=runs,
                                                         failure_vector_index=index),hit,1.0
            with self.subTest(status=status,runs=runs,index=index,hit=hit),tempfile.TemporaryDirectory() as raw:
                output = Path(raw)
                with self.assertRaises(InputError):
                    pilot_runner.screen_coverage_resource_input(target,batch,b'exact-input',output,{},client,attempt=0)
                self.assertEqual((output/'failure-coverage-input.bin').read_bytes(),b'exact-input')
                self.assertFalse((output/'coverage-rejections').exists())
        client = Mock()
        with tempfile.TemporaryDirectory() as raw:
            for status in (7,4):
                with self.assertRaises(InputError):
                    pilot_runner.screen_coverage_resource_input(SimpleNamespace(status=status,vector_runs=0,
                        failure_vector_index=7),batch,b'exact-input',Path(raw),{},client,attempt=0)
            client.execute.assert_not_called()

    def test_native_owner_source_contract_merges_svc_and_return_sites(self):
        from armport.sr_function_abi import SrFunctionIntercept
        entries = (SrFunctionIntercept(0x1000,1,1,0x1000),
                   SrFunctionIntercept(0x2000,2,1,0x2001),
                   SrFunctionIntercept(0x3000,1,1,0x3000))
        keys = frozenset((e.guest_address,e.isa) for e in entries)
        index = SrSourceInterceptIndex(entries,keys,
            {'a':frozenset({(0x1000,1)}),'b':frozenset({(0x2000,2)})})
        packets = {'a':dict(source_isa='arm',code_size=12,instructions=[
            dict(mnemonic='bl',offset=0,size=4),dict(mnemonic='svcne',offset=4,size=4)]),
            'b':dict(source_isa='thumb',code_size=8,instructions=[
                dict(mnemonic='bl.w',offset=0,size=4),dict(mnemonic='svc',offset=4,size=2)])}
        owners = (('a',0x1000,packets['a']),('b',0x2000,packets['b']))
        merged = index.for_functions(owners)
        self.assertEqual({(e.guest_address,e.isa,e.intercept_kind) for e in merged if e.intercept_kind != 4},
                         {(0x1004,1,3),(0x2004,2,3),(0x3000,1,1)})
        self.assertEqual(index.for_functions(reversed(owners)),merged)
        ctx = dict(candidates={('lib','a'):SimpleNamespace(entry=0x1000,code_size=12),
                               ('lib','b'):SimpleNamespace(entry=0x2000,code_size=8)},packets=packets)
        self.assertEqual(pilot_runner.composed_call_returns(ctx,'lib',('a','b')),(0x1004,0x2005))
        with self.assertRaises(InputError):
            index.for_functions((owners[0],owners[0]))

    def test_noreturn_contract_requires_exact_proof_and_reuses_extraction_abi(self) -> None:
        from armport.sr_b3 import source_noreturn_contract
        proof = dict(proved_noreturn=True, proof='all_reachable_exits_are_exact_noreturn_calls_or_tails',
                     return_instruction_offsets=[], other_exit_instruction_offsets=[], noreturn_instruction_offsets=[8])
        def packet(name, exits, target='__cxa_throw'):
            return dict(function_id=name, extraction_evidence=dict(control_exit_summary=exits),
                        instructions=[dict(offset=8, operands=[dict(type='target', label=target)])])
        packets = [packet('thrower', proof), packet('resume', proof, '_Unwind_Resume'),
                   packet('returns', dict(proof, proved_noreturn=False, return_instruction_offsets=[12])),
                   packet('unproved', dict(proof, proof='not_proved'), 'game_abort'),
                   packet('contradiction', dict(proof, return_instruction_offsets=[12])),
                   packet('other-exit', dict(proof, other_exit_instruction_offsets=[12])),
                   packet('missing-exit', dict(proof, noreturn_instruction_offsets=[])),
                   packet('no-evidence', {})]
        functions, imports = source_noreturn_contract(packets)
        self.assertEqual(functions, frozenset({'thrower', 'resume'}))
        self.assertEqual(imports, frozenset({'__cxa_throw', '_Unwind_Resume'}))
        self.assertEqual(source_noreturn_contract(reversed(packets)), (functions, imports))

    def test_noreturn_entries_only_upgrade_proved_primary_and_exact_import(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            emit, prelinked = root/'emit', root/'prelinked'
            emit.mkdir(); prelinked.mkdir()
            rows = [dict(function='thrower', guest=0x14001000, mode='arm', kind='primary_function_entry'),
                    dict(function='thrower', guest=0x14001000, mode='arm', kind='continuation'),
                    dict(function='thrower', guest=0x14001004, mode='arm', kind='alternate_function_entry'),
                    dict(function='ordinary', guest=0x14002000, mode='arm', kind='primary_function_entry')]
            (emit/'entries.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))
            with gzip.open(prelinked/'fixture.relocations.jsonl.gz', 'wt') as handle:
                for address, symbol in ((0x14003000, '__cxa_throw'), (0x14003004, 'malloc')):
                    handle.write(json.dumps(dict(result=address, symbol=symbol, **{'class':'IMPORT'}))+'\n')
            legacy = build_source_intercept_index((emit,), prelinked)
            explicit = build_source_intercept_index((emit,), prelinked,
                noreturn_functions=frozenset({'thrower'}), noreturn_imports=frozenset({'__cxa_throw'}))
            self.assertEqual(tuple(i.intercept_kind for i in legacy.intercepts), (1, 1, 1, 2, 2))
            self.assertEqual(tuple(i.intercept_kind for i in explicit.intercepts), (5, 1, 1, 6, 2))
            with (emit/'entries.jsonl').open('a') as handle:
                handle.write(json.dumps(dict(function='unproved-alias', guest=0x14001000,
                                             mode='arm', kind='primary_function_entry'))+'\n')
            shared = build_source_intercept_index((emit,), prelinked,
                noreturn_functions=frozenset({'thrower'}), noreturn_imports=frozenset({'__cxa_throw'}))
            self.assertEqual(shared.intercepts[0].intercept_kind, 1)

    def test_fixture_qualification_predeclares_profiles_fault_shapes_and_expected_negatives(self) -> None:
        import struct
        from tools.sr_function_input_profile_canary import cases
        rows = cases()
        self.assertEqual(len(rows), 17)
        self.assertEqual(len({row[0] for row in rows}), 17)
        self.assertEqual(sum(row[4] for row in rows), 144)
        self.assertEqual(sum(row[3] == 6 and row[4] == 0 for row in rows), 3)
        for label, raw, _, status, runs, _ in rows:
            header = struct.unpack_from('<16I2Q12I', raw)
            self.assertEqual(header[4], 0 if label.startswith('profile-0-') else 1)
            self.assertEqual(header[3], len(raw))
            if not status:
                self.assertEqual(header[12], runs)
        self.assertTrue({'heap-arm', 'heap-thumb', 'stack-arm', 'stack-thumb',
                         'a32-bx-null', 't32-bx-unmapped', 'bounded-nonterminating-loop'}
                        <= {row[0] for row in rows})

    def test_svc_source_sites_cover_all_a32_conditions_aliases_and_target_returns(self) -> None:
        conditions = ('', 'eq', 'ne', 'cs', 'hs', 'cc', 'lo', 'mi', 'pl',
                      'vs', 'vc', 'hi', 'ls', 'ge', 'lt', 'gt', 'le', 'al')
        entry = 0x1200
        packet = dict(source_isa='arm', code_size=4*len(conditions), instructions=[
            dict(mnemonic=('svc'+condition).upper(), offset=4*i, size=4)
            for i, condition in enumerate(conditions)])
        index = SrSourceInterceptIndex((), frozenset(), {})
        source = index.for_function(active_function_id='fixture', active_entry=entry, packet=packet)
        self.assertEqual(tuple(i.guest_address for i in source if i.intercept_kind == SR_FUNCTION_INTERCEPT_SVC),
                         tuple(entry+4*i for i in range(len(conditions))))
        primary = SimpleNamespace(symbol='sr_f_fixture', function_id='fixture', host_address=0x4000)
        def image_with(shift):
            # A coverage image's counters shift each site; ranges carry that.
            ranges = {primary.symbol: tuple((12+4*i+shift, 20+4*i+shift, entry+4*i)
                                            for i in range(len(conditions)))}
            return SimpleNamespace(primary_by_function={'fixture': primary}, entries_by_symbol={},
                                   symbol_address=lambda name: 0x8000,
                                   instruction_ranges=lambda emit, target_map: ranges)
        image = image_with(0)
        transfers = tuple(SrTargetTransfer('fixture', primary.symbol, entry+4*i, 4, 20+4*i, 'svc')
                          for i in range(len(conditions)))
        candidate = SimpleNamespace(function_id='fixture', entry=entry, code_size=packet['code_size'])
        def bind(image, source, transfers):
            return pilot_runner.target_bindings(image, candidate, packet, source, (), transfers,
                Path('.'), Path('.'), references=frozenset({'sr_svc'}), target_map=SimpleNamespace())
        target_entry, bindings = bind(image, source, transfers)
        self.assertEqual(target_entry, primary.host_address)
        self.assertEqual(tuple((b.target, b.resume_address, b.caller_return_address) for b in bindings),
                         tuple((entry+4*i, entry+4*i+4, 0x4000+20+4*i) for i in range(len(conditions))))
        _, shifted = bind(image_with(160), source, transfers)
        self.assertEqual(tuple(b.caller_return_address for b in shifted),
                         tuple(0x4000+180+4*i for i in range(len(conditions))))
        with self.assertRaisesRegex(InputError, 'SVC host site is absent'):
            bind(SimpleNamespace(**{**vars(image), 'instruction_ranges': lambda emit, target_map: {}}),
                 source, transfers)
        with self.assertRaisesRegex(InputError, 'source site is absent'):
            bind(image, (), transfers)
        with self.assertRaisesRegex(InputError, 'source size differs'):
            bind(image, source, (SrTargetTransfer('fixture', primary.symbol, entry, 2, 20, 'svc'),))

    def test_svc_source_sites_reject_near_misses_bad_extents_and_unqualified_thumb_it(self) -> None:
        index = SrSourceInterceptIndex((), frozenset(), {})
        packet = dict(source_isa='arm', code_size=32, instructions=[
            dict(mnemonic=name, offset=i*4, size=4)
            for i, name in enumerate(('svcnv', 'svcgarbage', 'svclox', 'svc.w', 'svc.n'))])
        source = index.for_function(active_function_id='fixture', active_entry=0x1000, packet=packet)
        self.assertFalse(any(i.intercept_kind == SR_FUNCTION_INTERCEPT_SVC for i in source))
        for offset, size, extent in ((-4,4,16), (2,4,16), (0,2,16), (16,4,16),
                                     (False,4,16), (0,True,16), (0,4,None)):
            with self.subTest(offset=offset, size=size, extent=extent), self.assertRaises(InputError):
                index.for_function(active_function_id='fixture', active_entry=0x1000,
                    packet=dict(source_isa='arm', code_size=extent,
                                instructions=[dict(mnemonic='svclo',offset=offset,size=size)]))
        for instructions in (
            [dict(mnemonic='svceq', offset=0, size=2)],
            [dict(mnemonic='ite', offset=0, size=2), dict(mnemonic='moveq.w', offset=2, size=4),
             dict(mnemonic='svc', offset=6, size=2)],
        ):
            with self.assertRaisesRegex(InputError, 'IT-state qualification'):
                index.for_function(active_function_id='fixture', active_entry=0x1000,
                    packet=dict(source_isa='thumb', code_size=8, instructions=instructions))

    def test_thumb_unconditional_svc_sites_preserve_narrow_size_and_resume_state(self) -> None:
        index = SrSourceInterceptIndex((), frozenset(), {})
        packet = dict(source_isa='thumb', code_size=4, instructions=[
            dict(mnemonic='svc',offset=0,size=2),dict(mnemonic='svc.n',offset=2,size=2)])
        source = index.for_function(active_function_id='fixture',active_entry=0x2000,packet=packet)
        svc = tuple(i for i in source if i.intercept_kind == SR_FUNCTION_INTERCEPT_SVC)
        self.assertEqual(tuple((i.guest_address,i.isa) for i in svc), ((0x2000,2),(0x2002,2)))
        primary = SimpleNamespace(symbol='sr_f_fixture',function_id='fixture',host_address=0x4000)
        image = SimpleNamespace(primary_by_function={'fixture':primary},entries_by_symbol={},
                                symbol_address=lambda name:0x8000,
                                instruction_ranges=lambda emit,target_map:{primary.symbol:((12,20,0x2000),)})
        _, bindings = pilot_runner.target_bindings(image, SimpleNamespace(function_id='fixture',entry=0x2000,code_size=2),
            packet, source, (), (SrTargetTransfer('fixture',primary.symbol,0x2000,2,20,'svc'),),
            Path('.'),Path('.'),references=frozenset({'sr_svc'}),target_map=SimpleNamespace())
        self.assertEqual(bindings[0].resume_address,0x2003)

    def test_link_return_sites_include_all_conditions_but_not_nonlink_near_misses(self) -> None:
        conditions = ('', 'eq','ne','cs','hs','cc','lo','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al')
        names = [base+cond for base in ('bl','blx') for cond in conditions]
        names += ['b','bx','ble','blt','bls','blxx','blnv','blxgarbage']
        candidate = SimpleNamespace(entry=0x1000,code_size=len(names)*4)
        packet = dict(source_isa='arm',instructions=[dict(mnemonic=n,offset=i*4,size=4) for i,n in enumerate(names)])
        expected = tuple(0x1004+i*4 for i in range(2*len(conditions)))
        self.assertEqual(source_call_returns(candidate,packet),expected)
        packet['instructions'] = [dict(mnemonic='blmi',offset=0,size=2)]
        with self.assertRaises(InputError):
            source_call_returns(candidate,packet)

    def test_thumb_link_return_sites_keep_caller_isa_not_destination_isa(self) -> None:
        candidate = SimpleNamespace(entry=0x2000,code_size=16)
        packet = dict(source_isa='thumb',instructions=[dict(mnemonic='bl.w',offset=0,size=4),
            dict(mnemonic='blx',offset=4,size=2),dict(mnemonic='blne.w',offset=6,size=4),
            dict(mnemonic='ble.w',offset=10,size=4)])
        self.assertEqual(source_call_returns(candidate,packet),(0x2005,0x2007,0x200b))

    def test_synthetic_links_use_architectural_pc_and_reaching_definition(self):
        def instruction(offset, mnemonic, operands=(), written=(), read=()):
            return dict(offset=offset, size=4, mnemonic=mnemonic, operands=list(operands),
                        registers_written=list(written), registers_read=list(read))
        copy = [dict(type='register', name='lr'), dict(type='register', name='pc')]
        target = [dict(type='target', label='callee')]
        for entry in (0x1000, 0x72000000):
            for prefix in (0, 4, 28):
                for middle in (0, 4, 16):
                    for branch in ('b', 'bal', 'beq', 'bne', 'bhi'):
                        rows = [instruction(o, 'nop') for o in range(0, prefix, 4)]
                        rows.append(instruction(prefix, 'mov', copy, ['lr'], ['pc']))
                        rows += [instruction(o, 'add', written=['r0'], read=['r0'])
                                 for o in range(prefix+4, prefix+4+middle, 4)]
                        rows.append(instruction(prefix+4+middle, branch, target, ['pc'], ['pc']))
                        candidate = SimpleNamespace(entry=entry, code_size=prefix+8+middle)
                        packet = dict(source_isa='arm', instructions=rows)
                        self.assertEqual(source_call_returns(candidate, packet), ())
                        self.assertEqual(source_call_returns(candidate, packet, synthetic_call_links=True),
                                         (entry+prefix+8,))
        ctx = dict(candidates={('lib','owner'):candidate}, packets={'owner':packet},
                   input_contract={'synthetic_call_link_policy':'proved-a32-pc-to-lr-links-v2'})
        self.assertEqual(pilot_runner.composed_call_returns(ctx,'lib',('owner',)), (entry+prefix+8,))
        ctx['input_contract']['synthetic_call_link_policy'] = 'unsupported'
        with self.assertRaises(InputError):
            pilot_runner.composed_call_returns(ctx,'lib',('owner',))

    def test_zero_adjusted_pc_links_preserve_architectural_return_sites(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import UC_ARM_REG_LR
        for word, mnemonic in ((0xE28FE000,"add"), (0xE24FE000,"sub"), (0xE28FE700,"add")):
            for entry in (0x1000,0x7000):
                uc = Uc(UC_ARCH_ARM,UC_MODE_ARM)
                uc.mem_map(entry,4096)
                uc.mem_write(entry,word.to_bytes(4,"little"))
                uc.emu_start(entry,entry+4,count=1)
                packet = dict(source_isa="arm",instructions=[dict(offset=0,size=4,mnemonic=mnemonic,
                    operands=[dict(type="register",name="lr"),dict(type="register",name="pc"),
                              dict(type="immediate",value=0)],registers_read=["pc"],registers_written=["lr"]),
                    dict(offset=4,size=4,mnemonic="b",operands=[dict(type="target",label="callee")],
                         registers_written=["pc"])])
                candidate = SimpleNamespace(entry=entry,code_size=8)
                self.assertEqual(source_call_returns(candidate,packet,synthetic_call_links=True),
                                 (uc.reg_read(UC_ARM_REG_LR),))
                for change in (dict(mnemonic=mnemonic+"eq"), dict(mnemonic=mnemonic+"s"),
                               dict(registers_written=["lr","cpsr"]), dict(writeback=True),
                               dict(operands=packet["instructions"][0]["operands"][:2]+[dict(type="immediate",value=4)])):
                    changed = dict(packet,instructions=[dict(packet["instructions"][0],**change),packet["instructions"][1]])
                    self.assertEqual(source_call_returns(candidate,changed,synthetic_call_links=True),())

    def test_synthetic_links_admit_proved_indirect_load_call_idioms(self):
        # DMTest hidden_5ad9f9a5f157: mov lr, pc; ldr pc, [r4, r3] at +456/+460.
        idiom = dict(kind='a32_mov_lr_pc_indirect_load_call', producer_instruction_offset=456,
                     branch_instruction_offset=460, return_instruction_offset=464)
        candidate = SimpleNamespace(entry=0x106e87e0, code_size=0x1000)
        packet = dict(source_isa='arm', instructions=[],
                      extraction_evidence=dict(direct_call_idioms=[idiom]))
        self.assertEqual(source_call_returns(candidate, packet), ())
        self.assertEqual(source_call_returns(candidate, packet, synthetic_call_links=True),
                         (0x106e89b0,))
        for bad in (dict(idiom, return_instruction_offset=468), dict(idiom, kind='other'),
                    dict(idiom, branch_instruction_offset=464)):
            with self.subTest(bad=bad), self.assertRaises(InputError):
                source_call_returns(candidate, dict(packet, extraction_evidence=dict(
                    direct_call_idioms=[bad])), synthetic_call_links=True)

    def test_synthetic_links_reject_unproved_predicates_effects_and_control_paths(self):
        copy = dict(offset=4,size=4,mnemonic='mov',registers_read=['pc'],registers_written=['lr'],
                    operands=[dict(type='register',name='lr'),dict(type='register',name='pc')])
        branch = dict(offset=12,size=4,mnemonic='b',registers_read=['pc'],registers_written=['pc'],
                      operands=[dict(type='target',label='callee')])
        nop = dict(offset=8,size=4,mnemonic='nop',registers_read=[],registers_written=[],operands=[])
        candidate = SimpleNamespace(entry=0x1000,code_size=16)
        cases = [
            ([dict(copy,mnemonic='moveq'),nop,branch], 'arm'),
            ([dict(copy,operands=[dict(type='register',name='lr'),dict(type='register',name='r0')]),nop,branch], 'arm'),
            ([copy,dict(nop,mnemonic='mov',registers_written=['lr']),branch], 'arm'),
            ([copy,dict(nop,mnemonic='bl',registers_written=['lr','pc']),branch], 'arm'),
            ([copy,dict(nop,mnemonic='svc'),branch], 'arm'),
            ([copy,{k:v for k,v in nop.items() if k!='registers_written'},branch], 'arm'),
            ([copy,branch], 'arm'),
            ([copy,nop,dict(branch,mnemonic='bx')], 'arm'),
            ([copy,nop,dict(branch,operands=[dict(type='target',label='.Lsrc_0004')])], 'arm'),
            ([copy,nop,dict(branch,operands=[dict(type='register',name='r0')])], 'arm'),
            ([dict(offset=0,size=4,mnemonic='bne',registers_written=['pc'],
                   operands=[dict(type='target',label='.Lsrc_000c')]),copy,nop,branch], 'arm'),
            ([copy,nop,branch], 'thumb'),
        ]
        for rows, isa in cases:
            with self.subTest(rows=rows,isa=isa):
                legacy = source_call_returns(candidate,dict(source_isa=isa,instructions=rows))
                self.assertEqual(source_call_returns(candidate,dict(source_isa=isa,instructions=rows),
                                                    synthetic_call_links=True),legacy)
        for rows in ([copy,copy,branch],[dict(copy,size=2),nop,branch]):
            with self.assertRaises(InputError):
                source_call_returns(candidate,dict(source_isa='arm',instructions=rows),synthetic_call_links=True)

    def test_reused_packet_and_pc_indexes_match_legacy_loader_and_keep_fail_closed_checks(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            packet = {"function_id":"fixture:a", "source_isa":"arm", "instructions":[{"mnemonic":"add"},{"mnemonic":"ret"}],
                      "code_size":8}
            (root / "packets.jsonl").write_text(json.dumps(packet)+"\n")
            (root / "entries.jsonl").write_text(json.dumps({"function":"fixture:a",
                "kind":"primary_function_entry", "guest":4096})+"\n")
            self._write_gzip(root / "sr-map.jsonl.gz", (
                {"function":"fixture:a", "guest_pc":4096},
                {"function":"fixture:a", "guest_pc":4100}))
            args = dict(library="fixture", packets=root / "packets.jsonl", emit_library_dir=root)
            expected = load_function_candidates(**args)
            with patch("armport.sr_verify_fn.read_jsonl", wraps=pilot_runner.read_jsonl) as reader:
                actual = load_function_candidates(**args, packet_records=(packet,),
                    mapped_pc_values={"fixture:a":(4096,4100)})
                self.assertEqual(actual, expected)
                self.assertEqual(reader.call_count, 1)  # Entries only; packets/map are not rescanned.
            canonical = (4096,4100)
            reused = load_function_candidates(**args,packet_records=(packet,),mapped_pc_values={'fixture:a':canonical})
            self.assertIs(reused[0].exact_pc_values,canonical)
            unordered = load_function_candidates(**args,packet_records=(packet,),mapped_pc_values={'fixture:a':(4100,4096)})
            self.assertEqual(unordered,expected)
            for values in ({"fixture:a":(4096,)}, {"fixture:a":(4096,False)},
                           {"fixture:a":(4096,4100),"unexpected":(1,) }):
                with self.subTest(values=len(values)), self.assertRaises(InputError):
                    load_function_candidates(**args, packet_records=(packet,), mapped_pc_values=values)

    def test_stack_fixture_sizes_all_literal_allocation_shapes_before_execution(self) -> None:
        reg = lambda name: {"type":"register", "name":name}
        imm = lambda value: {"type":"immediate", "value":value}
        packet = {"instructions": [
            {"mnemonic":"push", "operands":[reg("r4"),reg("lr")]},
            {"mnemonic":"vpush", "operands":[reg("d8"),reg("d9")]},
            {"mnemonic":"sub", "operands":[reg("sp"),reg("sp"),imm(1048576)]},
            {"mnemonic":"subne", "operands":[reg("sp"),imm(137216)]},
            {"mnemonic":"add", "operands":[reg("sp"),reg("sp"),imm(1048576)]},
        ]}
        plan = plan_function_stack((packet,))
        self.assertEqual(plan["largest_literal_allocation"], 1048576+137216+24)
        self.assertEqual(plan["stack_bytes"], 2*1024*1024)
        self.assertEqual(plan["stack_high"]-plan["stack_low"], plan["stack_bytes"])
        self.assertEqual(plan["dynamic_adjustments"], 0)
        unchanged = plan_function_stack(({"instructions":[]},))
        self.assertEqual(unchanged["stack_bytes"], STACK_HIGH-STACK_LOW)

    def test_stack_fixture_does_not_invent_dynamic_bounds_and_rejects_bad_shapes(self) -> None:
        reg = lambda name: {"type":"register", "name":name}
        dynamic = {"instructions":[{"mnemonic":"sub", "operands":[reg("sp"),reg("sp"),reg("r0")]}]}
        plan = plan_function_stack((dynamic,))
        self.assertEqual(plan["dynamic_adjustments"], 1)
        self.assertEqual(plan["largest_literal_allocation"], 0)
        self.assertEqual(plan["stack_bytes"], STACK_HIGH-STACK_LOW)
        for instruction in (
            {"mnemonic":"sub", "operands":[reg("sp"),reg("sp"),{"type":"immediate","value":32*1024*1024}]},
            {"mnemonic":"vpush", "operands":[reg("q0")]},
            {"mnemonic":"push", "operands":[{"type":"immediate", "value":3}]},
        ):
            with self.subTest(mnemonic=instruction["mnemonic"]), self.assertRaises(InputError):
                plan_function_stack(({"instructions":[instruction]},))

    def test_coverage_failure_retains_exact_input_and_typed_status(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-b3-coverage-failure-") as raw:
            output = Path(raw) / "run"
            state = {}
            batch = SimpleNamespace(vector_count=1, vector_seed=123, first_vector_index=7,writable_page_variant=0)
            result = SimpleNamespace(status=6, vector_runs=0, failure_vector_index=7)
            with self.assertRaisesRegex(InputError, "status=6"):
                pilot_runner.check_coverage_result(result, batch, bytearray(b"exact-input"), output, state)
            self.assertEqual((output / "failure-coverage-input.bin").read_bytes(), b"exact-input")
            self.assertEqual(state["target_failure"]["failure_vector_index"], 7)
            self.assertEqual(json.loads((output / "failure-coverage.json").read_text())["status"], 6)
            result.status = 0
            with self.assertRaisesRegex(InputError, "vectors=0/1"):
                pilot_runner.check_coverage_result(result, batch, b"incomplete", output, state)

    def test_completed_coverage_does_not_create_failure_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-b3-coverage-pass-") as raw:
            output = Path(raw) / "run"
            pilot_runner.check_coverage_result(
                SimpleNamespace(status=0, vector_runs=1), SimpleNamespace(vector_count=1),
                b"input", output, {},
            )
            self.assertFalse(output.exists())

    def test_coverage_timeout_fails_gate_but_block_budget_rejects_exact_input(self):
        with tempfile.TemporaryDirectory() as raw:
            output = Path(raw)
            batch = SimpleNamespace(vector_count=1, vector_seed=123,
                first_vector_index=7, writable_page_variant=0)
            encoded = bytes(128)
            client = SimpleNamespace(execute=lambda *a, **k: self.fail('local budget must not claim source evidence'))
            timed_out = SimpleNamespace(status=8, vector_runs=0, failure_vector_index=7)
            with self.assertRaisesRegex(InputError, 'status=8'):
                pilot_runner.screen_coverage_resource_input(timed_out, batch, encoded,
                    output/'timeout', {}, client, attempt=0)
            self.assertEqual((output/'timeout/failure-coverage-input.bin').read_bytes(), encoded)
            self.assertFalse((output/'timeout/coverage-rejections').exists())
            for status, reason in ((10, 'local-coverage-block-budget'), (9, 'local-coverage-stack-budget')):
                with self.subTest(status=status):
                    result = SimpleNamespace(status=status, vector_runs=0, failure_vector_index=7)
                    rejected = pilot_runner.screen_coverage_resource_input(result, batch, encoded,
                        output/str(status), {}, client, attempt=0)
                    self.assertEqual((rejected.status, rejected.reason), (status, reason))
                    record = json.loads((output/str(status)/'coverage-rejections/b00000.json').read_text())
                    self.assertEqual(record['exact_pcs_promoted'], 0)
                    self.assertEqual(record['block_visits_per_batch'], 1_000_000)
            bad = SimpleNamespace(status=10, vector_runs=1, failure_vector_index=8)
            with self.assertRaises(InputError):
                pilot_runner.screen_coverage_resource_input(bad, batch, encoded,
                    output/'bad', {}, client, attempt=0)

    @staticmethod
    def _write_gzip(path: Path, records: tuple[dict[str, object], ...]) -> None:
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record) + "\n")

    def test_target_boundaries_resolve_semantically_and_omit_weak_absent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="armport-sr-b3-") as raw:
            root = Path(raw)
            prelinked = root / "prelinked"
            linked = root / "linked"
            prelinked.mkdir()
            linked.mkdir()
            (linked / "intercepts.S").write_text(
                ".global sr_thunk_external\n"
                ".global sr_thunk_guest\n"
                ".global sr_thunk_optional\n",
                encoding="utf-8",
            )
            self._write_gzip(prelinked / "image.relocations.jsonl.gz", (
                {"symbol": "external", "class": "IMPORT", "result": 0x10800},
                {"symbol": "guest", "class": "G2G", "result": 0x14002001},
                {"symbol": "guest", "class": "INTERNAL", "result": 0x14002001},
                {"symbol": "optional", "class": "WEAK_ABSENT", "result": 0},
            ))
            result = load_target_boundaries(prelinked, linked)
            self.assertEqual(tuple(
                (item.stub_symbol, item.intercept_kind, item.target) for item in result
            ), (
                ("sr_thunk_external", SR_FUNCTION_INTERCEPT_IMPORT, 0x10800),
                ("sr_thunk_guest", SR_FUNCTION_INTERCEPT_FUNCTION, 0x14002001),
            ))

    def test_target_boundaries_reject_conflicting_relocation_targets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="armport-sr-b3-") as raw:
            root = Path(raw)
            prelinked = root / "prelinked"
            linked = root / "linked"
            prelinked.mkdir()
            linked.mkdir()
            (linked / "intercepts.S").write_text(
                ".global sr_thunk_guest\n", encoding="utf-8",
            )
            self._write_gzip(prelinked / "image.relocations.jsonl.gz", (
                {"symbol": "guest", "class": "G2G", "result": 0x14002000},
                {"symbol": "guest", "class": "INTERNAL", "result": 0x14003000},
            ))
            with self.assertRaisesRegex(Exception, "target is ambiguous"):
                load_target_boundaries(prelinked, linked)

    def test_target_transfer_index_keeps_only_runtime_traps(self) -> None:
        with tempfile.TemporaryDirectory(prefix="armport-sr-b3-") as raw:
            emit = Path(raw)
            self._write_gzip(emit / "sr-map.jsonl.gz", (
                {"function": "f", "symbol": "sr_f_1000", "guest_pc": 0x1004,
                 "size": 4, "host_end": 20, "instruction": "svc", "transfer": "template"},
                {"function": "f", "symbol": "sr_f_1000", "guest_pc": 0x1008,
                 "size": 4, "host_end": 40, "instruction": "blx", "transfer": "setjmp"},
                {"function": "f", "symbol": "sr_f_1000", "guest_pc": 0x100C,
                 "size": 4, "host_end": 44, "instruction": "add", "transfer": "template"},
            ))
            result = load_target_transfers(emit)
            self.assertEqual(
                tuple(item.transfer for item in result["f"]), ("svc", "setjmp"),
            )

    def test_target_pc_map_binds_relative_ranges_to_loaded_symbol(self) -> None:
        with tempfile.TemporaryDirectory(prefix="armport-sr-b3-") as raw:
            emit = Path(raw)
            self._write_gzip(emit / "sr-map.jsonl.gz", (
                {"symbol": "sr_f_1000", "host_start": 20, "host_end": 32,
                 "guest_pc": 0x1000},
                {"symbol": "sr_f_1000", "host_start": 32, "host_end": 44,
                 "guest_pc": 0x1004},
                {"symbol": "sr_f_other", "host_start": 20, "host_end": 32,
                 "guest_pc": 0x2000},
            ))
            result = load_target_pc_map(emit, "sr_f_1000", 0x4000)
            self.assertEqual(
                tuple((item.host_start, item.host_end, item.guest_pc) for item in result),
                ((0x4014, 0x4020, 0x1000), (0x4020, 0x402C, 0x1004)),
            )
            hinted = load_target_pc_map(emit, "sr_f_1000", 0x4000, {0x1000: 32})
            self.assertEqual(tuple(item.fault_alignment for item in hinted), (32, 1))
            with self.assertRaises(InputError):
                load_target_pc_map(emit, "sr_f_1000", 0x4000, {0x1000: 64})

    def test_source_fault_alignments_are_semantic_and_fail_closed(self) -> None:
        packet = {
            "instructions": [
                {"mnemonic": "vldr", "offset": 0x10},
                {"mnemonic": "ldrb", "offset": 0x14},
                {"mnemonic": "ldrd", "offset": 0x18},
            ]
        }
        self.assertEqual(
            source_fault_alignments(packet, 0x1000),
            {0x1010: 4, 0x1018: 4},
        )

    def test_neon_alignment_uses_encoded_hint_not_element_width(self) -> None:
        # Multiple-register and lane load/store variants, with independent
        # encodings from the decoder's ARM architectural fixtures.
        cases = (
            (0xF42462AD & ~0x30, "vld1.32", 1),
            (0xF42462AD, "vld1.32", 16),
            (0xF42462BD, "vld1.32", 32),
            (0xF40462AD & ~0x30, "vst1.32", 1),
            (0xF40462AD, "vst1.32", 16),
            (0xF4EE383F & ~0x30, "vld1.32", 1),
            (0xF4EE383F, "vld1.32", 4),
            (0xF4CE383F & ~0x30, "vst1.32", 1),
            (0xF4CE383F, "vst1.32", 4),
        )
        for word, mnemonic, alignment in cases:
            with self.subTest(word=hex(word)):
                packet = {"source_isa": "arm", "instructions": [
                    {"mnemonic": mnemonic, "offset": 0, "size": 4},
                ]}
                contents = word.to_bytes(4, "little") + bytes(4092)
                expected = {} if alignment == 1 else {0x1000: alignment}
                self.assertEqual(source_fault_alignments(
                    packet, 0x1000, page_contents={0x1000: contents},
                ), expected)

    def test_neon_alignment_rejects_missing_or_unsupported_source_bits(self) -> None:
        packet = {"source_isa": "arm", "instructions": [
            {"mnemonic": "vld1.32", "offset": 0, "size": 4},
        ]}
        for contents in (None, {}, {0x1000: bytes(4096)}, {
            # One-register structure form cannot request 128-bit alignment.
            0x1000: (0xF42467AD).to_bytes(4, "little") + bytes(4092),
        }):
            with self.subTest(contents_present=contents is not None):
                with self.assertRaises(InputError):
                    source_fault_alignments(packet, 0x1000, page_contents=contents)

    def test_legacy_two_lane_alignment_generalizes_without_decoder_admission(self) -> None:
        for load in (False, True):
            for size in range(3):
                for first in (0, 5, 16, 30):
                    for hint in (0, 1):
                        word = (0xF480010F | (int(load) << 21) | (size << 10)
                                | ((first & 15) << 12) | ((first >> 4) << 22)
                                | (3 << 16) | (hint << 4))
                        packet = {"source_isa": "arm", "instructions": [
                            {"mnemonic": "vld2" if load else "vst2", "offset": 0, "size": 4},
                        ]}
                        expected = {0x1000: 2 << size} if hint else {}
                        self.assertEqual(source_fault_alignments(
                            packet, 0x1000,
                            page_contents={0x1000: word.to_bytes(4, "little") + bytes(4092)},
                        ), expected)
        packet = {"source_isa": "arm", "instructions": [
            {"mnemonic": "vld2", "offset": 0, "size": 4},
        ]}
        for word in (0xF4A3092F, 0xF4E3F90F, 0xF4A30D0F):
            with self.assertRaises(InputError):
                source_fault_alignments(packet, 0x1000,
                    page_contents={0x1000: word.to_bytes(4, "little") + bytes(4092)})

    def test_integer_exclusive_and_vfp_alignment_keep_distinct_widths(self) -> None:
        names = ("ldrexh", "strexh", "ldrex", "strex", "ldrexd", "strexd",
                 "vldr", "vstr", "vpush", "vpop", "ldrd", "strd")
        packet = {"instructions": [
            {"mnemonic": name, "offset": index * 4}
            for index, name in enumerate(names)
        ]}
        self.assertEqual(source_fault_alignments(packet, 0x1000), {
            0x1000 + index * 4: alignment
            for index, alignment in enumerate((2, 2, 4, 4, 8, 8, 4, 4, 4, 4, 4, 4))
        })

    def test_target_references_include_only_direct_runtime_edges(self) -> None:
        with tempfile.TemporaryDirectory(prefix="armport-sr-b3-") as raw:
            emit = Path(raw)
            (emit / "functions").mkdir()
            (emit / "functions/sr_f_1000.s").write_text(
                ".global sr_f_1000\nsr_f_1000:\n"
                "bl sr_f_2000\n"
                "b sr_thunk_memcpy\n"
                "b sr_fc_4321\n"
                "bl sr_fc_other_label\n"
                "b.ne .Llocal\n"
                "b.ne sr_fc_conditional\n"
                ".word sr_fc_data\n"
                ".word sr_f_3000\n",
                encoding="utf-8",
            )
            self.assertEqual(load_target_references(emit, "sr_f_1000"), {
                "sr_f_2000", "sr_thunk_memcpy", "sr_fc_4321", "sr_fc_other_label",
            })

    def test_source_intercept_index_excludes_active_owner_without_rescan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="armport-sr-b3-") as raw:
            root = Path(raw)
            emit = root / "emit"
            prelinked = root / "prelinked"
            emit.mkdir()
            prelinked.mkdir()
            (emit / "entries.jsonl").write_text(
                json.dumps({
                    "function": "f1", "guest": 0x14001000,
                    "mode": "arm", "symbol": "sr_f_14001000",
                }) + "\n" + json.dumps({
                    "function": "f2", "guest": 0x14002000,
                    "mode": "arm", "symbol": "sr_f_14002000",
                }) + "\n",
                encoding="utf-8",
            )
            index = build_source_intercept_index((emit,), prelinked)
            result = index.for_function(
                active_function_id="f1", active_entry=0x14001000,
                packet={"source_isa": "A32", "instructions": ()},
            )
            function_targets = tuple(
                item.target for item in result
                if item.intercept_kind == SR_FUNCTION_INTERCEPT_FUNCTION
            )
            self.assertEqual(function_targets, (0x14002000,))

    def test_direct_control_continuation_is_owned_by_overlapping_body(self) -> None:
        # __subdf3 owns a shared tail that other helpers branch into; the
        # overlapping __adddf3 body reaches it by fall-through with LR as scratch.
        with tempfile.TemporaryDirectory(prefix="armport-sr-b3-") as raw:
            root = Path(raw)
            emit = root / "emit"
            prelinked = root / "prelinked"
            emit.mkdir()
            prelinked.mkdir()
            rows = (
                ("sub", 0x14001000, "primary_function_entry"),
                ("add", 0x14001004, "primary_function_entry"),
                ("sub", 0x14001008, "continuation"),
                ("sub", 0x14001008, "direct_control_entry"),
                ("sub", 0x1400100c, "continuation"),
                ("sub", 0x1400100c, "primary_function_entry"),
            )
            (emit / "entries.jsonl").write_text("".join(json.dumps({
                "function": function, "guest": guest, "kind": kind, "mode": "arm",
                "symbol": f"sr_f_{guest:08x}"}) + "\n" for function, guest, kind in rows),
                encoding="utf-8")
            index = build_source_intercept_index((emit,), prelinked)
            result = index.for_function(
                active_function_id="add", active_entry=0x14001004,
                packet={"source_isa": "arm", "instructions": [
                    {"offset": offset, "size": 4, "mnemonic": "nop"} for offset in (0, 4, 8)]},
            )
            function_targets = tuple(
                item.target for item in result
                if item.intercept_kind == SR_FUNCTION_INTERCEPT_FUNCTION
            )
            self.assertEqual(function_targets, (0x14001000, 0x1400100c))

    def test_pilot_summary_distinguishes_diagnostic_slice_from_full_pilot(self) -> None:
        diagnostic = summarize_scope(
            start=0, planned=1, completed=1, stop_reason="completed",
        )
        self.assertEqual(diagnostic["decision"], "PASS")
        self.assertEqual(diagnostic["scope"], "diagnostic_slice")
        self.assertFalse(diagnostic["predeclared_pilot_completed"])

        full = summarize_scope(
            start=0, planned=300, completed=300, stop_reason="completed",
        )
        self.assertEqual(full["decision"], "PASS")
        self.assertEqual(full["scope"], "frozen_pilot")
        self.assertTrue(full["predeclared_pilot_completed"])

        stopped = summarize_scope(
            start=1, planned=1, completed=0, stop_reason="target_forward_status_7",
        )
        self.assertEqual(stopped["decision"], "FAIL")
        self.assertEqual(stopped["scope"], "diagnostic_slice")

        all_functions = summarize_scope(start=0, planned=7509, completed=7509,
                                        stop_reason="completed", cohort_mode="all-s-tier", cohort_size=7509)
        self.assertEqual(all_functions["scope"], "all_s_tier")
        self.assertTrue(all_functions["predeclared_cohort_completed"])
        self.assertFalse(all_functions["predeclared_pilot_completed"])
        slice_only = summarize_scope(start=0, planned=300, completed=300,
                                     stop_reason="completed", cohort_mode="all-s-tier", cohort_size=7509)
        self.assertEqual(slice_only["scope"], "diagnostic_slice")
        self.assertFalse(slice_only["predeclared_cohort_completed"])

    def test_remote_batches_use_worker_pool_and_keep_canonical_order(self) -> None:
        class Client:
            def __init__(self) -> None:
                self.lock = threading.Lock()
                self.active = 0
                self.maximum = 0

            def execute(self, encoded, *, run_label):
                with self.lock:
                    self.active += 1
                    self.maximum = max(self.maximum, self.active)
                time.sleep(0.01 if run_label != "second" else 0.02)
                with self.lock:
                    self.active -= 1
                return run_label, False, 0.01

        client = Client()
        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = execute_remote_batches(
                executor, client,
                ((b"a", "first"), (b"b", "second"), (b"c", "third")),
            )
        self.assertEqual(tuple(item[0] for item in outcomes), (
            "first", "second", "third",
        ))
        self.assertEqual(client.maximum, 2)

    def test_lazy_remote_inputs_materialize_only_the_active_window_and_replay_exactly(self):
        started, release = threading.Event(), threading.Event()
        materialized, received = [], []
        def factory(index):
            materialized.append(index)
            return ('immutable input %d' % index).encode()
        class Client:
            def execute(self, encoded, *, run_label, force_fresh=False):
                received.append((encoded,run_label,force_fresh))
                if run_label=='forward-0':
                    started.set()
                    if not release.wait(5):
                        raise RuntimeError('test input was not released')
                return encoded,False,0.0
        jobs=tuple((lambda index=index:factory(index),'forward-%d' % index)
                   for index in range(5))
        with ThreadPoolExecutor(max_workers=2) as workers, ThreadPoolExecutor(max_workers=1) as control:
            future=control.submit(execute_remote_batches,workers,Client(),jobs,max_pending=2)
            try:
                self.assertTrue(started.wait(5))
                self.assertNotIn(2,materialized)
            finally:
                release.set()
            forward=future.result(timeout=5)
            reverse_jobs=tuple((lambda index=index:factory(index),'reverse-%d' % index)
                               for index in reversed(range(5)))
            reverse=execute_remote_batches(workers,Client(),reverse_jobs,
                                           max_pending=2,force_fresh=True)
        self.assertEqual(materialized,list(range(5))+list(reversed(range(5))))
        self.assertEqual([item[0] for item in reverse],
                         list(reversed([item[0] for item in forward])))
        self.assertEqual([fresh for _,label,fresh in received if label.startswith('reverse')], [True]*5)

    def test_remote_submission_window_waits_for_delayed_recovery_before_advancing(self) -> None:
        slow_started, fast_finished, release, later_started = (threading.Event() for _ in range(4))

        class Client:
            def execute(self, encoded, *, run_label):
                if run_label == "slow":
                    slow_started.set()
                    if not release.wait(2):
                        raise InputError("test recovery was not released")
                elif run_label == "fast":
                    fast_finished.set()
                else:
                    later_started.set()
                return run_label, False, 0.0

        with ThreadPoolExecutor(max_workers=2) as workers, ThreadPoolExecutor(max_workers=1) as orchestrator:
            future = orchestrator.submit(execute_remote_batches, workers, Client(),
                                         ((b"a", "slow"), (b"b", "fast"), (b"c", "later")), max_pending=2)
            try:
                self.assertTrue(slow_started.wait(1))
                self.assertTrue(fast_finished.wait(1))
                self.assertFalse(later_started.is_set())
            finally:
                release.set()
            self.assertEqual(tuple(x[0] for x in future.result()), ("slow", "fast", "later"))

    def test_transport_failure_persists_prefix_and_never_accepts_campaign(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-b3-transport-") as raw:
            output = Path(raw) / "run"
            args = Namespace(output_dir=output, start=0, limit=300, workers=4, no_remote_progress=True,stage_checkpoint_cache=None)
            record = {"function_id": "passed", "decision": "PASS", "exact_pcs": 10,
                      "vectors": 2, "event_differences": 0, "masked_only_differences": 0,
                      "coverage": {"ratio": 1.0, "uncovered_blocks": []}}

            def fail(_, state):
                state["evidence"].append(record)
                state["function_id"] = "pending"
                state["phase"] = "source-forward"
                raise InputError("source job submission timed out")

            with patch.object(pilot_runner, "parser") as parser, patch.object(
                pilot_runner, "run_pilot", side_effect=fail,
            ), contextlib.redirect_stdout(io.StringIO()):
                parser.return_value.parse_args.return_value = args
                self.assertEqual(pilot_runner.main(), 2)
            summary = json.loads((output / "pilot-summary.json").read_text())
            self.assertEqual(summary["decision"], "FAIL")
            self.assertFalse(summary["predeclared_pilot_completed"])
            self.assertEqual(summary["functions_completed"], 1)
            self.assertEqual(summary["stopped_at"], "pending")
            self.assertEqual(summary["failure"]["stage"], "source-forward")
            self.assertEqual(json.loads((output / "pilot-evidence.jsonl").read_text()), record)

    def test_construction_exit_is_reported_but_existing_namespace_is_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            args = Namespace(output_dir=root / "new", auth_token_env="SR_TEST_TOKEN",
                             coverage_budget_seconds=0, coverage_max_batches=1,
                             start=0, limit=300, workers=4, no_remote_progress=True,stage_checkpoint_cache=None)
            with patch.dict(os.environ, {"SR_TEST_TOKEN": "test"}), patch.object(pilot_runner, "parser") as parser, contextlib.redirect_stdout(io.StringIO()):
                parser.return_value.parse_args.return_value = args
                self.assertEqual(pilot_runner.main(), 2)
                summary = json.loads((args.output_dir / "pilot-summary.json").read_text())
                self.assertEqual(summary["failure"]["error_type"], "SystemExit")
                original = (args.output_dir / "pilot-summary.json").read_bytes()
                with self.assertRaisesRegex(SystemExit, "namespace is not empty"):
                    pilot_runner.main()
                self.assertEqual((args.output_dir / "pilot-summary.json").read_bytes(), original)

    def test_alignment_transport_failure_is_reported_without_accepting_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            argv = ["alignment-canary", "--auth-token-env", "SR_TEST_TOKEN", "--cache", str(root / "cache"), "-o", str(root / "run")]
            with patch.dict(os.environ, {"SR_TEST_TOKEN": "test"}), patch("sys.argv", argv), patch.object(alignment_runner, "SrFunctionHttpClient") as client, patch.object(alignment_runner, "ProgressReporter"), contextlib.redirect_stdout(io.StringIO()):
                client.return_value.max_concurrency = 4
                client.return_value.execute.side_effect = InputError("protocol rejection")
                self.assertEqual(alignment_runner.main(), 2)
            summary = json.loads((root / "run/alignment-summary.json").read_text())
            self.assertEqual(summary["decision"], "FAIL")
            self.assertEqual(len(summary["cases"]), 1)
            self.assertEqual(summary["vectors"], 0)


if __name__ == "__main__":
    unittest.main()
