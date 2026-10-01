from __future__ import annotations

import unittest

from armport.errors import InputError
from armport.sr_native_helpers import NativeHelperIndex, cyclic_call_labels, MAX_NATIVE_OWNERS


def ins(offset, mnemonic, label=None, writes=()):
    return dict(offset=offset, size=4, mnemonic=mnemonic, registers_written=list(writes),
                operands=[] if label is None else [dict(type='target', label=label)])


def loop(symbol, callee, shift=0):
    return dict(symbol=symbol, instructions=[ins(shift, 'bl', callee, ('pc', 'lr')),
        ins(shift+4, 'cmp'), ins(shift+8, 'ble', f'.Lsrc_{shift:04x}', ('pc',)),
        ins(shift+12, 'bx', writes=('pc',))])


class NativeHelperTests(unittest.TestCase):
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
