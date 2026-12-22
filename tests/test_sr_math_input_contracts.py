from types import SimpleNamespace
import unittest

from armport.sr_b3 import SrSourceInterceptIndex
from armport.sr_math_input_contracts import build_constraint_index
from armport.sr_function_abi import SrFunctionIntercept


def instruction(offset, mnemonic, symbol=None):
    operands = ([dict(type='target', label=symbol)] if symbol else
                [dict(type='register', name='lr')] if mnemonic == 'bx' else [])
    return dict(offset=offset, size=4, mnemonic=mnemonic, operands=operands,
                registers_written=['pc', 'lr'] if mnemonic == 'bl' else
                                  ['pc'] if mnemonic == 'bx' else [])


class MathInputCompositionTests(unittest.TestCase):
    def fixture(self, *, first_helper=False, continuation=False, helper_events=1):
        entries = dict(root=0x1000, helper=0x2000, continuation=0x2020)
        root_symbols = (['helper', 'fabs'] if first_helper else
                        ['sqrt', 'continuation' if continuation else 'helper', 'fabs'])
        root = [instruction(i * 4, 'bl', symbol) for i, symbol in enumerate(root_symbols)]
        root.append(instruction(len(root) * 4, 'bx'))
        helper = [instruction(i * 4, 'svc') for i in range(helper_events)]
        helper += [instruction(i * 4, 'nop') for i in range(helper_events, 8)]
        helper.append(instruction(32, 'bx'))
        packets = {owner: dict(symbol=owner, source_isa='arm', instructions=body)
                   for owner, body in (('root', root), ('helper', helper),
                                       ('continuation', [instruction(0, 'bx')]))}
        candidates = {('lib', owner): SimpleNamespace(entry=entry)
                      for owner, entry in entries.items()}
        boundaries = [SimpleNamespace(boundary_symbol=symbol, target=address)
                      for symbol, address in (('sqrt', 0x8000), ('fabs', 0x9000))]
        intercepts = tuple(SrFunctionIntercept(address, 1, 1, address)
                           for address in entries.values())
        intercepts += tuple(SrFunctionIntercept(b.target, 1, 2, b.target) for b in boundaries)
        keys = frozenset((i.guest_address, i.isa) for i in intercepts)
        index = SrSourceInterceptIndex(intercepts, keys,
            {owner: frozenset(((entry, 1),)) for owner, entry in entries.items()},
            continuation_keys=frozenset(((entries['continuation'], 1),)))
        helpers = SimpleNamespace(owners=lambda library, owner:
                                  ('root', 'helper') if owner == 'root' else (owner,))
        return candidates, packets, index, {'lib': boundaries}, helpers

    def test_opaque_calls_retain_existing_fixed_event_ordinals(self):
        *inputs, _ = self.fixture()
        constraints = build_constraint_index(*inputs)[('lib', 'root')]
        self.assertEqual([(c.symbol, c.event_index) for c in constraints],
                         [('sqrt', 0), ('fabs', 2)])

    def test_composition_keeps_prefix_and_never_guesses_events_after_helper(self):
        for count in (1, 3):
            with self.subTest(helper_events=count):
                *inputs, helpers = self.fixture(helper_events=count)
                constraints = build_constraint_index(*inputs, native_helpers=helpers)[('lib', 'root')]
                self.assertEqual([(c.symbol, c.event_index) for c in constraints], [('sqrt', 0)])
                # The original source executes SVC events inside the helper;
                # fabs's true ordinal is count+1, rather than opaque ordinal 2.
                self.assertEqual(sum(i['mnemonic'] == 'svc'
                                     for i in inputs[1]['helper']['instructions']), count)

    def test_no_proof_after_entry_helper_call(self):
        *inputs, helpers = self.fixture(first_helper=True)
        self.assertEqual(build_constraint_index(*inputs, native_helpers=helpers)[('lib', 'root')], ())

    def test_owned_continuation_has_same_native_call_boundary(self):
        *inputs, helpers = self.fixture(continuation=True)
        constraints = build_constraint_index(*inputs, native_helpers=helpers)[('lib', 'root')]
        self.assertEqual([(c.symbol, c.event_index) for c in constraints], [('sqrt', 0)])

    def test_only_predeclared_execution_roots_need_composition_admission(self):
        *inputs, _ = self.fixture()
        def owners(library, owner):
            if owner != 'root':
                raise AssertionError('unselected owner has no admitted closure')
            return ('root', 'helper')
        constraints = build_constraint_index(*inputs,
            native_helpers=SimpleNamespace(owners=owners), roots=[('lib', 'root')])
        self.assertEqual(set(constraints), {('lib', 'root')})
        self.assertEqual([(c.symbol, c.event_index) for c in constraints[('lib', 'root')]],
                         [('sqrt', 0)])


if __name__ == '__main__':
    unittest.main()
