import struct
import unittest

from armport.errors import InputError
from armport.sr_decode import decode
from tools.sr_function_dynamic_boundary_canary import boundary_batch, cases, terminal_cases, noreturn_cases
from tools.sr_function_worker_canary import FUNCTION_PAGE, TARGET, SENTINEL


class DynamicBoundaryCanaryTests(unittest.TestCase):
    def test_noreturn_matrix_covers_roles_states_links_and_aliases_without_changing_legacy(self):
        self.assertEqual(len(cases() + terminal_cases()), 30)
        shapes = noreturn_cases()
        self.assertEqual(len(shapes), 20)
        self.assertEqual({shape[:4] for shape in shapes if not shape[4]},
                         {(kind, caller, destination, call) for kind in (5, 6)
                          for caller in (False, True) for destination in (False, True) for call in (False, True)})
        for index, shape in enumerate(shapes):
            batch = boundary_batch(index, *shape)
            self.assertEqual(batch.intercepts[1].intercept_kind, shape[0])

    def test_terminal_cases_cover_both_states_links_and_canonical_labels(self):
        values=terminal_cases()
        self.assertEqual(len(values),10)
        self.assertEqual({r[1:4] for r in values if not r[4]},
                         {(caller,destination,call) for caller in (False,True)
                          for destination in (False,True) for call in (False,True)})
        for index,shape in enumerate(values):
            batch=boundary_batch(index,*shape)
            self.assertEqual(len(batch.intercepts),1)
            self.assertEqual(batch.intercepts[0].intercept_kind,4)
            self.assertEqual(batch.intercepts[0].guest_address,SENTINEL)
            data=next(p.contents for p in batch.pages if p.guest_address==0x14002000)
            self.assertEqual(struct.unpack_from('<I',data)[0],SENTINEL|int(shape[2]))

    def test_cases_cover_roles_caller_and_destination_states_calls_tails_and_aliases(self):
        values=cases()
        self.assertEqual(len(values),20)
        self.assertEqual({r[:4] for r in values if not r[4]},
            {(kind,caller,destination,call) for kind in (1,2) for caller in (False,True)
             for destination in (False,True) for call in (False,True)})
        self.assertEqual({(r[0],r[2]) for r in values if r[4]},
                         {(kind,state) for kind in (1,2) for state in (False,True)})

    def test_source_pointer_and_return_site_match_instruction_shapes(self):
        for index,shape in enumerate(cases()):
            with self.subTest(shape=shape):
                kind,caller,destination,call,alias=shape
                batch=boundary_batch(index,*shape)
                code=next(p.contents for p in batch.pages if p.guest_address==FUNCTION_PAGE)
                data=next(p.contents for p in batch.pages if p.guest_address==0x14002000)
                target=TARGET|int(destination)
                self.assertEqual(struct.unpack_from('<I',data)[0],target)
                branch_offset=4 if caller and call else 2 if caller else 8 if call else 4
                size=2 if caller else 4
                instruction=decode('T16' if caller else 'A32',code[branch_offset:branch_offset+size],FUNCTION_PAGE+branch_offset)
                self.assertEqual(instruction.mnemonic,'blx' if call else 'bx')
                returns=((FUNCTION_PAGE+branch_offset+size)|int(caller),) if call else ()
                self.assertEqual(batch.call_returns,returns)
                self.assertEqual(batch.intercepts[1].intercept_kind,kind)
                self.assertEqual(batch.intercepts[1].target,((TARGET+0x100) if alias else TARGET)|int(destination))
        with self.assertRaises(InputError):
            boundary_batch(0,3,False,False,True)
