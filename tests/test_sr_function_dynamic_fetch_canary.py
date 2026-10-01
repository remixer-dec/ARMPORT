import unittest

from tools.sr_function_dynamic_fetch_canary import FETCH_OPERATIONS, fetch_batch, fetch_fixture
from tools.sr_function_worker_canary import FUNCTION_PAGE, HEAP, STACK


class DynamicFetchCanaryTests(unittest.TestCase):
    def test_target_offsets_preserve_existing_page_roles_without_overlapping_guards(self):
        for target in (FUNCTION_PAGE+2,STACK+2,STACK+3,HEAP+2,0xA1234562):
            with self.subTest(target=hex(target)):
                batch = fetch_batch(0,target)
                containing = [p for p in batch.pages if p.guest_address <= target & ~1 < p.guest_address+p.byte_count]
                self.assertEqual(len(containing),1)
                self.assertEqual(containing[0].guard,target==0xA1234562)

    def test_instruction_shapes_predeclare_entry_state_and_only_blx_link_returns(self):
        for operation in FETCH_OPERATIONS:
            with self.subTest(operation=operation):
                batch = fetch_batch(0,2,operation)
                self.assertEqual(batch.function_entry & 1,int(operation.startswith('t32-')))
                expected = (FUNCTION_PAGE+8,) if operation=='a32-blx' else (FUNCTION_PAGE+5,) if operation=='t32-blx' else ()
                self.assertEqual(batch.call_returns,expected)
                self.assertTrue(fetch_fixture(operation).startswith('sr_target_fixture_dynamic_fetch'))
        with self.assertRaises(ValueError):
            fetch_batch(0,2,'t32-mov-pc')
