import struct
import unittest
from types import SimpleNamespace

from tools.sr_function_failure_replay import (saved_batch_bindings, saved_input_profile,
                                            source_diagnostic_summary, restore_retained_guards,
                                            owner_guest_base)
from armport.errors import InputError
from tools.sr_function_worker_canary import FUNCTION_PAGE, canaries
from tools.sr_neon_memory_canary import input_batch
from armport.sr_function_abi import SrFunctionPage


class SavedBatchBindingsTests(unittest.TestCase):
    def test_matching_source_resource_failure_is_never_campaign_acceptance_or_promotion(self):
        result = SimpleNamespace(status=6, vector_runs=0, failure_vector_index=0)
        summary = source_diagnostic_summary(result, 6, False, 2.0, 'bounded-object-v1', 50)
        self.assertEqual(summary['decision'], 'REPRODUCED')
        self.assertEqual(summary['scope'], 'diagnostic_only')
        self.assertEqual(summary['exact_pcs_promoted'], 0)
        self.assertEqual(summary['source_vectors'], 0)
        for expected, hit in ((0, False), (6, True)):
            self.assertEqual(source_diagnostic_summary(result, expected, hit, 2.0, 'bounded-object-v1', 50)['decision'],
                             'DIFFERENT_STATUS')

    def test_replay_preserves_explicit_fixture_profile_and_rejects_unknown(self):
        header = list(struct.unpack_from('<16I2Q12I', canaries()[0][1]))
        self.assertEqual(saved_input_profile(header), 'seeded')
        header[4] = 1
        self.assertEqual(saved_input_profile(header), 'bounded-object-v1')
        header[4] = 2
        self.assertEqual(saved_input_profile(header),'bounded-arguments-v1')
        header[4] = 3
        with self.assertRaisesRegex(InputError, 'unsupported fixture profile'):
            saved_input_profile(header)
    def setUp(self):
        self.encoded = canaries()[0][1]
        header = struct.unpack_from("<16I2Q12I", self.encoded)
        self.candidate = SimpleNamespace(entry=header[9], code_size=header[10] - header[9])

    def test_immutable_roles_and_instruction_bytes_recovered(self):
        roles, pages = saved_batch_bindings(self.encoded, self.candidate)
        self.assertEqual(len(roles), 1)
        self.assertEqual(pages[FUNCTION_PAGE][:8], bytes.fromhex("010080e21eff2fe1"))

    def test_wrong_function_and_truncation_rejected(self):
        with self.assertRaises(ValueError):
            saved_batch_bindings(self.encoded[:80], self.candidate)
        with self.assertRaises(ValueError):
            saved_batch_bindings(self.encoded, SimpleNamespace(entry=FUNCTION_PAGE + 4, code_size=4))

    def test_target_discovered_guards_restore_without_changing_canonical_pages(self):
        from tools.sr_function_worker_canary import HEAP
        encoded = input_batch(0, bytes.fromhex('1eff2fe1'), 'guard')
        original = SrFunctionPage(HEAP, None, size=4096)
        # restore_retained_guards returns the same immutable batch type used
        # by production; use a tiny dataclass fixture for the retained pages.
        from dataclasses import dataclass
        @dataclass(frozen=True)
        class Batch:
            pages: tuple
        restored = restore_retained_guards(Batch((original,)), encoded)
        self.assertIs(restored.pages[0], original)
        self.assertEqual(len(restored.pages), 2)
        self.assertTrue(restored.pages[1].guard)
        self.assertEqual(restored.pages[1].guest_address, HEAP+4096)
        with self.assertRaisesRegex(InputError, 'overlaps'):
            restore_retained_guards(restored, encoded)

    def test_diagnostic_owner_coordinates_bind_non_round_library_base(self):
        assembly='sr_f_14002340:\nnop\nb .Lg_00002340\n.Lg_00002340:\nret\n'
        self.assertEqual(owner_guest_base(assembly,0x14002340),0x14000000)
        for text in (assembly.replace('b .Lg_', 'b .Lunknown_'),
                     assembly.replace('.Lg_00002340:', '.Lg_00002344:'),
                     assembly.replace('sr_f_14002340:', 'sr_f_16002340:')):
            with self.assertRaisesRegex(InputError, 'diagnostic owner'):
                owner_guest_base(text,0x14002340)

    def test_table_and_content_bounds_rejected(self):
        encoded = bytearray(self.encoded)
        struct.pack_into("<I", encoded, 84, len(encoded))  # intercept table offset
        with self.assertRaises(ValueError):
            saved_batch_bindings(encoded, self.candidate)
        encoded = bytearray(self.encoded)
        header = struct.unpack_from("<16I2Q12I", encoded)
        struct.pack_into("<I", encoded, header[18] + 12, len(encoded) - 1)
        with self.assertRaises(ValueError):
            saved_batch_bindings(encoded, self.candidate)
