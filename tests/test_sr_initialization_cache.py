from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from armport.errors import InputError
from armport.sr_initialization_cache import (
    InitializationCache, candidates_record, restore_candidates,
    helpers_record, restore_helpers, ranges_record, restore_ranges,
    map_record, restore_map, validate_static_plan, blocks_record, restore_blocks,
)
from armport.sr_native_helpers import NativeHelperIndex
from armport.sr_verify_fn import SrFunctionCandidate
from armport.sr_work_cache import BoundedWorkCache


class InitializationCacheTests(unittest.TestCase):
    def cache(self, root, source, **options):
        return InitializationCache(BoundedWorkCache(root/'cache', reserve_bytes=0),
                                   {'source': source}, **options)

    def test_persistent_reuse_relocation_and_byte_or_implementation_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root/'source'
            source.write_text('same inputs')
            build = Mock(return_value={'ready': [1, 2, 3]})
            first = self.cache(root, source)
            self.assertEqual(first.get('plan', build), build.return_value)
            # A new process/cache object and a relocated identical input reuse
            # the same complete artifact; no run name participates in the key.
            relocated = root/'relocated'
            relocated.write_bytes(source.read_bytes())
            second = self.cache(root, relocated)
            self.assertEqual(second.get('plan', build), build.return_value)
            self.assertEqual(build.call_count, 1)
            self.assertEqual(second.snapshot()['hits'], 1)
            source.write_text('new inputs!')
            self.cache(root, source).get('plan', build)
            self.cache(root, source, parameters={'implementation': 2}).get('plan', build)
            self.assertEqual(build.call_count, 3)
            # All old immutable records remain readable.
            self.assertEqual(self.cache(root, relocated).get('plan', build), build.return_value)
            self.assertEqual(build.call_count, 3)

    def test_failure_changed_inputs_and_quota_never_publish_reusable_partial_work(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root/'source'
            source.write_text('old')
            cache = self.cache(root, source)
            def change():
                source.write_text('new')
                return {'ready': True}
            with self.assertRaisesRegex(InputError, 'inputs changed'):
                cache.get('plan', change)
            self.assertEqual(list((root/'cache/prepared-index').glob('*/*')), [])
            cache = self.cache(root, source)
            with self.assertRaisesRegex(InputError, 'construction failed'):
                cache.get('plan', Mock(side_effect=InputError('construction failed')))
            self.assertEqual(list((root/'cache/prepared-index').glob('*/*')), [])
            cache.cache.max_bytes = 0
            self.assertEqual(cache.get('plan', lambda: [1]), [1])
            self.assertEqual(cache.snapshot()['sections'][0]['publication'], 'budget')
            self.assertEqual(list((root/'cache/prepared-index').glob('*/*')), [])

    def test_corrupt_bytes_preserved_and_fresh_static_policy_recomputes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root/'source'
            source.write_text('input')
            self.cache(root, source).get('plan', lambda: [1])
            build = Mock(return_value=[1])
            fresh = self.cache(root, source, policy='fresh')
            self.assertEqual(fresh.get('plan', build), [1])
            build.assert_called_once()
            path = next((root/'cache/prepared-index').glob('*/*'))
            path.write_bytes(b'broken')
            with self.assertRaisesRegex(InputError, 'bytes preserved'):
                self.cache(root, source).get('plan', build)
            self.assertEqual(path.read_bytes(), b'broken')
            self.assertEqual(build.call_count, 1)

    def test_helper_roundtrip_keeps_bounded_closures_and_rejects_unknown_edges(self):
        # Construct a real SCC: a call followed by a loop back to that call.
        packets = {
            'a': dict(symbol='root', instructions=[
                dict(offset=0, size=4, mnemonic='bl', operands=[{'type': 'target', 'label': 'helper'}]),
                dict(offset=4, size=4, mnemonic='b', operands=[{'type': 'target', 'label': '.Lsrc_0'}])]),
            'b': dict(symbol='helper', instructions=[]),
        }
        eligible = {('lib', 'a'), ('lib', 'b')}
        original = NativeHelperIndex(eligible, packets)
        restored = restore_helpers(helpers_record(original), eligible, packets)
        self.assertIs(restored.packets, packets)
        self.assertEqual(restored.owners('lib', 'a'), ('a', 'b'))
        self.assertEqual(restored.owners('lib', 'a'), original.owners('lib', 'a'))
        bad = helpers_record(original)
        bad['dependencies'][0][2].append('unknown')
        with self.assertRaisesRegex(ValueError, 'dependency'):
            restore_helpers(bad, eligible, packets)

    def test_packed_ranges_and_candidate_indexes_preserve_exact_pcs_without_duplicates(self):
        ranges = {'sr_f_0': ((0, 8, 4096), (8, 12, 4100))}
        encoded = ranges_record(ranges)
        self.assertEqual(restore_ranges(encoded), ranges)
        with self.assertRaisesRegex(ValueError, 'range'):
            restore_ranges(ranges_record({'bad': ((4, 0, 4096),)}))
        pcs = (4096, 4100)
        original = SrFunctionCandidate('lib', 'owner', 4096, 2, 8, 1,
                                       exact_pc_values=pcs, emission_dir=Path('/old'))
        record = candidates_record((original,))
        self.assertNotIn('exact_pc_values', record[0])
        restored, = restore_candidates(record, 'lib', Path('/new'), {'owner': pcs})
        self.assertIs(restored.exact_pc_values, pcs)
        self.assertEqual(restored.emission_dir, Path('/new'))
        record[0]['exact_pcs'] = 3
        with self.assertRaisesRegex(ValueError, 'owner'):
            restore_candidates(record, 'lib', Path('/new'), {'owner': pcs})

    def test_complete_map_and_coverage_indexes_roundtrip_without_pc_reordering(self):
        from armport.sr_b3 import SrTargetMapIndex, SrTargetTransfer
        from armport.sr_coverage_fn import SrCoverageBlock
        # Map-order PCs can repeat or be unsorted. Candidate exact-PC values
        # must still have the canonical set semantics of the original parser.
        index = SrTargetMapIndex({'owner': (SrTargetTransfer('owner', 'symbol', 4096, 4, 8, 'svc'),)},
            {'symbol': ((0, 8, 4096), (8, 12, 4100))}, {'owner': (4100, 4096, 4096)})
        self.assertEqual(restore_map(map_record(index)), index)
        candidate = SrFunctionCandidate('lib', 'owner', 4096, 3, 8, 1,
            exact_pc_values=(4096, 4100))
        restored, = restore_candidates(candidates_record((candidate,)), 'lib', Path('/new'),
                                        index.mapped_pc_values)
        self.assertEqual(restored.exact_pc_values, (4096, 4100))
        blocks = {'owner': (SrCoverageBlock('owner', 'symbol', 'counter', 0, 4096, 0),)}
        self.assertEqual(restore_blocks(blocks_record(blocks)), blocks)

    def test_plan_runtime_admission_failure_is_never_cached(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root/'source'
            source.write_text('input')
            with patch('armport.sr_verify_fn.validate_function_plan', return_value=('owner',)), \
                 patch('armport.sr_runtime_owner_baseline.require_isolated_runtime_contract',
                       side_effect=InputError('live_unwind_context_required')):
                with self.assertRaisesRegex(InputError, 'live_unwind'):
                    self.cache(root, source).get('plan', lambda: validate_static_plan([], {}, {}))
            self.assertEqual(list((root/'cache/prepared-index').glob('*/*')), [])
