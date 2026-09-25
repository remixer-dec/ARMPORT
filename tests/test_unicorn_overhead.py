"""Compatibility checks for invariant Unicorn input preparation."""
import unittest
from dataclasses import replace

from armport.mproj_campaign import (
    GUEST_REGION_SIZE, _MEMORY_PATTERNS, _memory_image,
    _recipe_memory_image, _xorshift_bytes, generate_mproj_state_recipes,
)


def legacy_image(pattern, size, label, seed):
    if pattern == 'zero':
        return bytes(size)
    if pattern == 'ones':
        return b'\xff' * size
    if pattern == 'incrementing':
        shift = 0 if label == 'guest_data' else 97
        return bytes((i + shift) & 255 for i in range(size))
    if pattern == 'byte_9_split_word_1':
        split = size // 2
        return b'\x09' * split + (1).to_bytes(4, 'little') * ((size - split) // 4)
    if pattern.startswith('byte_'):
        return bytes([int(pattern[5:])]) * size
    salt = 0x44415441 if label == 'guest_data' else 0x535441434b
    return _xorshift_bytes(seed ^ salt, size)


class UnicornImageTests(unittest.TestCase):
    def test_all_patterns_preserve_bytes_and_private_patches(self):
        base = generate_mproj_state_recipes(master_seed=89)[0]
        for pattern in sorted(_MEMORY_PATTERNS):
            for label in ('guest_data', 'guest_stack'):
                for seed in (0, 1, 89, 2**64 - 1, 2**64 + 13):
                    recipe = replace(base, memory_pattern=pattern, seed=seed)
                    actual = _memory_image(recipe, label)
                    self.assertEqual(actual, legacy_image(pattern, GUEST_REGION_SIZE, label, seed))
                    private = bytearray(actual)
                    private[4095:4098] = b'abc'
                    self.assertEqual(_memory_image(recipe, label), actual)
                    self.assertIs(_memory_image(recipe, label), actual)

    def test_periodic_tail_and_cache_bound(self):
        _recipe_memory_image.cache_clear()
        for size in (1, 255, 256, 257, 4097):
            for label in ('guest_data', 'guest_stack'):
                self.assertEqual(
                    _recipe_memory_image('incrementing', size, label, 0),
                    legacy_image('incrementing', size, label, 0),
                )
        for seed in range(140):
            _recipe_memory_image('random', 17, 'guest_data', seed)
        self.assertEqual(_recipe_memory_image.cache_info().currsize, 128)


class UnicornPreparedTests(unittest.TestCase):
    def test_state_identity_owns_sequences_and_draft_checks_conflicts(self):
        from unittest.mock import patch
        from armport import mproj_emulator as emulator
        from armport.io import stable_digest
        from armport.mproj_campaign import materialize_mproj_generated_state
        from armport.mproj_dispatcher import MprojDispatchKey
        from armport.mproj_bridge import MprojCacheError

        state = materialize_mproj_generated_state(
            key=MprojDispatchKey.from_guest_id(0x1000, 0),
            recipe=generate_mproj_state_recipes(master_seed=89)[0],
        )
        pending, regions, vector = [1], list(state.memory), bytearray(state.vector_image)
        state = replace(state, memory=regions, vector_image=vector, boundary=replace(
            state.boundary, thread=replace(state.boundary.thread, pending_signals=pending),
        ))
        expected = stable_digest(state.as_record())
        pending.append(2)
        regions.clear()
        vector[0] ^= 1
        with patch.object(emulator, 'stable_digest', wraps=stable_digest) as digest:
            self.assertTrue(state.concrete_state_id == expected)
            self.assertTrue(state.concrete_state_id == expected)
            self.assertEqual(digest.call_count, 1)
        self.assertEqual(state.boundary.thread.pending_signals, (1,))
        self.assertTrue(replace(state).concrete_state_id == expected)
        draft = emulator._MprojConcreteStateDraft(state.boundary, state.vector_image, state.memory)
        self.assertEqual(draft.seal().as_record(), state.as_record())
        with self.assertRaises(MprojCacheError):
            replace(draft, vector_image=bytes(vector))
        first = emulator.MprojConcreteMemoryPatch('first', 0x1000, b'abcd')
        draft = replace(draft, elf_memory_patches=(first,))
        with self.assertRaises(MprojCacheError):
            replace(draft, elf_memory_patches=(first, replace(first, address=0x1002)))

    def test_bounded_execution_matches_materialized_artifacts(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from armport.io import _canonical_json, read_jsonl
        from armport.mproj_unit_campaign import execute_mproj_verification_unit_campaign
        from armport.mproj_unit_campaign_stream import execute_mproj_verification_unit_campaign_streaming
        from tests import test_mproj_memory_faults as memory_faults

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def capture(**kwargs):
                kwargs['units'] = tuple(kwargs['units'])
                kwargs['anchors'] = tuple(kwargs['anchors'])
                result = execute_mproj_verification_unit_campaign(**kwargs)
                for chunk in (1, 7):
                    args = dict(kwargs)
                    args.pop('retain_executions', None)
                    args['execution_cache'] = None
                    args['execution_sink'] = lambda item: None
                    streamed = execute_mproj_verification_unit_campaign_streaming(
                        **args, witnesses_path=root / 'w.jsonl',
                        mutation_proofs_path=root / 'p.jsonl', errors_path=root / 'x.jsonl',
                        evidence_path=root / 'e.jsonl', chunk_records=chunk,
                    )
                    changed_fields = sorted(key for key in streamed.report.keys() | result.report.keys()
                                            if streamed.report.get(key) != result.report.get(key))
                    self.assertFalse(changed_fields, 'streaming report fields differ: ' + ', '.join(changed_fields))
                    for path, values in (
                        (streamed.witnesses_path, result.witnesses),
                        (streamed.mutation_proofs_path, result.mutation_proofs),
                        (streamed.evidence_path, result.evidence),
                    ):
                        expected = _canonical_json([value.as_record() for value in values])
                        self.assertTrue(_canonical_json(list(read_jsonl(path))) == expected,
                                        'streaming artifact differs')
                    self.assertTrue(list(read_jsonl(streamed.errors_path)) == list(result.execution_errors))
                return result

            with patch.object(memory_faults, 'execute_mproj_verification_unit_campaign', capture):
                memory_faults.MprojMemoryFaultTests(
                    'test_verification_unit_single_memory_fault_executes_both_boundaries'
                ).debug()

    def test_snapshot_owns_nested_fields_and_rejects_mutation(self):
        import copy
        from armport.mproj_bridge import MprojCacheError
        from armport.mproj_prepared import _snapshot
        from tests.mproj_support.units import _verification_unit
        unit = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        snapshot = _snapshot(unit)
        snapshot.validate_identity()
        self.assertEqual(snapshot.as_record(), unit.as_record())
        with self.assertRaises(TypeError):
            snapshot.pairing_proof['changed'] = True
        unit.pairing_proof['changed'] = True
        self.assertNotIn('changed', snapshot.pairing_proof)
        with self.assertRaises(MprojCacheError):
            unit.validate_identity()
        mutable_copy = copy.deepcopy(snapshot.pairing_proof)
        mutable_copy['changed'] = True
        self.assertNotIn('changed', snapshot.pairing_proof)
        with self.assertRaises(TypeError):
            _snapshot({'unsupported': bytearray(b'x')})

    def test_region_owns_input_and_replacement_recomputes_identity(self):
        import hashlib
        from armport.mproj_emulator import MprojConcreteMemoryRegion
        source = bytearray(b'abcd')
        region = MprojConcreteMemoryRegion('data', 4096, source)
        source[0] = 0
        self.assertEqual(region.data, b'abcd')
        self.assertEqual(region.sha256, hashlib.sha256(b'abcd').hexdigest())
        changed = replace(region, data=b'efgh')
        self.assertEqual(changed.sha256, hashlib.sha256(b'efgh').hexdigest())

    def test_memory_fault_evidence_matches_unprepared_execution(self):
        import copy
        import shutil
        import tempfile
        from contextlib import nullcontext
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        from armport import mproj_campaign, mproj_unit_campaign
        from armport.io import _canonical_json
        from tests import test_mproj_memory_faults as memory_faults

        execute = mproj_unit_campaign.execute_mproj_verification_unit_campaign
        run_case = mproj_unit_campaign.run_mproj_verification_unit_case
        write_elf = memory_faults.write_arm_elf

        def collect(legacy, root):
            records = []
            prepared_units = 0

            def capture(**kwargs):
                nonlocal prepared_units
                kwargs['units'] = tuple(kwargs['units'])
                prepared_units += len(kwargs['units'])
                result = execute(**kwargs)
                records.append(_canonical_json({
                    'executions': [item.as_record() for item in result.executions],
                    'witnesses': [item.as_record() for item in result.witnesses],
                    'proofs': [item.as_record() for item in result.mutation_proofs],
                    'evidence': [item.as_record() for item in result.evidence],
                    'errors': list(result.execution_errors),
                    'report': result.report,
                }))
                return result

            def unprepared(**kwargs):
                # A separately owned public input must take the validating path.
                kwargs['unit'] = copy.deepcopy(kwargs['unit'])
                return run_case(**kwargs)

            def old_image(recipe, label):
                return legacy_image(recipe.memory_pattern, GUEST_REGION_SIZE, label, recipe.seed)

            from contextlib import ExitStack
            with ExitStack() as stack:
                automata = stack.enter_context(patch.object(
                    mproj_campaign, 'MprojPairedExitAutomaton',
                    wraps=mproj_campaign.MprojPairedExitAutomaton,
                ))
                stack.enter_context(patch.object(
                    memory_faults, 'tempfile',
                    SimpleNamespace(TemporaryDirectory=lambda: nullcontext(root)),
                ))
                stack.enter_context(patch.object(
                    memory_faults, 'write_arm_elf',
                    lambda path, **kwargs: (
                        None if path.exists() else write_elf(path, **kwargs)
                    ),
                ))
                stack.enter_context(patch.object(memory_faults, 'execute_mproj_verification_unit_campaign', capture))
                if legacy:
                    from armport.mproj_emulator import MprojUnicornBoundaryRunner
                    stack.enter_context(patch.object(
                        MprojUnicornBoundaryRunner, '_own_engine', lambda self, engine: engine,
                    ))
                    stack.enter_context(patch.object(mproj_campaign, '_memory_image', old_image))
                    stack.enter_context(patch.object(mproj_unit_campaign, 'run_mproj_verification_unit_case', unprepared))
                fixture = memory_faults.MprojMemoryFaultTests('test_verification_unit_single_memory_fault_executes_both_boundaries')
                fixture.debug()
                if not legacy:
                    self.assertEqual(automata.call_count, prepared_units)
            return records

        # The cache binds source path, inode and mtime. Keep that frozen input,
        # but remove result caches so both variants start with cold caches.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'fixture'
            root.mkdir()
            before = collect(True, str(root))
            shutil.rmtree(root / 'execution-cache')
            after = collect(False, str(root))
        self.assertEqual(len(before), 4)
        if before != after:
            import json
            def differences(a, b, path=''):
                if isinstance(a, dict) and isinstance(b, dict):
                    for key in a.keys() | b.keys():
                        yield from differences(a.get(key), b.get(key), path + '/' + key)
                elif isinstance(a, list) and isinstance(b, list):
                    for index, (left, right) in enumerate(zip(a, b)):
                        yield from differences(left, right, path + '/' + str(index))
                elif a != b:
                    yield path
            changed = sorted(set(path for a, b in zip(before, after) for path in differences(json.loads(a), json.loads(b))))
            self.fail('canonical fields changed: ' + ', '.join(changed[:12]))

    def test_page_template_overlays_are_private_and_preserve_permissions(self):
        from armport.mproj_emulator import _add_page_region, PAGE_SIZE
        pages, permissions = {}, {}
        _add_page_region(pages, permissions, start=4095, data=b'abcd', memory_size=4, permissions='r')
        template = {page: bytes(data) for page, data in pages.items()}
        overlay = dict(template)
        overlay_permissions = dict(permissions)
        _add_page_region(overlay, overlay_permissions, start=4096, data=b'XY', memory_size=2, permissions='w')
        self.assertEqual(template[PAGE_SIZE][:3], b'bcd')
        self.assertEqual(overlay[PAGE_SIZE][:3], b'XYd')
        self.assertEqual(overlay[0][-1:], b'a')
        self.assertEqual(overlay_permissions[PAGE_SIZE], 3)
        self.assertEqual(permissions[PAGE_SIZE], 1)

    def test_result_cache_reuses_analysis_and_rejects_changed_payload(self):
        import gzip
        from pathlib import Path
        from unittest.mock import patch
        from armport import mproj_unit_campaign
        from armport import mproj_unit_planning
        from armport.mproj_unit_result_cache import MprojUnitResultCache
        from tests import test_mproj_memory_faults as memory_faults

        execute = mproj_unit_campaign.execute_mproj_verification_unit_campaign
        checked = False

        def capture(**kwargs):
            nonlocal checked
            kwargs['units'] = tuple(kwargs['units'])
            result = execute(**kwargs)
            if checked:
                return result
            checked = True
            cache_root = kwargs['runner'].source_path.parent / 'prepared-results'
            cache = MprojUnitResultCache(cache_root)
            arguments = {
                **kwargs,
                'unit_result_cache': cache,
                'execution_artifact_mode': 'identity',
                'retain_executions': False,
                'execution_sink': lambda record: None,
            }
            cold_ids, warm_ids, reverse_ids = [], [], []

            def identity(item):
                return (item if isinstance(item, dict) else item.as_record())['execution_id']

            with patch.object(
                mproj_unit_planning, 'build_directed_path_recipes',
                wraps=mproj_unit_planning.build_directed_path_recipes,
            ) as planning:
                cold = execute(**{**arguments, 'execution_sink': lambda item: cold_ids.append(identity(item))})
                self.assertEqual(planning.call_count, len(kwargs['units']))
            self.assertTrue(cold.report == result.report, 'cold cache evidence changed')
            write_only_cache = MprojUnitResultCache(cache_root / 'write-only')
            with patch.object(
                MprojUnitResultCache,
                'candidates',
                side_effect=AssertionError('write-only cache attempted a read'),
            ):
                write_only = execute(**{
                    **arguments,
                    'unit_result_cache': write_only_cache,
                    'unit_result_cache_read': False,
                })
            self.assertTrue(
                write_only.report == result.report,
                'write-only cache evidence changed',
            )
            self.assertEqual(write_only_cache.writes, len(kwargs['units']))
            with patch.object(
                mproj_unit_campaign, '_materialize_unit_campaign_state',
                side_effect=AssertionError('exact cache hit reran guest execution'),
            ):
                warm = execute(**{**arguments, 'execution_sink': lambda item: warm_ids.append(identity(item))})
            self.assertTrue(warm.report == result.report, 'warm cache evidence changed')
            self.assertGreater(cache.summary()['hits'], 0)
            reverse = execute(**{
                **arguments, 'unit_result_cache': None,
                'units': tuple(reversed(kwargs['units'])),
                'execution_sink': lambda item: reverse_ids.append(identity(item)),
            })
            self.assertTrue(set(cold_ids) == set(warm_ids) == set(reverse_ids),
                            'canonical execution identities differ')
            for name in ('witnesses', 'mutation_proofs', 'evidence', 'execution_errors', 'report'):
                self.assertTrue(getattr(warm, name) == getattr(reverse, name),
                                'exact cache/fresh reverse differs: ' + name)
            rebound_cache = MprojUnitResultCache(cache_root)
            with patch.object(mproj_unit_campaign, 'MPROJ_UNIT_CAMPAIGN_VERSION', 'fixture-artifact-revision'):
                execute(**{**arguments, 'unit_result_cache': rebound_cache})
            self.assertEqual(rebound_cache.artifact_rebind_hits, len(kwargs['units']))
            damaged_paths = tuple(Path(cache_root).rglob('*.json.gz'))
            for path in damaged_paths:
                path.write_bytes(gzip.compress(b'{}', mtime=0))
            rejected = execute(**arguments)
            self.assertTrue(rejected.report == result.report, 'rejected cache evidence changed')
            self.assertGreater(cache.summary()['rejected_entries'], 0)
            healed_cache = MprojUnitResultCache(cache_root)
            with patch.object(
                mproj_unit_campaign, '_materialize_unit_campaign_state',
                side_effect=AssertionError('recovered cache hit reran execution'),
            ):
                healed = execute(**{**arguments, 'unit_result_cache': healed_cache})
            self.assertTrue(healed.report == result.report, 'recovered evidence changed')
            self.assertEqual(healed_cache.recovery_hits, len(kwargs['units']))
            self.assertTrue(all(path.read_bytes() == gzip.compress(b'{}', mtime=0)
                                for path in damaged_paths), 'original cache bytes changed')
            failed_cache = MprojUnitResultCache(cache_root / 'failed-fixture')
            with patch.object(
                mproj_unit_campaign, '_materialize_unit_campaign_state',
                side_effect=RuntimeError('fixture state failure'),
            ):
                execute(**{**arguments, 'unit_result_cache': failed_cache})
            self.assertEqual(failed_cache.writes, 0, 'incomplete results occupied immutable slots')
            return result

        with patch.object(memory_faults, 'execute_mproj_verification_unit_campaign', capture):
            memory_faults.MprojMemoryFaultTests(
                'test_verification_unit_single_memory_fault_executes_both_boundaries'
            ).debug()
        self.assertTrue(checked)
