"""Reuse complete static artifacts only under their current source binding."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import os

from armport.errors import InputError
from armport.io import write_json
from armport.sr_static_stage_cache import StaticStageCache, emission_inputs, implementation_inputs
from armport.sr_work_cache import BoundedWorkCache


class StaticStageCacheTests(unittest.TestCase):
    def test_emission_status_proof_reuses_only_the_bound_inputs(self):
        from armport.sr_fp_liveness import bind_library_status_cache, cached_library_status_proof
        from armport.sr_function import EmitLibrary

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, packets, census = (root / name for name in ("source", "packets", "census"))
            for path in (source, packets, census):
                path.write_text(path.name)
            library = EmitLibrary("fixture", source, packets, census, 0x10000000)
            proof = {"schema": "armport_fp_status_liveness_v1", "decision": "EAGER"}
            with patch("armport.sr_fp_liveness.library_status_proof", return_value=proof) as measure, \
                    patch("armport.sr_static_stage_cache.BoundedWorkCache",
                          side_effect=lambda path, **_: BoundedWorkCache(path, reserve_bytes=0)):
                for _ in range(2):
                    cache = bind_library_status_cache(library, root / "cache")
                    self.assertEqual(cached_library_status_proof([], library, cache), proof)
                self.assertEqual(measure.call_count, 1)
                packets.write_text("changed fixture")
                cache = bind_library_status_cache(library, root / "cache")
                self.assertEqual(cached_library_status_proof([], library, cache), proof)
                self.assertEqual(measure.call_count, 2)

    def test_inode_changes_require_matching_complete_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            driver = root/'driver.py'
            driver.write_text('')
            source = root/'input.s'
            source.write_text('original')
            output = root/'output'
            output.mkdir()
            write_json(output/'summary.json', {'decision':'PASS'})
            for altered_bytes in (False, True):
                cache = StaticStageCache(stage='fixture', parameters={},
                    inputs={'assembly':source}, script=driver, files=('summary.json',),
                    summary='summary.json', decision='PASS', cache_root=root/'cache')
                remapped = {name: (stat[0], stat[1]+100, *stat[2:])
                            for name, stat in cache.stats.items()}
                if altered_bytes:
                    source.write_text('modified')  # Equal size; synthetic stats hide timestamps.
                with patch.object(cache, '_stats', return_value=remapped):
                    if altered_bytes:
                        with self.assertRaisesRegex(InputError, 'inputs changed'):
                            cache._require_unchanged_inputs('fixture')
                    else:
                        binding = dict(cache.binding)
                        cache._require_unchanged_inputs('fixture')
                        self.assertEqual(cache.stats, remapped)
                        self.assertEqual(cache.binding, binding)

    def test_binding_accepts_inode_drift_only_for_the_same_bytes(self):
        import armport.sr_static_stage_cache as module
        real_identities, real_stats = module.work_environment_identities, StaticStageCache._path_stats
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            driver = root/'driver.py'
            driver.write_text('')
            source = root/'input.s'
            source.write_text('original')
            def bind():
                return StaticStageCache(stage='fixture', parameters={},
                    inputs={'assembly': source}, script=driver, files=('summary.json',),
                    summary='summary.json', decision='PASS', cache_root=root/'cache')
            expected = bind().binding
            for altered_bytes in (False, True):
                source.write_text('original')
                drift = []
                def identities(maps, **kwargs):
                    result = real_identities(maps, **kwargs)
                    if not drift:  # The mount renumbers inodes during the first full read.
                        drift.append(True)
                        if altered_bytes:
                            source.write_text('modified')  # Equal size; synthetic stats hide times.
                    return result
                def stats(paths):
                    values = real_stats(paths)
                    if not drift:
                        return values
                    return {name: (value[0], value[1]+100, *value[2:]) if name.endswith('assembly')
                            else value for name, value in values.items()}
                with patch.object(module, 'work_environment_identities', identities), \
                        patch.object(StaticStageCache, '_path_stats', staticmethod(stats)), \
                        patch.object(StaticStageCache, '_stats',
                                     lambda self: StaticStageCache._path_stats(self.paths)):
                    if altered_bytes:
                        with self.assertRaisesRegex(InputError, 'inputs changed while binding'):
                            bind()
                    else:
                        cache = bind()
                        self.assertEqual(cache.binding, expected)
                        self.assertEqual(cache.stats['input/assembly'][1],
                                         real_stats({'a': source})['a'][1] + 100)

    def test_publication_rejects_changed_inputs_with_bounded_diagnostics(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            driver = root/'driver.py'
            driver.write_text('')
            source = root/'input.s'
            source.write_text('original')
            output = root/'output'
            output.mkdir()
            write_json(output/'summary.json', {'decision':'PASS'})
            for rewrite in (False, True):
                cache = StaticStageCache(stage='fixture',parameters={},
                    inputs={'assembly':source},script=driver,files=('summary.json',),
                    summary='summary.json',decision='PASS',cache_root=root/'cache')
                if rewrite:
                    source.write_text('changed bytes')
                else:
                    previous = source.stat()
                    os.utime(source, ns=(previous.st_atime_ns,previous.st_mtime_ns+1000000))
                with self.assertRaisesRegex(InputError, r'input/assembly \[.*mtime'):
                    cache.publish(output)
                self.assertIsNone(cache.cache.load_prepared(cache.binding))
                self.assertTrue((output/'summary.json').is_file())

    def test_dependency_closure_covers_nested_imports_and_falls_back_for_dynamic_code(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            package=root/'armport'
            package.mkdir()
            (package/'__init__.py').write_text('')
            (package/'lower.py').write_text('def lower():\n    from .leaf import emit\n')
            (package/'leaf.py').write_text('emit=1\n')
            (package/'unrelated.py').write_text('unused=1\n')
            driver=root/'driver.py'
            driver.write_text('from armport.lower import lower\n')
            paths,scope=implementation_inputs(driver,package)
            self.assertEqual(scope,'static-import-closure-v1')
            self.assertIn('implementation/leaf.py',paths)
            self.assertNotIn('implementation/unrelated.py',paths)
            (package/'leaf.py').write_text("emit=__import__('armport.unrelated')\n")
            paths,scope=implementation_inputs(driver,package)
            self.assertEqual(scope,'whole-package-fallback')
            self.assertIn('implementation/unrelated.py',paths)

    def test_changed_assembly_or_object_misses_and_preserves_prior_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            emit=root/'emit'
            (emit/'functions').mkdir(parents=True)
            for name in ('emit-summary.json','entries.jsonl','sr-map.jsonl.gz'):
                (emit/name).write_bytes(b'fixture')
            assembly=emit/'functions/f.s'
            obj=emit/'functions/f.o'
            assembly.write_bytes(b'old assembly')
            obj.write_bytes(b'old object')
            driver=root/'driver.py'
            driver.write_text('')
            def bind():
                return StaticStageCache(stage='fixture',parameters={'policy':'exact'},
                    inputs=emission_inputs(emit),script=driver,files=('summary.json',),
                    summary='summary.json',decision='PASS',cache_root=root/'cache')
            def bounded(path,**kwargs):
                return BoundedWorkCache(path,max_bytes=kwargs['max_bytes'],reserve_bytes=0)
            # This fixture has no compiler execution and uses a small disk
            # budget; production keeps its normal reserve and dependencies.
            with patch('armport.sr_static_stage_cache.BoundedWorkCache',side_effect=bounded):
                original=bind()
                first=root/'first'
                first.mkdir()
                write_json(first/'summary.json',{'decision':'PASS','revision':'old'})
                self.assertEqual(original.publish(first),'stored')
                self.assertIsNotNone(bind().restore(root/'new-run-same-inputs'))
                assembly.write_bytes(b'new assembly')
                self.assertIsNone(bind().restore(root/'changed-assembly'))
                assembly.write_bytes(b'old assembly')
                obj.write_bytes(b'new object')
                self.assertIsNone(bind().restore(root/'changed-object'))
                obj.write_bytes(b'old object')
                self.assertIsNotNone(bind().restore(root/'original-still-readable'))

