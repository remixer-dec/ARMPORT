from pathlib import Path
import tempfile
import unittest

from armport.errors import InputError
from armport.sr_function_layout import order_function_objects
from armport.sr_module import _validate_emit_dir
from armport.io import write_json


class FunctionLayoutTests(unittest.TestCase):
    def test_hot_call_chains_and_cold_fallback_are_deterministic(self):
        objects = [Path(f'sr_f_{i:08x}.o') for i in range(10)]
        profile = {'schema': 'armport_sr_function_layout_v1', 'source_digest': 'fixture',
                   'hotness': {objects[i].stem: value for i, value in ((2, 100), (8, 90), (5, 80), (7, 20))},
                   'edges': [{'caller': objects[a].stem, 'callee': objects[b].stem, 'weight': weight}
                             for a, b, weight in ((2, 8, 100), (8, 5, 90), (5, 2, 80), (5, 7, 10))]}
        order = order_function_objects(objects, profile, source_digest='fixture')
        self.assertEqual(order[:4], [objects[i] for i in (2, 8, 5, 7)])
        self.assertEqual(order[4:], [objects[i] for i in (0, 1, 3, 4, 6, 9)])
        reversed_profile = {**profile, 'edges': list(reversed(profile['edges']))}
        self.assertEqual(order_function_objects(list(reversed(objects)), reversed_profile,
                                               source_digest='fixture'), order)

    def test_unknown_functions_bad_weights_and_stale_profile_fail_closed(self):
        objects = [Path('sr_f_00001000.o')]
        profile = {'schema': 'armport_sr_function_layout_v1', 'source_digest': 'fixture',
                   'hotness': {'sr_f_00001000': 1}, 'edges': []}
        for bad in ({**profile, 'source_digest': 'stale'},
                    {**profile, 'hotness': {'unknown': 1}},
                    {**profile, 'hotness': {'sr_f_00001000': True}},
                    {**profile, 'edges': [{'caller': 'sr_f_00001000', 'callee': 'unknown', 'weight': 1}]}):
            with self.subTest(profile=bad), self.assertRaisesRegex(InputError, 'SR_FUNCTION_LAYOUT'):
                order_function_objects(objects, bad, source_digest='fixture')

    def test_emit_validation_applies_order_only_when_explicitly_configured(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root/'functions'
            directory.mkdir()
            objects = [directory/f'sr_f_{i:08x}.o' for i in range(3)]
            for obj in objects:
                obj.touch()
            for name in ('entries.jsonl', 'function-table.json', 'sr-map.jsonl.gz'):
                (root/name).touch()
            write_json(root/'emit-summary.json', {'decision': 'PASS', 'assembly': {'failures': 0},
                                                 'functions': 3, 'source_digest': 'fixture'})
            profile = root/'layout.json'
            write_json(profile, {'schema': 'armport_sr_function_layout_v1', 'source_digest': 'fixture',
                                 'hotness': {objects[2].stem: 10}})
            self.assertEqual(_validate_emit_dir(root), objects)
            self.assertEqual(_validate_emit_dir(root, profile), [objects[2], objects[0], objects[1]])
