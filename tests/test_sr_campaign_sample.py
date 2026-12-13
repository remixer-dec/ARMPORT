"""Sampled campaign plans cover every emitted change shape before strata."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]/'tools'), *sys.path]):
    from sr_function_pilot_plan import change_cover, change_features, instruction_shape
    from sr_fp_status_qualify import campaign_sample_settings, prior_failed_functions, runner_plan_identity

from armport.io import stable_digest, write_json, write_jsonl


class InstructionShapeTests(unittest.TestCase):
    def test_registers_immediates_and_labels_collapse(self):
        self.assertEqual(instruction_shape('    eor w0, w19, w5, lsr #8 // carry'), 'eor w,w,w,lsr#')
        self.assertEqual(instruction_shape('cbz x17, .Lsr_alignment_ok_106dab48_106dab48'), 'cbz x,L')
        self.assertEqual(instruction_shape('ldr w19, [x28, w8, uxtw]'), 'ldr w,[x,w,uxtw]')
        self.assertEqual(instruction_shape('bl sr_f_106da9f8'), 'bl L')

    def test_directives_labels_and_comments_are_not_instructions(self):
        for line in ('.word 0x106dab48', '.Lsr_alignment_ok_1:', '// sr-peephole v1', '   '):
            self.assertIsNone(instruction_shape(line))


class ChangeFeatureTests(unittest.TestCase):
    def test_removed_and_added_shapes_and_pairs(self):
        with tempfile.TemporaryDirectory() as folder:
            before, after = Path(folder)/'before.s', Path(folder)/'after.s'
            before.write_text('lsr w5, w0, #8\nubfx w12, w0, #7, #1\neor w0, w19, w5\nret\n')
            after.write_text('eor w0, w19, w0, lsr #8\nret\n')
            features = change_features((before, after))
            self.assertIn('-ubfx w,w,#,#', features)
            self.assertIn('+eor w,w,w,lsr#', features)
            self.assertIn('+eor w,w,w,lsr# ; ret', features)
            self.assertNotIn('-ret', features)

    def test_identical_bodies_with_renumbered_registers_have_no_features(self):
        with tempfile.TemporaryDirectory() as folder:
            before, after = Path(folder)/'before.s', Path(folder)/'after.s'
            before.write_text('add w1, w2, #4\n.word 0x1\n')
            after.write_text('add w7, w9, #12\n.word 0x2\n')
            self.assertEqual(change_features((before, after)), frozenset())

    def test_added_owner_without_baseline_contributes_every_shape(self):
        with tempfile.TemporaryDirectory() as folder:
            after = Path(folder)/'after.s'
            after.write_text('mov w0, #1\nret\n')
            self.assertEqual(change_features((Path(folder)/'missing.s', after)),
                             frozenset({'+mov w,#', '+ret', '+mov w,# ; ret'}))


class ChangeCoverTests(unittest.TestCase):
    features = {('lib', 1, 'a'): frozenset({'x', 'y'}), ('lib', 2, 'b'): frozenset({'x'}),
                ('lib', 3, 'c'): frozenset({'y', 'z'}), ('lib', 4, 'd'): frozenset()}

    def test_each_feature_reaches_its_cover_or_every_carrier(self):
        selected, total, short = change_cover(self.features, 2)
        self.assertEqual(total, 3)
        self.assertEqual(short, 0)
        self.assertEqual(sorted(selected), [('lib', 1, 'a'), ('lib', 2, 'b'), ('lib', 3, 'c')])

    def test_single_cover_prefers_owners_with_more_shapes(self):
        selected, _, short = change_cover(self.features, 1)
        self.assertEqual(short, 0)
        self.assertEqual(sorted(selected), [('lib', 1, 'a'), ('lib', 3, 'c')])

    def test_excluded_owners_count_toward_cover_but_are_not_selected(self):
        selected, _, short = change_cover(self.features, 1, covered={('lib', 1, 'a')})
        self.assertEqual(short, 0)
        self.assertEqual(selected, [('lib', 3, 'c')])


class CampaignSampleSettingsTests(unittest.TestCase):
    def test_fraction_rounds_up_and_defaults_are_explicit(self):
        settings = campaign_sample_settings(dict(campaign_sample=dict(fraction=0.1), workers=2), 44238)
        self.assertEqual(settings, dict(functions=4424, change_cover=2, exclude_canary=True,
            include_prior_failures=True, require_functions=[], min_exact_pc_ratio=0.05, workers=2))

    def test_function_count_is_capped_by_cohort(self):
        self.assertEqual(campaign_sample_settings(
            dict(campaign_sample=dict(functions=500)), 300)['functions'], 300)

    def test_invalid_declarations_reject(self):
        for raw in (dict(), dict(fraction=0.1, functions=3), dict(fraction=0), dict(fraction=1.5),
                    dict(functions=0), dict(fraction=0.1, change_cover=0), dict(fraction=0.1, unknown=1),
                    dict(fraction=0.1, require_functions=['no-library']), [0.1]):
            with self.subTest(raw=raw), self.assertRaises(InputError):
                campaign_sample_settings(dict(campaign_sample=raw), 100)

    def test_prior_stops_in_cohort_become_required_owners(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, stopped in (('campaign-forward.rejected-v1', 'lib.so:1:f'),
                                  ('canary-replay.rejected-v2', 'lib.so:2:g'),
                                  ('campaign-forward.rejected-v3', None),
                                  ('campaign-forward.rejected-v4', 'other.so:3:h')):
                (root/name).mkdir()
                (root/name/'pilot-summary.json').write_text(json.dumps(dict(stopped_at=stopped)))
            cohort = [dict(library='lib.so', function_id='lib.so:1:f'),
                      dict(library='lib.so', function_id='lib.so:2:g')]
            self.assertEqual(prior_failed_functions(root, cohort),
                             ['lib.so:lib.so:1:f', 'lib.so:lib.so:2:g'])


class RunnerPlanIdentityTests(unittest.TestCase):
    def test_sampling_must_be_bound_inside_the_pilot_record(self):
        rows = [dict(library='lib.so', function_id='lib.so:1:f')]
        pilot = dict(functions=dict(selected=1, total=9), sampling=dict(policy='change-cover-v1'))
        with tempfile.TemporaryDirectory() as folder:
            plan = Path(folder)
            write_jsonl(plan/'pilot-functions.jsonl', rows)
            runnable = stable_digest({'pilot': rows, 'cohort': pilot})
            write_json(plan/'pilot-summary.json', dict(pilot=pilot, artifact_identity=runnable))
            self.assertEqual(runner_plan_identity(plan), runnable)
            # The first sampled planner also folded sampling into the digest.
            write_json(plan/'pilot-summary.json', dict(pilot=pilot, artifact_identity=stable_digest(
                {'pilot': rows, 'cohort': pilot, 'sampling': pilot['sampling']})))
            self.assertIsNone(runner_plan_identity(plan))


if __name__ == '__main__':
    unittest.main()
