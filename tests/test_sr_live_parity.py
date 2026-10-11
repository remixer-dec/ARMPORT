import copy
import unittest

from armport.sr_live_parity import check_runtime


class SrLiveParityTests(unittest.TestCase):
    def inputs(self, card='L5'):
        installed = dict(decision='INSTALLED_BYTES_VERIFIED', build_id='test', configuration='product')
        capture = dict(decision='PASS', reason_codes=[], build_id='test', stop='DELIBERATE', first_pid=12,
                       metric_duration_seconds=910, metric_samples=911, frame_samples=900, collector_records=1000)
        names = ['menu', 'battle', 'battle'] if card == 'L5' else ['menu', 'battle', 'menu', 'battle']
        scenes = dict(build_id='test', first_pid=12, owner_replies_affect_timing=False, same_first_process=True,
                      observations=[dict(scene=n, confirmed=True, elapsed_seconds=t)
                                    for n, t in zip(names, [45, 90, 500, 700])])
        return installed, capture, scenes

    def test_both_runtime_shapes_do_not_publish_coverage_or_rc(self):
        for card in ('L5', 'L6'):
            r = check_runtime(card, 'test', *self.inputs(card))
            self.assertEqual(r['decision'], 'PASS')
            self.assertEqual(r['release_candidate'], 'NOT_DECLARED')

    def test_short_battle_wrong_build_and_missing_scene_reject(self):
        for change in ('short', 'build', 'scene', 'pid', 'timing', 'nan'):
            i, c, s = copy.deepcopy(self.inputs())
            if change == 'short': s['observations'][2]['elapsed_seconds'] = 100
            if change == 'build': i['build_id'] = 'other'
            if change == 'scene': s['observations'][1]['confirmed'] = False
            if change == 'pid': s['first_pid'] = 13
            if change == 'timing': s['owner_replies_affect_timing'] = True
            if change == 'nan': c['metric_duration_seconds'] = float('nan')
            self.assertEqual(check_runtime('L5', 'test', i, c, s)['decision'], 'FAIL', change)

    def test_m5_requires_full_duration_and_second_battle(self):
        i, c, s = self.inputs('L6'); c['metric_duration_seconds'] = 899
        self.assertEqual(check_runtime('L6', 'test', i, c, s)['decision'], 'FAIL')
        c['metric_duration_seconds'] = 910; s['observations'][-1]['scene'] = 'menu'
        self.assertEqual(check_runtime('L6', 'test', i, c, s)['decision'], 'FAIL')
