import importlib.util
from pathlib import Path
import sys
import unittest

TOOLS = Path(__file__).resolve().parents[1]/'tools'
sys.path.insert(0, str(TOOLS))
spec = importlib.util.spec_from_file_location('sr_scenario_capture', TOOLS/'sr_reference_scenario_capture.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ScenarioCoordinatesTests(unittest.TestCase):
    def test_resolution_independent_route(self):
        script = dict(seconds=10, actions=[dict(type='swipe', x1=.25, x2=.25, y1=.6, y2=.6, delay_ms=1000, duration_ms=600)])
        phone = module.normalized_actions(script, dict(width=2400,height=1080))[0]
        target = module.normalized_actions(script, dict(width=1280,height=720))[0]
        self.assertEqual((phone['x1'],phone['y1']), (600,648))
        self.assertEqual((target['x1'],target['y1']), (320,432))
        self.assertEqual(script['actions'][0]['x1'], .25)

    def test_invalid_route_rejected_before_launch(self):
        for coordinate in (True, -.1, 1, float('nan')):
            with self.subTest(coordinate=coordinate), self.assertRaises(ValueError):
                module.normalized_actions(dict(seconds=10,actions=[dict(type='tap',x=coordinate,y=.5,delay_ms=0)]),dict(width=2400,height=1080))
        with self.assertRaisesRegex(ValueError,'ROUTE_EXCEEDS_WINDOW'):
            module.normalized_actions(dict(seconds=10,actions=[dict(type='mark',value=1,delay_ms=9000)]),dict(width=2400,height=1080))
