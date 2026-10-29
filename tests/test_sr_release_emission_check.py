"""Release emission paths remain bound when qualification reuses construction."""
import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.io import write_json


class ReleaseEmissionCheckTests(unittest.TestCase):
    def test_reused_construction_requires_same_options_and_exact_emission_path(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(
                sys, 'path', [str(Path(__file__).resolve().parents[1]/'tools'), *sys.path]):
            import sr_release_emission_check as release
            root = Path(temporary)
            construction, qualification = root/'construction', root/'qualification'
            directory = construction/'emission-1'/'fixture'
            directory.mkdir(parents=True)
            qualification.mkdir()
            config = dict(libraries=[dict(name='fixture')], emissions=['emission-1'])
            write_json(construction/'construction-config.json', config)
            write_json(construction/'construction-status.json', dict(decision='PASS'))
            write_json(qualification/'qualification-config.json',
                       dict(config, construction_root=str(construction)))
            write_json(qualification/'qualification-status.json',
                       dict(decision='PASS', through='campaign'))
            write_json(directory/'emit-summary.json', dict(decision='PASS', functions=1,
                private_call_frame_policy='decoded-continuation-closure-v2',
                engine_lowering=dict(version='region-v2'), peephole=dict(version='v2')))
            module = root/'build-config.json'
            write_json(module, dict(images=dict(game=dict(emit_dir=str(directory)))))
            kit = root/'kit'
            linked = kit/'libraries'/'fixture'/'translated.o'
            linked.parent.mkdir(parents=True)
            linked.touch()
            args = argparse.Namespace(qualification=qualification, build_config=module,
                link_kit=kit, engine_lowering='region-v2', range_optimizer='v2', workers=1)
            with patch.object(release,'emission_sizes',return_value={'sr_f_fixture':4}), patch.object(
                    release,'function_sizes',return_value={'sr_f_fixture':4}):
                self.assertEqual(release.check(args)['decision'],'PASS')
                for changed, message in (
                        (dict(config, guest_optimizations=['stack-alignment']), 'configuration differs'),
                        (dict(config, emissions=['emission-2']), 'configuration differs')):
                    write_json(qualification/'qualification-config.json',
                               dict(changed, construction_root=str(construction)))
                    with self.subTest(config=changed), self.assertRaisesRegex(InputError,message):
                        release.check(args)
                write_json(qualification/'qualification-config.json',
                           dict(config, construction_root=str(construction)))
                write_json(module,dict(images=dict(game=dict(
                    emit_dir=str(construction/'emission-2'/'fixture')))))
                with self.assertRaisesRegex(InputError,'links .* not '):
                    release.check(args)
                write_json(module,dict(images=dict(game=dict(emit_dir=str(directory)))))
                write_json(construction/'construction-status.json',dict(decision='STOP'))
                with self.assertRaisesRegex(InputError,'construction did not pass'):
                    release.check(args)
