"""APK freshness follows real translation/verification dependencies."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from armport.sr_qualification_source import translator_digest

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]/'tools'), *sys.path]):
    from check_arm64_build_qualification import QUALIFICATION_DRIVERS, required_stages, validate


FULL = dict(mode='affected_functions')


class SrApkQualificationTests(unittest.TestCase):
    def fixture(self, folder):
        root = Path(folder)
        def write(name, text):
            path = root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            os.utime(path, (1000, 1000))
            return path
        for name in QUALIFICATION_DRIVERS:
            write('tools/'+name, 'pass\n')
        write('src/armport/__init__.py', '')
        write('tools/sr_fp_status_qualify.py', 'from armport.compiler import build\nfrom sr_execution import run\n')
        write('tools/sr_execution.py', 'def run():\n    from armport.verifier import check\n')
        write('src/armport/compiler.py', 'def build():\n    from .lowering import emit\n')
        write('src/armport/lowering.py', 'def emit(): pass\n')
        write('src/armport/verifier.py', 'def check(): pass\n')
        write('src/armport/sr_mod_object.py', 'def construct_mod(): pass\n')
        write('native/sr_runtime/runtime.c', 'void runtime(void) {}\n')
        config = dict(libraries=[dict(name='game')], engine_lowering='region-v2', progress_through='campaign')
        write('run/qualification-config.json', json.dumps(config))
        status = dict(decision='PASS', through='campaign', completed=sorted(required_stages(config)), failed_gate=None,
                      translator_digest=translator_digest(root))
        qualified = write('run/qualification-status.json', json.dumps(status))
        os.utime(qualified, (1500, 1500))
        for phase in ('canary', 'campaign'):
            for side in ('forward', 'replay'):
                gate = dict(decision='PASS', fresh_replay='PASS' if side == 'replay' else 'NOT_RUN',
                            exact_pc=dict(numerator=17, denominator=17),
                            scope='frozen_pilot' if phase == 'canary' else 'affected_functions')
                write('run/'+phase+'-'+side+'-gate.json', json.dumps(gate))
        return root, write

    def test_mod_only_repair_does_not_invalidate_game_qualification(self):
        with tempfile.TemporaryDirectory() as folder:
            root, write = self.fixture(folder)
            write('src/armport/sr_mod_object.py', 'def construct_mod(): return 1\n')
            self.assertEqual(validate(root/'run', root), (17, 17, FULL))

    def test_nested_lowering_verifier_tool_and_runtime_changes_still_reject(self):
        for name in ('src/armport/lowering.py', 'src/armport/verifier.py',
                     'tools/sr_execution.py', 'native/sr_runtime/runtime.c'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                root, write = self.fixture(folder)
                source = (root/name).read_text()
                write(name, source + '\n')
                with self.assertRaisesRegex(ValueError, 'source changed after qualification'):
                    validate(root/'run', root)

    def test_unknown_loaders_and_unresolved_local_imports_retain_full_scope(self):
        for text in ('import importlib\nimportlib.import_module("armport.sr_mod_object")\n',
                     'import importlib.metadata\ngetattr(importlib, "import_module")("armport.sr_mod_object")\n',
                     'from armport.missing import build\n'):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as folder:
                root, write = self.fixture(folder)
                write('src/armport/compiler.py', text)
                path = root/'run/qualification-status.json'
                status = json.loads(path.read_text())
                status['translator_digest'] = translator_digest(root)
                write('run/qualification-status.json', json.dumps(status))
                write('src/armport/sr_mod_object.py', 'def construct_mod(): return 1\n')
                with self.assertRaisesRegex(ValueError, 'source changed after qualification'):
                    validate(root/'run', root)

    def test_package_version_query_does_not_load_translator_modules(self):
        with tempfile.TemporaryDirectory() as folder:
            root, write = self.fixture(folder)
            write('src/armport/compiler.py', 'import importlib.metadata\n'
                  'def build():\n    return importlib.metadata.version("pyelftools")\n')
            path = root/'run/qualification-status.json'
            status = json.loads(path.read_text())
            status['translator_digest'] = translator_digest(root)
            write('run/qualification-status.json', json.dumps(status))
            write('src/armport/sr_mod_object.py', 'def construct_mod(): return 1\n')
            self.assertEqual(validate(root/'run', root), (17, 17, FULL))

    def test_dependency_scope_cannot_hide_incomplete_replay_or_stage_gate(self):
        for name in ('run/campaign-replay-gate.json', 'run/qualification-status.json'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                root, _ = self.fixture(folder)
                value = json.loads((root/name).read_text())
                value['decision'] = 'FAIL'
                (root/name).write_text(json.dumps(value))
                with self.assertRaises(ValueError):
                    validate(root/'run', root)

    def sampled(self, root, write, *, declare=True, plan='campaign-sample-plan'):
        config = json.loads((root/'run/qualification-config.json').read_text())
        config['campaign_sample'] = dict(fraction=0.1)
        write('run/qualification-config.json', json.dumps(config))
        sampling = dict(policy='change-cover-v1', change_cover=2)
        write('run/campaign-sample-plan/pilot-summary.json',
              json.dumps(dict(artifact_identity='sample', sampling=sampling)))
        record = dict(artifact_identity='sample', sampling=sampling,
                      functions=dict(selected=4, total=40), exact_pc=dict(numerator=17, denominator=170))
        write('run/campaign-sample.json', json.dumps(record))
        status = json.loads((root/'run/qualification-status.json').read_text())
        if declare:
            status['campaign_scope'] = dict(mode='sampled', artifact_identity='sample')
        write('run/qualification-status.json', json.dumps(status))
        for side in ('forward', 'replay'):
            path = root/('run/campaign-'+side+'-gate.json')
            gate = json.loads(path.read_text())
            gate.update(scope='frozen_pilot', plan=str(root/'run'/plan))
            write('run/campaign-'+side+'-gate.json', json.dumps(gate))
        return record

    def test_declared_sampled_campaign_passes_and_names_its_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            root, write = self.fixture(folder)
            record = self.sampled(root, write)
            self.assertEqual(validate(root/'run', root), (17, 17, dict(
                mode='sampled', functions=record['functions'], exact_pc=record['exact_pc'],
                sampling=record['sampling'])))

    def test_sampled_gates_reject_without_declaration_or_bound_plan(self):
        for declare, plan in ((False, 'campaign-sample-plan'), (True, 'canary-plan')):
            with self.subTest(declare=declare, plan=plan), tempfile.TemporaryDirectory() as folder:
                root, write = self.fixture(folder)
                self.sampled(root, write, declare=declare, plan=plan)
                with self.assertRaisesRegex(ValueError, 'sample plan'):
                    validate(root/'run', root)

    def test_frozen_pilot_campaign_without_sample_declaration_rejects(self):
        with tempfile.TemporaryDirectory() as folder:
            root, write = self.fixture(folder)
            gate = json.loads((root/'run/campaign-replay-gate.json').read_text())
            gate['scope'] = 'frozen_pilot'
            write('run/campaign-replay-gate.json', json.dumps(gate))
            with self.assertRaisesRegex(ValueError, 'every affected function'):
                validate(root/'run', root)
