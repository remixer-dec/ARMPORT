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
                            exact_pc=dict(numerator=17, denominator=17))
                write('run/'+phase+'-'+side+'-gate.json', json.dumps(gate))
        return root, write

    def test_mod_only_repair_does_not_invalidate_game_qualification(self):
        with tempfile.TemporaryDirectory() as folder:
            root, write = self.fixture(folder)
            write('src/armport/sr_mod_object.py', 'def construct_mod(): return 1\n')
            self.assertEqual(validate(root/'run', root), (17, 17))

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
            self.assertEqual(validate(root/'run', root), (17, 17))

    def test_dependency_scope_cannot_hide_incomplete_replay_or_stage_gate(self):
        for name in ('run/campaign-replay-gate.json', 'run/qualification-status.json'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                root, _ = self.fixture(folder)
                value = json.loads((root/name).read_text())
                value['decision'] = 'FAIL'
                (root/name).write_text(json.dumps(value))
                with self.assertRaises(ValueError):
                    validate(root/'run', root)
