"""Frontend source receipts distinguish Vite inputs from generated outputs."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]/'tools'), *sys.path]):
    import sr_apk_current_frontend as frontend


class SrApkFrontendSourceTests(unittest.TestCase):
    def test_rebuilt_outputs_do_not_mutate_source_contract_but_real_edits_do(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root/'webview/vue-project'
            files = ('src/App.vue', 'vite.config.ts', 'scripts/build-single.mjs',
                     'dist-single/app.js', 'dist-single/style.css', 'dist-single-modern/app.js')
            for name in files:
                path = project/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('original')
            with patch.object(frontend, 'mod_frontend_dir', lambda: root), patch.object(
                    frontend, 'ROOTS', ('webview/vue-project',)):
                before = frontend.local_sources()
                self.assertEqual(set(before), {'webview/vue-project/'+n for n in files[:3]})
                for name in files[3:]:
                    (project/name).write_text('rebuilt output')
                frontend.require_equal(before, frontend.local_sources(), 'INPUT_CHANGED')
                (project/'src/App.vue').write_text('edited source')
                with self.assertRaisesRegex(ValueError, 'INPUT_CHANGED.*changed=1'):
                    frontend.require_equal(before, frontend.local_sources(), 'INPUT_CHANGED')
