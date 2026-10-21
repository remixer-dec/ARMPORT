"""The launcher's inline window checks match the runtime's algorithm."""
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]


@unittest.skipUnless(platform.machine() == 'aarch64' and shutil.which('g++'), 'requires native AArch64 g++')
class SrModWindowViewTests(unittest.TestCase):
    def test_inline_checks_match_runtime_granules(self):
        with tempfile.TemporaryDirectory(prefix='sr-window-view-') as temporary:
            binary = Path(temporary)/'window-view-tests'
            root = REPO/'native/sr_hook'
            built = subprocess.run(['g++', '-std=c++17', '-O2', '-fno-exceptions', '-fno-rtti', '-Wall', '-Wextra',
                                    '-Werror', '-I'+str(root), '-I'+str(REPO/'native/sr_runtime'),
                                    str(root/'tests/mod_window_view_tests.cpp'), '-o', str(binary)],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stderr[-3000:])
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            self.assertIn('window_view=PASS', result.stdout)


if __name__ == '__main__':
    unittest.main()
