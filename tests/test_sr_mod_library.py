"""Native library layout admission without game addresses or symbol catalogs."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('g++'), 'requires C++ compiler')
class SrModLibraryTests(unittest.TestCase):
    def test_permissions_alignment_bounds_and_unsupported_layouts(self):
        with tempfile.TemporaryDirectory(prefix='sr-mod-library-') as temporary:
            root = REPO / 'native/sr_hook'
            binary = Path(temporary) / 'plan-tests'
            command = ['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                       '-I' + str(root), str(root / 'sr_mod_library.cpp'),
                       str(root / 'tests/mod_library_plan_tests.cpp'), '-o', str(binary)]
            built = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stderr[-3000:])
            result = subprocess.run([str(binary), str(Path(temporary) / 'layout.so')],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            self.assertIn('accepted_shapes=2 rejected_shapes=16', result.stdout)


if __name__ == '__main__': unittest.main()
