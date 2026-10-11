"""Opaque native resources use the existing runtime's typed four-byte tokens."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('g++'), 'requires native C++ compiler')
class SrModHandleTests(unittest.TestCase):
    def test_native_resource_slots_preserve_width_identity_and_adjacent_fields(self):
        root = REPO/'native/sr_hook'
        with tempfile.TemporaryDirectory(prefix='sr-mod-handles-') as temporary:
            binary = Path(temporary)/'handle-tests'
            command = ['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                       '-I'+str(root), '-I'+str(REPO/'native/sr_marshal'),
                       '-I'+str(REPO/'native/sr_runtime'), str(root/'sr_mod_handle.cpp'),
                       str(root/'tests/mod_handle_tests.cpp'), '-Wl,--wrap=fclose', '-pthread', '-o', str(binary)]
            built = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stderr[-3000:])
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            self.assertIn('slot_bytes=4 adjacent_fields=2', result.stdout)


if __name__ == '__main__': unittest.main()
