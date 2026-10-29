"""The worker closes all inherited FDs without a million close syscalls."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class SrChildDescriptorTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('g++'), 'requires native compiler')
    def test_fresh_exec_dense_sparse_and_lowered_limit(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / 'child-descriptors'
            subprocess.run(['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                '-I'+str(root/'android-remote-worker/src/app/src/main/cpp'),
                str(root/'tests/fixtures/sr_child_descriptors.cpp'), '-o', str(executable)],
                check=True, capture_output=True)
            result = subprocess.run([str(executable)], check=True, capture_output=True,
                                    text=True, timeout=20)
            self.assertIn('child_descriptor_checks=PASS', result.stdout)
