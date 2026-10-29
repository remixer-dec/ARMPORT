"""Source children stay on one CPU model without changing their observations."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class SourceCpuAffinityTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('g++'), 'requires native compiler')
    def test_topology_selection_failure_and_child_inheritance(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / 'source-cpu-affinity'
            subprocess.run(['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                '-I'+str(root/'android-remote-worker/src/app/src/main/cpp'),
                str(root/'tests/fixtures/sr_function_cpu_affinity.cpp'), '-o', str(executable)],
                check=True, capture_output=True)
            result = subprocess.run([str(executable)], check=True, capture_output=True,
                                    text=True, timeout=20)
            self.assertIn('source_cpu_affinity=PASS', result.stdout)
