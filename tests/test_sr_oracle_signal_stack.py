import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


class OracleSignalStackTests(unittest.TestCase):
    def test_guest_sp_collision_and_repeated_nonlocal_recovery(self):
        compiler = shutil.which('gcc')
        if compiler is None:
            self.skipTest('native compiler unavailable')
        fixture = Path(__file__).parent/'fixtures/sr_oracle_signal_stack_test.c'
        with tempfile.TemporaryDirectory(prefix='sr-signal-stack-') as tmp:
            output = Path(tmp)/'signal-stack'
            subprocess.run([compiler, '-O2', '-Wall', '-Wextra', '-Werror',
                            str(fixture), '-o', str(output)],
                           check=True, capture_output=True)
            result = subprocess.run([str(output)], check=True, capture_output=True,
                                    text=True, timeout=10)
            self.assertIn('legacy-collision=SIGSEGV autodisarm-captures=64 shapes=8',
                          result.stdout)
