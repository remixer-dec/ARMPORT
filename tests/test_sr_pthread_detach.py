"""Thread detachment, native lifetime races and actual runtime TLS cleanup."""
import copy
import os
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

SYMBOL = 'pthread_detach'
ROOT = Path(__file__).resolve().parents[1]


class SrPthreadDetachTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-pthread-detach-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, [SYMBOL])
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.output = Path(os.environ.get('ARMPORT_DETACH_TEST_OUTPUT', str(cls.root/'native')))
        cls.output.mkdir(parents=True,exist_ok=True)

    def test_exact_admission_and_signature_near_misses(self):
        thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=SYMBOL, guest_address=0x10000)]}
        plan = build_marshal_plan(self.ledger, thunks)
        self.assertEqual([e['symbol'] for e in plan['operations']], [SYMBOL])
        entry, = self.entries
        self.assertEqual([p['class'] for p in entry['parameters']], ['struct(pthread32)'])
        for field, value in (('prototype_header', 'wrong.h'),
                             ('prototype_proof', 'guest_assignment'),
                             ('parameters', []), ('boundary_class', 'HLE_DIRECT'),
                             ('errno', 'guest_errno'), ('return_class', 'int64_pair'),
                             ('prototype', 'int pthread_detach(void *);')):
            with self.subTest(field=field):
                bad = copy.deepcopy(entry); bad[field] = value
                with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                    _marshal_calls_c('bad', [bad])
        for kind in ('gptr(inout,prototype_object)', 'int32', 'handle(pthread_t)'):
            bad = copy.deepcopy(entry); bad['parameters'][0]['class'] = kind
            with self.subTest(parameter=kind):
                with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                    _marshal_calls_c('bad', [bad])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_threads_races_errno_and_importers(self):
        reference = ROOT/'native/sr_marshal/tests/reference/bionic-detach'
        provider = self.output/'bionic-detach-provider.so'
        command = ['g++','-std=c++17','-O2','-shared','-fPIC','-Wall','-Wextra','-Werror',
                   '-I',str(reference),str(reference/'provider.cpp'),'-pthread','-o',str(provider)]
        built = subprocess.run(command,capture_output=True,text=True,timeout=30)
        (self.output/'reference-build.log').write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode,0,built.stderr[-3000:])
        result = run_sr_marshal_linux_gate(self.output, contract_entries=self.entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/pthread_detach_tests.c',
            contract_provider=provider,contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (self.output/'contract-native.log').read_text()
        self.assertIn('DETACH_IMPORTS decision=PASS importers=2 slots=2',log)
        print(next(line for line in log.splitlines() if line.startswith('DETACH_LIBC')))

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native production runtime')
    def test_production_context_stack_and_tls_cleanup(self):
        runtime=ROOT/'native/sr_runtime';hle=ROOT/'native/sr_hle'
        binary=self.output/'runtime-cleanup'
        command=['gcc','-std=c11','-D_GNU_SOURCE','-O2','-march=armv8-a','-fno-builtin',
            '-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-pthread',
            '-I',str(runtime),'-I',str(hle),str(runtime/'sr_window.c'),str(runtime/'sr_thread.c'),
            str(hle/'sr_hle_core.c'),str(hle/'sr_hle_thread.c'),
            str(ROOT/'native/sr_marshal/tests/pthread_detach_runtime_tests.c'),
            '-Wl,--gc-sections','-ldl','-o',str(binary)]
        built=subprocess.run(command,capture_output=True,text=True,timeout=30)
        (self.output/'runtime-build.log').write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode,0,built.stderr[-3000:])
        result=subprocess.run([str(binary)],capture_output=True,text=True,timeout=40)
        (self.output/'runtime-cleanup.log').write_text(result.stdout+result.stderr)
        self.assertEqual(result.returncode,0,result.stderr[-3000:])
        self.assertIn('DETACH_RUNTIME decision=PASS cases=300',result.stdout)
        print(result.stdout.strip())
