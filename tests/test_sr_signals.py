"""LP32 signal storage and immutable native callback identities."""
import copy
import os
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, _MARSHAL_NATIVE_SOURCES, build_marshal_plan, run_sr_marshal_linux_gate
from armport.sr_runtime import _RUNTIME_CORE_SOURCES
from tests.sr_boundary_fixtures import import_ledger

ROOT = Path(__file__).resolve().parents[1]
SYMBOLS = ['sigprocmask', 'bsd_signal']


class SrSignalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-signals-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, SYMBOLS)
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.output = Path(os.environ.get('ARMPORT_SIGNAL_TEST_OUTPUT', str(cls.root/'native')))
        cls.output.mkdir(parents=True, exist_ok=True)

    def test_exact_signal_admission_and_near_misses(self):
        thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=s, guest_address=0x10000+i*16)
            for i, s in enumerate(SYMBOLS)]}
        plan = build_marshal_plan(self.ledger, thunks)
        self.assertEqual({e['symbol'] for e in plan['operations']}, set(SYMBOLS))
        expected = {'sigprocmask': ['int32', 'gptr(in,sigset32)', 'gptr(out,sigset32)'],
                    'bsd_signal': ['int32', 'gfnptr(signal_handler32)']}
        for entry in self.entries:
            self.assertEqual([p['class'] for p in entry['parameters']], expected[entry['symbol']])
            self.assertEqual(entry['errno'], 'guest_errno')
            self.assertEqual(entry['boundary_class'], 'HLE_MARSHAL')
            self.assertEqual(entry['prototype_proof'], 'bionic_definition' if entry['symbol'] == 'bsd_signal' else 'assignment')
            for field, value in [('prototype_header', 'bad.h'), ('prototype_proof', 'macro'),
                                 ('boundary_class', 'HLE_DIRECT'), ('errno', 'preserve'),
                                 ('parameters', []), ('prototype', 'int wrong(void)')]:
                bad = copy.deepcopy(entry); bad[field] = value
                with self.subTest(symbol=entry['symbol'], field=field):
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('invalid', [bad])
            bad = copy.deepcopy(entry); bad['parameters'][-1]['class'] = 'gptr(inout,prototype_object)'
            with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                _marshal_calls_c('invalid', [bad])
        self.assertIn('.weak bsd_signal', _marshal_calls_c('signal', self.entries))

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native guest PCS')
    def test_native_masks_callbacks_restart_and_importers(self):
        result = run_sr_marshal_linux_gate(self.output, contract_entries=self.entries,
            contract_fixture=ROOT/'native/sr_marshal/tests/signal_tests.c', contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (self.output/'contract-native.log').read_text()
        self.assertIn('SIGNAL_IMPORTS decision=PASS importers=2 slots=4', log)
        print(next(line for line in log.splitlines() if line.startswith('SIGNAL_LIBC')))

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native production runtime')
    def test_production_signal_reverse_entry(self):
        runtime, hle, marshal = (ROOT/'native'/p for p in ('sr_runtime', 'sr_hle', 'sr_marshal'))
        calls = self.output/'runtime-calls.c'; calls.write_text(_marshal_calls_c('signals', self.entries))
        sources = [runtime/p for p in (*_RUNTIME_CORE_SOURCES, 'sr_stubs.S')]
        sources += [marshal/p for p in _MARSHAL_NATIVE_SOURCES]
        sources += [hle/p for p in ('sr_hle_core.c', 'sr_hle_thread.c', 'sr_hle_width.c')]
        sources += [calls, marshal/'tests/signal_runtime_tests.c', marshal/'tests/signal_runtime_guest.S']
        binary = self.output/'runtime-signals'
        command = ['gcc', '-std=c11', '-D_GNU_SOURCE', '-O2', '-march=armv8-a', '-fno-builtin',
            '-ffunction-sections', '-fdata-sections', '-Wall', '-Wextra', '-Werror', '-pthread',
            '-I', str(runtime), '-I', str(hle), '-I', str(marshal), *map(str, sources),
            '-Wl,--gc-sections', '-ldl', '-lm', '-o', str(binary)]
        built = subprocess.run(command, capture_output=True, text=True, timeout=60)
        (self.output/'runtime-build.log').write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode, 0, built.stderr[-3500:])
        run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=45)
        (self.output/'runtime-signals.log').write_text(run.stdout+run.stderr)
        self.assertEqual(run.returncode, 0, run.stderr[-3500:])
        self.assertIn('SIGNAL_RUNTIME decision=PASS', run.stdout)
        print(run.stdout.strip())
