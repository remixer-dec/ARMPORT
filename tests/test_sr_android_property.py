"""Android property buffer boundary against retained independent Bionic code."""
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

SYMBOL = '__system_property_get'


class SrAndroidPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-android-property-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, (SYMBOL,))
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=SYMBOL, guest_address=0x10000)]}

    def test_exact_admission_and_signature_near_misses(self):
        plan = build_marshal_plan(self.ledger, self.thunks)
        self.assertEqual({e['symbol'] for e in plan['operations']}, {SYMBOL})
        entry, = self.entries
        self.assertEqual(entry['parameters'][0]['class'], 'gptr(in,nul_terminated)')
        self.assertEqual(entry['parameters'][1]['class'], 'gptr(out,property_value92)')
        for field, value in (('prototype_header', 'wrong.h'),
                             ('prototype_proof', 'bionic_definition'),
                             ('parameters', []), ('boundary_class', 'HLE_DIRECT'),
                             ('errno', 'guest_errno'), ('return_class', 'int64_pair'),
                             ('prototype', 'int __system_property_get(char *, char *);')):
            with self.subTest(field=field):
                bad = copy.deepcopy(entry); bad[field] = value
                with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                    _marshal_calls_c('bad', [bad])
        for index, value in ((0, 'gptr(in,bytes_arg1)'),
                             (1, 'gptr(inout,nul_terminated)'),
                             (1, 'gptr(out,bytes_arg2)')):
            bad = copy.deepcopy(entry); bad['parameters'][index]['class'] = value
            with self.subTest(parameter=index, value=value):
                with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                    _marshal_calls_c('bad', [bad])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_bionic_buffers_and_importer_isolation(self):
        output = Path(os.environ.get('ARMPORT_PROPERTY_TEST_OUTPUT', str(self.root/'native')))
        output.mkdir(parents=True, exist_ok=True)
        provider = output/'bionic-property.so'
        built = subprocess.run(['g++', '-shared', '-fPIC', '-O2', '-fno-builtin',
            '-Wall', '-Wextra', '-Werror', '-Wl,-Bsymbolic',
            'native/sr_marshal/tests/reference/bionic-property/provider.cpp',
            '-o', str(provider)], capture_output=True, text=True)
        (output/'provider-build.log').write_text(built.stdout+built.stderr)
        self.assertEqual(built.returncode, 0, built.stderr[-2000:])
        result = run_sr_marshal_linux_gate(output, contract_entries=self.entries,
            contract_fixture=Path('native/sr_marshal/tests/property_tests.c'),
            contract_provider=provider, contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (output/'contract-native.log').read_text()
        self.assertIn('PROPERTY_IMPORTS decision=PASS importers=2 slots=2', log)
        print(next(l for l in log.splitlines() if l.startswith('ANDROID_PROPERTY')))
        # The same binary/fixture without preload must trap, never fake a value.
        absent = run_sr_marshal_linux_gate(output/'absent', contract_entries=self.entries,
            contract_fixture=Path('native/sr_marshal/tests/property_tests.c'),
            contract_imports=True)
        self.assertEqual(absent['decision'], 'PASS')
        self.assertIn('PROPERTY_ABSENT decision=PASS',
                      (output/'absent/contract-native.log').read_text())
