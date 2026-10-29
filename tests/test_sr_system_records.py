"""System record layouts, independent kernel conversion and importer hooks."""
import copy
import os
import platform
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

SYMBOLS = ('sysinfo', 'uname')


class SrSystemRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-system-records-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, SYMBOLS)
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i, e in enumerate(cls.entries)]}

    def test_exact_admission_and_signature_near_misses(self):
        plan = build_marshal_plan(self.ledger, self.thunks)
        self.assertEqual({e['symbol'] for e in plan['operations']}, set(SYMBOLS))
        for entry in self.entries:
            symbol = entry['symbol']
            self.assertEqual(entry['parameters'][0]['class'],
                             'gptr(out,sysinfo32)' if symbol == 'sysinfo' else 'gptr(out,utsname32)')
            for field, value in (('prototype_header', 'wrong.h'),
                                 ('prototype_proof', 'bionic_definition'),
                                 ('parameters', []), ('boundary_class', 'HLE_DIRECT'),
                                 ('errno', 'preserve'), ('return_class', 'int64_pair'),
                                 ('prototype', 'int '+symbol+'(void *);')):
                with self.subTest(symbol=symbol, field=field):
                    bad = copy.deepcopy(entry); bad[field] = value
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('bad', [bad])
            for abi_class in ('gptr(inout,prototype_object)', 'struct(stat32)',
                              'gptr(out,utsname32)' if symbol == 'sysinfo' else 'gptr(out,sysinfo32)'):
                bad = copy.deepcopy(entry); bad['parameters'][0]['class'] = abi_class
                with self.subTest(symbol=symbol, abi_class=abi_class):
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('bad', [bad])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_records_and_importer_isolation(self):
        output = Path(os.environ.get('ARMPORT_SYSTEM_RECORD_TEST_OUTPUT', str(self.root/'native')))
        result = run_sr_marshal_linux_gate(output, contract_entries=self.entries,
            contract_fixture=Path('native/sr_marshal/tests/system_record_tests.c'),
            contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (output/'contract-native.log').read_text()
        self.assertIn('SYSTEM_RECORD_IMPORTS decision=PASS importers=2 slots=4', log)
        print(next(l for l in log.splitlines() if l.startswith('SYSTEM_RECORDS')))
