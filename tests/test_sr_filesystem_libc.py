"""Filesystem ABI contracts, independent native behavior and importer hooks."""
import copy
import os
import platform
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

SYMBOLS = ('access', 'chdir', 'ftruncate', 'lstat', 'rmdir')


class SrFilesystemLibcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-filesystem-libc-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, SYMBOLS)
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i, e in enumerate(cls.entries)]}

    def test_admission_and_signature_near_misses(self):
        plan = build_marshal_plan(self.ledger, self.thunks)
        self.assertEqual({e['symbol'] for e in plan['operations']}, set(SYMBOLS))
        for entry in self.entries:
            self.assertEqual(entry['errno'], 'guest_errno')
            self.assertEqual(entry['return_class'], 'int32')
            for field, value in (('prototype_header', 'wrong.h'), ('errno', 'preserve'),
                                 ('prototype_proof', 'bionic_definition'),
                                 ('parameters', []), ('boundary_class', 'HLE_DIRECT')):
                with self.subTest(symbol=entry['symbol'], field=field):
                    changed = copy.deepcopy(entry); changed[field] = value
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('bad', [changed])
        # File-offset64 and a plain pointer cannot bypass the exact ABI contract.
        for symbol, argument, wrong_class in (('ftruncate', 1, 'int64_pair'),
                                               ('lstat', 1, 'gptr(inout,prototype_object)')):
            changed = copy.deepcopy(next(e for e in self.entries if e['symbol'] == symbol))
            changed['parameters'][argument]['class'] = wrong_class
            with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                _marshal_calls_c('bad', [changed])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_filesystem_and_importer_isolation(self):
        output = Path(os.environ.get('ARMPORT_FILESYSTEM_TEST_OUTPUT', str(self.root/'native')))
        result = run_sr_marshal_linux_gate(output, contract_entries=self.entries,
            contract_fixture=Path('native/sr_marshal/tests/filesystem_libc_tests.c'),
            contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (output/'contract-native.log').read_text()
        self.assertIn('FILESYSTEM_IMPORTS decision=PASS importers=2 slots=10', log)
        print(next(l for l in log.splitlines() if l.startswith('FILESYSTEM_LIBC')))
