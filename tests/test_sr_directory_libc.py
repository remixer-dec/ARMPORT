"""Directory ownership, real native iteration and mod importer isolation."""
import copy
import os
import platform
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_marshal import _marshal_calls_c, build_marshal_plan, load_marshal_plan, run_sr_marshal_linux_gate
from armport.io import write_json
from tests.sr_boundary_fixtures import import_ledger

SYMBOLS = ('opendir', 'readdir', 'closedir')


class SrDirectoryLibcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-directory-libc-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.ledger = import_ledger(cls.root, SYMBOLS)
        cls.entries = [e for e in cls.ledger['entries'] if e['kind'] == 'import']
        cls.thunks = {'thunk_plan_id': 'independent', 'trampolines': [
            dict(image='libindependent.so', symbol=e['symbol'], guest_address=0x10000+i*16)
            for i, e in enumerate(cls.entries)]}

    def test_typed_admission_and_conditional_plan_ownership(self):
        plan = build_marshal_plan(self.ledger, self.thunks)
        self.assertIn('DIR', plan['handle_families'])
        path = self.root/'plan.json'; write_json(path, plan); load_marshal_plan(path)
        # Historical plans with no directory imports retain their family list.
        (self.root/'legacy').mkdir()
        legacy_ledger = import_ledger(self.root/'legacy', ('access',))
        old = build_marshal_plan(legacy_ledger,
                                 {'thunk_plan_id': 'old', 'trampolines': []})
        self.assertNotIn('DIR', old['handle_families'])
        write_json(path, old); load_marshal_plan(path)
        for entry in self.entries:
            self.assertEqual(entry['errno'], 'guest_errno')
            for field, value in (('prototype_header', 'wrong.h'), ('errno', 'preserve'),
                                 ('prototype_proof', 'bionic_definition'),
                                 ('parameters', []), ('boundary_class', 'HLE_DIRECT'),
                                 ('return_class', 'int64_pair')):
                with self.subTest(symbol=entry['symbol'], field=field):
                    bad = copy.deepcopy(entry); bad[field] = value
                    with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                        _marshal_calls_c('bad', [bad])
            if entry['symbol'] != 'opendir':
                bad = copy.deepcopy(entry)
                bad['parameters'][0]['class'] = 'handle(FILE)'
                with self.assertRaisesRegex(InputError, 'SR_D4_LIBC'):
                    _marshal_calls_c('bad', [bad])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 guest PCS')
    def test_native_directory_ownership_and_importers(self):
        output = Path(os.environ.get('ARMPORT_DIRECTORY_TEST_OUTPUT', str(self.root/'native')))
        result = run_sr_marshal_linux_gate(output, contract_entries=self.entries,
            contract_fixture=Path('native/sr_marshal/tests/directory_libc_tests.c'),
            contract_imports=True)
        self.assertEqual(result['decision'], 'PASS')
        log = (output/'contract-native.log').read_text()
        self.assertIn('DIRECTORY_IMPORTS decision=PASS importers=2 slots=6', log)
        self.assertIn('DIRECTORY_LIBC decision=PASS', log)
        print(next(l for l in log.splitlines() if l.startswith('DIRECTORY_LIBC')))
